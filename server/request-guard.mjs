// Request guard: blocks DNS rebinding and cross-site requests (CSRF) while c360 has no sign-in.
// - Host: only localhost, an IP address, the renewal.serverUrl host or C360_ALLOWED_HOSTS. A rebinding attack needs a
//   DNS name the attacker controls, so a Host that is an IP address or localhost cannot be one.
// - Every request that changes something (not GET/HEAD) must carry X-C360-Request: 1 (the dashboard and the README
//   commands send it), X-C360-Token (Request-C360Renewal.ps1) or X-C360-Agent-Key (its scheduled-task agent).
//   A cross-site page cannot add a custom header without a CORS preflight, and c360 answers no preflight, so the browser never sends it.
// - Origin, when the browser sends one, must be this same site.
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
const SAFE = new Set(['GET', 'HEAD', 'OPTIONS']);

export function hostName(hostHeader) {
  const h = String(hostHeader || '').trim().toLowerCase();
  if (!h) return '';
  if (h.startsWith('[')) { const end = h.indexOf(']'); return end > 0 ? h.slice(0, end + 1) : ''; }
  return h.replace(/:\d+$/, '');
}

export function isAllowedHost(hostHeader, extra = []) {
  const name = hostName(hostHeader);
  if (!name) return false;
  if (name === 'localhost' || name.endsWith('.localhost')) return true;
  if (IPV4.test(name) && name.split('.').every(n => Number(n) <= 255)) return true;
  if (/^\[[0-9a-f:.]+\]$/.test(name)) return true;
  return extra.map(e => hostName(e)).includes(name);
}

export function configuredHosts({ env = process.env, serverUrl = null } = {}) {
  const list = String(env.C360_ALLOWED_HOSTS || '').split(',').map(s => s.trim()).filter(Boolean);
  try { if (serverUrl) list.push(new URL(serverUrl).host); } catch { /* not a URL: ignore */ }
  return list;
}

export function requestGuard({ allowedHosts = () => configuredHosts() } = {}) {
  return (req, res, next) => {
    if (!isAllowedHost(req.headers.host, allowedHosts())) {
      return res.status(403).json({ error: 'c360 does not answer this host name. Add it to C360_ALLOWED_HOSTS in .env if it is yours.' });
    }
    if (SAFE.has(req.method)) return next();
    const origin = req.headers.origin;
    if (origin && origin !== 'null') {
      let ok = false;
      try { ok = new URL(origin).host.toLowerCase() === String(req.headers.host).toLowerCase(); } catch { /* bad Origin */ }
      if (!ok) return res.status(403).json({ error: 'Cross-site request blocked.' });
    } else if (origin === 'null') {
      return res.status(403).json({ error: 'Cross-site request blocked.' });
    }
    if (req.get('x-c360-request') !== '1' && !req.get('x-c360-token') && !req.get('x-c360-agent-key')) {
      return res.status(403).json({ error: 'Missing X-C360-Request header. Refresh the page and try again.' });
    }
    next();
  };
}
