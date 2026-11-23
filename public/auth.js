// Sign-in status in the rail (who is signed in, Sign out) and a banner when c360 runs without sign-in (demo or
// C360_AUTH=none). When a session ends while the page is open, the next API call answers 401 and the page goes to
// sign-in, coming back to the same view. DOM built with textContent only (Trusted Types report-only).
// Read-only public demo (/auth/me says readOnly; also the static GitHub Pages copy, which has no server behind it):
// every request that would change something is answered here with the same message the server gives.
export const READ_ONLY_MESSAGE = 'This is the read-only public demo with fictional data, so this button does nothing here. Run c360 yourself to try it: see the README.';
export async function installAuth(doc = document, win = window) {
  const realFetch = win.fetch.bind(win);
  let readOnly = false;
  win.fetch = async (...args) => {
    const method = String(args[1]?.method || args[0]?.method || 'GET').toUpperCase();
    if (readOnly && method !== 'GET' && method !== 'HEAD') {
      return new Response(JSON.stringify({ error: READ_ONLY_MESSAGE }), { status: 403, headers: { 'content-type': 'application/json' } });
    }
    const res = await realFetch(...args);
    if (res.status === 401 && String(args[0]).startsWith('/api/')) {
      win.location.assign(`/auth/login?return=${encodeURIComponent('/' + (win.location.hash || ''))}`);
    }
    return res;
  };
  let me;
  try { me = await (await realFetch('/auth/me')).json(); } catch { return; }
  readOnly = me.readOnly === true;
  const box = doc.getElementById('auth-status');
  if (box && me.signedIn && me.user) {
    const who = doc.createElement('span');
    who.className = 'auth-user muted';
    who.textContent = me.user.name || me.user.upn;
    who.title = me.user.upn || '';
    const out = doc.createElement('a');
    out.href = '/auth/logout';
    out.className = 'auth-signout';
    out.textContent = 'Sign out';
    box.replaceChildren(who, out);
  }
  if (me.banner) {
    const bar = doc.getElementById('auth-banner');
    if (bar) { bar.textContent = me.banner; bar.hidden = false; }
  }
}

if (typeof document !== 'undefined') {
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', () => installAuth()); else installAuth();
}
