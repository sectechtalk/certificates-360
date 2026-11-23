// Busy feedback for every button (c360 standard, 2026-11-21): no press may look like nothing happened.
//
// - A button whose action waits on the server goes through withBusy(button, 'Refreshing…', fn): while fn runs the
//   button is disabled (no double submit), shows a spinner and the action's own wording, and carries aria-busy.
//   When fn ends the button gets its label back; if fn throws, "Failed: <reason>" appears next to the button.
// - A button that re-renders from state (for example "Run test" while state.test.running) uses markBusy(button, label),
//   and track(label) (returns a stop function) names the action in the context bar while it runs.
// - The context bar's #activity line names what is running (role="status", read out by screen readers), and any
//   server call that takes longer than ACTIVITY_DELAY_MS shows "Loading…" there, so future buttons are covered even
//   before they get their own wording.
// - Buttons that act instantly (page links, sort, filters, tiles, Copy) show a pressed state and their result at once.
// No innerHTML; works under the CSP (script-src 'self').
(function (root) {
  const ACTIVITY_DELAY_MS = 300;
  const labels = [];          // wording of busy actions now running, newest last
  let inFlight = 0, slowTimer = null, slow = false;

  function activityText() {
    if (labels.length) return labels[labels.length - 1];
    return slow && inFlight > 0 ? 'Loading…' : '';
  }
  function paint() {
    const box = root.document?.getElementById('activity');
    if (!box) return;
    const text = activityText();
    box.textContent = text;
    box.hidden = !text;
  }
  function pushLabel(label) { labels.push(label); paint(); return () => { const i = labels.lastIndexOf(label); if (i >= 0) labels.splice(i, 1); paint(); }; }

  function errorNote(btn) {
    let note = btn.nextElementSibling;
    if (!note || !note.classList?.contains('busy-error')) {
      if (!root.document || !btn.parentNode) return null;
      note = root.document.createElement('span');
      note.className = 'busy-error';
      note.setAttribute('role', 'alert');
      btn.after(note);
    }
    return note;
  }

  // Put a button into its busy look. Returns a function that restores it (idempotent).
  function markBusy(btn, label) {
    if (!btn) return () => {};
    const idle = btn.textContent;
    const wasDisabled = btn.disabled;
    btn.disabled = true;
    btn.setAttribute('aria-busy', 'true');
    btn.classList.add('busy');
    btn.textContent = label;
    let done = false;
    return () => {
      if (done) return; done = true;
      btn.classList.remove('busy');
      btn.removeAttribute('aria-busy');
      btn.textContent = idle;
      btn.disabled = wasDisabled;
    };
  }

  async function withBusy(btn, label, fn) {
    if (btn?.getAttribute?.('aria-busy') === 'true') return undefined;   // already running: ignore the second press
    const prev = btn?.nextElementSibling;
    if (prev?.classList?.contains('busy-error')) prev.remove();
    const restore = markBusy(btn, label), pop = pushLabel(label);
    try {
      return await fn();
    } catch (err) {
      restore();
      const note = btn && errorNote(btn);
      if (note) note.textContent = `Failed: ${err?.message || err}`;
      return undefined;
    } finally {
      restore(); pop();
    }
  }

  // Count server calls so a slow one always shows "Loading…", even from a button without its own wording.
  function watchFetch(win) {
    if (!win?.fetch || win.fetch.c360Busy) return;
    const real = win.fetch.bind(win);
    const wrapped = async (...args) => {
      inFlight++;
      if (!slowTimer) slowTimer = setTimeout(() => { slow = true; paint(); }, ACTIVITY_DELAY_MS);
      try { return await real(...args); } finally {
        inFlight--;
        if (inFlight <= 0) { inFlight = 0; clearTimeout(slowTimer); slowTimer = null; slow = false; }
        paint();
      }
    };
    wrapped.c360Busy = true;
    win.fetch = wrapped;
  }

  const api = { withBusy, markBusy, track: pushLabel, watchFetch, activityText, ACTIVITY_DELAY_MS };
  if (typeof module !== 'undefined') module.exports = api;
  root.C360_BUSY = api;
  if (root.fetch) watchFetch(root);
})(typeof window !== 'undefined' ? window : globalThis);
