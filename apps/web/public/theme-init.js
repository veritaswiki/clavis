// Synchronous same-origin theme initializer (CSP script-src 'self' compliant).
// Resolves light/dark before first paint so light-mode users never see a dark FOUC.
(() => {
  let saved = null;
  try {
    saved = window.localStorage.getItem('clavis:theme');
  } catch {
    // Ignore storage SecurityError in restricted browsing contexts.
  }
  const systemLight =
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-color-scheme: light)').matches;
  const resolved =
    saved === 'light' || saved === 'dark' || saved === 'gemini-neon'
      ? saved
      : systemLight
        ? 'light'
        : 'dark';
  const root = document.documentElement;
  root.dataset.theme = resolved;
  root.style.colorScheme = resolved === 'light' ? 'light' : 'dark';
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) {
    meta.setAttribute(
      'content',
      resolved === 'light' ? '#f7f6f2' : resolved === 'gemini-neon' ? '#04060e' : '#07080b',
    );
  }
})();
