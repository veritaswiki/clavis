// Synchronous same-origin theme initializer (CSP script-src 'self' compliant).
// Dark-mode-first default; respects persisted user toggle in localStorage without FOUC.
(() => {
  const STORAGE_KEY = 'clavis_site_theme';
  let saved = null;
  try {
    saved = window.localStorage.getItem(STORAGE_KEY);
  } catch {
    // Ignore storage errors in restricted browsing modes.
  }
  const resolved = saved === 'light' || saved === 'dark' ? saved : 'dark';
  const root = document.documentElement;
  root.dataset.theme = resolved;
  root.style.colorScheme = resolved;
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) {
    meta.setAttribute('content', resolved === 'light' ? '#f7f6f2' : '#07080b');
  }
})();
