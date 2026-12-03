import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './app';
import { applyLocaleToDom, resolveInitialWebLocale } from './lib/i18n';
import {
  THEME_STORAGE_KEY,
  applyResolvedThemeToDom,
  resolveThemeMode,
  type ThemePreference,
} from './lib/theme';
import './styles.css';

applyLocaleToDom(resolveInitialWebLocale());

let savedTheme: string | null = null;
try {
  savedTheme = window.localStorage.getItem(THEME_STORAGE_KEY);
} catch {
  // Ignore storage restrictions.
}
const preference: ThemePreference =
  savedTheme === 'light' || savedTheme === 'dark' ? savedTheme : 'system';
const systemLight = Boolean(window.matchMedia?.('(prefers-color-scheme: light)').matches);
applyResolvedThemeToDom(resolveThemeMode(preference, systemLight));

const root = document.getElementById('root');
if (!root) throw new Error('Missing #root');

createRoot(root).render(
  <StrictMode>
    <App />
  </StrictMode>,
);

if ('serviceWorker' in navigator && window.isSecureContext) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('/sw.js').catch(() => undefined);
  });
}
