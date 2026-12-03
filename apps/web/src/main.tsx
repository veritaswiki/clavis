import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './app';
import { isWebLocaleLoaded, loadWebLocale } from './i18n/index';
import { applyLocaleToDom, resolveInitialWebLocale } from './lib/i18n';
import './styles.css';

const initialLocale = resolveInitialWebLocale();
applyLocaleToDom(initialLocale);

const rootEl = document.getElementById('root');
if (!rootEl) throw new Error('Missing #root');

function mountApp() {
  createRoot(rootEl!).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}

if (isWebLocaleLoaded(initialLocale)) {
  mountApp();
} else {
  void loadWebLocale(initialLocale)
    .catch(() => undefined)
    .finally(mountApp);
}

if ('serviceWorker' in navigator && window.isSecureContext) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('/sw.js').catch(() => undefined);
  });
}
