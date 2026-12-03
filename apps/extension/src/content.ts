import { createContentSession } from './lib/content-session';
import { createClavisKeyCapture } from './lib/key-capture';
import { createClavisOverlay, OVERLAY_HOST_ID } from './overlay/controller';

function boot(): void {
  if (document.getElementById(OVERLAY_HOST_ID)) return;
  if (!document.documentElement) return;
  if (document.querySelector('meta[name="clavis-console"]')) return;
  const session = createContentSession();
  createClavisOverlay(session).start();
  createClavisKeyCapture(session).start();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', boot, { once: true });
} else {
  boot();
}
