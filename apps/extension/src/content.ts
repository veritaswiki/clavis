import { createContentSession } from './lib/content-session';
import { ClavisKeyCapture } from './lib/key-capture';
import { ClavisOverlay, OVERLAY_HOST_ID } from './overlay/controller';

function boot(): void {
  if (document.getElementById(OVERLAY_HOST_ID)) return;
  if (!document.documentElement) return;
  if (document.querySelector('meta[name="clavis-console"]')) return;
  const session = createContentSession();
  const overlay = new ClavisOverlay(session);
  overlay.start();
  const keyCapture = new ClavisKeyCapture(session);
  keyCapture.start();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', boot, { once: true });
} else {
  boot();
}
