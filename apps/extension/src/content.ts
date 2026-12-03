import { ClavisKeyCapture } from './lib/key-capture';
import { ClavisOverlay, OVERLAY_HOST_ID } from './overlay/controller';

function boot(): void {
  if (document.getElementById(OVERLAY_HOST_ID)) return;
  if (!document.documentElement) return;
  if (document.querySelector('meta[name="clavis-console"]')) return;
  const overlay = new ClavisOverlay();
  overlay.start();
  const keyCapture = new ClavisKeyCapture();
  keyCapture.start();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', boot, { once: true });
} else {
  boot();
}
