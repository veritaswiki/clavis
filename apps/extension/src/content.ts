import { createContentSession } from './lib/content-session';
import { createClavisKeyCapture } from './lib/key-capture';
import { createClavisOverlay, OVERLAY_HOST_ID } from './overlay/controller';

const BOOT_FLAG = '__clavisContentBooted';

function boot(): void {
  const hostGlobal = globalThis as Record<string, unknown>;
  if (hostGlobal[BOOT_FLAG]) return;
  if (document.getElementById(OVERLAY_HOST_ID)) return;
  if (!document.documentElement) return;
  if (document.querySelector('meta[name="clavis-console"]')) return;
  hostGlobal[BOOT_FLAG] = true;
  const session = createContentSession();
  createClavisOverlay(session).start();
  createClavisKeyCapture(session).start();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', boot, { once: true });
} else {
  boot();
}
