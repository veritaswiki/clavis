import { SHADOW_TOKENS_CSS } from './shadow-tokens';

export const CAPTURE_CSS = `
${SHADOW_TOKENS_CSS}
@layer components {
:host {
  position: fixed;
  top: 16px;
  right: 16px;
  z-index: var(--z-overlay-max);
  font-family: -apple-system, BlinkMacSystemFont, 'SF Pro Text', 'Inter', system-ui, sans-serif;
}
.card {
  width: 344px;
  max-width: calc(100vw - 32px);
  border-radius: 16px;
  border: 1px solid var(--clv-border);
  background: var(--clv-surface);
  backdrop-filter: blur(18px);
  -webkit-backdrop-filter: blur(18px);
  color: var(--clv-text);
  box-shadow: var(--clv-shadow);
  padding: 14px;
  opacity: 0;
  transform: translate3d(0, -8px, 0) scale(0.98);
  transition: opacity 210ms var(--clv-ease-apple), transform 210ms var(--clv-ease-apple);
}
.card[data-state="open"] {
  opacity: 1;
  transform: translate3d(0, 0, 0) scale(1);
}
.card[data-state="closing"] {
  opacity: 0;
  transform: translate3d(0, -6px, 0) scale(0.98);
  pointer-events: none;
  transition: opacity 150ms var(--clv-ease-exit), transform 150ms var(--clv-ease-exit);
}
.head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.badge {
  display: inline-flex; align-items: center; gap: 6px;
  font-size: 11px; font-weight: 600; letter-spacing: 0.04em; text-transform: uppercase;
  color: var(--clv-accent);
}
.close {
  border: 0; background: transparent; color: var(--clv-muted); cursor: pointer;
  width: 24px; height: 24px; border-radius: 6px; font-size: 15px; line-height: 1;
  transition: background-color 140ms ease, color 140ms ease, transform 90ms ease;
}
.close:active { transform: scale(0.9); }
.close:focus-visible, .seg button:focus-visible, .btn:focus-visible {
  outline: 2px solid var(--clv-accent); outline-offset: 2px;
}
.title { margin: 8px 0 4px; font-size: 14px; font-weight: 600; color: var(--clv-title); }
.sub { margin: 0 0 10px; font-size: 12px; color: var(--clv-muted); line-height: 1.45; }
.fp {
  display: inline-block; font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11px; color: var(--clv-accent-text); background: var(--clv-accent-bg);
  border: 1px solid var(--clv-accent-border); border-radius: 6px; padding: 2px 7px;
}
.field { margin-top: 9px; }
.field label { display: block; font-size: 11px; color: var(--clv-muted); margin-bottom: 4px; }
.seg { display: grid; grid-template-columns: repeat(3, 1fr); gap: 5px; }
.seg button {
  border: 1px solid var(--clv-border); background: var(--clv-surface-sub);
  color: var(--clv-muted); border-radius: 8px; padding: 6px 4px; font-size: 11px; font-weight: 500;
  cursor: pointer; transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease, transform 90ms ease;
}
.seg button:active { transform: scale(0.97); }
.seg button.active {
  border-color: var(--clv-accent-border); background: var(--clv-accent-bg); color: var(--clv-accent-text);
}
select, input[type="text"] {
  width: 100%; height: 32px; border-radius: 8px;
  border: 1px solid var(--clv-border); background: var(--clv-input-bg);
  color: var(--clv-title); padding: 0 9px; font-size: 12px; outline: none;
  transition: border-color 140ms ease;
}
select:focus, input[type="text"]:focus { border-color: var(--clv-accent-border); }
.actions { display: flex; gap: 8px; margin-top: 12px; }
.btn {
  flex: 1; height: 34px; border-radius: 9px; border: 0; font-size: 12px; font-weight: 600;
  cursor: pointer; transition: transform 90ms var(--clv-ease-snappy), background-color 140ms ease, opacity 140ms ease;
}
.btn:active:not(:disabled) { transform: scale(0.975); }
.btn-primary { background: var(--clv-accent); color: var(--clv-accent-ink); }
.btn-primary:disabled { opacity: 0.5; cursor: not-allowed; }
.btn-secondary {
  flex: 0 0 auto; padding: 0 12px;
  border: 1px solid var(--clv-border); background: var(--clv-surface-sub); color: var(--clv-text);
}
.msg { margin-top: 8px; font-size: 11.5px; line-height: 1.4; }
.msg-ok { color: var(--clv-green-text); }
.msg-err { color: var(--clv-red-text); }

@media (hover: hover) and (pointer: fine) {
  .close:hover { background: var(--clv-surface-hover); color: var(--clv-title); }
  .btn-primary:hover:not(:disabled) { background: var(--clv-accent-hover); }
  .btn-secondary:hover { background: var(--clv-surface-hover); }
}
}
`;
