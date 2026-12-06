import { SHADOW_TOKENS_CSS } from '../lib/shadow-tokens';

/**
 * Stylesheet for the One-Tap Sign-In Shadow DOM overlay.
 * Inherits dark/light tokens and reduced-motion rules from `SHADOW_TOKENS_CSS`.
 */
export const OVERLAY_STYLE = `
${SHADOW_TOKENS_CSS}
@layer components {
.card {
  pointer-events: auto;
  width: 344px;
  max-width: calc(100vw - 24px);
  overflow: hidden;
  border-radius: 16px;
  border: 1px solid var(--clv-border);
  background: var(--clv-surface);
  color: var(--clv-text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  font-size: 13px;
  line-height: 1.45;
  box-shadow: var(--clv-shadow);
  backdrop-filter: blur(18px);
  -webkit-backdrop-filter: blur(18px);
  opacity: 0;
  transform: translate3d(0, 6px, 0) scale(0.98);
  transition: opacity 200ms var(--clv-ease-apple), transform 200ms var(--clv-ease-apple);
}
.card[data-state="open"] { opacity: 1; transform: translate3d(0, 0, 0) scale(1); }
.card[data-state="closing"] {
  opacity: 0; transform: translate3d(0, 5px, 0) scale(0.98); pointer-events: none;
  transition: opacity 150ms var(--clv-ease-exit), transform 150ms var(--clv-ease-exit);
}
.card[data-collapsed="true"] { width: auto; border-radius: 999px; }
.card[data-collapsed="true"] .head { padding: 6px 10px 6px 8px; gap: 8px; }
.card[data-collapsed="true"] .body { display: none; }
.head {
  display: flex; align-items: center; justify-content: space-between; padding: 12px 14px 0;
  cursor: grab; user-select: none; touch-action: none;
}
.head[data-dragging="true"] { cursor: grabbing; }
.head-actions { display: flex; align-items: center; gap: 2px; cursor: default; }
.brand { display: flex; align-items: center; gap: 8px; }
.mark {
  width: 24px; height: 24px; border-radius: 8px; display: flex; align-items: center; justify-content: center;
  color: var(--clv-accent); background: linear-gradient(145deg, var(--clv-accent-bg), transparent);
  border: 1px solid var(--clv-accent-border);
}
.brand-name { font-family: ui-serif, Georgia, serif; font-size: 15px; letter-spacing: 0.04em; color: var(--clv-title); }
.dot { width: 5px; height: 5px; border-radius: 999px; background: #4eb984; box-shadow: 0 0 8px rgba(78,185,132,0.7); }
.icon {
  appearance: none; border: 0; background: transparent; color: var(--clv-subtle); cursor: pointer;
  width: 24px; height: 24px; border-radius: 6px; font-size: 16px; line-height: 1; padding: 0;
  display: inline-flex; align-items: center; justify-content: center;
  transition: background-color 140ms var(--clv-ease-snappy), color 140ms ease, transform 90ms ease;
}
.icon:active { transform: scale(0.9); }
.icon:focus-visible, .primary:focus-visible, .secondary:focus-visible, .ghost:focus-visible, .copy:focus-visible {
  outline: 2px solid var(--clv-accent); outline-offset: 2px;
}
.body { padding: 12px 14px 14px; }
.body-enter { animation: clavis-body-in 175ms var(--clv-ease-apple) both; }
@keyframes clavis-body-in {
  from { opacity: 0; transform: translate3d(0, 4px, 0); }
  to { opacity: 1; transform: translate3d(0, 0, 0); }
}
.title { font-size: 15px; font-weight: 600; color: var(--clv-title); letter-spacing: -0.01em; }
.sub { margin-top: 2px; font-size: 11px; color: var(--clv-muted); }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.primary {
  width: 100%; margin-top: 12px; height: 38px; border: 0; border-radius: 9px; cursor: pointer;
  background: var(--clv-accent); color: var(--clv-accent-ink); font-size: 12px; font-weight: 650;
  display: flex; align-items: center; justify-content: center; gap: 8px;
  box-shadow: 0 8px 22px -12px rgba(221,175,94,0.8);
  transition: background-color 150ms var(--clv-ease-snappy), transform 90ms var(--clv-ease-snappy), opacity 150ms ease;
}
.primary:active:not(:disabled) { transform: scale(0.975); }
.primary:disabled { opacity: 0.55; cursor: default; }
.secondary {
  height: 32px; padding: 0 10px; border-radius: 8px; cursor: pointer;
  border: 1px solid var(--clv-border); background: var(--clv-surface-sub); color: var(--clv-text); font-size: 11px;
  transition: background-color 150ms var(--clv-ease-snappy), border-color 150ms ease, color 150ms ease, transform 90ms var(--clv-ease-snappy);
}
.secondary:active { transform: scale(0.975); }
.secondary.copied, .copy.copied { color: var(--clv-green-text); border-color: rgba(78,185,132,0.4); }
.ghost {
  border: 0; background: transparent; color: var(--clv-muted); font-size: 11px; cursor: pointer; padding: 3px 6px; border-radius: 6px;
  transition: color 140ms ease, background-color 140ms ease, transform 90ms ease;
}
.ghost:active { transform: scale(0.96); }
.row { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.actions { display: flex; gap: 6px; margin-top: 10px; flex-wrap: wrap; }
.fine { margin-top: 8px; font-size: 10px; color: var(--clv-subtle); display: flex; align-items: center; gap: 4px; }
.alias {
  margin-top: 10px; border: 1px solid var(--clv-accent-border); background: var(--clv-accent-bg);
  border-radius: 9px; padding: 8px 10px; display: flex; align-items: center; gap: 6px;
}
.alias code { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 11px; color: var(--clv-code); }
.copy {
  border: 0; background: transparent; color: var(--clv-muted); font-size: 10px; font-weight: 600;
  cursor: pointer; border-radius: 5px; padding: 3px 6px;
  transition: color 140ms ease, background-color 140ms ease, transform 90ms ease;
}
.copy:active { transform: scale(0.94); }
.badge {
  display: inline-flex; align-items: center; gap: 3px; border-radius: 999px; padding: 1px 6px;
  border: 1px solid var(--clv-border-soft); background: var(--clv-surface-sub); color: var(--clv-badge-text);
  font-size: 9px; line-height: 16px; white-space: nowrap;
}
.badge.green { border-color: rgba(78,185,132,0.35); background: rgba(78,185,132,0.12); color: var(--clv-green-text); }
.badge.amber { border-color: rgba(217,155,38,0.35); background: rgba(217,155,38,0.12); color: var(--clv-amber-text); }
.badge.red { border-color: rgba(232,97,97,0.35); background: rgba(232,97,97,0.1); color: var(--clv-red-text); }
.warn {
  margin-top: 10px; border: 1px solid rgba(232,97,97,0.3); background: rgba(232,97,97,0.08);
  border-radius: 9px; padding: 8px 9px; color: var(--clv-red-text); font-size: 10.5px; line-height: 1.45;
}
.info {
  margin-top: 10px; border: 1px solid rgba(59,130,246,0.28); background: rgba(59,130,246,0.08);
  border-radius: 9px; padding: 8px 9px; color: var(--clv-info-text); font-size: 10.5px; line-height: 1.45;
}
.otp-box { margin-top: 10px; border: 1px solid var(--clv-accent-border); background: var(--clv-accent-bg); border-radius: 10px; padding: 10px; }
.otp-label { font-size: 9px; letter-spacing: 0.16em; text-transform: uppercase; color: var(--clv-accent); }
.otp-code { margin-top: 2px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 25px; letter-spacing: 0.14em; color: var(--clv-code); font-variant-numeric: tabular-nums; }
.links { margin-top: 8px; display: flex; flex-direction: column; gap: 5px; }
.link {
  display: flex; align-items: center; gap: 6px; border: 1px solid var(--clv-border-soft);
  background: var(--clv-surface-sub); border-radius: 8px; padding: 5px 7px;
}
.link span { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--clv-badge-text); font-size: 10px; }
.link button { flex-shrink: 0; }
.error { color: var(--clv-red-text); }
.dots span { display: inline-block; width: 3px; height: 3px; margin: 0 1px; border-radius: 999px; background: var(--clv-accent); animation: clavis-pulse 1.1s infinite ease-in-out; }
.dots span:nth-child(2) { animation-delay: 0.15s; }
.dots span:nth-child(3) { animation-delay: 0.3s; }
@keyframes clavis-pulse { 0%, 80%, 100% { opacity: 0.25; transform: translateY(0); } 40% { opacity: 1; transform: translateY(-2px); } }
.footer { margin-top: 10px; display: flex; justify-content: space-between; align-items: center; gap: 6px; }

@media (hover: hover) and (pointer: fine) {
  .icon:hover { color: var(--clv-title); background: var(--clv-surface-hover); }
  .primary:hover:not(:disabled) { background: var(--clv-accent-hover); }
  .secondary:hover { background: var(--clv-surface-hover); }
  .ghost:hover { color: var(--clv-title); background: var(--clv-surface-sub); }
  .copy:hover { color: var(--clv-title); background: var(--clv-surface-sub); }
}
}
`;
