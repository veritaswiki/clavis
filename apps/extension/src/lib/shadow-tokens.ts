/**
 * Canonical Shadow DOM CSS token palette & reduced-motion baseline shared by
 * both the One-Tap Sign-In overlay (`overlay/styles.ts`) and the API Key Capture
 * overlay (`lib/key-capture.ts`).
 *
 * Values mirror `apps/extension/src/styles.css` (dark default + light media query)
 * so every injected card matches the Clavis design system with zero palette drift.
 */
export const OVERLAY_HOST_Z_INDEX = 2147483646;

export const SHADOW_TOKENS_CSS = `
@layer tokens, components;
@layer tokens {
:host {
  all: initial;
  color-scheme: dark light;
  --clv-surface: rgba(13, 16, 23, 0.96);
  --clv-border: rgba(255, 255, 255, 0.13);
  --clv-border-soft: rgba(255, 255, 255, 0.08);
  --clv-surface-sub: rgba(255, 255, 255, 0.035);
  --clv-surface-hover: rgba(255, 255, 255, 0.075);
  --clv-input-bg: rgba(7, 8, 11, 0.88);
  --clv-text: #eceef2;
  --clv-title: #f7f8fa;
  --clv-muted: #8b94a6;
  --clv-subtle: #697386;
  --clv-accent: #edcb8a;
  --clv-accent-hover: #f6e2b4;
  --clv-accent-ink: #07080b;
  --clv-accent-text: #f6e2b4;
  --clv-accent-border: rgba(221, 175, 94, 0.3);
  --clv-accent-bg: rgba(221, 175, 94, 0.08);
  --clv-shadow: 0 24px 70px -18px rgba(0, 0, 0, 0.85), 0 0 0 1px rgba(221, 175, 94, 0.08);
  --clv-badge-text: #b3bac8;
  --clv-green-text: #a8ecc8;
  --clv-amber-text: #fde68a;
  --clv-red-text: #ffb1b1;
  --clv-info-text: #b4ceff;
  --clv-code: #fbf1d8;
  --clv-ease-apple: cubic-bezier(0.22, 1, 0.36, 1);
  --clv-ease-snappy: cubic-bezier(0.2, 0.9, 0.3, 1);
  --clv-ease-exit: cubic-bezier(0.32, 0, 0.67, 0);
  --z-overlay-max: ${OVERLAY_HOST_Z_INDEX};
}
@media (prefers-color-scheme: light) {
  :host {
    --clv-surface: rgba(255, 254, 250, 0.97);
    --clv-border: rgba(17, 20, 26, 0.14);
    --clv-border-soft: rgba(17, 20, 26, 0.1);
    --clv-surface-sub: rgba(17, 20, 26, 0.04);
    --clv-surface-hover: rgba(17, 20, 26, 0.08);
    --clv-input-bg: #faf9f5;
    --clv-text: #1b2029;
    --clv-title: #11141a;
    --clv-muted: #5c667a;
    --clv-subtle: #6f798d;
    --clv-accent: #9f6d20;
    --clv-accent-hover: #8c5e18;
    --clv-accent-ink: #ffffff;
    --clv-accent-text: #7a5418;
    --clv-accent-border: rgba(159, 109, 32, 0.35);
    --clv-accent-bg: rgba(159, 109, 32, 0.1);
    --clv-shadow: 0 20px 52px -18px rgba(17, 21, 30, 0.22), 0 0 0 1px rgba(17, 21, 30, 0.06);
    --clv-badge-text: #424c5f;
    --clv-green-text: #146c43;
    --clv-amber-text: #855209;
    --clv-red-text: #b42318;
    --clv-info-text: #1d4ed8;
    --clv-code: #573b10;
  }
}
*, *::before, *::after { box-sizing: border-box; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    animation-duration: 0.01ms;
    animation-iteration-count: 1;
    transition-duration: 0.01ms;
  }
}
`;
