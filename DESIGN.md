---
name: Clavis Design System (VeritasWiki v2.0 Aligned)
description: Three-theme visual and micro-interaction contract fusing VeritasWiki v2.0 (Crisp White Studio, Warm Paper Editorial, Carbon Noir Workbench, Amp #141414 ink buttons, OKLCH micro-interactions) with Clavis Cryptographic Instrument & Swiss Editorial Authority (clavis.wiki Amp Burnished Ember accent + Restrained Gemini Neon mode).
colors:
  white-shell: "#FAFAF8"
  white-canvas: "#F7F7F7"
  white-board: "#EEEDED"
  white-sheet: "#FFFFFF"
  white-input: "#FCFCFC"
  white-muted-bg: "#EBEBEB"
  white-border: "#E6E6E4"
  white-border-strong: "#D4D4D0"
  white-ink-primary: "#141414"
  white-ink-reading: "#2E2E2E"
  white-ink-secondary: "#595959"
  white-ink-muted: "#666560"
  paper-canvas: "#F7F5F0"
  paper-surface: "#EFECE4"
  paper-sheet: "#FCFBF8"
  paper-border: "#DFDBD1"
  paper-border-strong: "#C5BFB3"
  paper-ink-primary: "#1F1E1C"
  paper-ink-secondary: "#524F49"
  paper-ink-muted: "#66625B"
  carbon-canvas: "#0B0D0C"
  carbon-board: "#141615"
  carbon-surface: "#121614"
  carbon-sheet: "#191F1C"
  kuro-forest: "#182A1F"
  carbon-border: "#262D29"
  carbon-border-strong: "#39433D"
  parchment-ink: "#ECEAE0"
  parchment-secondary: "#B4B6AA"
  parchment-muted: "#8E9288"
  amp-ink-hover: "#292929"
  amp-ember-light: "#B84312"
  amp-ember-dark: "#F6833B"
  obsidian-canvas: "#080A0F"
  obsidian-panel: "#0F131B"
  obsidian-sunken: "#06080D"
  ceramic-canvas: "#F6F4EF"
  ceramic-panel: "#FFFFFF"
  ceramic-sunken: "#EEEBE3"
  neon-canvas: "#04060E"
  neon-panel: "#080D1A"
  neon-cyan: "#38BDF8"
  neon-ink: "#F4F8FF"
  status-ok-light: "#047857"
  status-ok-dark: "#34D399"
  status-warn-light: "#8F5810"
  status-warn-dark: "#FBBF24"
  status-danger-light: "#B42318"
  status-danger-dark: "#F87171"
  status-info-light: "#1D4ED8"
  status-info-dark: "#60A5FA"
  deep-ink: "#030712"
typography:
  display:
    fontFamily: "Instrument Sans, ui-serif, Iowan Old Style, Palatino Linotype, Book Antiqua, Georgia, Songti SC, Noto Serif CJK SC, serif"
    fontSize: "2.25rem"
    fontWeight: 500
    lineHeight: 1.12
    letterSpacing: "-0.03em"
  headline:
    fontFamily: "IBM Plex Sans, Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, PingFang SC, Hiragino Sans GB, Microsoft YaHei, sans-serif"
    fontSize: "1.375rem"
    fontWeight: 600
    lineHeight: 1.28
    letterSpacing: "-0.02em"
  title:
    fontFamily: "IBM Plex Sans, Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, PingFang SC, Hiragino Sans GB, Microsoft YaHei, sans-serif"
    fontSize: "1.0625rem"
    fontWeight: 600
    lineHeight: 1.38
    letterSpacing: "-0.015em"
  body:
    fontFamily: "Inter, IBM Plex Sans, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, PingFang SC, Hiragino Sans GB, Microsoft YaHei, sans-serif"
    fontSize: "0.9375rem"
    fontWeight: 400
    lineHeight: 1.6
    letterSpacing: "0em"
  reading:
    fontFamily: "Source Serif 4, Iowan Old Style, Noto Serif SC, Songti SC, Georgia, serif"
    fontSize: "1.125rem"
    fontWeight: 400
    lineHeight: 1.72
    letterSpacing: "0em"
  label:
    fontFamily: "Inter, IBM Plex Sans, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, PingFang SC, Hiragino Sans GB, Microsoft YaHei, sans-serif"
    fontSize: "0.8125rem"
    fontWeight: 500
    lineHeight: 1.4
    letterSpacing: "0em"
  mono:
    fontFamily: "Berkeley Mono, JetBrains Mono, SF Mono, ui-monospace, Menlo, Consolas, monospace"
    fontSize: "0.8125rem"
    fontWeight: 400
    lineHeight: 1.5
    letterSpacing: "0em"
rounded:
  xs: "4px"
  sm: "6px"
  md: "8px"
  lg: "12px"
  pill: "999px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "16px"
  lg: "24px"
  xl: "32px"
  xxl: "48px"
components:
  button-ink-white:
    backgroundColor: "{colors.white-ink-primary}"
    textColor: "{colors.white-sheet}"
    typography: "{typography.label}"
    rounded: "{rounded.sm}"
    padding: "8px 16px"
    height: "36px"
  button-ink-white-hover:
    backgroundColor: "{colors.amp-ink-hover}"
    textColor: "{colors.white-sheet}"
  button-primary-light:
    backgroundColor: "{colors.amp-ember-light}"
    textColor: "{colors.white-sheet}"
    typography: "{typography.label}"
    rounded: "{rounded.sm}"
    padding: "8px 16px"
    height: "36px"
  button-primary-dark:
    backgroundColor: "{colors.amp-ember-dark}"
    textColor: "{colors.carbon-canvas}"
    typography: "{typography.label}"
    rounded: "{rounded.sm}"
    padding: "8px 16px"
    height: "36px"
  button-secondary-white:
    backgroundColor: "{colors.white-sheet}"
    textColor: "{colors.white-ink-reading}"
    borderColor: "{colors.white-border}"
    typography: "{typography.label}"
    rounded: "{rounded.sm}"
    padding: "8px 14px"
    height: "36px"
  button-secondary-dark:
    backgroundColor: "{colors.carbon-sheet}"
    textColor: "{colors.parchment-ink}"
    borderColor: "{colors.carbon-border}"
    typography: "{typography.label}"
    rounded: "{rounded.sm}"
    padding: "8px 14px"
    height: "36px"
  button-neon:
    backgroundColor: "{colors.neon-cyan}"
    textColor: "{colors.deep-ink}"
    typography: "{typography.label}"
    rounded: "{rounded.sm}"
    padding: "8px 16px"
    height: "36px"
  card-white:
    backgroundColor: "{colors.white-sheet}"
    textColor: "{colors.white-ink-reading}"
    borderColor: "{colors.white-border}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "16px"
  card-paper:
    backgroundColor: "{colors.paper-sheet}"
    textColor: "{colors.paper-ink-primary}"
    borderColor: "{colors.paper-border}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "16px"
  card-dark:
    backgroundColor: "{colors.obsidian-panel}"
    textColor: "{colors.parchment-ink}"
    borderColor: "{colors.carbon-border}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "16px"
  card-neon:
    backgroundColor: "{colors.neon-panel}"
    textColor: "{colors.neon-ink}"
    borderColor: "{colors.carbon-border-strong}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "16px"
  input-white:
    backgroundColor: "{colors.white-input}"
    textColor: "{colors.white-ink-primary}"
    borderColor: "{colors.white-border}"
    typography: "{typography.body}"
    rounded: "{rounded.sm}"
    padding: "8px 12px"
    height: "38px"
  input-dark:
    backgroundColor: "{colors.carbon-surface}"
    textColor: "{colors.parchment-ink}"
    borderColor: "{colors.carbon-border}"
    typography: "{typography.body}"
    rounded: "{rounded.sm}"
    padding: "8px 12px"
    height: "38px"
---

# Clavis Design System & UI Architecture Contract (`DESIGN.md`)

> **Single Source of Truth (SSOT)** for **`apps/web`** (Zero-Knowledge Cryptographic Console) and **`site/public`** (Official Site, Operator Documentation & Illustrated Chinese Deploy Guide), aligned with **VeritasWiki Design System v2.0** (`canon/design/DESIGN.md`) and `clavis.wiki`'s exclusive **Amp Burnished Ember** (`#B84312` Light / `#F6833B` Dark) single-accent slot.

## Overview

### Creative North Star: Cryptographic Instrument × Pure Drafting Workbench
Clavis (`clavis.wiki`) is a self-hosted personal identity plane and AI agent key-custody gateway running inside the user's own Cloudflare account (`Workers` + `Durable Objects SQLite`, zero-R2-required default deploy). It combines VeritasWiki v2.0's three-theme clarity (**Crisp White Studio**, **Warm Paper Editorial**, **Carbon Noir Workbench**) and Amp `#141414` ink-first daylight buttons with Clavis's cryptographic rigor and restrained `gemini-neon` instrument mode.

- **Three First-Class Themes + Instrument Mode**: Supports Crisp White Studio (`{colors.white-sheet}` cards on `{colors.white-canvas}` / `{colors.white-board}`), Warm Paper Editorial (`{colors.paper-canvas}` / `{colors.ceramic-canvas}`), Carbon Noir / Obsidian Dark (`{colors.carbon-canvas}` / `{colors.obsidian-canvas}`), plus `apps/web`'s Restrained Gemini Neon (`{colors.neon-canvas}` / `{colors.neon-cyan}`).
- **Amp Ink-First Light Discipline**: In daylight themes, everyday workbench actions default to high-contrast graphite ink (`{colors.white-ink-primary}` `#141414`), reserving Clavis's **Amp Burnished Ember** (`{colors.amp-ember-light}` / `{colors.amp-ember-dark}`) for focus halos, key-custody alerts, active states, and landmark CTAs (`<= 10%` viewport).
- **Zero-Telemetry / Zero-CDN / Strict CSP**: 100% native OS font stacks, inline semantic SVG, zero third-party CDNs, strict `Content-Security-Policy: default-src 'self'` (zero inline `style="..."` or `<style>` in `site/public`).

### Security & Operations Domain Vocabulary
- **Identity Plane**: Alias lifecycle (`Active` / `Paused` / `Revoked` terminal state), mail authentication verdicts (`DMARC pass`, `DKIM only`, `Untrusted`), catch-all Email Routing MX readiness.
- **Zero-Knowledge Vault**: Client-side Argon2id / PBKDF2-SHA256 KDF, dual-write native + Bitwarden-compatible mobile vault sync, zero plaintext server exposure.
- **Post-Quantum & Custody Posture**: CNSA 2.0 hybrid cryptography (`ECDH-P384+ML-KEM-1024`, `ECDSA-P384+ML-DSA-87`), SHA-512 hash-chained audit ledger, `GATEWAY_KEK` fail-closed HKDF-SHA512 (`v2-hkdf-sha512`), `__Host-` session cookies, JIT AI agent credential leases, and burn-after-reading secret shares.

## Colors

### VeritasWiki v2.0 Three-Theme Ladder & `clavis.wiki` Accent Registry
- **Amp Ink Action (Crisp White Default)**: `{colors.white-ink-primary}` (`#141414`) rest · `{colors.amp-ink-hover}` (`#292929`) hover · `{colors.white-sheet}` (`#FFFFFF`) text (`18.42:1` AAA).
- **`clavis.wiki` Exclusive Single Accent — Amp Burnished Ember (`<= 10%` Viewport)**:
  - Light: `{colors.amp-ember-light}` (`#B84312`) on `{colors.white-sheet}` (`5.46:1` AA).
  - Dark: `{colors.amp-ember-dark}` (`#F6833B`) with `{colors.carbon-canvas}` (`#0B0D0C`) ink (`7.64:1` AAA).
- **Theme 1 — Crisp White Studio**: Shell `{colors.white-shell}` (`#FAFAF8`) · Chrome `{colors.white-canvas}` (`#F7F7F7`) · Board `{colors.white-board}` (`#EEEDED`) · Sheet `{colors.white-sheet}` (`#FFFFFF`) · Hairlines `{colors.white-border}` / `{colors.white-border-strong}` · Inks `{colors.white-ink-primary}` / `{colors.white-ink-reading}` / `{colors.white-ink-secondary}` / `{colors.white-ink-muted}` (`>= 5.00:1`).
- **Theme 2 — Warm Paper / Ceramic Light (`data-theme="light"`)**: Canvas `{colors.paper-canvas}` / `{colors.ceramic-canvas}` (`#f7f6f2` meta) · Sheet `{colors.paper-sheet}` / `{colors.ceramic-panel}` · Sunken `{colors.ceramic-sunken}` · Status Verified `#047857`, Warn `#8F5810`, Danger `#B42318`, Info `#1D4ED8` (all `>= 5.45:1`).
- **Theme 3 — Carbon Noir / Obsidian Dark (`data-theme="dark"`)**: Canvas `{colors.carbon-canvas}` / `{colors.obsidian-canvas}` (`#07080b` meta) · Panel `{colors.obsidian-panel}` / `{colors.carbon-sheet}` · Kuro Forest structural wash `{colors.kuro-forest}` (`#182A1F`) · Parchment inks `{colors.parchment-ink}` / `{colors.parchment-secondary}` / `{colors.parchment-muted}` (`>= 5.28:1`).
- **Theme 4 — Restrained Gemini Neon (`data-theme="gemini-neon"` — `apps/web` only)**: Preserves exact `#04060e` (`{colors.neon-canvas}`) and `public/theme-init.js` parity verified by `apps/web/test/web-craft.test.ts` and `e2e/clavis.spec.ts`; pure phosphor cyan `{colors.neon-cyan}` (`#38BDF8`) with `{colors.deep-ink}` (`#030712`, `9.40:1`); zero violet/indigo glow auras.

### Palette Hygiene & Non-Color Semantics
- **`ux:palette-only` Enforcement**: Never emit Tailwind `emerald-*` or `rose-*` classes in `apps/web/src/**`; use Clavis semantic tokens (`mint-*`, `coral-*`, `amber-*`, `brass-*`, `sky-*`, `violet-*`, `surface-*`, `fg-*`, `edge-*`).
- **Non-Color Semantics**: Every trust verdict (`DMARC pass`, `DKIM only`, `Untrusted`), alias status (`Active`, `Paused`, `Revoked`), and validation error MUST pair color with an explicit text label and/or status shape/icon.

## Typography

### Native OS Zero-CDN Stack & CJK Pairing
Zero blocking font CDN downloads. Native OS typefaces with tuned `zh-CN` fallback chains:
- **Display (`{typography.display}`)**: Editorial serif / `Instrument Sans` (`Iowan Old Style`, `Georgia`, `Songti SC`, `Noto Serif CJK SC`), `line-height: 1.12`, tracking `-0.03em`.
- **UI & Body (`{typography.headline}`, `{typography.title}`, `{typography.body}`, `{typography.label}`)**: `IBM Plex Sans` / `Inter` / `PingFang SC` / `Microsoft YaHei`, held to 3 clear body scale steps (`12px` strict floor in dense tables; Chinese prose `line-height: 1.78`).
- **Reading Prose (`{typography.reading}`)**: `Source Serif 4` / `Iowan Old Style` / `Noto Serif SC` (`1.125rem`, `1.72` line-height, `65–68ch` measure).
- **Cryptographic Monospace (`{typography.mono}`)**: `Berkeley Mono` / `JetBrains Mono` / `SF Mono` with `font-variant-numeric: tabular-nums slashed-zero` on all aliases, fingerprints, audit hashes, OTP codes, latencies, and timestamps.
- **Zero Weight-Shift & Sentence Case**: Hover/active/selected states NEVER mutate `font-weight`; zero `ALL CAPS` tracked eyebrow kickers.

## Layout

### Four-View Primary Navigation Cap & Console Skeleton (`apps/web`)
- **Primary Navigation Cap**: Top-level console stays capped at **4 primary views** (`Dashboard`, `Mail`, `Vault`, `Gateway`) plus `Settings`, rendered in a `240px` crisp matte sidebar on desktop and compact responsive header drawer on mobile.
- **Focused Onboarding (`/setup`)**: Single-column `max-w-[520px]` editorial masthead + 3-item mono security posture strip above the primary card; inline errors announce via `role="alert"` and move focus to the callout.
- **Horizontal Overflow Hygiene (Amp `Chip Fade Mask`)**: Horizontally scrollable strips apply an edge alpha fade mask (`linear-gradient(to right, black calc(100% - 3rem), transparent)`) rather than clipped half-characters.
- **Mobile & Safe-Area Ergonomics (`360px` & `390px` Verified)**: Every core route (`/setup`, `/login`, `/`, `/mail`, `/vault`, `/gateway`, `/settings`) enforces `scrollWidth <= clientWidth` across all 4 theme states, `100dvh` (never `100vh`), `16px` input font size, `min-width: 0` on flex/grid children, and `>= 44×44px` tap targets with `touch-action: manipulation`.
- **Spacing Scale**: Anchored to `{spacing.xs}` (`4px`), `{spacing.sm}` (`8px`), `{spacing.md}` (`16px`), `{spacing.lg}` (`24px`), `{spacing.xl}` (`32px`), `{spacing.xxl}` (`48px`).

### Editorial Site & Illustrated Chinese Deploy Guide (`site/public`)
- **Landing Hero (`site/public/index.html`)**: Asymmetric 12-column editorial masthead paired with a cryptographic spec ledger and zero-R2-required architecture SVG (`R2 Bucket (Optional)`).
- **Capability Index & `/docs/zh/`**: 2-featured + 4-row numbered editorial capability ledger replacing equal 6-card grids, linking directly to the Illustrated Chinese Deploy Guide (`/docs/zh/`).

## Elevation & Depth

- **Earned Elevation & `0.5px` Specular Discipline**: Resting cards (`{components.card-white}`, `{components.card-paper}`, `{components.card-dark}`, `{components.card-neon}`) stay flat with `1px` crisp hairlines (`box-shadow: none` in Dark; whisper `0 0 0 1px rgba(0,0,0,0.08), 0 2px 4px rgba(0,0,0,0.05)` in Crisp White).
- **Bounded Z-Stack Overlays**: Sticky chrome (`z: 20`), drawers (`z: 45`), floating cards (`z: 70–78` with `0.5px` Retina top specular highlight in White), scrim/modals (`z: 80/85`), popovers/toasts (`z: 96/120`). Reserve `backdrop-filter` strictly for sticky topbars, drawers, and modal scrims.
- **Zero Ambient Glow Blobs**: Strip diffused `28px–42px` neon blur halos and radial violet/indigo background auras in both `apps/web` and `site/public`.

## Shapes

- **Concentric Corner Geometry (`R_outer = R_inner + padding`)**: `{rounded.xs}` (`4px`) for `<kbd>` / inline code / Hold-to-Confirm shell; `{rounded.sm}` (`6px`) for buttons, inputs, segmented controls; `{rounded.md}` (`8px`) / `rounded-xl` for cards and panels; `{rounded.lg}` (`12px`) for modals and mobile bottom sheets; `{rounded.pill}` (`999px`) strictly for `6px` status dots, compact floating action capsules, and toggle switches.
- **No Nested Bordered Card Cages**: Separate internal sections with `1px` hairlines or `{spacing.md}` (`16px`) whitespace.

## Components

### Buttons, Amp `Hold-to-Confirm` & Micro-Interactions
- **Standard Buttons**: `36px` height, `6px` radius, `scale(0.97)` press damping on `:active`, `touch-action: manipulation`, `@media (hover: hover) and (pointer: fine)` on all `:hover` states. Crisp White defaults to `{components.button-ink-white}` (`#141414`, hover `{components.button-ink-white-hover}`), while landmark actions use `{components.button-primary-light}` / `{components.button-primary-dark}` (or `{components.button-neon}` in Gemini Neon).
- **Amp `Hold-to-Confirm` (Destructive Custody Actions)**: For irreversible key rotation, alias revocation, or purge actions, holding pointer or Space/Enter fills `scaleX(var(--hold-progress))` with early-release forgiveness and `prefers-reduced-motion` fallback.
- **Async Telemetry (`Pending Shimmer` & `Save-Status Pulse`)**: Active async audits/syncs use restrained OKLCH shimmer (`640ms` exit sweep) and silent `450ms` `Save-Status Pulse` confirmations rather than noisy toast stacks.

### Cryptographic Console Signatures
- **Unified 4-Cell KPI Ledger Bar (`dashboard.tsx`)**: Single `1px`-ruled 4-cell ledger with zero decorative corner icon boxes or `SparkIcon`.
- **`IdentityCard` & `SecurityPostureCard`**: Matte hairline framing displaying monospace aliases, CNSA 2.0 posture (`ECDH-P384+ML-KEM-1024`, `ECDSA-P384+ML-DSA-87`), HKDF-SHA512 KEK mode, `__Host-` sessions, and browser-side SHA-512 audit ledger verification.
- **`ThemeSelector` & Inputs**: Connected 4-option `radiogroup` (`Auto` / `Light` / `Dark` / `Gemini Neon`) synced with `public/theme-init.js`; `{components.input-white}` / `{components.input-dark}` with Heptabase dual focus halo (`inset 1px + 2px aura`), `aria-describedby`/`aria-invalid`, and keyboard-reachable `PasswordInput` toggle (no `tabIndex={-1}`).
- **Zero-Pill Metadata & Browser-Native Surfaces**: Use `·`-separated tabular text + `6px` semantic dots; theme `::selection`, `caret-color`, `6px` scrollbars, and `:focus-visible` from system tokens.

## Do's and Don'ts

### Do:
- **Do** support Crisp White Studio, Warm Paper Editorial, Carbon Noir / Obsidian Dark, and Restrained Gemini Neon via semantic tokens with zero hardcoded component hexes and verified WCAG 2.2 AA (`>= 4.5:1`) contrast.
- **Do** preserve all `apps/web/test/web-craft.test.ts`, `ui-and-hooks.test.ts`, `e2e/clavis.spec.ts` (360px zero-overflow + zero console/pageerror + CNSA 2.0 + 4-state theme), and `pnpm check:arch` (`ux:palette-only`, `ux:no-native-dialog`, `ux:no-transition-all`, `ssot:theme-css`, `ssot:theme-key`) contracts.
- **Do** use Amp `#141414` ink buttons for routine daylight workbench actions, keeping `clavis.wiki` Amp Burnished Ember (`#B84312` / `#F6833B`) to `<= 10%` of viewport.
- **Do** guard every `:hover` rule with `@media (hover: hover) and (pointer: fine)`, use `100dvh` + `>= 44×44px` tap targets on mobile, and keep `apps/web/src/styles.css <= 450 LOC` and `site/public` strictly CSP-clean (zero inline `style=`).
- **Do** audit UI milestones with real-browser 2× DPR screenshots across Light + Dark + Mobile (`360px`/`390px`) reviewed by `Gemini 4 Neon xhigh` (or `Gemini 4 Carbon high`).

### Don't:
- **Don't** introduce blue-purple/cyan-violet gradients, ambient glow blobs, heavy diffused drop shadows, or backdrop-blur on dense scrolled cards.
- **Don't** build equal-height 3×2 / 4×1 SaaS marketing grids, decorative icon boxes, `SparkIcon` clutter on KPI tiles/empty states, or emoji icons.
- **Don't** emit Tailwind `emerald-*` or `rose-*` classes (`ux:palette-only`), native dialogs (`ux:no-native-dialog`), `transition: all` (`ux:no-transition-all`), `!important`, `< 12px` body text, or hover `font-weight` mutations.
- **Don't** use tracked `ALL CAPS` eyebrow kickers, static metadata pill soups, nested bordered cards, `100vh`, unguarded `:hover` rules, or hardcode R2 as a mandatory deploy prerequisite.
- **Don't** delegate visual design direction or final UI aesthetic blind review to low-tier fast models (`Hydrogen` / `flash` / `lite` / `mini` / `haiku`).
