# Clavis Design System & UI Architecture Contract (`DESIGN.md`)

> **Single Source of Truth (SSOT)** for both **`apps/web`** (Zero-Knowledge Cryptographic Console) and **`site/public`** (Official Site, Operator Documentation & Illustrated Chinese Deploy Guide).
>
> Every visual token, layout skeleton, interaction rule, and engineering guardrail below is binding across Stage 2 (`web-ui-artisan`, `site-editorial-artisan`), Stage 3 (critique & refinement), and Stage 4 (accessibility & verification audit).

---

## 1. Design Philosophy & Anti-Slop Covenant

### Aesthetic Direction: Cryptographic Instrument & Swiss Editorial Authority
Clavis is a self-hosted personal identity plane and AI agent key-custody gateway running inside the user's own Cloudflare account. Its interface must communicate **cryptographic rigor, sovereign calm, and archival durability** — like a precision horological ledger or Swiss technical monograph, never a venture-backed SaaS template.

- **Obsidian Ink & Warm Machined Brass** (default Dark) paired with **Warm Ceramic Paper & Burnished Bronze** (Light) and a **Restrained Phosphor-Cyan Instrument** mode (`gemini-neon` in `apps/web`).
- **Tonal & Hairline Architecture**: Hierarchy is created through typographic scale, spatial rhythm, `1px` crisp hairlines, and subtle tonal stepping — not drop shadows, blur clouds, or glowing gradients.
- **Zero-Telemetry / Zero-CDN Discipline**: 100% system font stacks, inline semantic SVG, zero third-party CDNs, zero external images, strict `Content-Security-Policy: default-src 'self'`.

### Mandatory Anti-Slop Ban List (Zero Tolerance)
The following patterns are **explicitly banned** in both `apps/web` and `site/public`:

| Banned Pattern | Why It Fails Clavis | Required Replacement |
|---|---|---|
| **Generic blue-purple / cyan-violet gradients & ambient glow blobs** | Reads as boilerplate AI landing page; dilutes brass cryptographic authority | Flat obsidian/ceramic canvas with at most a single ultra-subtle directional tonal wash (<= 4% opacity) or pure solid ground |
| **Equal-height 3×2 or 4×1 SaaS card grids** | Uniform visual weight kills scanning hierarchy and editorial rhythm | Asymmetric editorial layouts, numbered hairline ledgers, and ruled specification tables |
| **Heavy diffused drop shadows & neon blur halos** | Muddies contrast, degrades scroll performance, feels cheap in dark mode | `1px` crisp hairlines (`--color-edge`), tonal surface contrast, and tight contact shadows only on floating overlays/modals |
| **Decorative icon clutter & sparkle/emoji icons** | `SparkIcon` on KPI tiles/empty states and boxed icons on every feature add noise without meaning | Semantic stroke icons (`1.75–1.9px` stroke) ONLY where they aid rapid recognition (nav, status, actions); zero emoji icons |
| **Backdrop blur on dense scrolled cards** | `backdrop-filter: blur()` on repeated dashboard cards causes GPU jank and softens edges | Solid/high-opacity matte panels on data views; reserve `backdrop-filter` strictly for sticky topbars, drawers, and modal scrims |
| **Centered cookie-cutter hero + floating badge spam** | Wastes above-the-fold authority on generic marketing fluff | Asymmetric 12-column editorial masthead with concrete cryptographic proof/spec strip |

---

## 2. Color System & Verified Semantic Tokens

All foreground/background pairings below are mathematically verified to meet **WCAG 2.2 AA (`>= 4.5:1` for normal text, `>= 3.0:1` for large text / UI borders)** across every theme.

### 2.1 Theme 1: Obsidian Dark (`:root` / `data-theme="dark"` — Default)
Used as the default dark canvas in both `apps/web` and `site/public`.

| Semantic Role | `apps/web` CSS Token | `site/public` CSS Token | Locked Value | Verified Contrast |
|---|---|---|---|---|
| Canvas background | `--color-surface-canvas` | `--bg` | `#080a0f` (`#07080b` site meta) | — |
| Elevated / Sidebar | `--color-surface-sidebar` | `--bg-elev` | `rgba(11, 14, 20, 0.92)` / `#0c0f16` | — |
| Panel / Card | `--color-surface-panel` | `--bg-card` | `#0f131b` | — |
| Raised / Popover | `--color-surface-raised` | `--bg-card-hover` | `#121722` / `#141926` | — |
| Sunken / Code well | `--color-surface-sunken` | `--bg-code` | `#06080d` / `#090c12` | — |
| Hairline subtle | `--color-edge-subtle` | `--border` | `rgba(255, 255, 255, 0.07)` | UI separator |
| Hairline default | `--color-edge` | `--border-strong` | `rgba(255, 255, 255, 0.11)` | UI boundary |
| Hairline strong | `--color-edge-strong` | `--border-strong` | `rgba(255, 255, 255, 0.19)` | Interactive hover |
| Accent hairline | `--color-edge-accent` | `--border-brass` | `rgba(237, 203, 138, 0.42)` | Active/focus border |
| Foreground primary | `--color-fg-primary` | `--text-strong` | `#f5f7fb` | **18.46:1** on canvas |
| Foreground secondary | `--color-fg-secondary` | `--text` | `#cfd6e4` | **12.74:1** on panel |
| Foreground muted | `--color-fg-muted` | `--text-muted` | `#a4b0c7` | **8.51:1** on panel |
| Foreground subtle | `--color-fg-subtle` | `--text-subtle` | `#8996ae` (`#8994a8` site) | **6.23:1** on panel (fixes old `3.89:1` site fail) |
| Brand Brass Primary | `--color-brass-300` | `--brass-bright` | `#edcb8a` | **11.96:1** on panel |
| Brand Brass Action | `--color-brass-400` | `--brass` | `#ddaf5e` | **9.18:1** on panel |
| Ink on Brand Brass | `--color-on-accent` | `--brass-ink` | `#080a0f` | **12.74:1** on `#edcb8a`, **9.66:1** on `#ddaf5e` |
| Status Verified / Active | `--color-mint-300` / `400` | `--mint` | `#6ee7b7` / `#34d399` | **12.20:1** on panel |
| Status Warning / Paused | `--color-amber-200` / `300` | `--brass-bright` | `#fde68a` / `#fcd34d` | **14.80:1** on panel |
| Status Danger / Revoked | `--color-coral-300` / `400` | `--coral` | `#fca5a5` / `#f87171` | **9.80:1** on panel |
| Status Info / Link | `--color-sky-300` / `400` | `--sky` | `#93c5fd` / `#60a5fa` | **10.10:1** on panel |

### 2.2 Theme 2: Warm Ceramic Paper (`:root[data-theme="light"]`)
Fixes existing Light-mode WCAG AA failures (`fg-subtle` on sunken `4.19:1`, `brass-300` with white `4.48:1`, `brass-400` eyebrows `3.35:1`, site `--text-subtle` `4.16:1`).

| Semantic Role | `apps/web` CSS Token | `site/public` CSS Token | Locked Value | Verified Contrast |
|---|---|---|---|---|
| Canvas background | `--color-surface-canvas` | `--bg` | `#f6f4ef` (`#f7f6f2` meta) | — |
| Panel / Card | `--color-surface-panel` | `--bg-card` | `#ffffff` | — |
| Sunken / Code well | `--color-surface-sunken` | `--bg-code` | `#eeebe3` / `#f2efe8` | — |
| Hairline subtle | `--color-edge-subtle` | `--border` | `rgba(17, 22, 34, 0.08)` | UI separator |
| Hairline default | `--color-edge` | `--border-strong` | `rgba(17, 22, 34, 0.13)` | UI boundary |
| Hairline strong | `--color-edge-strong` | `--border-strong` | `rgba(17, 22, 34, 0.24)` | Interactive hover |
| Foreground primary | `--color-fg-primary` | `--text-strong` | `#111622` | **16.45:1** on canvas |
| Foreground secondary | `--color-fg-secondary` | `--text` | `#2c3547` | **12.30:1** on panel |
| Foreground muted | `--color-fg-muted` | `--text-muted` | `#505b70` | **6.22:1** on canvas |
| Foreground subtle | `--color-fg-subtle` | `--text-subtle` | `#576278` (`#596275` site) | **5.15:1** on sunken, **5.58:1** on canvas |
| Brand Bronze Primary | `--color-brass-300` | `--brass` | `#8f6018` (`#875612` site) | **5.45:1** w/ white & panel, **4.96:1** on canvas |
| Brand Bronze Eyebrow | `--color-brass-400` | `--brass-bright` | `#845815` (`#6e450c` site) | **5.60:1+** on canvas & panel |
| Brand Bronze Deep | `--color-brass-200` | `--brass-bright` | `#734d12` | **7.50:1** on panel |
| Ink on Brand Bronze | `--color-on-accent` | `--brass-ink` | `#ffffff` | **5.45:1** (`web`), **6.23:1** (`site`) |
| Status Verified / Active | `--color-mint-300` | `--mint` | `#047857` | **5.48:1** on panel |
| Status Warning / Paused | `--color-amber-200` | `--brass` | `#92400e` | **7.09:1** on panel |
| Status Danger / Revoked | `--color-coral-300` | `--coral` | `#b42318` | **6.57:1** on panel |
| Status Info | `--color-sky-300` | `--sky` | `#1d4ed8` | **6.70:1** on panel |

### 2.3 Theme 3: Restrained Gemini Neon (`:root[data-theme="gemini-neon"]` — `apps/web` only)
Preserves the exact `#04060e` canvas and `theme-init.js` parity required by `apps/web/test/web-craft.test.ts`, while stripping out AI-slop purple/indigo radial auras and fuzzy neon glow shadows.

- **Canvas**: `#04060e` (solid or single faint top-edge zenith wash `rgba(56, 189, 248, 0.05)`, **zero purple/violet bottom aura**).
- **Panels**: `#080d1a` (`--color-surface-panel`), `#0c1324` (`--color-surface-raised`), `#03050c` (`--color-surface-sunken`).
- **Hairlines**: `rgba(125, 211, 252, 0.10)` subtle, `rgba(125, 211, 252, 0.18)` default, `rgba(56, 189, 248, 0.48)` accent.
- **Primary Signal Accent**: Pure phosphor cyan (`--color-brass-300: #38bdf8`, `--color-brass-200: #7dd3fc`, `--color-brass-400: #0ea5e9`, `--color-on-accent: #030712` → **9.40:1** contrast). Do **not** swap `--color-brass-400/500/600` into generic indigo/violet `#6366f1`.
- **Foreground**: `#f4f8ff` primary (**19.00:1**), `#d4e2ff` secondary, `#9eb4dc` muted (**8.73:1**), `#869cc4` subtle (**6.59:1** on raised).
- **Shadow Restraint**: Replace fuzzy `28px–42px` cyan/indigo neon glow shadows with crisp `1px` cyan inner rim (`inset 0 1px 0 rgba(125, 211, 252, 0.14)`) + dark contact shadow.

### 2.4 Palette Hygiene & Non-Color Semantics
- **`ux:palette-only` Enforcement**: Never emit Tailwind `emerald-*` or `rose-*` classes anywhere in `apps/web/src/**`. Always use Clavis tokens (`mint-*`, `coral-*`, `amber-*`, `brass-*`, `sky-*`, `violet-*`, `surface-*`, `fg-*`, `edge-*`).
- **Never Rely on Color Alone**: Every trust verdict (`DMARC pass`, `DKIM only`, `Untrusted`), alias status (`Active`, `Paused`, `Revoked`), and validation error MUST pair color with an explicit text label and/or status shape/icon.

---

## 3. Typography System & CJK Pairing

Zero external font downloads. Every stack uses high-craft native OS typefaces with tuned Chinese (`zh-CN`) fallback chains.

### 3.1 Font Stacks
```css
--font-display: ui-serif, 'Iowan Old Style', 'Palatino Linotype', 'Book Antiqua', Georgia, 'Songti SC', 'STSong', 'Noto Serif CJK SC', serif;
--font-sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Hiragino Sans GB', 'Microsoft YaHei', Roboto, Helvetica, Arial, sans-serif;
--font-mono: ui-monospace, 'SFMono-Regular', 'Cascadia Code', 'JetBrains Mono', Menlo, Consolas, monospace;
```
> **Note**: `site/public/assets/styles.css` currently omits `--font-display`. Stage 2 (`site-editorial-artisan`) MUST add `--font-display` to `site/public/assets/styles.css` so the official site shares Clavis's editorial serif authority with `apps/web`.

### 3.2 Type Scale & Discipline
| Role | Font Family | Size | Line Height | Tracking | Usage |
|---|---|---|---|---|---|
| Site Hero `h1` | `--font-display` | `clamp(2.5rem, 5.2vw, 4.25rem)` | `1.04` | `-0.03em` | Official site masthead (`text-wrap: balance`) |
| Page Title `h1` | `--font-display` | `1.875rem` → `2.25rem` (`30–36px`) | `1.12` | `-0.022em` | Console `PageHeader`, Docs hero |
| Section Head `h2` | `--font-display` | `clamp(1.5rem, 2.8vw, 2.15rem)` | `1.18` | `-0.02em` | Site sections, Docs sections |
| Card / Sub Head `h3` | `--font-sans` (`600`) | `1rem` → `1.125rem` (`16–18px`) | `1.32` | `-0.012em` | Identity labels, capability rows, docs `h3` |
| Body (Site / Docs) | `--font-sans` (`400`) | `1rem` (`16px` min) | `1.65` (`1.78` CJK) | `0` | Prose paragraphs (60–72ch Latin; 34–42 chars CJK) |
| Body (Console UI) | `--font-sans` (`400`) | `0.875rem` (`14px`) | `1.5` | `0` | Descriptions, table cells, form inputs (`16px` on mobile inputs to avoid iOS zoom) |
| Eyebrow / Kicker | `--font-mono` (`600`) | `0.6875rem` (`11px`) | `1.2` | `+0.16em` | Uppercase section markers (`01 / ARCHITECTURE`, `OVERVIEW`) |
| Technical / Crypto Data | `--font-mono` (`500`) | `0.75rem`–`0.8125rem` (`12–13px`) | `1.5` | `0` | Aliases, key fingerprints, hashes, OTPs, MX records, USD quotas, CLI blocks |

### 3.3 Typographic Invariants
- **Tabular Figures (`tabular-nums`)**: Mandatory on all KPI counters, message counts, timestamps, USD limits, quotas, and numbered step indices.
- **Long Token Reflow**: Email aliases, URLs, and cryptographic fingerprints use `overflow-wrap: anywhere` inside `min-w-0` flex/grid children — never `word-break: break-all` on prose.
- **Heading Balance**: Apply `text-wrap: balance` to hero and section headings; never use brittle `&nbsp;` hacks.

---

## 4. Spacing, Radii, Elevation & Z-Index Grid

### 4.1 Spacing Scale (4px Base Unit)
- **Console Density (`apps/web` — High/Structured, `density: 7`)**: Tight vertical rhythm: `4px` micro, `8px` control gap, `12px` cluster gap, `16px` card padding (`p-4`), `20px` section gap, `24–32px` page padding.
- **Editorial Density (`site/public` — Generous, `density: 4`)**: `16px` / `24px` / `32px` internal spacing, `64–88px` vertical section separation, `max-width: 1160px` container (`24px` desktop gutter, `18px` mobile gutter).

### 4.2 Disciplined Border Radii
Avoid soft, pillowy SaaS curves. Clavis uses crisp technical geometry:
- `6px` (`rounded-md`): Badges, inline code, `<kbd>`, compact copy buttons, table chips.
- `8px` (`rounded-lg`): Primary/secondary buttons, inputs, nav items, code blocks, segmented thumbs.
- `12px` (`rounded-xl`): Primary cards, callouts, disclosure panels, modals/drawers (prefer `rounded-xl` over oversized `rounded-2xl` on dense console views).

### 4.3 Elevation Ladder (No Ambient Shadow Clouds)
| Tier | Surface | Border | Shadow |
|---|---|---|---|
| **L0 Canvas** | `surface-canvas` | None | None |
| **L1 Panel / Ledger** | `surface-panel` (matte) | `1px solid var(--color-edge)` | `none` (Dark) or `0 1px 2px rgba(17,22,34,0.04)` (Light) |
| **L2 Raised / Popover** | `surface-raised` | `1px solid var(--color-edge-strong)` | `0 12px 28px -12px rgba(0,0,0,0.55)` (Dark) / `0 10px 24px -10px rgba(17,22,34,0.14)` (Light) |
| **L3 Modal / Drawer** | `surface-raised` + scrim | `1px solid var(--color-edge-strong)` | `0 24px 56px -16px rgba(0,0,0,0.72)` (Dark) / `0 20px 48px -16px rgba(17,22,34,0.20)` (Light) |

### 4.4 Z-Index Scale
`0` base → `10` sticky table/indicator → `30` sticky topbar → `40` dropdown/popover → `50` site header / toast → `60` modal/mobile drawer → `200` skip-link.

---

## 5. Canonical Layout Skeletons

### 5.1 Official Site (`site/public/index.html`) — Asymmetric Editorial Architecture
1. **Header (`60px` sticky)**: Left: Clavis wordmark + subtle mono version tag. Center/Right: 5–6 concise links (`Architecture`, `Capabilities`, `AI Custody`, `Docs`, `中文部署指南`, `GitHub`) + compact theme toggle.
2. **Asymmetric 12-Column Hero** (replaces generic centered hero):
   - **Left (`7 cols`)**: Mono eyebrow (`APACHE-2.0 · SELF-HOSTED ON CLOUDFLARE FREE TIER`), editorial serif `<h1>` (`Your domain. Your identities. Your keys.`), tight 2-line subtitle, **1 primary brass CTA** (`Deploy to Cloudflare`) + **1 quiet secondary CTA** (`中文图文部署指南` or `Read the Docs`) + inline ghost link (`GitHub / Releases`), and a concise **zero-R2-required** note (confirming fresh Cloudflare accounts deploy in 1 click without R2 activation Error 10042).
   - **Right (`5 cols`)**: Hairline **Cryptographic Spec Ledger** (ruled key-value rows: `Runtime: Cloudflare Worker`, `State Plane: 5 SQLite Durable Objects`, `Vault KDF: Argon2id + AES-256-GCM`, `R2 Mail Archive: Optional opt-in`, `Telemetry: 0 servers · 0 beacons`) + 1-line copyable CLI deploy snippet.
3. **Architecture Topology (`01 / Architecture`)**: Clean hairline frame around the theme-aware SVG edge topology diagram (updating `R2 Bucket` label to `R2 Bucket (Optional)` to stay 100% accurate with `wrangler.jsonc`).
4. **Core Capabilities (`02 / Core Capabilities`) — NO 3×2 Equal Card Grid Spam**:
   - Replace `.card-grid` equal boxes with an **asymmetric editorial structure**:
     - **Top 2 Featured Pillars** (`1.15fr / 1fr` hairline split with concrete inline code/protocol artifact): *Per-Site Aliases & DMARC Trust* and *Edge AI Key-Custody Gateway (`/mcp`)*.
     - **Bottom 4-Row Numbered Capability Index** (`03`–`06` ruled horizontal rows: mono index | title + concise 2-line spec | inline mono protocol tags — zero decorative icon boxes).
5. **AI Custody & Varlock (`03` & `04`)**: Asymmetric `0.95fr / 1.05fr` split — ruled specification list on left (clean hairline dividers instead of boxed floating cards), copyable dark-well code blocks on right, followed by the ruled comparison table.
6. **Security Invariants (`05`)**: 4-column hairline ledger (shared `1px` outer frame + internal `1px` dividers, mono `INV-01`..`INV-04` headers, no colored top-bar card clutter).
7. **Compact Closing Deploy Band & Quiet Footer**: Flat hairline band with subtle brass left-accent rule (no diagonal wash gradient), followed by minimal footer.

### 5.2 Operator Docs & Illustrated Chinese Deploy Guide (`site/public/docs/`)
- **English Operator Reference (`site/public/docs/index.html`)**:
  - Update Section 1 (`Quickstart & Cloudflare Deploy`) so the **default path requires ZERO R2 activation** (accurate with `wrangler.jsonc` optional R2); move R2 activation (`--r2-bucket clavis-mail`) to a clearly labeled **Optional: Enable Raw `.eml` & HTML Archival (R2)** subsection.
  - Add a prominent cross-link banner at top to the **中文图文部署指南** (`/docs/zh/` or `/docs/deploy-zh/`).
- **Illustrated Chinese Deploy Guide (`site/public/docs/zh/index.html` — `lang="zh-CN"`)**:
  - Dedicated, first-class illustrated Chinese guide with CJK typography (`line-height: 1.78`, `font-size: 16px`, `max-width: 720px` reading column, sticky `240px` Chinese TOC rail).
  - **Pure Inline Semantic SVG Step Illustrations** (strict CSP `style-src 'self'` compliant using CSS variables — adapts cleanly to Dark & Light themes with zero raster bloat):
    1. **架构全景图 (Architecture Overview)**: 浏览器 / 扩展 / AI Agent → 你的 Cloudflare Worker → 5 个 SQLite DO（零外部服务器、零 R2 必填）。
    2. **一键部署流程图 (4-Step Timeline Diagram)**: `01 一键 Deploy` → `02 打开 /setup 绑定域名` → `03 配置 Catch-all 邮件路由` → `04 开启 Passkey & 连接扩展 / MCP`。
    3. **Cloudflare Dashboard 点击位置示意卡片 (UI Wireframe SVGs)**: Crisp schematic diagrams showing exact Cloudflare Dashboard paths (`Email Routing → Catch-all → Send to Worker: clavis` and `Email Sending → 关闭 Email preview 防 7 天留存`, plus optional `R2 → Activate R2`).
  - Numbered editorial step blocks (`STEP 01`–`STEP 05`) with copyable CLI/JSON snippets, explicit troubleshooting callouts (DNS propagation, `Email preview` privacy toggle, optional R2 upgrade), and bidirectional link back to English `/docs/` and `/`.

### 5.3 Web Console Onboarding (`/setup` in `apps/web/src/pages/setup.tsx`)
- **Focused Single-Column Onboarding** (replaces current 2-column marketing split with `SetupHero` pillar cards):
  - Centered single column (`max-w-[520px]`, generous top breathing room, compact top-right Language + Theme controls via `StandaloneLayout`).
  - **Compact Editorial Masthead**: Wordmark + serif `<h1>` + 1-sentence zero-knowledge explanation + a subtle 3-item inline mono posture strip (`Single-owner · Argon2id local KDF · Cloudflare DO SQLite`) — eliminating the 3 boxed marketing pillar cards from `SetupHero`.
  - **Single Initialization Surface**: Crisp `1px` hairline card (`rounded-xl`, matte panel) containing:
    - Focusable top error summary (`role="alert"`, `tabIndex={-1}`) when validation fails, plus field-level inline errors linked via `aria-describedby`.
    - Forgiving email/domain input (prefix + `@domain` affix), master passphrase + `PasswordStrengthBar`, confirmation field (never blocking paste).
    - Progressive disclosure (`DisclosureSection`) for Advanced Options (custom domain, full email, separate vault master passphrase).
    - Single full-width primary Brass CTA (`size="lg"`), enabled until in-flight submission (`loading={busy}`).

### 5.4 Web Console Dashboard & Shell (`apps/web/src/components/shell.tsx`, `apps/web/src/pages/dashboard.tsx`)
- **Persistent App Shell (`240px` desktop sidebar)**:
  - Crisp matte sidebar (`border-r border-edge-subtle`) without unnecessary heavy glass blur.
  - Sliding hairline active indicator (`border-l-2` brass accent + tonal fill), muted shortcut `<Kbd>` hints (`1`–`6`), restrained numeric pills for pending approvals / new mail.
  - Bottom utility cluster clearly separating Appearance/Language, Vault Lock/Unlock status card, and Owner account + Sign Out (danger-hover separated).
  - Mobile topbar: ensure interactive controls (`menuButton`, lock pill) have comfortable touch targets (`h-10` / `min-w-10` on mobile header, `>= 8px` gap).
  - Footer telemetry strip: `Cloudflare · Workers · DO SQLite` (reflecting optional R2 accurately).
- **Information-Scent Dashboard (`/`)**:
  - **Unified Hairline KPI Ledger Strip**: Replace the 4 isolated `Stat` cards (which repeat boxed icons including decorative `SparkIcon`) with a **single 4-cell 1px-ruled horizontal ledger bar** (`grid-cols-2 lg:grid-cols-4 divide-x/divide-y divide-edge-subtle rounded-xl border border-edge bg-surface-panel`). Each cell shows: uppercase mono label, serif/mono `tabular-nums` value, and compact status hint (dot + text for MX verified/pending). Zero decorative corner icon boxes.
  - **Integrated Filter Bar**: Clean `1px` hairline toolbar pairing `SearchInput` (`/` shortcut) with `SegmentedControl` status filter.
  - **High-Scent Identity Cards (`IdentityCard`)**:
    - Matte hairline card (`rounded-xl border border-edge bg-surface-panel hover:border-edge-strong`, no heavy shadow or backdrop blur).
    - Immediate scannability: Monogram badge + bold site label + `StatusPill` + muted origin URL → full-width sunken mono alias row (`select-all` + instant `CopyButton`) → compact 3-column `tabular-nums` metric strip (`Received`, `Last mail`, `Vault`) → crisp hairline footer actions (`Mail`, `Trace`, `Pause/Resume`, right-aligned `Revoke`).
  - **Zero-Alias Empty State**: Clean hairline empty panel (using `KeyIcon` / `MailIcon`, never decorative `SparkIcon`) paired with a compact 3-step numbered horizontal hairline checklist instead of 3 boxed marketing cards.

---

## 6. Interaction, Motion & Accessibility Contract

### 6.1 Motion Restraint
- **GPU-Safe Properties Only**: Animate ONLY `transform`, `opacity`, `color`, `background-color`, `border-color`, `box-shadow` (explicit lists — NEVER `transition-all`).
- **Duration & Easing Tokens**:
  - Instant press feedback: `90ms` (`--dur-instant`, `scale(0.985)`).
  - Micro hover/focus & exits: `150ms` (`--dur-fast`, `--ease-exit` for exits; exits MUST be shorter than entrances).
  - Structural reveals (modals, drawers, disclosures): `220ms–260ms` (`--dur-base`, `--ease-apple`).
  - Theme crossfade: scoped `200ms` via `html.theme-transitioning` ONLY during explicit theme toggle.
- **Reduced Motion**: Both `apps/web/src/styles.css` and `site/public/assets/styles.css` MUST retain `@media (prefers-reduced-motion: reduce)` collapsing animation/transition durations to `0.01ms` and disabling shimmer/scroll-behavior smoothing.
- **Budget**: Maximum 1–2 animated elements simultaneously per view. No idle looping animations (except active loading shimmers/spinners).

### 6.2 WCAG 2.2 AA Accessibility Checklist
1. **Contrast**: `>= 4.5:1` for all normal text (`< 18pt` / `< 14pt bold`) and `>= 3.0:1` for UI boundaries, icons, and large headings across Dark, Light, and Gemini Neon.
2. **Focus Visibility & Not Obscured**: `2px solid var(--color-brass-300)` (or `--brass`) with `outline-offset: 2px`; sticky headers MUST have matching `scroll-margin-top` so keyboard-focused anchors/inputs are never hidden behind fixed bars.
3. **Keyboard & Dialogs**: Full Tab/Shift+Tab navigation, Escape closes modals/drawers and returns focus to trigger, arrow keys navigate `role="tablist"` / `role="radiogroup"`.
4. **Forms**: Visible `<label htmlFor>`, persistent helper text, inline errors wired via `aria-describedby` + `aria-invalid="true"`, `role="alert"` on error callouts, never block paste on passwords/OTPs, never clear user input on failed submit.
5. **Screen Readers**: Decorative icons carry `aria-hidden="true"`; icon-only buttons carry explicit `aria-label`; live copy/status announcements use `aria-live="polite"`.
6. **Touch Targets**: Mobile controls `>= 40–44px` tap area with `>= 8px` spacing; desktop compact actions `>= 28px` height; `cursor-pointer` on all clickable buttons.

---

## 7. Hard Engineering & Architecture Guardrails

All Stage 2–4 changes MUST pass `pnpm check:arch`, `pnpm typecheck`, `pnpm test`, `pnpm build`, and `pnpm check:budgets` with **0 violations**.

| Guardrail / Check | Hard Limit / Rule | Enforced By |
|---|---|---|
| `apps/web/src/styles.css` LOC cap | **<= 450 LOC** (target **<= 410 LOC** after trimming shadow/gradient bloat) | `scripts/arch/security.mjs`, `apps/web/test/ui-and-hooks.test.ts`, `apps/web/test/web-craft.test.ts` |
| No CSS attr hacks or duplicate media queries | ZERO `[class~=]` / `[class*=]` hacks; ZERO `@media (prefers-color-scheme: light)` in `styles.css` | `scripts/arch/security.mjs`, `scripts/arch/ssot.mjs` |
| Theme SSOT parity | Preserve `:root[data-theme='light']`, `:root[data-theme='gemini-neon']`, `.clavis-impact-frame`, `THEME_STORAGE_KEY = 'clavis:theme'`, and `#04060e` meta color for `gemini-neon` | `scripts/arch/ssot.mjs`, `apps/web/test/web-craft.test.ts` |
| `ux:palette-only` | ZERO `emerald-*` or `rose-*` classes in `apps/web/src/**` | `scripts/arch/hygiene.mjs` |
| `ux:no-transition-all` | ZERO `transition-all` in `apps/**` | `scripts/arch/hygiene.mjs` |
| `ux:no-native-dialog` | ZERO `alert()`, `confirm()`, `prompt()` calls in `apps/**` | `scripts/arch/hygiene.mjs` |
| Module LOC cap (`size:ratchet`) | **<= 650 LOC** (`DEFAULT_MAX_LOC`) for every `.ts`, `.tsx`, `.css` source file & `scripts/*.mjs` | `scripts/arch/hygiene.mjs` |
| Web Eager JS budget | **<= 420 KB raw / <= 135 KB gzip** (0 forbidden eager `tldts`/`crypto`/`pq`/non-EN chunks) | `scripts/check-budgets.mjs` |
| Web Built CSS budget | **<= 95 KB raw / <= 18 KB gzip** | `scripts/check-budgets.mjs` |
| `privacy:no-pii` (Zero-PII) | ZERO personal email domains (`gmail.com`, `icloud.com`, `qq.com`, etc. — use `example.com` or `clavis.wiki` only); ZERO hardcoded 32-hex Cloudflare `account_id` | `scripts/arch/privacy.mjs` |
| `site/public/_headers` Strict CSP | `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'` — ZERO inline `<style>`, ZERO inline `style="..."` attributes, ZERO inline `<script>`, ZERO third-party CDNs | `site/public/_headers` |

---

## 8. Stage 2 Actionable Refactoring Directives

### 8.1 Directive A — `web-ui-artisan` (`apps/web/**`)
1. **`apps/web/src/styles.css` (Currently 435 LOC → Target <= 410 LOC)**:
   - Update `--font-display` and `--font-sans` with CJK fallbacks from §3.1.
   - **Obsidian Dark**: Replace the 3-color radial canvas gradient blobs with a crisp obsidian ground (`#080a0f`) + single faint subtle top tonal wash; change `--color-surface-panel` to matte `#0f131b` and remove `backdrop-filter: blur(12px)` and heavy `0 18px 48px` shadow from `.surface-card` (keep `1px` crisp hairline).
   - **Warm Ceramic Light (`:root[data-theme='light']`)**: Fix WCAG AA contrast regressions: `--color-fg-subtle: #576278`, `--color-brass-300: #8f6018`, `--color-brass-400: #845815`, `--color-brass-200: #734d12`.
   - **Gemini Neon (`:root[data-theme='gemini-neon']`)**: Keep `#04060e` canvas and `.clavis-impact-frame` intact for tests; remove the bottom violet/purple radial aura and indigo/violet swaps on `--color-brass-400/500/600` (use pure cyan ramp `#38bdf8` / `#0ea5e9` / `#0284c7`); tighten `--shadow-card`/`--shadow-modal`/`--shadow-primary-btn` to crisp hairline rims without blurry neon clouds.
   - Verify `styles.css` remains **<= 450 LOC** and preserves every selector checked by `apps/web/test/web-craft.test.ts` and `ui-and-hooks.test.ts`.
2. **`apps/web/src/pages/setup.tsx` & `apps/web/src/components/setup-hero.tsx`**:
   - Refactor `/setup` into the **focused single-column onboarding** skeleton (§5.3, `max-w-[520px]`): condense `SetupHero` into a compact editorial masthead + 3-item mono security posture strip above the card (removing the 2-column split and 3 decorative boxed pillar cards).
   - Wire inline error announcements with `role="alert"` and ensure focus moves to the error callout on validation failure; keep `cursor-pointer` on toggles/buttons and `rounded-xl` on the primary card.
3. **`apps/web/src/pages/dashboard.tsx`, `apps/web/src/components/ui/layout.tsx`, `apps/web/src/components/identity-card.tsx`**:
   - Replace the 4 separate `Stat` cards with a **single unified 4-cell 1px-ruled KPI ledger bar** (§5.4), removing decorative corner icon boxes and `SparkIcon` clutter.
   - Tighten `IdentityCard` to crisp `rounded-xl` matte hairline framing, stronger monospace alias prominence, and clean tabular metric alignment.
   - Replace the 3-card empty-state marketing grid at the bottom of `dashboard.tsx` with a concise 3-step hairline quick-start strip and replace `SparkIcon` in `EmptyState` with `KeyIcon` or `MailIcon`.
4. **`apps/web/src/components/shell.tsx` & `apps/web/src/components/ui/inputs.tsx`**:
   - Refine sidebar to `240px` crisp matte surface; upgrade mobile header interactive buttons (`menuButton`, lock pill) to comfortable touch targets (`h-9`/`h-10`, `>= 8px` gap); update footer tech note to `Cloudflare · Workers · DO SQLite` (reflecting optional R2).
   - Ensure `Field` supports `aria-describedby` / `aria-invalid` cleanly and `PasswordInput` reveal button is keyboard-reachable (remove `tabIndex={-1}` so keyboard users can toggle password visibility).

### 8.2 Directive B — `site-editorial-artisan` (`site/public/**`)
1. **`site/public/assets/styles.css`**:
   - Add `--font-display` (§3.1) and apply it to `.hero h1`, `.section-header h2`, `.page-hero h1`, `.prose h2`, and `.cta-band h2`.
   - Fix WCAG AA contrast regressions: Dark `--text-subtle: #8994a8` (6.07:1), Light `--text-subtle: #596275` (5.66:1), Light `--brass: #875612` (6.23:1 w/ white), Light `--brass-bright: #6e450c` (7.71:1).
   - Eliminate ambient hero glow blobs (`--hero-glow-1`, `--hero-glow-2`) and heavy `0 20px 50px` card shadows; use Swiss `1px` hairlines and subtle tonal steps.
   - Add styles for the **asymmetric 12-col hero + spec ledger**, **editorial 2-featured + 4-row capability index** (replacing `.card-grid`), **hairline invariants ledger**, and **Illustrated Chinese Deploy Guide** (step spine, wireframe SVG figure containers, CJK prose line-height `1.78`).
   - Strictly obey `site/public/_headers` CSP: ZERO inline `style="..."` or `<style>` tags in any HTML file.
2. **`site/public/index.html`**:
   - Restructure hero into the **asymmetric 12-column editorial masthead + cryptographic spec ledger** (§5.1).
   - Update all R2 references across hero, architecture SVG (`R2 Bucket (Optional)`), spec strip, capabilities, and bottom CTA band to reflect **zero-R2-required default deploy** (no Error 10042 prerequisite).
   - Replace the 6-card equal `.card-grid` with the **2-featured + 4-row numbered editorial capability ledger** (§5.1) with zero decorative icon boxes.
   - Add navigation link to **中文部署指南** (`/docs/zh/`) in header, hero secondary actions, mobile drawer, and footer.
3. **`site/public/docs/index.html` & NEW `site/public/docs/zh/index.html` (Illustrated Chinese Deploy Guide)**:
   - Update `site/public/docs/index.html` Section 1 to reflect R2 optionality by default (moving R2 activation into an explicit Optional subsection) and add a top link to the Chinese Illustrated Guide (`/docs/zh/`).
   - Author **`site/public/docs/zh/index.html`** (`lang="zh-CN"`) following §5.2: complete end-to-end Chinese deployment & onboarding guide featuring theme-aware inline SVG diagrams (Architecture topology, 4-step deployment timeline, Cloudflare Email Routing Catch-all & `Email preview` privacy wireframe guides, optional R2 opt-in), copyable terminal/MCP blocks, and `site/public/sitemap.xml` update.
4. **Consistency & Accessibility Verification (`site/public/assets/app.js` & HTML)**:
   - Ensure all new copy buttons, tabs, mobile drawers, and TOC scroll-spy links work seamlessly with `app.js` (respecting `lang="zh-CN"` announcements where appropriate) and every SVG carries `<title>` / `aria-hidden` accurately.
