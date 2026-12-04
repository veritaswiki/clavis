# Clavis — Chrome Web Store Submission Sheet (v0.2.3)

Ready-to-paste listing copy, permission justifications, and privacy disclosures for the Chrome Web Store Developer Dashboard.

---

## 1. Store Listing Metadata

- **Extension Name:** `Clavis`
- **Version:** `0.2.3` (Manifest V3, `minimum_chrome_version: "120"`)
- **Short Summary (102 / 132 chars):**
  > One-tap sign-in with your own domain, plus a zero-knowledge password vault. Self-hosted on Cloudflare.
- **Primary Category:** `Productivity` *(also relevant: `Developer Tools`)*
- **Supported Languages:**
  - English (`en`)
  - Chinese — Simplified (`zh-CN`)
  - Japanese (`ja`)
  - Korean (`ko`)
  - Spanish (`es`)
- **Official Website / Homepage URL:** `https://clavis.wiki`
- **Support URL / Source Code:** `https://github.com/veritaswiki/clavis`
- **Privacy Policy URL:** `https://clavis.wiki/privacy`
- **License:** Apache-2.0 (Open Source, MateOrg / `veritaswiki/clavis`)

---

## 2. Detailed Store Description (Ready to Paste)

```text
Clavis is a self-hosted, zero-knowledge browser companion for private per-site email aliases, real-time verification codes, encrypted password autofill, and optional AI API key custody — powered by your own domain on Cloudflare.

WHAT CLAVIS DOES
• One-tap per-site aliases: On any sign-in or sign-up form, click "Continue with Clavis" to create or fill an email alias bound strictly to that exact web origin.
• Real-time OTP & magic-link delivery: Verification codes and sign-in links arrive directly in the floating page card over your private Worker connection, complete with SPF, DKIM, and DMARC sender verification badges and phishing-alignment warnings. Links never open automatically.
• Zero-knowledge password vault: Generate and autofill strong passwords encrypted client-side with Argon2id (with PBKDF2 compatibility) + AES-256-GCM via WebCrypto. Your master passphrase never leaves your browser; the unlocked vault key lives only in extension session storage and memory and auto-locks on idle or browser close.
• Co-pilot mode: Already use another password manager? Enable Co-pilot mode to use Clavis strictly for private per-site aliases and real-time OTP capture without competing for password fields.
• Optional AI Gateway key custody: On supported HTTPS developer consoles, Clavis can capture newly generated API keys directly into your encrypted self-hosted AI Gateway so raw secrets never enter chat prompts.

SECURITY & SELF-HOSTED ARCHITECTURE
• 100% self-hosted: Connects ONLY to the Cloudflare Worker URL you explicitly pair with a single-use 10-minute pairing code.
• Exact-origin binding: Saved aliases and credentials fill only on their exact origin (sibling subdomains always require explicit user confirmation).
• Closed Shadow DOM isolation: Page scripts cannot inspect, style, or trigger clicks inside the Clavis overlay card.
• Zero analytics, zero tracking, zero developer servers: The developers of Clavis never see your email addresses, passwords, browsing history, or Worker URL.

Languages supported in popup, options, and in-page cards: English, 简体中文, 日本語, 한국어, and Español.

Requires a self-hosted Clavis instance (free Cloudflare Workers tier supported). Open-source setup guide at https://clavis.wiki
```

---

## 3. Privacy & Single Purpose Tab

### Single-Purpose Description

> Clavis provides one-tap, exact-origin email alias sign-in, real-time verification code delivery, and zero-knowledge credential autofill connected strictly to the user's own self-hosted Clavis Worker.

### Per-Permission Justifications

| Permission | Exact Justification (Paste into CWS Dashboard) |
| --- | --- |
| `storage` | Stores the user's paired self-hosted Worker origin, revocable device token, language preference, and Co-pilot toggle in `chrome.storage.local`, and stores the ephemeral unlocked vault key and recent verification mail cache exclusively in `chrome.storage.session` (cleared automatically on lock or browser exit). |
| `alarms` | Schedules the zero-knowledge vault auto-lock timer (`clavis-auto-lock`, default 15 minutes of inactivity) and a periodic Manifest V3 service-worker keepalive check (`clavis-realtime`) to restore the user's WebSocket mail stream when disconnected. |
| `activeTab` | Reads the active tab's origin only when the user clicks the Clavis toolbar icon so the popup can display the matching alias status for the current site or auto-fill the Worker URL when opened on the user's `/pair` page. |
| `optional_host_permissions` (`https://*/*`, `http://localhost/*`, `http://127.0.0.1/*`) | Because Clavis is 100% self-hosted, the extension cannot hardcode a single backend domain. At pairing time, the extension requests host permission exclusively for the single Worker origin entered by the user (HTTPS in production, or `localhost` / `127.0.0.1` for local development) so the service worker can send authenticated API and WebSocket requests to the user's own server. |
| Content Scripts (`https://*/*`, `http://*/*`, `all_frames: false`) | Detects visible email, password, and one-time-code inputs on top-level HTTP(S) web pages to render an isolated closed-Shadow-DOM sign-in helper card. Content scripts never hold API tokens or vault keys, never auto-fill without a trusted user click, and never auto-open links. |

### Remote Code Declaration

- **Are you using remote code?** **No.**
- **Explanation:** All JavaScript, TypeScript, CSS, and localization bundles are statically compiled at build time using Vite (`vite build` + `vite build --config vite.content.config.ts`). The extension never downloads or executes external scripts, never injects remote `<script>` tags, and never invokes `eval()` or `new Function()`.

---

## 4. Chrome Web Store Privacy Practices (Data Usage Disclosures)

Clavis has **no developer-operated backend, analytics, telemetry, or crash-reporting servers**. All traffic goes directly from the user's browser to the user's own self-hosted Cloudflare Worker.

- **Does the developer collect or transmit user data?** **No — leave all 9 data collection checkboxes UNCHECKED:**
  - [ ] Personally identifiable information
  - [ ] Health information
  - [ ] Financial and payment information
  - [ ] Authentication information
  - [ ] Personal communications
  - [ ] Location
  - [ ] Web history
  - [ ] User activity
  - [ ] Website content
- **Required Certifications (CHECK all three):**
  - [x] I do not sell or transfer user data to third parties, outside of the approved use cases.
  - [x] I do not use or transfer user data for purposes that are unrelated to the item's single purpose.
  - [x] I do not use or transfer user data to determine creditworthiness or for lending purposes.

---

## 5. Reviewer Testing Notes

1. **No hosted account required to verify UI & isolation:** Install the extension and click the toolbar icon or open `options.html`. Both views load immediately in unpaired state with zero network calls and support live language switching (`en`, `zh-CN`, `ja`, `ko`, `es`).
2. **In-page overlay behavior:** Visit any page containing an `<input type="email">` or `<input type="password">` field (for example, `https://example.com` login forms or a local HTML test page). Clavis renders a non-obstructing closed-Shadow-DOM card beside the form without filling any fields until the user clicks.
3. **Self-hosted pairing flow:** To test end-to-end pairing locally without a Cloudflare account, clone `https://github.com/veritaswiki/clavis` and run `pnpm install --frozen-lockfile && pnpm dev`, generate a one-time pairing code under **Extension** (`/pair`), and paste the `http://localhost:8787` URL + pairing code into the extension popup. The extension prompts for optional host permission for `http://localhost:8787/*` only.

---

## 6. Store Visual Asset Checklist

All visual assets live under `apps/extension/store/assets/` (never bundled into release zips) and use exclusively `example.com` / `clavis.wiki` / `MateOrg` sample data:

| Asset | File | Exact Dimensions |
| --- | --- | --- |
| Extension Store Icon | `apps/extension/public/icons/icon-128.png` | `128 × 128` PNG |
| Small Promo Tile | `apps/extension/store/assets/promo-small-440x280.png` | `440 × 280` PNG |
| Marquee Promo Tile | `apps/extension/store/assets/promo-marquee-1400x560.png` | `1400 × 560` PNG |
| Screenshot 1 (One-Tap Sign-In & OTP) | `apps/extension/store/assets/screenshot-1-signin-1280x800.png` | `1280 × 800` PNG |
| Screenshot 2 (Popup & Options UI) | `apps/extension/store/assets/screenshot-2-popup-1280x800.png` | `1280 × 800` PNG |
| Release Archive | `dist-packages/clavis-chromium-v0.2.3.zip` | Built via `pnpm build:extension && pnpm package:extension` |
