# Browser Extensions Guide

The Clavis Manifest V3 browser extension brings **one-tap “Sign in with Clavis”**, **real-time deterministic OTP autofill**, **zero-knowledge vault access**, and **one-click developer API key capture** to Chrome, Chromium browsers, Firefox, and Safari — while talking strictly to your own self-hosted Clavis Worker.

---

## Installation

### Chrome, Edge, Brave & Arc (Chromium ≥ 120)

#### Option 1: Chrome Web Store (recommended when published)

1. Open the Clavis listing on the Chrome Web Store (linked from [clavis.wiki](https://clavis.wiki)).
2. Click **Add to Chrome** and pin the Clavis icon to your toolbar.

#### Option 2: GitHub Release ZIP (unpacked)

1. Download `clavis-chromium-v*.zip` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/veritaswiki/clavis/releases).
2. Verify the checksum and extract the archive:

   ```bash
   sha256sum -c SHA256SUMS.txt --ignore-missing
   unzip clavis-chromium-v*.zip -d clavis-chromium
   ```

3. Open `chrome://extensions` (or `edge://extensions` / `brave://extensions`).
4. Toggle **Developer mode** on.
5. Click **Load unpacked** and select the extracted `clavis-chromium` folder.

#### Option 3: Build from Source

```bash
pnpm install
pnpm build:extension      # outputs Chromium MV3 bundle to apps/extension/dist
```

Load `apps/extension/dist` via **Load unpacked** in `chrome://extensions`.

---

### Firefox (Desktop & Android Nightly, Gecko ≥ 121)

#### Option 1: Firefox Add-ons (AMO)

1. Install Clavis directly from the official Firefox Add-ons (AMO) listing linked from [clavis.wiki](https://clavis.wiki).

#### Option 2: GitHub Release ZIP or Source Build

1. Download `clavis-firefox-v*.zip` from [GitHub Releases](https://github.com/veritaswiki/clavis/releases) (or build locally with `pnpm build:extension:firefox` → `apps/extension/dist-firefox/`).
2. Open `about:debugging#/runtime/this-firefox`.
3. Click **Load Temporary Add-on…** and select `manifest.json` inside the extracted folder (or `apps/extension/dist-firefox/manifest.json`).
   - *Note:* Temporary add-ons persist until Firefox restarts; install the signed AMO build for permanent use across restarts.

---

### Safari (macOS & iOS via Xcode)

Safari Web Extensions are packaged from the Chromium MV3 build using Apple's converter on macOS:

```bash
pnpm install
pnpm build:extension
xcrun safari-web-extension-converter apps/extension/dist \
  --project-location ./safari-extension \
  --app-name Clavis \
  --macos-only
```

1. Open the generated Xcode project, build, and launch the Clavis container app once.
2. In Safari, open **Settings → Extensions** and enable **Clavis**.
   - If you build without a paid Apple Developer certificate, enable **Safari → Settings → Developer → Allow unsigned extensions** (re-enabled after Safari restarts).

---

## Pairing with Your Self-Hosted Worker

The extension never connects to any Clavis developer server; you pair it directly with your own Cloudflare Worker origin.

1. In your Clavis Web Console (`https://clavis.example.com`), open **Extension** (`/pair`).
2. Click **Generate pairing code**. Clavis issues a **40-bit single-use code** valid for **10 minutes** (hashed at rest and consumed atomically).
3. Click the **Clavis** toolbar icon and open **Options** (or use the inline pairing form in the Popup).
4. Enter:
   - **Worker URL:** e.g. `https://clavis.example.com` *(HTTPS required; `http://localhost:*` / `http://127.0.0.1:*` permitted for local dev)*
   - **Pairing code:** paste the one-time code
   - **Device label:** e.g. `Workstation Chrome`
5. Click **Pair**. When prompted, **grant optional host access** for your Worker origin (`https://clavis.example.com/*`).

Security guarantees of pairing:
- The extension stores a **30-day revocable Bearer token** in `chrome.storage.local`. Revoke any device immediately from **Console → Extension**.
- Your zero-knowledge **Vault key** stays strictly in session memory (`chrome.storage.session` + background service worker memory) and **auto-locks after 15 minutes** via `chrome.alarms`.
- The content script is structurally isolated from privileged storage, vault, and API modules (machine-enforced by `pnpm check:arch`).

---

## Features & Workflows

### 1. One-Tap “Sign in with Clavis”

When you focus an email or sign-in form on any HTTPS site:

1. A Shadow-DOM card appears near the email field showing either your existing alias for that site or a **Create alias** action (`github.k7m4q9xz2a@example.com`).
2. Clicking the card fills the alias **only after explicit user action** and only after the content script independently re-runs `decideAutofill`:
   - **Exact origin match** (e.g., `https://github.com`): fills cleanly on click.
   - **Sibling subdomain** (e.g., `https://accounts.example.com` vs. `https://app.example.com`): displays an explicit confirmation prompt before filling.
   - **Different registrable domain** (including private public suffixes like `a.github.io` vs. `b.github.io` via `tldts`, or different IPs/localhost ports): **hard-blocks** autofill with a phishing warning.

### 2. Deterministic OTP Extraction & Magic Links

After filling an alias on a login or signup form:

1. The background service worker maintains an authenticated realtime stream (WebSocket / SSE via single-use ticket) to your Clavis Worker.
2. When a verification email arrives at that alias, your Worker parses OTP codes and magic links deterministically (with confidence scoring across `subject`, `text`, and `html`), checks sender DMARC alignment (`verified` requires `dmarc=pass` from `mx.cloudflare.net`), and pushes a `mail.received` event.
3. The Clavis card surfaces the detected code along with its sender trust badge; click to autofill the OTP input.
4. Magic links always carry `requiresUserAction: true` and are never clicked or navigated automatically.

### 3. One-Click API Key Capture & Biometric Approval Toasts

When you create a new API key on a supported developer console, Clavis helps move it straight into your encrypted `GatewayDO` without leaving plaintext in `.env` files:

- **Strict origin allowlist:** Automatic capture activates **only** on 13 hardcoded HTTPS developer-portal origins:
  - `platform.openai.com`, `console.anthropic.com`, `github.com`, `dashboard.stripe.com`, `dash.cloudflare.com`, `login.tailscale.com`, `resend.com`, `linear.app`, `api.slack.com`, `aistudio.google.com`, `console.cloud.google.com`, `vercel.com`, `supabase.com`.
- **Supported key patterns:** OpenAI (`sk-proj-*` / `sk-svcacct-*` / `sk-admin-*`), Anthropic (`sk-ant-*`), GitHub (`ghp_*` / `github_pat_*`), Cloudflare (`cf_pat_*` / `cf_api_*`), Tailscale (`tskey-*`), Linear (`lin_api_*`), Stripe (`sk_live_*` / `rk_live_*` / `*_test_*`), Slack (`xox*`), and Resend (`re_*`).
- **Closed ShadowRoot UI:** Triggered only on trusted user `copy` events or newly revealed read-only modal blocks. Pick ownership (`Shared`, `Human only`, or `Assigned Agent`) and click **Save to AI Gateway** — page scripts cannot reach inside the closed ShadowRoot or click Save.
- **Live approval notifications:** Whenever an AI agent triggers a `confirm`-tier Touch ID approval, the extension shows a quick notification card with a one-click jump to **Clavis Console → AI Gateway** to review and sign.

---

## Troubleshooting

| Issue | Likely Cause & Fix |
| --- | --- |
| **Pairing fails with network / CORS / permission error** | Open **Extension Options** and verify you clicked **Grant host access** for your exact Worker origin (`https://clavis.example.com/*`). Confirm the URL has no trailing path and uses `https://` (non-localhost `http://` is rejected). |
| **“Sign in with Clavis” card does not appear** | The card intentionally skips the Clavis console itself (`meta[name="clavis-console"]`) and non-HTTPS origins (except localhost). Ensure the extension shows **Paired** in the popup and click directly inside the email input field. |
| **OTP does not arrive in the card** | Check your Clavis Web Console **Mail** view to confirm Cloudflare Email Routing Catch-all delivered the message. If the message arrived in Console but not the card, click **Refresh** in the extension popup to reconnect the realtime stream. |
| **API key capture card did not trigger** | Capture runs only on the 13 HTTPS developer portals listed above and only for trusted `copy` events or read-only reveal elements. You can always add any custom provider directly in **Console → AI Gateway → Services**. |
| **Vault asks for master passphrase again** | By design, the vault key is session-only and auto-locks after 15 minutes of inactivity or browser restart. |
| **Firefox loses the extension after restart** | `about:debugging` temporary add-ons are cleared on browser restart. Install the signed AMO build once published for persistent installation. |
