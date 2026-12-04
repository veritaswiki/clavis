# Clavis — Firefox Add-ons (AMO) Submission Sheet (v0.2.5)

Ready-to-paste AMO listing copy, reviewer build reproduction instructions, and data-collection declarations for `addons.mozilla.org`.

---

## 1. AMO Listing Metadata

- **Add-on Name:** `Clavis`
- **Version:** `0.2.5` (Manifest V3)
- **Gecko Add-on ID:** `clavis@clavis.wiki`
- **Minimum Firefox Version:** `121.0` (`browser_specific_settings.gecko.strict_min_version`)
- **Categories:** `Privacy & Security`, `Other`
- **License:** `Apache License 2.0` (`Apache-2.0`)
- **Homepage URL:** `https://clavis.wiki`
- **Support Site:** `https://github.com/veritaswiki/clavis/issues`
- **Privacy Policy URL:** `https://clavis.wiki/privacy`
- **Supported Locales:** `en`, `zh-CN`, `ja`, `ko`, `es`
- **Summary (102 / 250 chars):**
  > One-tap sign-in with your own domain, plus a zero-knowledge password vault. Self-hosted on Cloudflare.

---

## 2. Full AMO Description (Ready to Paste)

```text
Clavis is an open-source, self-hosted browser companion for one-tap private email aliases, real-time OTP delivery, zero-knowledge password management, and optional AI API key custody — running on your own Cloudflare domain.

Key features:
• Exact-origin email aliases: Generate or fill a unique private alias for every site with one click. Aliases bind strictly to the exact web origin and prompt before filling on sibling subdomains.
• Real-time verification codes & magic links: Receive OTPs and sign-in links inside an isolated closed Shadow DOM card with SPF, DKIM, and DMARC verification badges and phishing-alignment warnings. Links never open automatically.
• Client-side zero-knowledge vault: Passwords are encrypted locally with Argon2id (with PBKDF2 compatibility) + AES-256-GCM via WebCrypto. Your master passphrase never leaves Firefox, and the session key clears automatically on idle timeout or browser shutdown.
• Co-pilot mode: Run Clavis alongside another password manager for per-site aliases and real-time OTPs without competing for password inputs.
• Self-hosted by design: Connects strictly to the Cloudflare Worker origin you pair via a single-use code, using optional per-origin host permissions.

Zero telemetry, zero analytics, zero third-party data collection.
Documentation & source code: https://clavis.wiki • https://github.com/veritaswiki/clavis
```

---

## 3. Data Collection Declaration (AMO Manifest & Submission Form)

The built Firefox `manifest.json` explicitly declares Firefox's zero-data-collection permission schema:

```json
"browser_specific_settings": {
  "gecko": {
    "id": "clavis@clavis.wiki",
    "strict_min_version": "121.0",
    "data_collection_permissions": {
      "required": ["none"]
    }
  }
}
```

- **Does this extension collect or transmit data to the developer or third parties?** **No (`none`).**
- **Explanation for AMO Reviewers:** Clavis operates no developer-hosted servers, analytics endpoints, or telemetry beacons. After the user explicitly pairs the extension with their own self-hosted Cloudflare Worker URL and grants the runtime optional host permission for that single origin, all API and WebSocket traffic occurs exclusively between Firefox and the user's own self-hosted server.

---

## 4. AMO Reviewer Build Reproduction Instructions (Source Code Submission)

Because the extension is compiled from TypeScript + React using Vite, submit the source archive alongside the built `.zip` and include these exact build steps in the **Notes to Reviewers** field:

### Build Environment

- **Operating System:** Linux (Ubuntu 22.04 / 24.04 x86_64) or macOS
- **Node.js:** `v22.x` (pinned in `.nvmrc` as `22`, tested with Node `22.22.0`)
- **Package Manager:** `pnpm 12.0.0` (declared in root `package.json` `packageManager` field)

### Exact Reproduction Commands

```bash
# 1. Extract the source archive (or clone the release tag)
git clone https://github.com/veritaswiki/clavis.git
cd clavis
git checkout v0.2.5

# 2. Install exact locked dependencies (zero post-install surprises)
pnpm install --frozen-lockfile

# 3. Build the Firefox MV3 extension bundle
pnpm build:extension:firefox

# 4. (Optional) Package the uploadable zip archive + SHA256SUMS.txt
pnpm package:extension
```

### Expected Output & What Each Step Does

1. `pnpm --filter @clavis/extension build` runs:
   - `vite build` (`apps/extension/vite.config.ts`) — compiles `popup.html`, `options.html`, and `src/background.ts` (ES module background script) into `apps/extension/dist/`.
   - `vite build --config vite.content.config.ts` — compiles `src/content.ts` into a self-contained IIFE (`apps/extension/dist/content.js`).
2. `node apps/extension/scripts/build-firefox.mjs` copies `apps/extension/dist/` to `apps/extension/dist-firefox/` and transforms `manifest.json` via `apps/extension/scripts/firefox-manifest.mjs`:
   - Removes `minimum_chrome_version`
   - Converts `options_page` -> `options_ui: { page: "options.html", open_in_tab: true }`
   - Converts `background.service_worker` -> `background: { scripts: ["background.js"], type: "module" }`
   - Adds `browser_specific_settings.gecko` (`id: "clavis@clavis.wiki"`, `strict_min_version: "121.0"`, `data_collection_permissions: { required: ["none"] }`)
3. `pnpm package:extension` (`scripts/package-extensions.mjs`) zips ONLY `apps/extension/dist-firefox/` into `dist-packages/clavis-firefox-v0.2.5.zip` (explicitly excluding `apps/extension/store/`, source maps, and OS metadata).

### Security Architecture Notes for Reviewers

- **Untrusted page isolation:** Content scripts (`src/content.ts`, `src/overlay/*`, `src/lib/key-capture.ts`) never access `chrome.storage` or hold bearer tokens/vault keys (verified statically by `pnpm check:arch`).
- **Sender authentication:** Privileged background actions (`PAIR`, `UNPAIR`, `UNLOCK`, `LOCK`, `SET_COPILOT_MODE`, `SET_LOCALE`, `GATEWAY_LIST_APPROVALS`) strictly verify `isTrustedExtensionUiSender(sender)` so web pages cannot invoke them.
- **No remote code:** All code is bundled statically; zero `eval()`, zero `new Function()`, zero remote scripts.
- **DOM injection safety:** All dynamic text interpolated into Shadow DOM templates is escaped via `escapeHtml()` from `@clavis/shared` (covered by unit tests in `apps/extension/test/core.test.ts`).

---

## 5. AMO Visual Assets

Located in `apps/extension/store/assets/` (not included inside the XPI/ZIP package):

- Icon: `apps/extension/public/icons/icon-128.png` (`128 × 128` PNG)
- Screenshot 1: `apps/extension/store/assets/screenshot-1-signin-1280x800.png` (`1280 × 800` PNG)
- Screenshot 2: `apps/extension/store/assets/screenshot-2-popup-1280x800.png` (`1280 × 800` PNG)
