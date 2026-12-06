# Privacy Policy

**Effective Date:** December 3, 2026  
**Project:** Clavis (`clavis.wiki`, maintained by MateOrg at `https://github.com/veritaswiki/clavis`)

This Privacy Policy describes how the Clavis software — including the **Clavis Web Console**, **Clavis Browser Extension** (Chrome, Chromium, Firefox, and Safari), **Clavis CLI**, **Clavis Varlock Plugin**, and **Clavis Cloudflare Worker** — handles user data.

---

## 1. Zero Developer Servers & Zero Telemetry

Clavis is **100% self-hosted open-source software** licensed under Apache-2.0.

- **No developer-operated servers:** The Clavis maintainers do not operate any backend server, relay, sync cloud, or authentication service for Clavis users.
- **No telemetry or analytics:** Clavis contains zero analytics SDKs, zero error-tracking beacons, zero advertising trackers, and zero phone-home telemetry.
- **No personal data collected by maintainers:** Because you deploy Clavis inside your own Cloudflare account, the Clavis maintainers never receive, see, process, store, sell, or share your email addresses, aliases, messages, passwords, passkeys, API keys, browsing history, or IP addresses.

---

## 2. Your Cloudflare Account Trust Boundary

When you deploy Clavis, **your own Cloudflare account** is the sole infrastructure hosting your instance. All data flows directly between your devices (browser, extension, mobile app, CLI) and your own Cloudflare Worker origin (for example, `https://clavis.example.com`).

Within your Cloudflare account, Clavis stores:

| Storage Component | Data Stored | Protection Model |
| --- | --- | --- |
| **AccountDO (SQLite)** | Owner email, salted PBKDF2 login hash, hashed session/extension/pairing/alias tokens, per-site alias registry, OIDC client metadata & wrapped ES256 keys, security audit log (without plaintext bodies or keys). | Single-owner Durable Object in your Cloudflare account; all bearer/session tokens stored as SHA-256 hashes only. |
| **IdentityDO (SQLite)** | Per-alias status, mail headers/metadata, deterministic OTP/magic-link records, sender trust verdicts, opaque encrypted vault blobs. | Isolated per-alias Durable Object in your Cloudflare account. |
| **VaultDO (SQLite)** | Bitwarden-compatible encrypted ciphers, folders, encrypted symmetric key, and public KDF metadata. | **Zero-knowledge client-side encryption.** Ciphertext only. |
| **GatewayDO (SQLite)** | Encrypted AI service credentials (AES-256-GCM wrapped by DO-managed key, external Worker Secret, or Cloudflare Secrets Store `GATEWAY_KEK`), agent connections, permission tiers, quotas, WebAuthn public keys, mail drafts, E2E secret share ciphertext envelopes, and custody audit entries. | Plaintext API/signing keys stay inside your Cloudflare edge isolate and are never logged or returned to AI agents. |
| **Cloudflare R2 (`clavis-mail`)** | Raw inbound `.eml` files and sanitized HTML mail bodies. | Readable by you (the Cloudflare account owner); **not** end-to-end encrypted mail. |

---

## 3. Zero-Knowledge Client-Side Password Vault

- Your **Vault master passphrase** never leaves your browser or extension.
- Key derivation (**Argon2id**: 64 MiB, 3 iterations, parallelism 4; or backward-compatible **PBKDF2-SHA256** 600,000 iterations) and **AES-256-GCM** encryption/decryption execute strictly on your device using WebCrypto.
- Each vault item uses a fresh 96-bit IV and versioned Additional Authenticated Data (AAD) binding account, identity, origin, and item IDs.
- Neither the Clavis maintainers nor your own Cloudflare Worker can recover a forgotten master passphrase.

---

## 4. Browser Extension Permissions & Data Handling

This section specifically documents the Clavis Browser Extension's permissions for Chrome Web Store and Firefox Add-ons (AMO) compliance.

### Permissions Requested

| Permission | Why It Is Needed | What It Never Does |
| --- | --- | --- |
| `storage` | Persists your self-hosted Clavis Worker URL, your revocable 30-day device pairing token (`chrome.storage.local`), UI language preference, and your session-only Vault key (`chrome.storage.session`). | Never sends stored data to any origin other than the self-hosted Worker URL you explicitly configured. |
| `alarms` | Drives the automatic 15-minute Vault auto-lock timer (`clavis-auto-lock`). | Does not track browsing activity or schedule background analytics. |
| `activeTab` | Reads the current tab origin when you click the Clavis popup or interact with autofill. | Does not record or upload browsing history. |
| `scripting` (paired with `activeTab`) | Injects `content.js` on demand into the active HTTP(S) tab only after you open the Clavis popup, avoiding blanket site-wide `content_scripts` injection while still rendering the closed ShadowRoot sign-in/OTP card and developer-portal API key capture card when invoked. | Never injects automatically into background tabs, never transmits page DOM contents or unrelated clipboard text, and only queries your own Worker with the active page's origin to check whether an alias exists. |
| `optional_host_permissions` | Granted explicitly by you during pairing for **your single Clavis Worker origin** (e.g., `https://clavis.example.com/*`) so the background service worker can call your API and maintain the authenticated realtime OTP stream. | Never requests blanket host access to third-party websites. |

### Limited Use & Non-Monetization Commitment

The Clavis Browser Extension's use of information strictly adheres to the Chrome Web Store User Data Policy (including Limited Use requirements) and Mozilla Add-on Policies:

- Data is used solely to deliver user-facing identity, OTP autofill, zero-knowledge password management, and self-hosted AI credential capture features directly against the user's own Clavis Worker.
- Data is **never** transferred to third-party servers, **never** sold, **never** used for advertising, profiling, or creditworthiness, and **never** used to train machine-learning or AI models.

---

## 5. Outbound Mail & Cloudflare `Email preview` Notice

If you send outbound emails or drafts through Clavis using Cloudflare's native `SEND_EMAIL` binding:

> **Important Opt-Out Notice:** When you onboard a sending domain in **Cloudflare Email Sending**, Cloudflare enables its **`Email preview`** feature by default, which retains sent email bodies in Cloudflare logs for **7 days**.
>
> To ensure zero-retention outbound mail privacy, open **Cloudflare Dashboard → Email → Email Sending → Domain settings** and disable **`Email preview`** immediately after configuring your domain.

If you optionally configure a third-party mail provider (Resend, Postmark, or SendGrid) in your AI Gateway Services as a fallback sender, outbound drafts sent through that provider are subject to that provider's privacy policy.

---

## 6. Data Retention, Control & Deletion

Because Clavis runs inside your own Cloudflare account, you have full and immediate control over all data:

- **Per-message deletion:** Deleting a message in Clavis removes both metadata in `IdentityDO` and the raw/sanitized objects in R2.
- **Automated retention:** Enable **Settings → Mail & R2 retention** to automatically purge messages and R2 objects older than your chosen window (executed daily by Worker Cron `0 3 * * *`).
- **Device & agent revocation:** Revoke extension tokens, mobile Bitwarden sessions, alias keys, OIDC clients, or AI agent connections instantly from the Web Console.
- **Complete deletion:** Uninstalling the browser extension clears all local extension storage; deleting your Clavis Worker, Durable Objects, and R2 bucket in the Cloudflare Dashboard permanently deletes all server-side data.

---

## 7. Changes & Contact

Updates to this Privacy Policy are versioned transparently in the Clavis repository (`docs/privacy.md`).

- **Privacy & general inquiries:** `hello@clavis.wiki`
- **Security vulnerabilities:** `security@clavis.wiki` or open a Private Security Advisory at `https://github.com/veritaswiki/clavis/security/advisories/new` (see [SECURITY.md](../SECURITY.md)).
