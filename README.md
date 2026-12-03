# Clavis

**Your domain. Your identities. Your keys.** · [clavis.wiki](https://clavis.wiki)

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/veritaswiki/clavis)

> **First time using Cloudflare R2?** Click **[Enable Free R2](https://dash.cloudflare.com/?to=/:account/r2/overview)** (5 seconds, 10 GB/month free tier) before clicking Deploy. Cloudflare does not allow automated deploy buttons to opt an account into R2 for the first time — skipping this causes error `10042`.

![Clavis — Your domain. Your identities. Your keys.](docs/assets/social-preview.png)

Clavis is a **self-hosted personal identity and AI agent custody layer** running entirely inside your own Cloudflare account: per-site email aliases on your domain, a one-tap “Sign in with Clavis” card in Chrome & Firefox with deterministic OTP extraction, a zero-knowledge password vault with Bitwarden-compatible mobile sync, a native OIDC Identity Provider, and an edge AI Key-Custody Gateway (Remote MCP, `clavis-cli`, and `clavis-varlock-plugin`). Everything runs on Cloudflare Workers, 5 SQLite-backed Durable Objects, R2, and Email Routing — no Clavis server, no SaaS account, no telemetry.

## Documentation

| Guide | What it covers |
| --- | --- |
| **[Getting Started](docs/getting-started.md)** | Cloudflare Deploy Button, GitHub Actions & `pnpm run deploy`, custom domain, Email Routing catch-all, disabling `Email preview`, 1-step `/setup`, Passkeys/YubiKey, backups & `GATEWAY_KEK` / Secrets Store hardening. |
| **[AI Key-Custody Gateway & Remote MCP](docs/ai-custody-mcp.md)** | Copy-paste MCP configs (Claude Code, Codex CLI, Cursor, Antigravity, OpenCode), semantic tiers, daily call/USD circuit breakers, Touch ID approvals, URL path policies, WebCrypto HMAC/AWS SigV4 signing, capability tokens, E2E shares & Mail tools. |
| **[Varlock Integration](docs/varlock.md)** | `clavis varlock-schema`, `clavis-varlock-plugin`, `varlock proxy run --sandbox`, security boundary comparison & Bitwarden `bwp()` compatibility notes. |
| **[Browser Extensions](docs/browser-extensions.md)** | Chrome, Firefox & Safari installation (release zip + store), pairing workflow, one-tap sign-in, deterministic OTP extraction, one-click API key capture & troubleshooting. |
| **[Mobile Sync & Native OIDC IdP](docs/mobile-and-oidc.md)** | Bitwarden iOS/Android sync, SimpleLogin & Addy.io alias endpoints, and native OIDC SSO examples for Grafana, Gitea & Outline. |
| **[Privacy Policy](docs/privacy.md)** | Zero developer servers, zero telemetry, zero-knowledge client-side vault, Chrome Web Store / Firefox AMO extension permission disclosures & `Email preview` opt-out notice. |

### Console Preview

| Per-Site Alias Dashboard | Edge AI Key-Custody Gateway |
| --- | --- |
| ![Clavis Dashboard](docs/assets/console-dashboard.png) | ![Clavis AI Key-Custody Gateway](docs/assets/console-gateway.png) |

```
                          your Cloudflare account
 ┌─────────────────────────────────────────────────────────────────────────┐
 │  Email Routing catch-all  ──►  Worker  ──►  AccountDO (SQLite + OIDC)   │
 │                                   │         IdentityDO (per alias)      │
 │  Web console (React)  ◄───────────┤         VaultDO (Bitwarden sync)    │
 │  Chrome / Firefox ext ◄───────────┤         GatewayDO (AI custody/MCP)  │
 │  CLI / MCP / Varlock  ◄───────────┘         RealtimeDO (WS / SSE)       │
 │                                             R2 (raw .eml + HTML)        │
 └─────────────────────────────────────────────────────────────────────────┘
```

## What it does

- **Per-site email aliases on your domain.** `github.k7m4q9xz2a@example.com`, bound to the exact site origin. No shared inbox, no “plus” trick, no third party reading your mail. Also exposes scoped SimpleLogin & Addy.io compatible alias-creation endpoints for mobile clients.
- **“Sign in with Clavis” & deterministic OTP autofill.** A Chromium & Firefox MV3 content script detects email/login forms and shows a Google One Tap-style card. It fills the alias only after a click and only when the Worker confirms the origin binding, then watches the realtime stream to extract OTPs or magic links for user-confirmed autofill.
- **Zero-knowledge password vault + Bitwarden mobile sync.** Master passphrase → Argon2id (64 MiB, 3 iterations, parallelism 4; with backward-compatible PBKDF2-SHA256 600k migration) → AES-256-GCM in the browser/extension. The server stores only ciphertext, IVs, and public KDF parameters, bound to identity and item IDs via AAD, and syncs cleanly to Bitwarden-compatible mobile apps via `VaultDO`.
- **Native OIDC Identity Provider & Passkey sign-in.** Sign in to the owner console with a WebAuthn Passkey (Touch ID / Face ID / YubiKey) or passphrase, and connect self-hosted or third-party OIDC applications (`/.well-known/openid-configuration`, `/oauth/jwks`, `/oauth/authorize`, `/oauth/token`, `/oauth/userinfo`) with mandatory PKCE `S256`, ES256 signed ID tokens, and per-site alias isolation.
- **Edge AI Key-Custody Gateway, Remote MCP, CLI & Varlock bridge.** Keep upstream API keys encrypted at rest in `GatewayDO` (optionally wrapped with a Cloudflare Secrets Store KEK), expose a single Remote MCP endpoint (`/mcp`, including `clavis_mail_manage` and agent-created mail drafts sent natively via Cloudflare `SEND_EMAIL` with optional BYO Resend/Postmark/SendGrid fallback or `.eml` export), enforce semantic permission tiers (`off`/`read`/`confirm`/`full`), **strict URL path policies** (`allowedPaths` / `deniedPaths`), **pure WebCrypto edge request signing** (`hmac-sha256`, `hmac-sha512`, `aws-sigv4`), daily per-tool call/cost circuit breakers, Touch ID / Face ID async WebAuthn approvals, E2E burn-after-reading human secret shares, Scoped Capability Tokens, and `clavis-varlock-plugin` + `npx clavis-cli varlock-schema` interoperability.
- **Sender verification, attachments & retention.** Reads Cloudflare’s first `Authentication-Results` header (`mx.cloudflare.net`), prefers SPF `smtp.mailfrom`, and anchors trust on DMARC. Supports inbox archive/delete (including R2 cleanup), safe attachment preview/download, and configurable Cron mail/R2 retention policies.
- **Encrypted Web Push & OTP fast-forward.** RFC 8291 (`aes128gcm`) + RFC 8292 (VAPID) notifications alert you without putting raw OTPs into push payloads, plus optional fail-closed verified OTP email forwarding.
- **Leak traceability, sandboxed mail viewer & 5-language UI.** Trace which senders used an alias, pause or revoke it permanently, read sanitized HTML in a `sandbox=""` iframe with inert links and blocked remote images, and use the console and extension in English (`en`), Simplified Chinese (`zh-CN`), Japanese (`ja`), Korean (`ko`), or Spanish (`es`).

## How Clavis complements Varlock & Cloudflare Secrets Store

With [Varlock joining Cloudflare](https://blog.cloudflare.com/varlock-joins-cloudflare), developers gain Git-safe `.env.schema` validation, `varlock proxy` for local agent workflows, and tighter integration with Cloudflare Secrets Store. Clavis operates at a distinct, complementary layer:

| Layer | Varlock + Cloudflare Secrets Store | Clavis | Used together |
| --- | --- | --- | --- |
| **Primary scope** | Repository-centric `.env.schema` config, local credential proxy (`varlock proxy`), and account-wide Workers secret storage | Personal identity plane + self-hosted edge AI agent custody layer on your Cloudflare account | Keep Varlock's repo schema & local proxy UX backed by your own Clavis vault |
| **Personal identity & auth** | Out of scope | Own-domain per-site email aliases, Chrome/Firefox “Sign in with Clavis” + OTP autofill, Bitwarden-compatible zero-knowledge vault, native OIDC IdP | Single self-hosted Cloudflare deployment covers both human identity and AI keys |
| **AI agent execution boundary** | Local `varlock proxy` replaces placeholders for local tools and coding agents | Edge Remote MCP (`/mcp`) & HTTP custody gateway — plaintext secrets and signing keys never leave the Cloudflare edge | Use Remote MCP for cloud/IDE agents and `clavis-varlock-plugin` for local `varlock proxy` repos |
| **Governance & human-in-the-loop** | Schema typing, redaction, and domain rules on local proxy | Async Touch ID / Face ID WebAuthn approvals, daily per-tool call & USD cost circuit breakers, semantic permission tiers, URL path allow/deny policies, immutable custody audit log | Require Touch ID approval and short-lived JIT leases before Varlock injects sensitive credentials |
| **Request signing & KEK hardening** | Account-level secret bindings (`secrets_store_secrets`) in Cloudflare Workers | Pure WebCrypto edge signing (`hmac-sha256`, `hmac-sha512`, `aws-sigv4` for AWS/R2/S3/webhooks) + 3-mode `GATEWAY_KEK` wrapping | Bind a Cloudflare Secrets Store secret to `GATEWAY_KEK` to harden Clavis key wrapping |

In short: **Varlock standardizes how repositories declare and consume secrets locally; Cloudflare Secrets Store provides platform-level secret bindings; Clavis gives you a $0 self-hosted personal identity layer and governed edge AI custody vault.** With `clavis-varlock-plugin` and optional Secrets Store `GATEWAY_KEK` support, both work together out of the box.

## AI Key-Custody Gateway & Varlock integration (v0.2.0)

### Strict URL path policies (`allowedPaths` / `deniedPaths`)

Every service credential in `GatewayDO` supports fine-grained URL path policies alongside `allowedDomains`:

- **Fail-closed canonicalization:** Before matching, Clavis resolves `.` and `..`, collapses repeated slashes, decodes unreserved percent-escapes, and **rejects** encoded separators (`%2F`, `%5C`), raw backslashes, control characters or whitespace, semicolon matrix parameters (`;`), and traversal attempts escaping root.
- **Glob matching & deny-overrides-allow:** Supports single-segment (`*`) and multi-segment (`**`) globs. `deniedPaths` always takes precedence over `allowedPaths`; when `allowedPaths` is non-empty, the canonical path must match at least one pattern.
- **Evaluated before secret unwrap:** `CustodyAuthorizer` enforces path policies before creating approvals, charging quotas, or decrypting the credential.

```json
{
  "service": "stripe",
  "allowedDomains": ["api.stripe.com"],
  "allowedPaths": ["/v1/customers/**", "/v1/invoices/*"],
  "deniedPaths": ["/v1/payouts/**", "/v1/transfers/**"]
}
```

### Pure WebCrypto edge request signing (`hmac-sha256`, `hmac-sha512`, `aws-sigv4`)

Beyond static injection (`bearer`, `header`, `query`, `basic`), Clavis computes cryptographic request signatures directly at the Cloudflare edge using WebCrypto so signing keys never leave your Cloudflare account:

- **`hmac-sha256` & `hmac-sha512`:** Configurable `stringToSign` template (`{timestamp}`, `{method}`, `{path}`, `{pathWithQuery}`, `{query}`, `{host}`, `{body}`), `signatureHeader`, `timestampHeader`, `timestampFormat` (`unix-seconds` | `unix-millis` | `rfc3339`), `encoding` (`hex` | `base64`), `keyEncoding` (`raw` | `base64` | `hex`), plus optional `keyId` and `keyHeader` for signed APIs and webhooks.
- **`aws-sigv4`:** Native AWS Signature Version 4 (`accessKeyId`, `awsRegion`, `awsService`) for AWS APIs, Cloudflare R2 S3 endpoints, MinIO, and Backblaze B2.
- **Hardened execution:** Refuses signing over cleartext `http://` (except localhost in dev/test), strips caller-supplied `Authorization`, signature, and timestamp headers prior to signing, computes signatures over the final canonical outbound request, and scrubs secrets and derived auth values (including `Basic` headers) from responses.

### Using Clavis as a Varlock backend (`clavis-varlock-plugin` + `clavis-cli`)

Generate a Git-safe `.env.schema` from your Clavis Gateway inventory — `clavis varlock-schema` queries only `clavis_list_services` metadata (service names, fingerprints, and `allowedDomains`) and never fetches plaintext secrets:

```bash
# 1. Authenticate the Clavis CLI once (stores config in ~/.config/clavis/config.json)
npx clavis-cli login --url https://clavis.example.com --token-stdin

# 2. Generate a Varlock .env.schema wired to clavis-varlock-plugin and strict @proxy rules
npx clavis-cli varlock-schema --proxy --ttl 300 --wait --out .env.schema
```

Example generated `.env.schema`:

```env
# @plugin(clavis-varlock-plugin)
# @initClavis(url=$CLAVIS_URL, token=$CLAVIS_TOKEN, ttl=300, waitForApproval=true)
# @proxyConfig={egress="strict"}
# ---

# @type=clavisUrl @internal
CLAVIS_URL=

# @type=clavisToken @sensitive @internal
CLAVIS_TOKEN=

# @sensitive
# @proxy(domain="api.stripe.com")
STRIPE_API_KEY=clavis("stripe")

# @sensitive
# @proxy(domain="api.openai.com")
OPENAI_API_KEY=clavis("openai")
```

You can also override TTLs per secret (`clavis("openai", ttl=120)`) or target multiple Clavis instances (`@initClavis(id=prod, ...)` with `clavis(prod, "openai")`). Then run your app or local coding agent through Varlock:

```bash
varlock proxy run --sandbox -- <your-command>
```

When a service policy requires confirmation, `clavis-varlock-plugin` prints the pending approval hint to `stderr` (never secret values) and waits for your Touch ID / Face ID WebAuthn approval in the Clavis console when `waitForApproval=true`. See [docs/varlock.md](docs/varlock.md) for the full guide.

### Optional Cloudflare Secrets Store KEK hardening

`GATEWAY_KEK` protects `GatewayDO` credential wrapping and `AccountDO` OIDC ES256 signing-key wrapping in three backward-compatible modes:

1. **Zero-config DO-managed key (default):** Auto-generated 256-bit wrapping key persisted in isolated Durable Object SQLite — zero manual secrets needed for 1-click deploys.
2. **Worker Secret string:** `wrangler secret put GATEWAY_KEK` (`≥32` random characters).
3. **Cloudflare Secrets Store binding:** Bind an account-level Secrets Store secret named `GATEWAY_KEK` in `wrangler.jsonc` (resolved asynchronously via `await env.GATEWAY_KEK.get()`):

```jsonc
{
  "secrets_store_secrets": [
    {
      "binding": "GATEWAY_KEK",
      "store_id": "<your-secrets-store-id>",
      "secret_name": "clavis-gateway-kek"
    }
  ]
}
```

Adding an external Worker Secret or Secrets Store binding transparently upgrades existing DO-managed keys on first access without data loss; removing an active external `GATEWAY_KEK` fails closed.

## One-Click Deploy from GitHub

Choose whichever path matches your repository visibility and workflow:

### 1. Deploy to Cloudflare button (public repositories & forks — 0 tokens, 0 manual secrets)

> **Step 1 (5 seconds, one-time — first-time R2 users only):** Open **[Cloudflare R2 Overview](https://dash.cloudflare.com/?to=/:account/r2/overview)** and click **Activate R2** (includes **10 GB/month free**; Cloudflare requires a card or PayPal on file and blocks automated deploy buttons/APIs from activating R2 on your behalf — otherwise deploy stops with error `10042`).

**Step 2:** Click the button below to deploy with zero manual API tokens or Worker secrets:

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/veritaswiki/clavis)

Clicking the button clones Clavis into your GitHub/GitLab account, auto-provisions the `clavis-mail` R2 bucket and all 5 SQLite Durable Objects from root `wrangler.jsonc`, and builds & deploys via Cloudflare Workers Builds (`WORKERS_CI=1` automatically builds only the Web Console and runs `wrangler deploy`).

- **Zero manual API tokens or secrets required:** Gateway/OIDC wrapping keys and Web Push VAPID P-256 keys are generated automatically inside isolated Durable Object SQLite on first use.
- **Step 3 (in-app 1-click Cloudflare domain & mail connect):** Open your new Worker URL at `/setup`. Use the built-in **Connect your Cloudflare domain & mail** card to pick any domain in your Cloudflare account, customize your subdomain prefix (e.g. `clavis.example.com`), and automatically bind Custom Domain DNS/TLS + enable Email Routing Catch-all + enable native `SEND_EMAIL` (with 7-day `Email preview` disabled) using an ephemeral in-memory token — or configure manually via **[Cloudflare Email Routing](https://dash.cloudflare.com/?to=/:account/:zone/email/routing/overview)** (`Catch-all → Send to a Worker → clavis`). Then finish 1-step `/setup` directly on your own domain.
- **Optional hardening:** Attach an external `GATEWAY_KEK` Worker Secret (`≥32` random chars) or a Cloudflare Secrets Store binding at any time to separate key wrapping from Durable Object storage; Clavis transparently re-wraps existing managed keys on first access without data loss.

> **Private repository note:** Cloudflare’s Deploy Button only supports **public** GitHub/GitLab repositories. While a repository is private, use **GitHub Actions one-click deploy** below (or the local CLI). Once public, any user can deploy with the button above in one click.

### 2. GitHub Actions one-click deploy (works on private repos)

Deploy straight from GitHub’s UI — including custom domain binding — without cloning locally:

1. In GitHub, open **Settings → Secrets and variables → Actions** and add:
   - `CLOUDFLARE_API_TOKEN` *(required)* — Cloudflare API token with **Workers Scripts: Edit**, **Workers R2 Storage: Edit**, **Account Settings: Read**, and (if binding a custom domain) **Zone: Read** + **Workers Routes: Edit**.
   - `CLOUDFLARE_ACCOUNT_ID` *(optional)* — auto-discovered via `wrangler whoami` when your token has access to a single Cloudflare account.
2. Open **Actions → Deploy to Cloudflare → Run workflow**.
3. Optionally fill in `custom_domain` (e.g. `clavis.example.com`), `mail_domain` (auto-derived from `custom_domain` if blank), `notify_email` (optional **$0 Cloudflare Email Routing** handover email — enter a verified destination address, a new address to trigger Cloudflare's verification link automatically, or `auto` to pick the first verified address), `worker_name` (default `clavis`), `r2_bucket` (default `clavis-mail`), or check `dry_run` to validate safely first.
4. Click **Run workflow**. On a fresh instance with `notify_email` set, Clavis auto-creates the admin login account with a strong random password (masked from CI logs) and emails your console URL, credentials, and quick-start guide; your zero-knowledge Vault passphrase is still set locally in the browser upon first sign-in. Subsequent deploys skip bootstrap automatically.

For secret hygiene, `scripts/deploy.mjs` masks newly generated secrets in GitHub Actions and never prints generated secret values to CI logs. After deployment finishes, open `/setup` on your Worker URL to create the single owner account directly.

### 3. Local turnkey CLI (`pnpm run deploy`)

Deploy Clavis locally in one command with interactive prompts, automatic preflight checks, R2 bucket provisioning, missing-secret generation (`GATEWAY_KEK`, P-256 `VAPID_*`), and optional **custom domain binding** (Cloudflare Workers Custom Domains provisions DNS + TLS automatically while keeping `*.workers.dev` active during cutover):

```bash
pnpm install

# Interactive wizard (prompts for optional custom domain & mail domain)
pnpm run deploy

# Bind a custom app domain directly during deploy
pnpm run deploy -- --domain clavis.example.com

# Non-interactive CI / unattended deploy with auto-derived mail domain + $0 handover email
pnpm run deploy -- --domain clavis.example.com --notify-email auto --yes

# Preview everything safely without touching live Cloudflare
pnpm run deploy -- --domain clavis.example.com --dry-run --yes
```

What `pnpm run deploy` handles automatically:
- Checks Node/Wrangler auth (runs `wrangler login` if needed or uses `CLOUDFLARE_API_TOKEN`) and auto-discovers your Cloudflare Account ID.
- Detects Cloudflare Workers Builds (`WORKERS_CI=1`) and delegates cleanly to native `wrangler deploy` against root `wrangler.jsonc`.
- Generates an ephemeral, gitignored Wrangler override (`.wrangler.deploy.jsonc`, cleaned up automatically) so tracked `wrangler.jsonc` is never modified.
- Creates the `clavis-mail` R2 bucket (or `--r2-bucket <name>`) only if missing.
- Inspects existing Worker secrets and provisions **only missing secrets** (never overwrites existing secrets).
- Verifies `/healthz` and `/api/v1/setup/status` after deploy.

You can also view, save, verify DNS/HTTPS reachability, or clear your bound custom domain at any time from **Settings → Custom app domain** in the Web Console.

### Manual deploy & post-deploy checklist

If you deploy manually instead of using one of the options above:

1. **Create the R2 bucket** if Cloudflare did not provision it: `wrangler r2 bucket create clavis-mail`. The binding is `MAIL_BUCKET`.
2. **Optional hardening secret:** Clavis auto-generates managed Gateway/OIDC/VAPID keys inside Durable Object SQLite out of the box. For extra storage/secret separation, optionally add `GATEWAY_KEK` (`≥32` random chars) via `wrangler secret put GATEWAY_KEK` or bind a Cloudflare Secrets Store secret under `secrets_store_secrets`.
3. **Open `/setup`** on the Worker URL. Create the owner account, enter your email domain, and create the vault master passphrase in one step.
4. **Enable Email Routing (and optional Email Sending).** In Cloudflare: **Email → Email Routing → Enable Email Routing**, add the domain, then **Routing rules → Catch-all address → Send to a Worker → Clavis**. Outbound mail drafts use Cloudflare's native `SEND_EMAIL` binding by default (Workers Free restricts native sending to verified destination addresses; Workers Paid includes 3,000 free arbitrary-recipient emails/month, or configure Resend/Postmark/SendGrid in AI Gateway Services for automatic fallback). Clavis's domain check also performs a non-blocking lookup for Cloudflare Email Sending's DKIM record (`cf-bounce._domainkey.<domain>`).
5. **Custom domain (optional).** Run `pnpm run deploy -- --domain clavis.example.com`, run the GitHub Actions deploy workflow with `custom_domain`, or configure it in **Settings → Custom app domain**.

> **Privacy notice — disable Cloudflare `Email preview`:** When you onboard a sending domain in Cloudflare Email Sending, Cloudflare enables **`Email preview`** by default, which retains sent email bodies in Cloudflare logs for **7 days**. For zero-retention outbound mail privacy, open **Cloudflare Dashboard → Email → Email Sending → Domain settings** and disable **`Email preview`** immediately after enabling your domain.

```bash
pnpm install
pnpm build                 # web console + extension + CLI + varlock plugin + Worker dry-run
wrangler r2 bucket create clavis-mail
pnpm deploy:raw
```

The root `wrangler.jsonc` points Wrangler at `apps/worker/src/index.ts`, bundles `apps/web/dist` as static assets, and declares the Durable Object classes with SQLite storage. Migrations are versioned under `migrations`.

## Local development

```bash
cp .dev.vars.example .dev.vars   # optionally set local dev vars
pnpm install
pnpm dev                         # builds the web console, then wrangler dev
```

Open the URL Wrangler prints (default `http://localhost:8787`). Local Durable Objects, R2, and SQLite are emulated by Miniflare; no Cloudflare account is needed. `pnpm dev` builds the console first because the Worker serves `apps/web/dist` as assets. For console iteration:

```bash
pnpm --filter @clavis/web dev    # Vite on :5173, /api proxied to :8787
```

### Load the browser extension (Chromium, Firefox & Safari)

```bash
pnpm build:extension           # Chromium MV3 -> apps/extension/dist
pnpm build:extension:firefox   # Firefox MV3  -> apps/extension/dist-firefox
pnpm package:extension         # Release zips + SHA256SUMS.txt -> dist-packages/
```

**Chrome / Edge / Brave / Arc:**
1. Open `chrome://extensions` and enable **Developer mode**.
2. Choose **Load unpacked** and select `apps/extension/dist`.

**Firefox (Desktop & Android Nightly, Gecko ≥ 121):**
1. Open `about:debugging#/runtime/this-firefox`.
2. Choose **Load Temporary Add-on…** and select `apps/extension/dist-firefox/manifest.json` (or install a signed package built from `dist-packages/clavis-firefox-v*.zip`).

**Safari (macOS / iOS via Xcode):**
1. On macOS with Xcode installed, run:
   ```bash
   xcrun safari-web-extension-converter apps/extension/dist --project-location ./safari-extension --app-name Clavis --macos-only
   ```
2. Build and enable the unsigned or signed Clavis Safari extension in Safari → Settings → Extensions.

**Pairing (all browsers):**
1. In the console, open **Extension** and generate a pairing code.
2. Open the extension options, enter your Worker URL and the one-time code, and grant host access to that origin.
3. Visit a login page. The Clavis card appears near the email field.

The extension token is stored in `chrome.storage.local`; the vault key is session-only (`chrome.storage.session` + service-worker memory) and auto-locks after 15 minutes. The content script never sees the extension token or the vault key.

## Architecture

| Path | Responsibility |
| --- | --- |
| `packages/shared` | Strict origin/eTLD+1 helpers, deterministic OTP/magic-link parser, Cloudflare auth-results trust classifier, WebCrypto + Argon2id vault & Bitwarden crypto primitives, AI Gateway permission/SSRF/path-policy/scrubbing/WebAuthn helpers, shared DTOs & i18n runtime. |
| `packages/varlock-plugin` | Self-contained `clavis-varlock-plugin` for Varlock `.env.schema` (`@initClavis(...)` and `clavis(...)` JIT lease resolver with Touch ID approval polling). |
| `apps/worker` | Hono API, Email Routing `email()` handler, Remote MCP (`/mcp`), WebCrypto edge request signing (`hmac-sha256`/`hmac-sha512`/`aws-sigv4`), `AccountDO`, `IdentityDO`, `VaultDO`, `GatewayDO`, `RealtimeDO`, R2 storage, HTML sanitizer, RFC 8291/8292 Web Push, Bitwarden/SimpleLogin/Addy compatibility, native OIDC IdP. |
| `apps/web` | React 19 + Tailwind v4 lazy-loaded console (5 languages): setup wizard, alias dashboard, zero-knowledge vault, mail viewer, AI Custody Gateway (path policies, edge signing, Varlock schema export), E2E share claim, extension pairing, settings/audit. |
| `apps/extension` | Chromium & Firefox Manifest V3 background service worker, shadow-DOM one-tap overlay & API key capture, popup, options page (5 languages). |
| `apps/cli` | Node ESM CLI (`clavis-cli` / `clavis`) for AI Gateway status, plaintext-free HTTP/probe calls, controlled JIT leases (`clavis run`), and Varlock `.env.schema` generation (`clavis varlock-schema`). |

### Durable Objects

- **`AccountDO`** (`name = "owner"`): owner credentials, sessions, extension tokens, pairing codes, alias registry, alias-gen keys, push subscriptions, custom domain & OTP-forwarding settings, OIDC clients & ES256 signing keys, audit log, setup state, realtime tickets, rate limits, vault KDF/check metadata.
- **`IdentityDO`** (`name = identityId`): per-alias status, encrypted vault blobs & revision tombstones, mail metadata, OTP/magic-link records, sender trace.
- **`VaultDO`** (`name = "owner"`): Bitwarden-compatible zero-knowledge sync vault ciphers, folders, sync sessions, and revision state.
- **`GatewayDO`** (`name = "owner"`): encrypted AI service credentials (AES-256-GCM wrapped by DO-managed key, `GATEWAY_KEK` Worker Secret, or Cloudflare Secrets Store binding), URL path policies (`allowedPaths`/`deniedPaths`), edge request signing configs, agent connections with expiry & kill switches, semantic permission rules, daily tool quotas & circuit breakers, WebAuthn passkeys & async biometric approvals, immutable custody audit ledger, E2E secret shares, scoped capability tokens, and mail drafts.
- **`RealtimeDO`** (`name = "owner"`): authenticated WebSocket (hibernation API) and SSE fan-out. The Worker consumes a single-use ticket before forwarding a connection.

### Email flow

1. Cloudflare Email Routing receives mail at the catch-all and invokes `email()`.
2. The Worker extracts the envelope recipient, resolves the local part through `AccountDO`, and drops unknown/paused/revoked aliases silently (no backscatter).
3. `postal-mime` parses the raw message. Only the **first** `Authentication-Results` header is considered, and only if its authserv-id is `mx.cloudflare.net`.
4. The raw `.eml`, sanitized HTML, and image-enabled sanitized HTML are stored in R2 under `mail/<identityId>/<messageId>.*`.
5. OTPs and magic links are extracted deterministically; the sender domain is compared with the alias’s registrable domain.
6. `IdentityDO` stores metadata (deduplicated by Message-ID hash), updates counters, and `RealtimeDO` pushes a `mail.received` event to the console and extension.

## Security model

**Enforced in code, not just documented.**

- **Origin binding.** `parseSiteOrigin` rejects non-HTTPS (except localhost), credentials, paths, and public suffixes. `decideAutofill` is re-run locally in the content script: exact origin → fill; sibling subdomain → explicit confirmation; different registrable domain → block. The server’s origin response is never trusted on its own.
- **Public suffix correctness.** eTLD+1 uses `tldts` with private suffixes enabled, so `a.github.io` and `b.github.io` are not siblings. IPv4/IPv6 and localhost are exact-match only.
- **Owner auth.** PBKDF2-SHA256, 310k iterations, random 16-byte salt, self-describing hash format, plus WebAuthn Passkey login. Short-lived (8h) HttpOnly/Secure/SameSite=Lax session cookies; only hashes of tokens are stored. Login, passkey options, and pairing are IP-rate-limited.
- **CSRF.** Cookie-authenticated unsafe requests require an exact same-origin `Origin`. Bearer requests (extension) skip Origin but still need a token. Extension origins are allowed for pairing; a custom client header is accepted only when no Origin is present, which a cross-origin website cannot send without a CORS preflight it will fail.
- **Pairing.** 40-bit single-use codes, 10-minute expiry, hashed at rest, consumed atomically. Extension tokens are 30-day scoped credentials, revocable from the console.
- **Setup.** Owner creation is a single SQLite transaction (enforced by a singleton unique constraint) and only possible once on a fresh instance (subsequent `POST /api/v1/setup` calls return `409 Conflict`). Complete `/setup` immediately after first deploy.
- **Vault.** The master passphrase never leaves the client. New vaults default to Argon2id (64 MiB, 3 iterations, parallelism 4) with backward-compatible PBKDF2-SHA256 (600k default, bounded 100k–2M) support, deriving a non-extractable AES-256-GCM key. Each item uses a fresh 96-bit IV and versioned AAD (`aadVersion: 2` binding account, identity, origin, item, and crypto version), preventing ciphertext swapping between aliases or items. The Worker validates only envelope sizes and stores opaque blobs. There is no recovery path by design.
- **Edge AI custody, path policies & request signing.** `CustodyAuthorizer` enforces SSRF checks, domain allowlists, and fail-closed URL path canonicalization (`allowedPaths` / `deniedPaths`, deny-overrides-allow) before approvals, quotas, or secret unwrap. Edge signing (`hmac-sha256`, `hmac-sha512`, `aws-sigv4`) refuses cleartext `http://` (outside localhost dev/test), strips caller-supplied auth/signature/timestamp headers, keeps signing keys inside the Cloudflare edge, and scrubs secrets and derived auth values from upstream responses. `GATEWAY_KEK` supports DO-managed keys, Worker Secret strings, or Cloudflare Secrets Store bindings with fail-closed external-KEK upgrades.
- **Sender trust.** `verified` requires a trusted `dmarc=pass`; DKIM-only is surfaced as a warning, never silently upgraded. A sender-supplied `Authentication-Results` header with the wrong authserv-id yields `untrusted`.
- **Mail rendering.** Scripts, styles, frames, forms, SVG/MathML, event handlers, `javascript:` URLs, CSS `url()`, and remote resources are stripped. Links are rewritten to inert `data-clavis-href` attributes; the UI opens only extracted links, after a click. HTML renders in a `sandbox=""` iframe (no scripts, no same-origin) with a `default-src 'none'` CSP. Remote images require an explicit “Load remote images” action.
- **Headers & audit.** HSTS, `nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, a strict console CSP, and a restrictive Permissions Policy. Security-relevant events (setup, login, pairing, alias changes, vault operations, mail receipt, AI custody actions) are recorded without message bodies or plaintext credentials.

### Threat model & limitations

- **You trust your Cloudflare account.** The Worker operator (you) can read stored mail metadata, raw `.eml` files, and sanitized HTML. Clavis does not encrypt mail end-to-end; it protects credentials, not the inbox contents, from the account owner.
- **Cloudflare is the mail authenticator.** Clavis trusts the `Authentication-Results` header Cloudflare prepends. If you route mail through another MTA, adjust `CLOUDFLARE_AUTHSERV_ID` and the trust model deliberately.
- **Single owner.** Clavis is a personal, single-tenant deployment. There is no multi-user org model.
- **Retention defaults to keep forever.** In-app mail & R2 retention defaults to `0` (keep forever) until you opt into an auto-purge window under **Settings → Mail & R2 retention** (executed daily by Worker Cron `0 3 * * *`).
- **Safari packaging requires macOS Xcode.** Chromium and Firefox MV3 bundles are built and packaged automatically on Linux/CI; Safari requires running `xcrun safari-web-extension-converter` on macOS.

## API surface

All routes are under `/api/v1` except discovery/health.

| Route | Purpose |
| --- | --- |
| `GET /setup/status`, `POST /setup`, `POST /setup/domain`, `POST /setup/vault`, `POST /setup/complete` | One-time owner onboarding. |
| `POST /auth/login`, `GET /auth/passkey/options`, `POST /auth/passkey/login`, `POST /auth/logout`, `GET /auth/session` | Owner session (passphrase & Passkey WebAuthn). |
| `POST /auth/pairing-token`, `POST /auth/pair`, `GET /auth/tokens`, `DELETE /auth/tokens/:id` | Extension device pairing. |
| `GET/POST /identities`, `GET /identities/lookup`, `GET/PATCH /identities/:id`, `GET /identities/:id/trace` | Alias lifecycle and leak trace. |
| `GET /vault/key`, `GET/POST /vault`, `PATCH/DELETE /vault/:id` | Opaque encrypted vault CRUD. |
| `GET /mail`, `GET /mail/:id`, `GET /mail/:id/body`, `GET /mail/:id/raw`, `GET /mail/:id/attachments/:index`, `POST /mail/:id/read`, `POST /mail/:id/archive`, `DELETE /mail/:id` | Sanitized inbox, attachments, archive & R2 cleanup. |
| `POST /realtime/ticket`, `GET /realtime/ws`, `GET /realtime/sse` | Authenticated push. |
| `GET/PUT/DELETE /settings/domain`, `POST /settings/domain/verify` | Custom app domain binding & DNS/HTTPS verification. |
| `GET/PUT /settings/otp-forwarding`, `GET/POST/DELETE /settings/push/subscriptions`, `POST /settings/push/test`, `GET/PUT /settings/mail-retention`, `POST /settings/mail-retention/purge` | OTP forwarding, encrypted Web Push & mail/R2 retention. |
| `GET/POST/DELETE /alias-keys`, `/api/alias/*`, `/api/v2/aliases`, `/api/v1/aliases` | Scoped SimpleLogin / Addy.io alias-gen compatibility. |
| `/identity/*`, `/api/*`, `/notifications/*` (admin `/api/v1/bitwarden/*`) | Clean-room Bitwarden-compatible mobile vault sync. |
| `/gateway/*` (incl. `/gateway/lease`, `/gateway/approvals/*`, `/gateway/mail-drafts/*`), `POST /shares/:id/claim`, `GET/POST /mcp` | AI Key-Custody Gateway, URL path policies, edge signing, JIT leases, WebAuthn approvals, mail drafts, E2E shares & Remote MCP. |
| `GET /audit` | Owner-only audit log. |
| `GET /.well-known/openid-configuration`, `GET /oauth/jwks`, `GET /oauth/authorize`, `POST /oauth/token`, `GET/POST /oauth/userinfo`, `/api/v1/oidc/*` | Native OIDC Identity Provider (PKCE S256 + ES256 JWKS). |

Errors use `{ "error": { "code", "message", "details?" } }`. Extension requests use `Authorization: Bearer <token>`; the console uses an HttpOnly cookie.

## Development commands

```bash
pnpm check:arch           # enforce architecture boundaries, acyclicity, SSOT & LOC ratchet
pnpm typecheck            # all workspaces (including test suites)
pnpm test                 # shared, varlock-plugin, web, extension, Worker Miniflare, CLI & deploy tests
pnpm test:e2e             # real Chromium Playwright E2E suite against local Wrangler dev
pnpm build                # web + extension + CLI + varlock-plugin + Worker dry-run bundle
pnpm build:extension:firefox  # build Firefox MV3 extension bundle
pnpm package:extension    # build Chromium & Firefox zips + SHA256SUMS.txt
pnpm smoke:cli            # verify bundled CLI entrypoint
pnpm build:web
pnpm build:extension
pnpm build:cli
pnpm build:worker
pnpm deploy               # turnkey guided deploy (supports --domain, --mail-domain, --dry-run)
pnpm deploy:raw           # direct build + wrangler deploy
```

Tests run against real Miniflare Durable Objects, R2, and WebSockets/SSE — not mocked service classes. They cover origin/eTLD+1 anti-phishing, deterministic OTP/magic-link extraction, forged auth headers, vault round-trips/tamper/AAD binding, setup/login/pairing, alias lifecycle, inbound email + R2, HTML sanitization, vault CRUD/isolation, CSRF, realtime delivery, URL path policy canonicalization/enforcement, HMAC/AWS SigV4 test vectors, Cloudflare Secrets Store KEK bindings, and Varlock plugin resolution.

## Project layout

```
.
├── apps/
│   ├── worker/          Hono API, Durable Objects, email handler, edge signing, Remote MCP
│   ├── web/             React + Tailwind lazy-loaded console (5 languages)
│   ├── extension/       Chromium & Firefox MV3 extension (5 languages)
│   └── cli/             clavis-cli — AI Custody Gateway, JIT lease & Varlock schema CLI
├── packages/
│   ├── shared/          Types, origin, parser, auth results, vault/Bitwarden/gateway crypto, path policy, i18n
│   └── varlock-plugin/  clavis-varlock-plugin for Varlock .env.schema & varlock proxy
├── docs/                User manuals, privacy policy & console/social visual assets
├── scripts/
│   ├── check-arch.mjs   Architecture, hygiene & Zero-PII verifier
│   └── deploy.mjs       Guided Cloudflare deploy CLI
├── wrangler.jsonc       One-click deploy config
├── .dev.vars.example
├── CODE_OF_CONDUCT.md
├── CHANGELOG.md
└── README.md
```

## License & provenance

Apache-2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE), [TRADEMARKS.md](TRADEMARKS.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [CHANGELOG.md](CHANGELOG.md). This is a clean-room implementation designed from first principles; no code was copied from another identity or password-manager project. Security reports: see [SECURITY.md](SECURITY.md). Privacy policy: see [docs/privacy.md](docs/privacy.md).
