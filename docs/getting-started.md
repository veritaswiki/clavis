# Getting Started with Clavis

Deploy your own Clavis personal identity layer, zero-knowledge password vault, native OIDC Identity Provider, and AI Key-Custody Gateway inside your Cloudflare account in minutes.

Everything runs on Cloudflare Workers, 5 SQLite-backed Durable Objects, R2, and Cloudflare Email Routing — with **no developer-hosted servers, no SaaS accounts, and no telemetry**.

---

## Prerequisites

- A [Cloudflare account](https://dash.cloudflare.com) (Workers Free works for single-user deployments; Workers Paid adds higher quotas and arbitrary-recipient native `SEND_EMAIL`).
- **One-time R2 activation (5 seconds, free 10 GB/month tier):** Open **[Cloudflare R2 Overview](https://dash.cloudflare.com/?to=/:account/r2/overview)** and click **Activate R2** once. Cloudflare requires a payment method (card or PayPal) on file and **does not allow the Deploy to Cloudflare button or Wrangler API to opt an account into R2 automatically** — skipping this step triggers Cloudflare error `10042` (`Please enable R2 through the Cloudflare Dashboard`).
- A domain managed by Cloudflare DNS (for example, `example.com`) so Cloudflare Email Routing can receive mail for per-site aliases (`github.k7m4q9xz2a@example.com`).
- For local CLI deploys only: **Node.js ≥ 22** and **pnpm 12** (`corepack enable`).

---

## Step 1: Deploy Clavis to Cloudflare

Choose the deployment path that fits your setup.

### Option A: Deploy to Cloudflare Button (fastest — 0 tokens, 0 manual secrets)

For public repositories and public forks:

> **Before clicking Deploy (first-time R2 users — 5 seconds):**
> 1. Open **[Cloudflare Dashboard → R2 Object Storage](https://dash.cloudflare.com/?to=/:account/r2/overview)** (this deep link takes you straight to your account's R2 page).
> 2. Click **Activate R2** (10 GB/month free tier; Cloudflare blocks automated deploy buttons from activating R2 on your behalf).
> 3. Come back here and click **Deploy to Cloudflare** below. *(If you ever see `error 10042`, activate R2 at that link and retry.)*

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/veritaswiki/clavis)

1. Click **Deploy to Cloudflare** and authorize GitHub/GitLab access.
2. Cloudflare clones Clavis into your account, auto-provisions the `clavis-mail` R2 bucket and all 5 SQLite Durable Objects (`AccountDO`, `IdentityDO`, `RealtimeDO`, `VaultDO`, `GatewayDO`) from root `wrangler.jsonc`, and builds with `WORKERS_CI=1`.
3. No manual API tokens or Worker secrets are required — Clavis automatically generates 256-bit wrapping keys and P-256 Web Push VAPID keys inside isolated Durable Object SQLite on first use.
4. Copy the deployed Worker URL (for example, `https://clavis.<your-subdomain>.workers.dev`) and continue to [Step 2](#step-2-bind-a-custom-domain-recommended).

> **Note:** Cloudflare's Deploy Button supports public repositories only. If you maintain a private fork, use Option B or Option C below.

### Option B: GitHub Actions One-Click Deploy (works on private forks)

Deploy directly from GitHub without installing anything locally:

1. In your fork, open **Settings → Secrets and variables → Actions** and add:
   - `CLOUDFLARE_API_TOKEN` *(required)* — a Cloudflare API token with:
     - **Account → Workers Scripts: Edit**
     - **Account → Workers R2 Storage: Edit**
     - **Account → Account Settings: Read**
     - **Zone → Zone: Read** and **Zone → Workers Routes: Edit** *(only needed when binding a custom domain)*
   - `CLOUDFLARE_ACCOUNT_ID` *(optional)* — auto-discovered via `wrangler whoami` when your token accesses a single account.
2. Open **Actions → Deploy to Cloudflare → Run workflow**.
3. Fill in the optional workflow inputs:
   - `custom_domain`: e.g. `clavis.example.com` (leave blank to deploy only to `*.workers.dev`).
   - `mail_domain`: e.g. `example.com` (auto-derived from `custom_domain` if omitted).
   - `notify_email`: optional **$0 Cloudflare Email Routing** handover recipient — enter a verified destination address, a new address to trigger Cloudflare's verification email, or `auto` to pick the first verified destination address.
   - `admin_email`: optional bootstrap admin login email (defaults to `admin@<mail_domain>`).
   - `worker_name`: default `clavis`.
   - `r2_bucket`: default `clavis-mail`.
   - `dry_run`: check to validate config and bundle safely before touching live Cloudflare resources.
4. Click **Run workflow**. Generated secrets are masked from CI logs automatically. If `notify_email` is set on a fresh instance, Clavis creates the admin login with a strong random password and emails your console URL and quick-start guide; you still set your zero-knowledge Vault passphrase locally in your browser on first sign-in.

### Option C: Local Turnkey CLI (`pnpm run deploy`)

Clone the repository and run the guided deployment CLI:

```bash
git clone https://github.com/veritaswiki/clavis.git
cd clavis
pnpm install

# Interactive wizard (prompts for optional custom domain & mail domain)
pnpm run deploy

# Bind a custom app domain directly during deploy
pnpm run deploy -- --domain clavis.example.com

# Unattended deploy with auto-derived mail domain + handover email
pnpm run deploy -- --domain clavis.example.com --notify-email auto --yes

# Safe dry run (does not modify live Cloudflare resources)
pnpm run deploy -- --domain clavis.example.com --dry-run --yes
```

`pnpm run deploy` automatically:
- Verifies Wrangler auth (or uses `CLOUDFLARE_API_TOKEN`) and discovers your Cloudflare Account ID.
- Writes an ephemeral gitignored Wrangler override (`.wrangler.deploy.jsonc`, removed on exit) so tracked `wrangler.jsonc` stays clean.
- Creates the `clavis-mail` R2 bucket only if it does not already exist.
- Provisions only missing secrets without overwriting existing ones.
- Verifies `/healthz` and `/api/v1/setup/status` after deploy.

If you prefer manual Wrangler commands:

```bash
pnpm install
pnpm build
wrangler r2 bucket create clavis-mail
pnpm deploy:raw
```

---

## Step 2: Bind a Custom Domain (Recommended)

Running Clavis on your own subdomain (for example, `https://clavis.example.com`) keeps your console URL, Passkey RP ID, OIDC Issuer URL, Bitwarden server URL, and Remote MCP endpoint cleanly anchored to your domain.

You can bind a custom domain (and automatically wire Email Routing) in any of four ways:

1. **Right inside Clavis `/setup` or Settings → Custom app domain (easiest after Deploy button):** Click **Connect your Cloudflare domain & mail automatically**, open the pre-filled Cloudflare token link, paste the one-time token (used in memory only, never stored), select your Cloudflare domain, choose any subdomain prefix (e.g. `clavis.example.com`), and click **Bind domain & enable mail** to configure Custom Domain DNS/TLS, Email Routing Catch-all, and native Email Sending (with 7-day `Email preview` disabled) in one click.
2. **During CLI deploy:** `pnpm run deploy -- --domain clavis.example.com` (interactive mode also lets you pick an active Cloudflare zone and choose a custom subdomain prefix).
3. **During GitHub Actions deploy:** set the `custom_domain` workflow input to `clavis.example.com`.
4. **Manually in Cloudflare Dashboard:**
   - Open **[Cloudflare Dashboard → Workers & Pages](https://dash.cloudflare.com/?to=/:account/workers-and-pages) → `clavis` → Settings → Domains & Routes → Add → Custom Domain**, and add `clavis.example.com`. Cloudflare automatically provisions DNS records and TLS certificates while keeping `*.workers.dev` reachable during cutover.
   - Then open Clavis **Settings → Custom app domain** to save and verify DNS/HTTPS reachability.

> **Passkey RP ID tip:** Register your Passkeys *after* binding your custom domain so WebAuthn credentials are scoped to `clavis.example.com` rather than `*.workers.dev`.

---

## Step 3: Enable Cloudflare Email Routing Catch-All

To receive verification codes, magic links, and messages on per-site aliases (`github.k7m4q9xz2a@example.com`):

1. Open **[Cloudflare Dashboard → Email Routing](https://dash.cloudflare.com/?to=/:account/:zone/email/routing/overview)** and select your zone (`example.com`).
2. Click **Enable Email Routing**.
3. Follow Cloudflare's prompt to add the required MX and SPF DNS records automatically.
4. Open **Email Routing → Routing rules → Catch-all address**:
   - Click **Edit**.
   - Set **Action** to **Send to a Worker**.
   - Set **Destination** to **`clavis`** (your deployed Worker name).
   - Enable the catch-all rule and click **Save**.

How Clavis handles catch-all mail:
- Only **active** aliases registered in `AccountDO` are accepted, parsed, sanitized, and saved to R2 + `IdentityDO`.
- Mail to unknown, paused, or revoked aliases is dropped silently without a bounce (preventing backscatter and alias enumeration).
- Clavis trusts only Cloudflare's first `Authentication-Results` header (`mx.cloudflare.net`) and requires `dmarc=pass` for the `verified` trust badge.

---

## Step 4: Disable Cloudflare `Email preview` (Privacy Critical)

Clavis can send outbound replies/drafts directly from your aliases using Cloudflare's native `SEND_EMAIL` binding (configured in `wrangler.jsonc`).

> **Privacy Warning — Disable `Email preview` immediately:**
> When you onboard a domain in **Cloudflare Email Sending**, Cloudflare enables **`Email preview`** by default. While enabled, Cloudflare retains the full body of outbound emails in Cloudflare logs for **7 days**.
>
> For zero-retention outbound mail privacy:
> 1. Open **Cloudflare Dashboard → Email → Email Sending → Domain settings** for your domain (`example.com`).
> 2. Locate **`Email preview`** and toggle it **Off**.

Additional Email Sending notes:
- **Workers Free** allows native `SEND_EMAIL` delivery to verified destination addresses on your Cloudflare account.
- **Workers Paid** includes 3,000 free arbitrary-recipient emails/month via Cloudflare Email Sending (Clavis's domain check also performs a non-blocking check for the `cf-bounce._domainkey.<domain>` DKIM record).
- You can also configure **Resend**, **Postmark**, or **SendGrid** inside **AI Gateway → Services** as an automatic Tier-2 outbound fallback, or export any draft as a standard RFC 5322 `.eml` file.

---

## Step 5: Complete 1-Step `/setup` Immediately

Open `https://clavis.example.com/setup` (or your `*.workers.dev` URL) right after your first deploy.

> **Security note:** Clavis is a single-owner deployment. Owner creation runs inside a single SQLite transaction backed by a singleton unique constraint and succeeds **only once** (`POST /api/v1/setup` returns `409 Conflict` thereafter). Always complete `/setup` immediately after deploying a fresh instance.

On the `/setup` page:

1. **Owner email:** Enter your login email (e.g., `admin@example.com` — Clavis pre-suggests `admin` + your configured root domain when detected).
2. **Email alias domain:** Enter the domain wired to Cloudflare Email Routing (e.g., `example.com`).
3. **Passphrase:** Enter a strong passphrase (minimum 12 characters). By default, one passphrase initializes both your owner console login and your zero-knowledge Vault key (derived client-side with **Argon2id**: 64 MiB, 3 iterations, parallelism 4).
   - *Optional:* Expand **Advanced options** if you want a **separate master passphrase** for the zero-knowledge Vault distinct from your console login passphrase.
4. Click **Complete setup**. You land directly on the **Dashboard**, where a non-blocking MX status banner confirms whether Cloudflare Email Routing DNS records are live.

---

## Step 6: Set Up Passkeys (Touch ID / Face ID / YubiKey)

Clavis uses WebAuthn Passkeys (ES256) for two high-assurance flows:

1. **Passwordless Owner Console sign-in** (on `/login` alongside your passphrase).
2. **Cryptographic biometric approval** of sensitive AI agent actions and JIT secret leases in the AI Key-Custody Gateway.

To register your first Passkey:

1. Open **AI Gateway → Share & Passkeys** (or **Settings**) on your custom HTTPS domain (`https://clavis.example.com`).
2. Under **WebAuthn Passkeys**, click **Register Passkey**.
3. Give the credential a recognizable label (e.g., `Workstation Touch ID` or `YubiKey 5C`).
4. Complete the browser prompt using Touch ID, Face ID, Windows Hello, or a hardware security key.
5. **Register a backup Passkey** (such as a secondary hardware key or phone passkey) so losing one device does not interrupt biometric approvals.

You can remove a lost Passkey later by verifying with another active Passkey or your owner master passphrase.

---

## Step 7: Backup & Optional `GATEWAY_KEK` / Secrets Store Hardening

### Zero-Knowledge Vault & Data Backups

- **Master passphrase:** Clavis never receives your Vault master passphrase and provides **no recovery path by design**. Store your master passphrase offline in an emergency recovery kit or hardware backup.
- **Bitwarden mobile sync:** Enabling [Bitwarden mobile sync](./mobile-and-oidc.md#bitwarden-mobile-app-sync-ios-and-android) lets you export an encrypted vault backup from official Bitwarden clients at any time.
- **Mail & R2 retention:** Inbound mail defaults to `0` (keep forever). Configure an automatic purge window (e.g., 30, 90, or 365 days) under **Settings → Mail & R2 retention**; a daily Worker Cron (`0 3 * * *`) purges expired messages and deletes their R2 objects.

### Optional `GATEWAY_KEK` Hardening (Worker Secret or Cloudflare Secrets Store)

`GATEWAY_KEK` wraps stored AI Gateway service credentials in `GatewayDO` and OIDC ES256 signing keys in `AccountDO`. Clavis supports **three backward-compatible modes**:

| Mode | Configuration | Trust Separation |
| --- | --- | --- |
| **1. DO-managed key (default)** | Zero configuration | 256-bit random key auto-generated and stored inside isolated Durable Object SQLite (encrypted at rest by Cloudflare). Ideal for 1-click deploys. |
| **2. Worker Secret string** | `wrangler secret put GATEWAY_KEK` (`≥ 32` random chars) | Separates wrapping key from Durable Object SQLite storage. |
| **3. Cloudflare Secrets Store** | `secrets_store_secrets` binding in `wrangler.jsonc` | Account-level Cloudflare Secrets Store management, audit, and central rotation (`await env.GATEWAY_KEK.get()`). |

#### Option 2: Attach a Worker Secret

```bash
# Generate a 32-byte base64 key (>= 32 characters) and store as a Worker Secret
openssl rand -base64 32 | wrangler secret put GATEWAY_KEK
```

#### Option 3: Attach a Cloudflare Secrets Store Binding

1. Create a secret (at least 32 random characters) in **Cloudflare Dashboard → Secrets Store** (for example, named `clavis-gateway-kek`).
2. Add the binding to `wrangler.jsonc`:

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

3. Redeploy (`pnpm run deploy` or `pnpm deploy:raw`).

> **Important — One-Way Upgrade & Fail-Closed Guarantee:**
> Adding an external Worker Secret or Secrets Store binding transparently re-wraps existing DO-managed keys on first access with zero data loss. Once upgraded to an external `GATEWAY_KEK`, **keep a safe offline copy of the KEK value** — removing or breaking the external `GATEWAY_KEK` binding intentionally **fails closed** rather than falling back to managed keys.

---

## Next Steps

- Connect Claude Code, Codex CLI, Cursor, Antigravity, or OpenCode: [AI Key-Custody Gateway & Remote MCP](./ai-custody-mcp.md)
- Run local coding agents with Varlock sandboxing: [Varlock Integration Guide](./varlock.md)
- Install Chrome, Firefox, or Safari extensions: [Browser Extensions Guide](./browser-extensions.md)
- Sync passwords to iOS/Android & enable SSO for self-hosted apps: [Mobile Sync & Native OIDC IdP](./mobile-and-oidc.md)
