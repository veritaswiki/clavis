# AI Key-Custody Gateway & Remote MCP Handbook

The Clavis AI Key-Custody Gateway (`GatewayDO`) keeps upstream API keys and cryptographic signing keys encrypted inside your own Cloudflare account so AI coding agents, IDEs, and automations can call APIs **without ever seeing plaintext secrets**.

---

## Architecture Overview

Clavis exposes a single **Remote MCP Streamable HTTP** endpoint (JSON-RPC 2.0, MCP protocol `2025-03-26`):

```text
https://clavis.example.com/mcp
```

Every tool call flows through the 4-step edge custody pipeline:

1. **Identity & Policy Evaluation (`CustodyAuthorizer`)** — Validates the agent Bearer token (`clv_ag_...`) or Scoped Capability Token (`clv_cap_...`), checks kill switch and expiry, enforces semantic permission tiers, validates SSRF protections, checks `allowedDomains`, `allowedMethods`, and fail-closed URL path policies (`allowedPaths` / `deniedPaths`).
2. **Quotas & Human-in-the-Loop** — Enforces per-tool daily call and USD cost circuit breakers, and pauses with an async `pending_approval` challenge when `confirm` tier requires Touch ID / Face ID approval.
3. **Edge Secret Unwrap & Request Signing** — Decrypts the credential strictly inside your Cloudflare Worker isolate, strips spoofed caller auth headers, injects the static credential or computes a pure WebCrypto signature (`hmac-sha256`, `hmac-sha512`, `aws-sigv4`), and forwards the request over HTTPS.
4. **Scrubbing & Immutable Audit** — Scrubs raw secrets and derived auth values (such as `Basic` headers, hex/base64 HMAC keys, and `AWS4<secret>`) from upstream responses and records an immutable custody audit entry.

---

## Step 1: Connect an Agent & Copy Your MCP Config

1. Open **AI Gateway → Agents** in the Clavis Web Console.
2. Click **Connect AI Agent**, enter a name (e.g., `Claude Code`), choose client type (`mcp`, `cli`, or `hybrid`), set expiry (1–365 days), and pick a safe default tier (`off` recommended so you grant services explicitly).
3. Copy the one-time Bearer token (`clv_ag_...`) or use the snippets below.

> **Never commit `clv_ag_...` tokens to Git.** Prefer environment variables (`CLAVIS_TOKEN`) or user-home config files.

### Claude Code

Add Clavis via the Claude Code CLI:

```bash
claude mcp add --transport http clavis https://clavis.example.com/mcp \
  --header "Authorization: Bearer ${CLAVIS_TOKEN}"
```

Or add to `.mcp.json` (project) / `~/.claude.json` (user):

```json
{
  "mcpServers": {
    "clavis": {
      "type": "http",
      "url": "https://clavis.example.com/mcp",
      "headers": {
        "Authorization": "Bearer ${CLAVIS_TOKEN}"
      }
    }
  }
}
```

### Codex CLI

Export `CLAVIS_TOKEN` in your shell and add Clavis to `~/.codex/config.toml`:

```toml
[mcp_servers.clavis]
url = "https://clavis.example.com/mcp"
bearer_token_env_var = "CLAVIS_TOKEN"
```

### Cursor

Add Clavis to `.cursor/mcp.json` (workspace) or `~/.cursor/mcp.json` (global):

```json
{
  "mcpServers": {
    "clavis": {
      "url": "https://clavis.example.com/mcp",
      "headers": {
        "Authorization": "Bearer ${env:CLAVIS_TOKEN}"
      }
    }
  }
}
```

### Antigravity

Add Clavis to your Antigravity MCP configuration (`mcp_config.json`):

```json
{
  "mcpServers": {
    "clavis": {
      "serverUrl": "https://clavis.example.com/mcp",
      "headers": {
        "Authorization": "Bearer clv_ag_REPLACE_WITH_YOUR_AGENT_TOKEN"
      }
    }
  }
}
```

### OpenCode

Add Clavis to `opencode.json` (project root or `~/.config/opencode/opencode.json`):

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "clavis": {
      "type": "remote",
      "url": "https://clavis.example.com/mcp",
      "enabled": true,
      "headers": {
        "Authorization": "Bearer {env:CLAVIS_TOKEN}"
      }
    }
  }
}
```

### Clavis CLI (`clavis-cli`)

Run on demand via `npx clavis-cli` or install globally (`npm install -g clavis-cli`), then authenticate once (stored in `~/.config/clavis/config.json`):

```bash
printf '%s' "$CLAVIS_TOKEN" | npx clavis-cli login --url https://clavis.example.com --token-stdin

clavis status
clavis mcp-config
clavis tool list
clavis tool probe GitHub
clavis tool http GitHub GET https://api.github.com/user --wait
```

---

## Remote MCP Tool Catalog

Every connected AI agent sees the following tools over `/mcp` (Scoped Capability Tokens automatically hide `clavis_mail_*` tools):

| MCP Tool | Purpose | Internal Policy Tool |
| --- | --- | --- |
| `clavis_list_services` | Lists services visible to this connection (masked fingerprints, domains, path policies, methods — never plaintext keys). | Read-only metadata |
| `clavis_http_request` | Calls an upstream HTTPS URL via the 4-step edge custody pipeline (`service`/`credentialId`, `method`, `url`, `headers`, `body`, `approvalId`, `costEstimateUsd`). | `http.get` (`GET`/`HEAD`), `http.post` (`POST`), `http.write` (`PUT`/`PATCH`/`DELETE`) |
| `clavis_probe_service` | Runs a plaintext-free connectivity & auth health probe (`proxy_only`) against a managed service. | `credential.probe` |
| `clavis_mail_read` | Lists Clavis mail identities or reads sanitized inbound messages for an identity (`limit` 1–20). | `mail.read` |
| `clavis_mail_draft` | Creates an outbound mail draft under an alias (`identityId`, `toAddress`, `subject`, `body`). | `mail.draft` |
| `clavis_mail_manage` | Manages messages & alias status (`mark_read`, `archive`, `unarchive`, `delete`, `pause_alias`, `resume_alias`). | `mail.manage` |
| `clavis_check_approval` | Polls the status of a pending Touch ID / Face ID approval (`approvalId`) without blocking. | Approval status |

---

## Semantic Permission Tiers

Clavis replaces verbose IAM policy JSON with human-readable semantic permission tiers.

### API & Infrastructure Tiers

| Tier | `GET` / `HEAD` / `probe` | `POST` / `PUT` / `PATCH` / `DELETE` | JIT Env Lease (`clavis run` / Varlock) |
| --- | --- | --- | --- |
| **`off`** | Denied | Denied | Denied |
| **`read`** | Allowed | Denied | Denied (hard-blocked under `read`) |
| **`confirm`** | Requires Touch ID / Face ID (or active Trust Window) | Requires Touch ID / Face ID (or active Trust Window) | Requires Touch ID / Face ID when `allowJitLease=true` |
| **`full`** | Allowed | Allowed | Allowed when `allowJitLease=true` |

### Mail Connector Tiers

| Tier | `clavis_mail_read` | `clavis_mail_draft` | `clavis_mail_manage` |
| --- | --- | --- | --- |
| **`off`** | Denied | Denied | Denied |
| **`read`** | Allowed | Denied | Denied |
| **`draft`** | Allowed | Allowed | Denied |
| **`manage`** | Allowed | Allowed | Allowed |
| **`read_write`** | Allowed | Allowed | Allowed |

### Rule Resolution Precedence

Rules are resolved in strict most-specific-first order per `(agentId, connectorFamily)`:

1. **Specific credential rule** (`targetKind = "credential"`, `targetPattern = "<credential-uuid>"`)
2. **Service group rule** (`targetKind = "group"`, `targetPattern = "group:llm"` or `"llm"`)
3. **Wildcard rule** (`targetKind = "wildcard"`, `targetPattern = "*"`)
4. **Agent `defaultTier`** (with `allowJitLease = false`)

---

## Daily Call & USD Cost Circuit Breakers

Protect against runaway agent loops and surprise API bills under **AI Gateway → Limits**:

- Configure caps per `(credentialId or "*", toolName)` with:
  - `dailyCallLimit` (`1` to `100,000` calls/day, UTC reset)
  - `dailyCostLimitUsd` (optional, up to `$10,000`/day)
- **Built-in default daily call caps** when no custom quota is defined:
  - `http.get`: `1,000` · `http.post`: `200` · `http.write`: `100` · `credential.probe`: `300`
  - `mail.read`: `1,000` · `mail.draft`: `50` · `mail.manage`: `100`
  - `jit.lease`: `20`
- When a limit trips, Clavis sets `stoppedForToday: true`, refuses further calls for that tool, and logs the refusal in the immutable audit ledger. You can inspect usage or reset a tripped breaker at any time in **AI Gateway → Limits** (`POST /api/v1/gateway/quotas/reset`).

---

## Touch ID / Face ID Async Biometric Approvals

When an agent invokes a service governed by the `confirm` tier:

1. Clavis computes a cryptographic `scopeDigest` binding the exact tool name, HTTP method, target URL, and request body/TTL.
2. The gateway immediately returns `outcome: "pending_approval"` with an `approval.id` (HTTP `202` on `/api/v1/gateway/lease` or structured JSON in MCP) so the agent never stalls indefinitely.
3. Clavis broadcasts a real-time `gateway.approval_requested` push to the Web Console and paired Browser Extension.
4. In the Clavis Console (**AI Gateway → Agents / Approvals**), review the exact agent, service, and scope summary, then approve with **Touch ID / Face ID / YubiKey** (WebAuthn assertion verified against the server challenge, RP ID, and origin).
   - Optionally grant a **Trust Window** (`1`–`240` minutes, scoped to `read_only` or `all_tools`) so follow-up calls in the same session proceed smoothly without repeated prompts.
5. The agent checks `clavis_check_approval(approvalId)` (or CLI `--wait` / Varlock `waitForApproval=true` polls automatically) and retries with `approvalId`.
6. Hitting an agent's **Kill Switch** immediately terminates the agent connection and cancels all of its pending approvals.

---

## Strict URL Path Policies (`allowedPaths` / `deniedPaths`)

In addition to `allowedDomains` and `allowedMethods`, every credential supports fine-grained URL path policies evaluated **before** creating approvals, charging quotas, or unwrapping the secret.

### Fail-Closed Canonicalization Invariants

Clavis extracts the raw path directly from the request URL string *before* WHATWG `new URL()` can normalize dot segments or convert backslashes, then enforces:

- **Rejects fail-closed:** encoded slashes (`%2F`), encoded backslashes (`%5C`), raw backslashes (`\`), semicolon matrix parameters (`;` or `%3B`), control characters or whitespace (raw or percent-encoded), malformed percent-escapes, and path traversal (`..`) escaping root.
- **Unreserved percent-decoding first:** RFC 3986 unreserved escapes (e.g., `%2e` → `.`) are decoded before resolving `.` and `..`, preventing `/v1/%2e%2e/admin` bypasses.
- **Glob syntax & precedence:**
  - `*` matches a single path segment (or wildcard substring within one segment).
  - `**` matches zero or more path segments.
  - Matching uses guaranteed linear-space dynamic programming (`O(P × S)`) with zero ReDoS risk.
  - **`deniedPaths` always overrides `allowedPaths`.** If `allowedPaths` is non-empty, the canonical path must match at least one allowed pattern.

### Example: Read/Create Stripe Customers & Invoices, Block Payouts & Transfers

```json
{
  "service": "Stripe",
  "label": "Stripe Billing (No Payouts)",
  "allowedDomains": ["api.stripe.com"],
  "allowedMethods": ["GET", "POST"],
  "allowedPaths": ["/v1/customers/**", "/v1/invoices/*"],
  "deniedPaths": ["/v1/payouts/**", "/v1/transfers/**", "/v1/account/**"],
  "authInjection": {
    "mode": "bearer",
    "envVarName": "STRIPE_SECRET_KEY"
  }
}
```

---

## Pure WebCrypto Edge Request Signing

Clavis supports static injection modes (`bearer`, `header`, `query`, `basic`) plus three **pure WebCrypto cryptographic signing modes** executed strictly inside your Cloudflare Worker isolate so signing secrets never leave Cloudflare:

- **TLS-only:** Refuses signing over cleartext `http://` targets (except localhost in local dev/test).
- **Anti-spoofing:** Automatically strips caller-supplied `Authorization`, `Cookie`, `Host`, `X-API-Key`, signature, timestamp, and `X-Amz-*` headers before computing the signature.
- **Response scrubbing:** Strips raw secrets and derived forms (such as `Basic <base64>`, hex/base64 HMAC keys, and `AWS4<secret>`) from upstream responses.

### 1. `hmac-sha256` and `hmac-sha512`

Ideal for signed REST APIs, trading/exchange APIs, and internal webhooks.

| Field | Default | Supported Values |
| --- | --- | --- |
| `mode` | — | `"hmac-sha256"` or `"hmac-sha512"` |
| `stringToSign` | `"{timestamp}\n{method}\n{pathWithQuery}\n{body}"` | Tokens: `{timestamp}`, `{method}`, `{path}`, `{pathWithQuery}`, `{query}`, `{host}`, `{body}` |
| `signatureHeader` | `"X-Signature"` | Any valid HTTP header name |
| `prefix` | `""` | Optional prefix, e.g. `"sha256="` or `"HMAC"` |
| `timestampHeader` | `"X-Timestamp"` | Header carrying the formatted timestamp |
| `timestampFormat` | `"unix-seconds"` | `"unix-seconds"`, `"unix-millis"`, `"rfc3339"` |
| `encoding` | `"hex"` | `"hex"`, `"base64"` |
| `keyEncoding` | `"raw"` | `"raw"`, `"base64"`, `"hex"` |
| `keyId` / `keyHeader` | `undefined` / `"X-API-Key"` | Optional public key ID attached alongside the signature |

Example signed webhook credential:

```json
{
  "service": "Internal Webhook",
  "label": "Deploy Hook HMAC-SHA256",
  "allowedDomains": ["hooks.example.com"],
  "allowedMethods": ["POST"],
  "allowedPaths": ["/v1/events/*"],
  "authInjection": {
    "mode": "hmac-sha256",
    "stringToSign": "{timestamp}.{method}.{pathWithQuery}.{body}",
    "signatureHeader": "X-Webhook-Signature",
    "prefix": "sha256=",
    "timestampHeader": "X-Webhook-Timestamp",
    "timestampFormat": "unix-seconds",
    "encoding": "hex",
    "keyEncoding": "raw",
    "keyId": "whsec_key_01",
    "keyHeader": "X-Webhook-Key-Id"
  }
}
```

### 2. `aws-sigv4` (Cloudflare R2 S3, AWS S3, MinIO, Backblaze B2)

Clavis computes native `AWS4-HMAC-SHA256` signatures (including RFC 3986 canonical URI encoding, sorted query parameters, `X-Amz-Date`, and `X-Amz-Content-Sha256` for `s3` / `aoss`). Store your **Secret Access Key** as the credential's `secretValue` and provide `accessKeyId`, `awsRegion`, and `awsService` in `authInjection`.

#### Example A: Cloudflare R2 S3-Compatible API

```json
{
  "service": "Cloudflare R2",
  "label": "R2 Docs Bucket (Read/Write Prefix)",
  "allowedDomains": ["*.r2.cloudflarestorage.com"],
  "allowedMethods": ["GET", "HEAD", "PUT"],
  "allowedPaths": ["/assets-bucket/public/**"],
  "deniedPaths": ["/assets-bucket/private/**"],
  "authInjection": {
    "mode": "aws-sigv4",
    "accessKeyId": "R2_ACCESS_KEY_ID_EXAMPLE",
    "awsRegion": "auto",
    "awsService": "s3"
  }
}
```

#### Example B: AWS S3 Bucket (Read-Only Reports)

```json
{
  "service": "AWS S3",
  "label": "S3 Analytics Reports (Read-Only)",
  "allowedDomains": ["reports-bucket.s3.us-east-1.amazonaws.com"],
  "allowedMethods": ["GET", "HEAD"],
  "allowedPaths": ["/monthly/**"],
  "authInjection": {
    "mode": "aws-sigv4",
    "accessKeyId": "AKIAIOSFODNN7EXAMPLE",
    "awsRegion": "us-east-1",
    "awsService": "s3"
  }
}
```

Then an agent can safely read an object via MCP (`clavis_http_request`) or CLI without ever holding the AWS/R2 secret key:

```bash
clavis tool http "AWS S3" GET https://reports-bucket.s3.us-east-1.amazonaws.com/monthly/2026-08.csv
```

---

## Scoped Capability Tokens (`clv_cap_...`)

When you want to grant a CI runner, collaborator, or temporary sandboxed agent narrow proxy access to one or two services without creating a full agent connection:

1. Open **AI Gateway → Share & Passkeys → Scoped Capability Tokens**.
2. Select:
   - **Label** (e.g., `CI Docs Preview Job`)
   - **Credentials** (`1`–`20` specific credential UUIDs)
   - **Allowed tools** — strictly limited to API tools: `http.get`, `http.post`, `http.write`, `credential.probe` (**never** `mail.*` and **never** `jit.lease`)
   - **Tier** (`read`, `confirm`, or `full`)
   - **Daily call limit** (`1`–`10,000`) and **Expiry** (`1`–`90` days)
3. Share the one-time `clv_cap_...` Bearer token. It works with `/mcp`, `/api/v1/gateway/invoke`, and `/api/v1/gateway/probe`, never reveals plaintext keys, and can be revoked instantly with one click.

---

## E2E Burn-After-Reading Human Secret Shares

Need to send a teammate an environment secret, recovery code, or temporary credential without pasting it in chat?

1. Open **AI Gateway → Share & Passkeys → E2E Secret Shares**.
2. Enter a label and secret payload, choose **Burn after reading** (`maxViews: 1`, or allow up to 50 views), and set an expiry (`1`–`168` hours).
3. Your browser encrypts the payload client-side using WebCrypto (`clv1:share-aes256gcm`, `clv1:ecdh-p256-aes256gcm`, or `clv2:pq-hybrid-mlkem768`) and places the decryption key **only in the URL `#fragment`**.
4. The Worker stores only the opaque ciphertext envelope; browsers never send `#fragment` values to the server.
5. When the recipient opens the link, their browser claims the envelope via `POST /api/v1/shares/:id/claim`, decrypts locally, and the server immediately burns the record once `viewsUsed` reaches `maxViews`.

---

## Mail Agent Tools & Outbound Drafts

Clavis exposes your per-site alias inbox to authorized AI agents through three Mail MCP tools (governed by the Mail permission tier):

- **`clavis_mail_read`**: Omit `identityId` to list aliases and message counts; pass `identityId` (and optional `limit` 1–20) to fetch sanitized message summaries.
- **`clavis_mail_draft`**: Creates a draft (`identityId`, `toAddress`, `subject`, `body`) queued in **AI Gateway → Drafts** for human review. Agents cannot silently blast arbitrary emails without your consent.
- **`clavis_mail_manage`**: Performs `mark_read`, `archive`, `unarchive`, `delete`, `pause_alias`, or `resume_alias` on an identity or message.

From **AI Gateway → Drafts**, you can edit, discard, download as RFC 5322 `.eml`, or click **Send**:
- **Tier 1 (Default):** Sends via Cloudflare's native `SEND_EMAIL` binding (remember to [disable `Email preview`](./getting-started.md#step-4-disable-cloudflare-email-preview-privacy-critical)).
- **Tier 2 (Automatic BYO Fallback):** If native sending hits a Workers Free recipient restriction or you choose a specific provider, Clavis can send via a **Resend**, **Postmark**, or **SendGrid** credential stored in AI Gateway Services — keeping the provider API key inside the edge.

---

## Next Steps

- Pair Clavis with local `varlock proxy --sandbox`: [Varlock Integration Guide](./varlock.md)
- Capture API keys in one click from developer portals: [Browser Extensions Guide](./browser-extensions.md)
