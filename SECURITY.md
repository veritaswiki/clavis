# Security policy

Clavis is an authentication, identity, and AI credential custody platform. Please treat vulnerabilities as sensitive.

## Reporting

Open a private security advisory on the repository host, or contact the maintainer directly. Do not open a public issue for a suspected vulnerability. Include:

- affected commit/version,
- a minimal reproduction (request, page, extension version),
- expected vs. observed behavior,
- impact assessment, especially whether an alias, OTP, session, vault item, or gateway signing/API credential can cross an origin, path, or tenant boundary.

We aim to acknowledge reports within a few days. Please give us a reasonable window to fix and deploy before public disclosure.

## Security invariants

These are enforced in code and covered by tests. A change that weakens one is a security regression:

1. **No cross-origin alias fill.** `decideAutofill` runs in the content script and independently re-checks the page origin against the alias binding. Exact origin fills; sibling subdomain requires explicit confirmation; different registrable domain blocks. IP/localhost origins are exact-only.
2. **No vault plaintext on the server.** Only `iv`, `ciphertext`, public KDF parameters, and an encrypted check blob are stored. Vault item AAD binds ciphertext to identity and item IDs.
3. **No untrusted auth headers.** Only the first `Authentication-Results` header is read, and only when its authserv-id is `mx.cloudflare.net`. SPF prefers the `smtp.mailfrom` result over HELO. DMARC pass is required for “verified”.
4. **No automatic magic-link clicks.** Extracted links carry `requiresUserAction: true`; opening requires an explicit click.
5. **No script execution in mail.** HTML is sanitized, links are inert, and bodies render in a sandboxed iframe with `default-src 'none'` and no scripts.
6. **No plaintext session/token storage.** Session tokens, extension tokens, and pairing codes are stored as SHA-256 hashes.
7. **Single-owner transactional initialization.** Owner creation runs in a single SQLite transaction (backed by a singleton unique constraint) and succeeds only once on an uninitialized instance (`409 Conflict` thereafter). Complete `/setup` immediately after first deploy.
8. **No unsafe cookie-authenticated state changes.** Unsafe requests with cookie auth require an exact same-origin `Origin` header.
9. **No silent alias existence leak.** Unknown, paused, and revoked aliases are dropped without a bounce.
10. **Fail-closed edge URL path canonicalization and deny-overrides-allow.** `GatewayDO` (`CustodyAuthorizer`) evaluates service credential `allowedPaths` and `deniedPaths` *before* creating approvals, charging quotas, or unwrapping secrets. Target URL paths are canonicalized (resolving `.` and `..`, collapsing repeated slashes, decoding unreserved percent-escapes) and rejected fail-closed on encoded separators (`%2F`, `%5C`), raw backslashes, control characters or whitespace, semicolon matrix parameters (`;`), or path traversal escaping root. `deniedPaths` always overrides `allowedPaths`; when `allowedPaths` is non-empty, the canonical path must match at least one glob pattern (`*` single segment, `**` multi-segment).
11. **Edge-only WebCrypto request signing over TLS.** Credentials using `hmac-sha256`, `hmac-sha512`, or `aws-sigv4` are signed purely via WebCrypto at the Cloudflare edge over the canonical final outbound request so signing keys never leave Cloudflare. Signing refuses cleartext `http://` targets (except localhost in development/test), strips caller-supplied `Authorization`, signature, and timestamp headers prior to signing, and scrubs secrets and derived auth values (including `Basic` credentials) from upstream responses and headers.
12. **Fail-closed KEK separation across DO-managed, Worker Secret, and Cloudflare Secrets Store modes.** `GatewayDO` credentials and `AccountDO` OIDC signing keys support three `GATEWAY_KEK` modes: zero-config DO-managed 256-bit wrapping keys, external Worker Secret strings (`≥32` chars), and Cloudflare Secrets Store bindings (`env.GATEWAY_KEK.get()`). Attaching an external Worker Secret or Secrets Store binding transparently performs a one-way re-wrap from managed keys on first access; removing or failing to resolve an active external `GATEWAY_KEK` fails closed rather than falling back to managed or plaintext storage.

## Operational guidance

- Complete `/setup` immediately after deploying a fresh instance so the single owner account is claimed right away.
- **Managed vs. external wrapping keys (`GATEWAY_KEK`):** For zero-friction one-click Cloudflare deploys, Clavis automatically generates cryptographically random 256-bit wrapping keys inside `GatewayDO`/`AccountDO` SQLite (protected by Cloudflare's storage encryption at rest) and P-256 VAPID keys for Web Push. For defense-in-depth separation between Durable Object storage and key material, set an external `GATEWAY_KEK` Worker Secret (`≥32` random chars) or bind an account-level Cloudflare Secrets Store secret under `secrets_store_secrets` (`binding: "GATEWAY_KEK"`). Clavis transparently upgrades existing managed keys to external wrapping on first access and fails closed if an external `GATEWAY_KEK` is later removed or unreadable.
- **Varlock & JIT lease discipline:** Prefer Remote MCP or `clavis tool http` (where secrets never leave the Cloudflare edge) over JIT leases whenever possible. When backing Varlock `.env.schema` with `clavis-varlock-plugin` and `varlock proxy`, keep lease TTLs short, restrict credentials with `allowedDomains` and `allowedPaths`/`deniedPaths`, and use `confirm` permission tiers so sensitive leases require Touch ID / Face ID approval.
- Use HTTPS for the console, extension Worker URL, CLI, and Varlock plugin. HTTP is accepted only for localhost development.
- Keep the Cloudflare account protected with MFA and least-privilege API tokens.
- Treat the master vault passphrase as unrecoverable. There is no reset path by design.
- Add R2 lifecycle rules or enable **Settings → Mail & R2 retention** if you do not want raw mail retained indefinitely.
- **Disable Cloudflare `Email preview` for zero-retention outbound mail:** Cloudflare Email Sending enables `Email preview` (7-day sent-body retention in Cloudflare logs) by default on newly onboarded sending domains. If you send outbound mail drafts via native `SEND_EMAIL`, disable `Email preview` in **Cloudflare Dashboard → Email → Email Sending → Domain settings**.
- Review the audit log after pairing a new browser, connecting a new AI agent, or revoking an alias.
- The Worker operator can read stored mail. This is a self-hosted trust boundary, not an end-to-end encrypted inbox.

## Known limitations

- Single-owner deployment; no multi-tenant isolation beyond one Durable Object namespace.
- Safari extension packaging requires running `xcrun safari-web-extension-converter` on macOS with Xcode; Chromium and Firefox MV3 bundles are built on Linux/CI.
- Cloudflare Email Routing is the trusted authenticator; alternative mail paths require a deliberate trust-model change.
