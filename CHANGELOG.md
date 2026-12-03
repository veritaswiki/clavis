# Changelog

All notable changes to Clavis are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and Clavis adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.2] - 2026-12-03

### Added
- **In-app 1-click Cloudflare domain & mail connect (`/setup` and Settings → Custom app domain):** Added ephemeral Cloudflare discovery and binding endpoints (`POST /api/v1/cloudflare/discover` & `POST /api/v1/cloudflare/connect`) plus `CloudflareConnectCard` across all 5 locales (`en`, `zh-CN`, `ja`, `ko`, `es`). Using a pre-filled one-time Cloudflare API Token (kept strictly in memory, never stored in SQLite/DO/R2/logs), users can pick any active Cloudflare domain from a dropdown, customize the console subdomain prefix (for example `clavis.example.com`), and automatically attach the Worker Custom Domain (DNS + TLS), enable Email Routing + Catch-all → Worker, and enable native `SEND_EMAIL` with 7-day `Email preview` retention disabled in one click — then continue `/setup` directly on their own domain.
- **Interactive subdomain prefix selection in `pnpm run deploy`:** Choosing an active Cloudflare zone now prompts for a customizable subdomain prefix (default `clavis`, or `@` for apex) instead of hardcoding `clavis.<zone>`.
- **Direct Cloudflare Custom Domains deep link in Settings:** Added a 0-token manual deep-link button to Cloudflare Workers Custom Domains alongside the CLI deploy snippet.

## [0.2.1] - 2026-12-03

### Added
- **Foolproof one-time Cloudflare R2 activation guidance & CLI recovery:** Added direct Cloudflare Dashboard deep links (`https://dash.cloudflare.com/?to=/:account/r2/overview`) beside every **Deploy to Cloudflare** entry point (`README.md`, `docs/getting-started.md`, and `site/` landing + docs pages) so first-time R2 users can opt in to the free 10 GB/month tier before deploying and avoid Cloudflare error `10042`.
- **Error `10042` detection in `pnpm run deploy`:** `scripts/deploy-lib.mjs` and `scripts/deploy.mjs` now detect Cloudflare error `10042` during R2 bucket provisioning or Worker deploy and print an account-scoped direct activation URL with step-by-step instructions.

## [0.2.0] - 2026-12-03

### Added
- **Strict URL Path Policies on AI Gateway credentials (`allowedPaths` / `deniedPaths`):** Enforces fail-closed path canonicalization (resolving `.`/`..`, collapsing repeated slashes, decoding unreserved percent-escapes, and rejecting `%2F`/`%5C`, raw backslashes, control chars/whitespace, semicolon matrix parameters `;`, and root-escaping traversal) with `*` / `**` glob matching and deny-overrides-allow evaluation in `GatewayDO` before approvals, quotas, or secret unwrap.
- **Pure WebCrypto Edge Request Signing (`hmac-sha256`, `hmac-sha512`, `aws-sigv4`):** Signs outbound requests for webhooks, signed APIs, AWS, Cloudflare R2 S3, MinIO, and Backblaze B2 directly at the Cloudflare edge so signing secrets never leave Cloudflare. Refuses cleartext `http://` (outside localhost dev/test), strips caller-supplied auth/signature/timestamp headers prior to signing, and scrubs secrets and derived `Basic` auth headers from responses.
- **Optional Cloudflare Secrets Store KEK binding (`GATEWAY_KEK`):** Supports resolving `GATEWAY_KEK` from Cloudflare Secrets Store bindings (`{ get(): Promise<string> }`), classic Worker Secret strings, or zero-config DO-managed wrapping keys across `GatewayDO` and `AccountDO` OIDC signing keys.
- **Varlock ecosystem bridge (`clavis-varlock-plugin` + `clavis-cli` `varlock-schema`):** New workspace package `packages/varlock-plugin` (`clavis-varlock-plugin`) exposing `@initClavis(...)` and `clavis(...)` JIT lease resolution with async Touch ID / Face ID approval polling, paired with the `clavis varlock-schema` CLI generator (`apps/cli`, published as `clavis-cli`) that exports Git-safe `.env.schema` files with `@sensitive` and `@proxy` annotations from non-sensitive service metadata.
- **Zero-secret Cloudflare Deploy Button:** Automatically generates and persists 256-bit DO-managed Gateway/OIDC wrapping keys and P-256 Web Push VAPID keys on first use so 1-click deploys require zero manual secrets, with transparent one-way upgrade when an external `GATEWAY_KEK` is later attached.
- **Native Cloudflare `SEND_EMAIL` default for mail drafts:** Promoted Cloudflare's native `SEND_EMAIL` binding to the zero-config default outbound mail sender with automatic BYO fallback (Resend/Postmark/SendGrid), non-blocking `cf-bounce._domainkey.<domain>` DKIM checks, and Cloudflare `Email preview` (7-day retention) privacy notices.
- **Web Console Gateway upgrades:** Added UI controls for URL path allow/deny policies, edge request signing modes, and Varlock `.env.schema` export.

### Changed
- Migrated project homepage and Firefox Gecko add-on metadata to `clavis.wiki`.
- Sharpened positioning in `README.md` around Clavis as a self-hosted personal identity and AI agent custody layer on Cloudflare, including a technical comparison and integration guide for Varlock and Cloudflare Secrets Store.
- Expanded `SECURITY.md` with edge path canonicalization, TLS-only WebCrypto request signing, and 3-mode KEK separation invariants, and added DCO 1.1 / Apache-2.0 inbound contribution terms to `CONTRIBUTING.md`.

### Security
- Hardened single-owner `/setup` initialization with an in-transaction singleton check and unique index to eliminate concurrent multi-owner TOCTOU races.
- Made OIDC authorization code redemption atomic (`UPDATE ... RETURNING`) and deduplicated concurrent cold-start OIDC signing-key initialization.
- Added per-IP rate limiting to `GET /api/v1/auth/passkey/options`, bounded stored login WebAuthn challenges, restricted setup handover `consoleUrl` to the request origin or configured `APP_DOMAIN`, and replaced `.local` VAPID subject fallbacks with RFC-compliant defaults.

## [0.1.2] - 2026-12-03

### Added
- **AI Key-Custody Gateway, Remote MCP & CLI:** `GatewayDO` encrypted service credentials, `/mcp` Remote MCP endpoint, `clavis` CLI (`clavis tool`, `clavis run` JIT leases), semantic permission tiers (`off`/`read`/`confirm`/`full`), daily per-tool call/cost circuit breakers, WebAuthn Touch ID / Face ID approvals, E2E burn-after-reading secret shares, Scoped Capability Tokens, and `mail.manage` draft workflow.
- **Native OIDC Identity Provider & Passkey login:** `/.well-known/openid-configuration`, `/oauth/jwks`, `/oauth/authorize`, `/oauth/token`, and `/oauth/userinfo` with mandatory PKCE `S256` and ES256 JWKS, plus WebAuthn Passkey login for the owner console.
- **Inbox management & retention:** Archive/delete with R2 object cleanup, safe attachment viewer/download, and configurable daily Cron mail/R2 retention policies.
- **One-click deploy & custom domains:** Guided `pnpm run deploy` CLI, custom app domain binding and DNS/HTTPS verification, GitHub Actions deploy workflow, streamlined 1-step setup (removing `SETUP_TOKEN`), and optional `$0` Cloudflare welcome handover email.
- **5-language i18n, Firefox MV3 & quality gates:** Full `en`, `zh-CN`, `ja`, `ko`, and `es` localization across web console and extension, Firefox MV3 build/release packaging, Playwright Chromium E2E test suite, and `pnpm check:arch` boundary/acyclicity/LOC verifier.

### Changed
- Decomposed Worker Durable Objects (`AccountDO`, `IdentityDO`, `VaultDO`, `GatewayDO`), shared gateway modules, web console views, extension overlay, and CLI into cohesive modules with zero circular dependencies.

## [0.1.1] - 2026-12-01

### Added
- Clean-room Bitwarden-compatible mobile vault sync (`VaultDO`) and SimpleLogin / Addy.io scoped alias-generation API compatibility.
- PWA support, Co-pilot mode, and encrypted RFC 8291/8292 Web Push notifications.

### Security
- Verified master passphrase before KDF migration, tightened cross-client vault consistency, and hardened Web Push SSRF protections.

## [0.1.0] - 2026-12-01

### Added
- Initial clean-room release of Clavis on Cloudflare Workers, Durable Objects (SQLite), R2, and Email Routing.
- Own-domain per-site email aliases, Chromium MV3 “Sign in with Clavis” one-tap autofill, deterministic OTP/magic-link extraction, DMARC-anchored sender verification, sandboxed HTML mail viewer, Argon2id/AES-256-GCM zero-knowledge vault, and realtime WebSocket/SSE delivery.
