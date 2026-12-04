# Changelog

All notable changes to Clavis are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and Clavis adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.5] - 2026-12-04

### Security
- **Edge Security Headers for Workers Static Assets (`apps/web/public/_headers`):** Added Cloudflare Workers Static Assets `_headers` so SPA HTML documents (`/`, `/setup`, `/login`, `/settings`, etc.) served directly at the edge enforce the full bank-grade header suite (`Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Permissions-Policy`), blocking injected third-party beacons.

### Fixed
- **Cloudflare Workers PBKDF2 Hard-Cap Compatibility (`apps/worker/src/lib/owner-auth.ts`):** Capped server-side owner auth `PBKDF2-SHA256` at `100,000` iterations (`OWNER_PBKDF2_ITERATIONS` / `MAX_OWNER_PBKDF2_ITERATIONS`) to comply with Cloudflare Workers production BoringSSL WebCrypto limits (preventing `NotSupportedError` / HTTP 500 on `POST /api/v1/setup`), while preserving 12–200 char passphrases, persistent SQLite exponential backoff lockout, and client-side 64 MiB Argon2id vault KDF.
- **Cloudflare 1-Click Connect Token Template & Permissions (`packages/shared/src/domain.ts`):** Switched the pre-filled token creation link to the Account API Token endpoint (`https://dash.cloudflare.com/?to=/:account/api-tokens`) with all 7 canonical 32-char hex permission group IDs (including `Email Routing Rules Write` and `Email Sending Write`) so catch-all routing and outbound mail configure reliably on first click.
- **Duplicate Subdomain Prevention & Active Worker Auto-Detection (`packages/shared/src/domain.ts`, `apps/worker/src/lib/cloudflare-connect.ts`, `apps/web/src/components/cloudflare-connect-card.tsx`, `scripts/deploy/`):** Added `suggestSubdomainPrefixForZone` so domains beginning with `clavis` (such as `clavis.wiki`) suggest `app.*` instead of `clavis.clavis.*`; auto-matched active custom-domain zones, prefixes, and target Workers via `/workers/domains`; and skipped redundant Email Routing enable requests when already `ready`.
- **Accurate `domainMxOk` Persistence Across Connect & Setup (`apps/worker/src/routes/cloudflare-connect.ts`, `apps/worker/src/routes/setup.ts`):** Added DoH MX verification when Email Routing setup is skipped during connect, preserved verified `domainMxOk` state on `POST /api/v1/setup`, and added a bounded 2-second MX check before falling back to `waitUntil` so the dashboard no longer flashes false MX warnings after onboarding.
- **Vault Delta Sync Revision Rollback (`HTTP 409 revision_conflict`) (`apps/web/src/pages/use-vault-page.ts`, `apps/web/src/lib/vault-sync.ts`):** Coalesced overlapping vault sync calls and maintained an atomic per-identity cache inside the keyed async queue so deleting an item immediately after editing never collides with a stale pre-queue snapshot.
- **Unknown `/api/*` Routing (`apps/worker/src/app.ts`):** Ensured unmatched `/api` and `/api/*` requests return `404` JSON instead of falling through to the SPA `index.html`.
- **Mobile Dashboard Domain Card Typography (`apps/web/src/pages/dashboard.tsx`):** Adjusted mobile monospace sizing (`text-sm leading-7 sm:text-lg`) and added a full-domain tooltip on the Overview `DOMAIN` card to avoid truncating short domains at `390px`.

## [0.2.4] - 2026-12-04

### Added
- **NIST Post-Quantum Cryptography Core (`@clavis/shared/pq` & `@clavis/shared/audit-chain`):**
  - Added exact-pinned `@noble/post-quantum@0.7.1` strictly isolated to the `@clavis/shared/pq` subpath export (0 bytes added to `clavis-cli`, `clavis-varlock-plugin`, `apps/extension/dist/content.js`, or Web initial eager JS).
  - Implemented **NIST FIPS 203 `clv2:pq-hybrid-mlkem768` (`ECDH-P256 + ML-KEM-768`)** hybrid share envelopes with IETF LAMPS transcript-bound `HKDF-SHA-512` and `AES-256-GCM` (128-bit tag).
  - Implemented **NIST FIPS 204 `ECDSA-P256 + ML-DSA-65`** hybrid audit checkpoint signatures (requiring both signatures to pass) and length-prefixed **SHA-512 tamper-evident audit hash chains** (`verifyAuditHashChain`).
- **Live Security & Post-Quantum Posture Center + Active Sessions Governance (`apps/web`):**
  - Added `SecurityPostureCard` and `ActiveSessionsCard` under **Settings** across all 5 locales (`en`, `zh-CN`, `ja`, `ko`, `es`) with full responsive mobile stacking (`390px` / `1024px` / `1440px`) across Obsidian Dark and Warm Ceramic Light themes.
  - Added on-demand client-side cryptographic audit ledger verifier (`apps/web/src/lib/audit-verifier.ts`), lazy-loading `pq-*.js` (`26.27 kB` raw / `9.90 kB` gzip) only when the user clicks **Verify audit ledger** to independently verify both SHA-512 hash chains and the `ML-DSA-65 + ECDSA-P256` signature directly in the browser.
- **Bank-Grade & Post-Quantum AST / Budget Guardrails:**
  - Added 4 new enforceable AST rules in `scripts/arch/pqc-security.mjs` (`sec:pq-subpath-isolation`, `sec:host-cookie-prefix`, `sec:audit-hash-chain`, `sec:kek-hkdf-v2`; 44 rules total).
  - Extended `scripts/check-budgets.mjs` to enforce `0 PQC` leaks across CLI, Varlock plugin, Extension, and Web initial eager JS, and forbid eager preloading of `pq-*.js`.

### Security
- **HKDF-SHA-512 KEK Envelope (`wrapped:v2:`) & Zero-Downtime Dual-Key Rotation:** Upgraded `EnvelopeWrapManager` to HKDF-SHA-512 key derivation (`wrapped:v2:`) and added `GATEWAY_KEK_PREVIOUS` support for transparent atomic re-wrapping during rotation while remaining strictly fail-closed if the active `GATEWAY_KEK` is removed or invalid.
- **Tamper-Evident SHA-512 Audit Ledgers & Encrypted PQ Signing Keys:** Wired serialized FIFO SHA-512 hash chains across both `AccountDO` and `GatewayDO` audit ledgers, persisted the `ECDSA-P256 + ML-DSA-65` signing keypair encrypted at rest via `EnvelopeWrapManager`, and exposed `GET /api/v1/audit/verify` and `GET /api/v1/security/posture`.
- **Bank-Grade Session Governance & Replay Defense (OWASP ASVS L3 / NIST SP 800-63B AAL3):**
  - Enforced `__Host-clavis_session` (`HttpOnly; Secure; SameSite=Strict; Path=/`) on HTTPS with localhost HTTP fallback, 2-hour idle + 8-hour absolute session timeouts, active session inspection (`GET /api/v1/auth/sessions`), single-session revocation (`DELETE /api/v1/auth/sessions/:id`), and panic revoke-other-sessions (`POST /api/v1/auth/sessions/revoke-others`).
  - Added persistent SQLite exponential backoff login lockout (`60s → 5m → 15m → 60m`) and single-use `jti` replay protection (`GatewayDO.consumed_auth_proofs`) across all `ownerAuthProof` modes.
  - Added HTTPS HSTS preload (`max-age=63072000; includeSubDomains; preload`), `X-Permitted-Cross-Domain-Policies: none`, `Origin-Agent-Cluster: ?1`, and explicit `zeroize()` buffer scrubbing across vault, Bitwarden, share, and PQ crypto paths.
- **Honest Cryptographic Boundary Matrix (`SECURITY.md`):** Documented invariants #13–#17, dual-key `GATEWAY_KEK` rotation procedures, and transparent boundaries between Clavis's end-to-end quantum-resistant primitives and upstream-governed standards (Cloudflare Edge TLS `X25519MLKEM768`, WebAuthn `ES256`, OIDC `ES256`).

### Fixed
- Fixed concurrent cold-start race in `apps/worker/src/routes/vault.ts` by unconditionally re-fetching authoritative `VaultDO` state when legacy vault migration completes.

## [0.2.3] - 2026-12-04

### Added
- **Semantic dual-theme design system (Obsidian Frosted Dark & Warm Ceramic Paper Light):** Replaced all 39 legacy attribute-selector CSS light overrides in `apps/web/src/styles.css` (639 → 382 LOC) with native semantic design tokens (`surface-*`, `edge*`, `fg-*`), cohesive shimmer skeletons (`SkeletonCard`, `SkeletonRow`), full-viewport portaled modals (`createPortal`), and refined responsive ergonomics across 1440px, 1024px, and 390px viewports.
- **CI Bundle Size & Zero-Leak Budgets (`pnpm check:budgets`):** Added `scripts/check-budgets.mjs` enforcing hard bundle caps and zero `tldts` PSL / non-English content-script / forbidden preload leaks on every build and CI run.
- **Expanded Enforceable Architecture & Security AST Gate (`scripts/arch/*`):** Modularized `scripts/check-arch.mjs` into 7 focused modules enforcing 40 zero-false-positive rules (including `sec:no-unsafe-dom`, `sec:no-boolean-trust-bridge`, `sec:no-plaintext-vapid`, `sec:api-no-store`, `ssot:no-css-attr-hacks`, `ssot:shared-side-effects`, `ssot:theme-key`, `ssot:i18n-parity`, `boundary:worker-do-fetch`, and `hygiene:no-exit-in-try-finally`).

### Performance
- **Massive bundle reduction via `@clavis/shared` tree-shaking & `tldts` isolation:** Enabled `"sideEffects": false` + 16 subpath exports and split zero-`tldts` host helpers into `packages/shared/src/host.ts`:
  - `apps/cli` JS: `208.38 KB` → `22.66 KB` (**-89.1%**; npm tarball `64.6 kB` → `9.6 kB`, **-85.1%**)
  - `packages/varlock-plugin`: `index.js` `24.05 KB` / `plugin.cjs` `17.66 KB` (0 PSL; npm tarball `15.2 kB`)
  - `apps/extension/dist/content.js`: `251.82 KB` → `48.40 KB` (**-80.8%**; 0 PSL, 0 statically bundled non-English catalogs); Popup/Options `origin-*.js` PSL chunk completely eliminated
  - `apps/web` initial eager JS: `826.52 KB` → `369.80 KB` (**-55.3%** raw / **-56.7%** gzip); non-English locale bundles now dynamically lazy-load (**-82.0%** initial locale JS) and `tldts-vendor`/`crypto-vendor` are evicted from initial entry.
- **Reduced backend & frontend hot-path overhead:** Slashed `/gateway` initial mount from 11 parallel requests to 3 with per-tab lazy loading; added `VaultDO` `legacy_migration_complete` fast path eliminating steady-state redundant DO RPCs on `/api/v1/vault*`; added `Cache-Control: public, max-age=31536000, immutable` on hashed `/assets/*`, `content-visibility: auto` + `React.memo` on list rows, and composite SQLite indexes on hot Account/Gateway queries.

### Security
- **Encrypted VAPID private key at rest:** Wrapped `AccountDO.meta.vapid_private_key_v1` through the canonical `EnvelopeWrapManager` with `transactionSync`, transparent one-way auto-upgrade from legacy plaintext values, and fail-closed external `GATEWAY_KEK` enforcement.
- **Eliminated cross-DO boolean trust bridge for passkey deletion:** Replaced `{ ownerPassphraseVerified: true }` with a 60-second `credentialId`-bound HMAC-SHA256 / single-use `ownerAuthProof` minted by `AccountDO` and verified in `GatewayDO`.
- **Hardened HTTP response headers & CSRF defense:** Enforced default `Cache-Control: no-store, private` + `Pragma: no-cache` across `/api/*`, `/identity/*`, `/oauth/*`, and `/mcp*`; added `Cross-Origin-Resource-Policy: same-origin` (appropriately relaxed for OIDC discovery/JWKS/CORS), tightened `Permissions-Policy`, and rejected `Sec-Fetch-Site: cross-site` mutations with `403 CSRF_FAILED`.

### Changed & Fixed
- **Full-repo architecture entropy governance:** Unified Varlock `.env.schema` rendering, outbound mail provider detection (with wildcard support), `GATEWAY_KEK` envelope wrapping, outbound `fetchWithTimeout`, R2 key builders, WebCrypto HMAC/SHA-256 helpers, typed Extension SW RPC (`ExtensionRequestMap` + `chrome.storage.session` persistence + live Popup/Options sync), and decomposed all 19 `>= 600 LOC` source/script monoliths to `<= 552 LOC` (`0` files `>= 600 LOC`).
- **Critical bug fixes:** Fixed Web `theme-init.js` storage-key mismatch (`clavis_theme` → `clavis:theme`) causing reload FOUC, CLI approval polling `NaN` expiry on malformed `expiresAt`, Vault empty-URL AAD fallback (`??` → `||`), React 19 async `setState` updater in `useOptimisticToggle`, blank `/gateway` `Share & Passkeys` panel transition, mobile `SegmentedControl` tab clipping, double `/state` RPC on `GET /auth/session`, double `identity.created` audit on alias-compat, and 6 `process.exit(1)` finally-leak paths in `scripts/deploy.mjs`.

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
