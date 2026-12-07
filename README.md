# Clavis

Clavis is a self-hosted personal identity plane, zero-knowledge password vault, native OIDC identity provider, and blind AI key-custody gateway running entirely inside your own Cloudflare account with zero central servers and zero telemetry.

[Architecture](#architecture) · [Benchmarks & Invariants](#benchmarks--invariants) · [Quick Start](#quick-start) · [Non-Goals](#non-goals) · [Docs](#docs)

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/clavis-arch-dark.svg" />
  <img alt="Clavis Edge Vault & Agent Custody Architecture" src="docs/assets/clavis-arch-light.svg" width="100%" />
</picture>

- **Edge Control & Storage**: A single Cloudflare Edge Worker routes requests across 5 SQLite-backed Durable Objects (`AccountDO`, `IdentityDO`, `VaultDO`, `GatewayDO`, `RealtimeDO`) via 172 typed DO RPCs (`DO_HTTP_GLUE_RATCHET = {}`), with optional R2 storage for raw `.eml` / HTML bodies and native Cloudflare Email Routing (`SEND_EMAIL`).
- **CNSA 2.0 Hybrid Post-Quantum Cryptography**: Client-side zero-knowledge envelopes combine `ECDH-P384 + ML-KEM-1024` hybrid key exchange, `ECDSA-P384 + ML-DSA-87` hybrid audit/envelope signatures, and AAD-bound `AES-256-GCM` vault encryption derived via Argon2id.
- **Native OIDC Identity Provider**: Exposes `/.well-known/openid-configuration`, `/oauth/jwks`, `/oauth/authorize`, `/oauth/token`, and `/oauth/userinfo` with mandatory PKCE `S256`, ES256-signed tokens, and fail-closed `memory_spaces` and `cardo_roles` federated claim projection.
- **Agent Key-Custody Gateway & Remote MCP**: Blind credential proxy (`/api/v1/gateway/{invoke,lease}`, `/mcp`) with WebCrypto edge request signing (`hmac-sha256`, `hmac-sha512`, `aws-sigv4`), fail-closed URL path globs, daily call/USD circuit breakers, HITL `202 pending_approval` WebAuthn gates, and Anthropic MCP 4 Laws enforcement (Actionable Errors, 16 KiB Bounded Output, Lethal-Trifecta Egress guard, and zero plaintext secret echo).
- **Clients & Local-First Sync**: MV3 `activeTab`-scoped Browser Extension (Chrome and Firefox), `clavis-cli`, `clavis-varlock-plugin` for local `varlock proxy` workflows, Bitwarden-compatible mobile sync, and Martin Kleppmann Local-First mixed-version sync compatibility.

## Benchmarks & Invariants

All invariants below are enforced by `pnpm check:arch` and verified across the workspace test suites (see [BENCHMARKS.md](BENCHMARKS.md) for the authoritative P2-1 adversarial benchmark suite, formal invariants, and reproducible scorecard):

| Milestone / Gate | Anchor | Verified Invariants & Metrics |
| --- | --- | --- |
| **Wave 4 SSOT & Security** | `#1` (`f83eb27` / `64658a8`) | `DESIGN.md` v2.0 SSOT alignment; `DO_HTTP_GLUE_RATCHET = {}` (`9 -> 0`); CNSA 2.0 hybrid PQC posture; Wave 4 negative security & `360px` viewport E2E coverage. |
| **Design Lint & MV3 Hardening** | `#2` (`844bda7` / `e7c0ef5`) | Automated `DESIGN.md` token lint with zero CSS redlines; MV3 `activeTab` scripting scope hardening eliminating wildcard host injection. |
| **Native OIDC Federation** | `#3` (`5c00b12` / `53b74ed`) | Native OIDC IdP with mandatory `PKCE S256`, fail-closed `memory_spaces` / `cardo_roles` federated claim projection, and Wave 5A golden contract tests. |
| **MCP 4 Laws & Local-First** | `#4` (`cb2c980` / `f60b632`) | Anthropic MCP 4 Laws (Actionable Errors, 16 KiB Bounded Output, Lethal-Trifecta Egress) and Martin Kleppmann Local-First mixed-version sync compatibility. |
| **Workspace Test Suites** | `pnpm test` | `628/628` tests passing across 7 suites (`@clavis/shared` 193, `varlock-plugin` 16, `@clavis/web` 90, `@clavis/extension` 51, `@clavis/worker` 210, `clavis-cli` 22, `test:scripts` 46). |
| **Architecture & Design Gate** | `pnpm check:arch` | `44` architecture rules across `322` TS/TSX modules; `0` Zero-PII violations (`530` files scanned); `125` `DESIGN.md` tokenRefs & `13` WCAG AA contrast pairs (`min = 5.46:1`). |

## Quick Start

Requires Node.js `>=22` and `pnpm@12`. Deployments run on Cloudflare Workers Free with zero mandatory secrets (optional `GATEWAY_KEK` hardening and R2 mail storage can be enabled at any time):

```bash
pnpm install
pnpm check:arch
pnpm typecheck
pnpm test
pnpm deploy
```

After deployment, visit `/setup` on your Worker domain to register your owner Passkey and configure Email Routing catch-all rules. See [Getting Started](docs/getting-started.md) for custom domains, `Email preview` opt-out, and Cloudflare Secrets Store `GATEWAY_KEK` binding.

## Non-Goals

- **No central Clavis SaaS server or telemetry**: Every Worker, Durable Object, key, alias, and audit record resides exclusively in your own Cloudflare account.
- **No plaintext secret echo in Agent Gateway or MCP egress**: Upstream credentials and signing keys are unwrapped strictly inside the edge isolate and scrubbed (including derived `Basic`, HMAC, and SigV4 forms) from all responses.
- **No Durable Object HTTP glue bypasses**: All Worker-to-DO calls are statically enforced through typed RPC methods (`DO_HTTP_GLUE_RATCHET = {}`).
- **No wildcard MV3 host injection**: Browser extensions request `activeTab` user-gesture scripting scope rather than broad `<all_urls>` host permissions.

## Docs

| Document | Scope |
| --- | --- |
| [Getting Started](docs/getting-started.md) | Deployment (`pnpm deploy`, GitHub Actions), custom domain, Email Routing catch-all, disabling `Email preview`, `/setup`, Passkeys, and `GATEWAY_KEK` hardening. |
| [Deployment Guide (zh-CN)](docs/deploy-guide.zh-CN.md) | Step-by-step Simplified Chinese deployment and setup handbook with console walkthrough screenshots and FAQ. |
| [AI Key-Custody Gateway & Remote MCP](docs/ai-custody-mcp.md) | Remote MCP client configs, semantic permission tiers, URL path policies, WebCrypto HMAC/AWS SigV4 signing, HITL WebAuthn approvals, capability tokens, and E2E secret shares. |
| [Browser Extensions](docs/browser-extensions.md) | Chrome, Firefox, and Safari installation, pairing workflow, one-tap sign-in, deterministic OTP autofill, and API key capture. |
| [Mobile Sync & Native OIDC IdP](docs/mobile-and-oidc.md) | Bitwarden iOS/Android vault sync, SimpleLogin/Addy.io alias endpoints, and native OIDC SSO configuration. |
| [Varlock Integration](docs/varlock.md) | `clavis varlock-schema`, `clavis-varlock-plugin`, `varlock proxy run --sandbox`, and security boundary comparison. |
| [Privacy Policy](docs/privacy.md) | Zero developer servers, zero telemetry, zero-knowledge client-side vault architecture, and extension permission disclosures. |
| [Design System](DESIGN.md) | VeritasWiki v2.0 aligned tokens, Crisp White Studio / Warm Paper Editorial / Carbon Noir Workbench palettes, and WCAG AA contrast contracts. |
| [Benchmarks & Invariants Paper](BENCHMARKS.md) | Authoritative P2-1 zero-knowledge AEAD/KDF, OIDC/Lease, WebAuthn HITL, MV3, and Local-First benchmark suite & scorecard. |
| [Security Policy](SECURITY.md) | Threat model, cryptographic primitives, vulnerability disclosure process, and edge hardening checklist. |
| [Contributing](CONTRIBUTING.md) | Development workflow, architecture gates, and pull request requirements. |
| [Changelog](CHANGELOG.md) | Release history and notable architectural milestones. |
| [Code of Conduct](CODE_OF_CONDUCT.md) | Community participation standards. |
| [License](LICENSE) | Apache License 2.0. |
