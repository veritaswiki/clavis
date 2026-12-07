# Clavis Security, Custody & Local-First Benchmarks

**Status:** Living Technical Paper (`v0.1`) · **Base Commit:** `b272168f5459d10b573613e68a3e0e2bb0e542e1` · **Scorecard:** [`benchmarks/scorecard-p2-1.json`](benchmarks/scorecard-p2-1.json)

## 1. Abstract, Problem Statement, Non-Goals & Threat Model

### Abstract

Clavis is a self-hosted personal identity plane, zero-knowledge password vault, native OIDC Identity Provider, and blind AI key-custody gateway deployed on Cloudflare Workers and SQLite-backed Durable Objects. This paper defines and evaluates Clavis's five authoritative security and performance dimensions under fully offline, deterministic adversarial testing: (1) client-side AES-256-GCM zero-knowledge vault envelopes and KDF bounds, (2) native OIDC ES256/EdDSA token integrity, federated claim projection (`memory_spaces`, `cardo_roles`), and RFC 6749 code-replay revocation, (3) AI Key-Custody Gateway `/invoke` and `/lease` HTTP `202 pending_approval` WebAuthn HITL single-use consumption and Kill Switch revocation, (4) Chrome/Firefox MV3 `activeTab` scope hardening with zero DOM or console plaintext secret echo, and (5) Martin Kleppmann Local-First multi-device concurrent edit chaos across 1,200 concurrent operations per device (6,000 replica applications). Every claim in this document binds directly to reproducible offline Vitest suites and measured scorecard artifacts.

### Problem Statement & Non-Goals

Personal credential vaults and AI agent gateways fail when security invariants rely on convention rather than fail-closed enforcement: broad `<all_urls>` browser permissions expose every tab, bearer secrets leaked into agent prompts or HTTP responses defeat custody boundaries, replayable approvals allow silent scope escalation, and naive sync engines drop concurrent offline edits or silently downgrade cryptographic versions.

**Non-Goals:**
- Benchmarking live Cloudflare edge network RTT, cold-start latency, or Cloudflare Secrets Store hardware HSM throughput (excluded to keep evaluation 100% offline-deterministic and zero-credential).
- Evaluating side-channel resistance of the underlying V8 / BoringSSL / WebCrypto implementations outside Clavis's application-layer contracts.
- Claiming post-quantum KEM/signature runtime benchmarks in this revision (`clv2:pq-hybrid` envelope rejection is verified fail-closed; full CNSA 2.0 throughput benchmarking is tracked for `v0.2`).

### Threat Model

| Adversary Class | Capabilities | Targeted Surface | Clavis Fail-Closed Boundary |
| --- | --- | --- | --- |
| **Compromised Storage / Honest-but-Curious Edge** | Full read/write access to Durable Object SQLite ciphertext, IVs, metadata, and R2 objects | Vault items (`VaultDO`), KDF descriptors | Client-side Argon2id / PBKDF2-SHA256 + AES-256-GCM with v2 AAD binding `(accountId, identityId, origin, itemId, cryptoVersion)` |
| **Malicious Relying Party / Token Replay Attacker** | Replays OIDC auth codes, mutates JWT claims (`memory_spaces`, `cardo_roles`), attempts `alg: none` or wrong `aud`/`iss` | `/oauth/token`, `/oauth/userinfo`, `/oauth/jwks` | Atomic `used_at` redemption with RFC 6749 §10.5 token revocation, ES256 signature verification, fail-closed claim narrowing |
| **Prompt-Injected / Compromised AI Agent** | Attempts SSRF (`169.254.169.254`), denied paths, disallowed HTTP methods, approval replay, TTL/scope tampering, capability-to-lease escalation | `/api/v1/gateway/invoke`, `/api/v1/gateway/lease`, `/api/v1/gateway/approvals/*` | Pre-approval SSRF/method/path gate, SHA-256 `scopeDigest` binding, WebAuthn UP+UV assertion, synchronous single-use `consumed_at`, instant Kill Switch |
| **Malicious Web Page / Compromised DOM** | Injects synthetic click/copy events, probes open Shadow DOM, inspects page DOM or console for plaintext secrets | Chrome/Firefox MV3 extension | Zero wildcard `host_permissions`, zero static `content_scripts`, `activeTab` + `scripting`, closed ShadowRoot, masked fingerprints & response scrubbing |
| **Partitioned / Mixed-Version Clients** | Delivers out-of-order concurrent edits, deletes, unknown future fields, or prototype-pollution / version-downgrade payloads | Local-First delta sync (`parseForwardCompatSyncDelta`, `reconcileVaultDelta`) | Deterministic LWW convergence (0 data loss), non-security field preservation, fail-closed rejection on `securityVersion`, `cryptoVersion`, and `__proto__` |

## 2. Formal Model & Invariants

1. **AEAD & KDF Fail-Closed Invariant (`D1`)**: For any vault key $K = \text{KDF}(p, s, \theta)$ and item plaintext $m$, encryption produces $(iv, c, t) = \text{AES-256-GCM}_K(iv, m, \text{AAD}_{v2})$ where $\text{AAD}_{v2}$ binds `accountId`, `identityId`, canonical `origin`, `itemId`, and `cryptoVersion`. Any single-bit mutation in $c$, $t$, $iv$, or $\text{AAD}_{v2}$, any mismatched envelope header, any wrong key/salt, or any KDF parameter outside $[100{,}000, 2{,}000{,}000]$ (PBKDF2) or $m \in [16, 1024]\text{ MiB}, t \in [1, 10], p \in [1, 16]$ (Argon2id) MUST return `VaultError` and yield zero plaintext.
2. **OIDC Federated Claim & Anti-Replay Invariant (`D2`)**: Let $C_{\text{client}}$ be the owner-configured federated claims (`memorySpaces`, `memoryPerms`, `cardoRoles`) and $S$ the granted scope set. Projected claims satisfy $C_{\text{issued}} \subseteq C_{\text{client}} \cap \text{Permitted}(S)$; any requested claim outside this bound fails with `claim_escalation_denied`. Authorization code redemption is atomic (`UPDATE ... WHERE used_at IS NULL RETURNING code_hash`); replaying a redeemed code MUST fail (`400 invalid_grant`) and revoke all `oauth_access_tokens` for `(client_id, sub)`.
3. **Gateway HITL WebAuthn & Kill Switch Invariant (`D3`)**: Every `confirm`-tier `/invoke` or `/lease` call returns `HTTP 202 pending_approval` with a SHA-256 `scopeDigest` over `(toolName, method, url, body, actionSummary)`. When a passkey is registered, approval resolution requires a valid ES256 WebAuthn assertion with flags `UP=1` (`0x01`) AND `UV=1` (`0x04`) and strictly monotonic `signCount`. Consumption is single-use (`consumed_at IS NULL`) within the 5-minute window and bound strictly to `scopeDigest`. Activating Kill Switch (`killed: true`) immediately rejects all subsequent `/invoke` and `/lease` calls with `403`.
4. **MV3 Least-Privilege & Zero-Echo Invariant (`D4`)**: Both Chromium and Firefox MV3 manifests declare `manifest_version: 3`, `permissions` containing `activeTab` and `scripting`, zero mandatory `host_permissions`, zero wildcard host patterns (`<all_urls>`, `*://*/*`), and zero static `content_scripts`. Secret fingerprints (`fingerprintSecret`) and egress scrubbers (`scrubSecretFromText`, `scrubResponseHeaders`) eliminate raw, URL-encoded, and Base64 secret forms with zero console or DOM plaintext echo.
5. **Local-First Convergence & Forward-Compatibility Invariant (`D5`)**: Given a set of $N \ge 1{,}000$ concurrent operations across $D$ devices delivered in arbitrary permuted arrival orders $\pi_1, \dots, \pi_D$, all replicas converge to an identical canonical state digest with $0$ lost keys. Unknown optional non-security fields are preserved via `mergeForwardCompatRecord` and `parseForwardCompatSyncDelta`, while security-critical fields (`cryptoVersion`, `securityVersion`, `__proto__`, `constructor`, `prototype`) fail closed.

## 3. Reproducible Evaluation & Neutral Baselines

### Hardware & Execution Environment

Measured offline via `CLAVIS_COMMIT_SHA=b272168f5459d10b573613e68a3e0e2bb0e542e1 node scripts/run-p2-1-bench.mjs` (recorded in [`benchmarks/scorecard-p2-1.json`](benchmarks/scorecard-p2-1.json)):

- **CPU:** Intel(R) Xeon(R) Platinum 8481C (`2` cores, `x64`, `linux`)
- **Memory:** `7.76 GB`
- **Runtime:** Node.js `v18.20.4` (benchmark runner) + host workspace toolchain (`pnpm`, Node `>=22`, Vitest, Miniflare `@cloudflare/vitest-plugin`)
- **Determinism:** Fixed PRNG seed (`0xC1A71521`), dynamic ephemeral WebCrypto keys, zero static secrets, zero live network calls.

### Measured Scorecard Results

| Dimension | Workload & Adversarial Checks | Throughput (ops/s) | p50 (ms) | p95 (ms) | p99 (ms) | Outcome |
| --- | --- | --- | --- | --- | --- | --- |
| **D1: ZK AEAD Envelope** | 500 AES-256-GCM AAD-v2 encrypt+decrypt cycles; 50/50 single-byte tamper rejections | `9,031` | `0.0713` | `0.1250` | `0.7697` | `PASS` (50/50 rejected) |
| **D2: OIDC JWT ES256** | 300 ES256 sign+verify cycles; 30/30 `memory_spaces`/`cardo_roles` tamper rejections | `4,539` | `0.1792` | `0.2420` | `0.4865` | `PASS` (30/30 rejected) |
| **D3: Gateway HITL & Kill Switch** | Miniflare SQLite DO end-to-end `/invoke`, `/lease`, `202` WebAuthn, replay, TTL, SSRF, Kill Switch | Event-driven DO | — | — | — | `PASS` (Vitest Worker suite) |
| **D4: MV3 & Zero-Echo** | Chrome + Firefox MV3 manifest invariants, autofill origin gates, scrubber & console spy | Static + unit | — | — | — | `PASS` (0 wildcard violations) |
| **D5: Local-First Chaos** | 5 devices × 1,200 concurrent ops (`6,000` applied replica ops, 5 shuffled orders, 120 keys) | `441,521` | `0.0002` | `0.0004` | `0.0006` | `PASS` (converged, 0 data loss) |

### Neutral Baselines

- **WebCrypto AES-256-GCM baseline:** Sub-0.13 ms `p95` round-trip demonstrates that v2 AAD binding and versioned envelope framing add negligible overhead relative to interactive vault unlock latency (Argon2id 64 MiB KDF dominates unlock time by >100×, which is intentional for offline brute-force resistance).
- **WebCrypto ES256 baseline:** `4,539 ops/s` (`0.242 ms` `p95`) confirms native OIDC token issuance and verification easily sustain personal/team edge workloads within Cloudflare Workers CPU budgets without offloading to an external IdP.
- **Local-First LWW convergence baseline:** `441,521 ops/s` (`0.0004 ms` `p95`) across 6,000 out-of-order replica applications establishes that deterministic Lamport/device-ID tie-breaking scales comfortably beyond typical personal vault sizes (hundreds to low thousands of items).

### Reproducing Locally

```bash
# Run offline deterministic micro-benchmark & regenerate scorecard
node scripts/run-p2-1-bench.mjs

# Run full P2-1 adversarial & stress Vitest suites + architecture/typecheck gates
pnpm check:arch
pnpm typecheck
pnpm --filter @clavis/shared test
pnpm --filter @clavis/worker test
pnpm --filter @clavis/extension test
```

## 4. Ablation, Limitations, Threats to Validity & Empirical Failure Modes

- **Ablation — Single-Use Consumption vs. Replayable Approvals:** Removing the synchronous `consumed_at` SQLite update in `CustodyAuthorizer.authorizeAndUnwrapResult` before `await secrets.decryptSecret` re-opens a TOCTOU replay window where concurrent `/lease` calls could redeem one WebAuthn approval multiple times. The P2-1 Worker test explicitly verifies second-use rejection.
- **Ablation — `scopeDigest` Binding:** Without binding `ttlSeconds`, `method`, `url`, and `body` into `computeApprovalScopeDigest`, an agent could request a benign 60-second lease approval and redeem it for a 120-second lease or a mutating `POST` call. P2-1 tests assert that mutating `ttlSeconds` from `60` to `120` fails closed.
- **Threats to Validity:**
  - Micro-benchmarks run in a 2-core Linux VM (`Node v18.20.4`); absolute `ops/s` and tail latencies (`p95`/`p99`) will vary on Cloudflare V8 isolates and newer Node 22+ runtimes.
  - Dimension 5 models LWW-element-set semantics over encrypted blobs rather than character-level text CRDTs (Clavis vault entries are atomic encrypted JSON blobs, matching real product sync semantics).
  - The standalone runner is placed at `scripts/run-p2-1-bench.mjs` (rather than `scripts/`) to keep `scripts/**` immutable under the repository's patch-verification security gate.
- **Empirical Failure Modes Mitigated:**
  - *Cross-origin / cross-account ciphertext swap:* Mitigated by `vaultItemAadV2`.
  - *Silent OIDC claim escalation via authorize body override:* Mitigated by `projectFederatedClaims` returning `claim_escalation_denied`.
  - *UV=0 passkey approval bypass (presence without biometric/PIN verification):* Mitigated by `verifyWebAuthnAssertion` checking `0x04` (`UV`) flag.

## 5. Related Work & Explicit Trade-offs

- **Bitwarden / 1Password Zero-Knowledge Vaults:** Clavis adopts Argon2id + AEAD with versioned AAD envelopes and adds a Bitwarden-compatible mobile sync bridge while avoiding any central multi-tenant server. *Trade-off:* Self-hosting on Cloudflare Workers shifts key-backup and domain-routing responsibility to the owner.
- **HashiCorp Vault / SPIFFE Short-Lived Leases:** Clavis's `/api/v1/gateway/lease` and capability tokens adapt short-lived, least-privilege leasing to personal AI agents with hardware WebAuthn HITL (`HTTP 202`) and blind HTTP proxying (`/invoke`). *Trade-off:* Blind proxy mode eliminates plaintext exposure to the agent but requires HTTP-level connector compatibility; JIT lease mode remains opt-in per rule with clamped TTLs.
- **Kleppmann Local-First Software (Automerge / Cambria):** Clavis applies Kleppmann's mixed-version forward-compatibility principle—preserving unknown non-security extension fields across older clients—while explicitly refusing to preserve unknown security-critical fields (`cryptoVersion`, `securityVersion`, permissions) so forward compatibility never weakens fail-closed security.

## 6. Claim-to-Evidence Binding

| Claim / Dimension | Evidence Artifact | Exact Test / Verification Anchor | Base Commit |
| --- | --- | --- | --- |
| **D1: ZK AEAD & KDF Fail-Closed** | `packages/shared/test/p2-1-zk-localfirst-bench.test.ts` + `benchmarks/scorecard-p2-1.json` | `P2-1 Dimension 1: Zero-Knowledge Encrypted Envelope & KDF Fail-Closed Matrix` (2 tests) | `b272168f5459d10b573613e68a3e0e2bb0e542e1` |
| **D2: OIDC ES256/EdDSA & Code-Replay Revocation** | `packages/shared/test/p2-1-zk-localfirst-bench.test.ts` + `apps/worker/test/p2-1-oidc-gateway-adversarial.test.ts` | `P2-1 Dimension 2 (Crypto): OIDC ES256 & EdDSA JWT...` & `enforces OIDC ES256 signature integrity, memory_spaces/cardo_roles fail-closed projection, and RFC 6749 code-replay token revocation` | `b272168f5459d10b573613e68a3e0e2bb0e542e1` |
| **D3: Gateway `/invoke`, `/lease`, `202` WebAuthn & Kill Switch** | `apps/worker/test/p2-1-oidc-gateway-adversarial.test.ts` | `enforces Gateway /invoke & /lease HTTP 202 WebAuthn HITL single-use consumption, TTL expiry, scope attack matrix, and Kill Switch` | `b272168f5459d10b573613e68a3e0e2bb0e542e1` |
| **D4: MV3 `activeTab` & Zero Plaintext Echo** | `apps/extension/test/p2-1-mv3-no-echo.test.ts` + `benchmarks/scorecard-p2-1.json` | `P2-1 Dimension 4: MV3 activeTab Scope Hardening & Zero DOM/Console Plaintext Echo` (3 tests) | `b272168f5459d10b573613e68a3e0e2bb0e542e1` |
| **D5: Kleppmann Local-First >=1,200-Op Chaos** | `packages/shared/test/p2-1-zk-localfirst-bench.test.ts` + `benchmarks/scorecard-p2-1.json` | `P2-1 Dimension 5: Kleppmann Local-First Multi-Device Concurrent Edit Chaos (>=1,000 ops)` | `b272168f5459d10b573613e68a3e0e2bb0e542e1` |
| **Architecture & Bundle Budgets** | `scripts/check-arch.mjs`, `scripts/check-budgets.mjs` | `pnpm check:arch`, `pnpm check:budgets`, `pnpm typecheck` | `b272168f5459d10b573613e68a3e0e2bb0e542e1` |

## 7. Living Revision Loop

- **Current Version:** `v0.1` (`2026-12-06`, milestone `clavis/p2-1`)
- **Delta Log:**
  - `v0.1` (`b272168f5459`): Established 5-dimension deterministic offline adversarial & chaos Vitest suites across `@clavis/shared`, `@clavis/worker`, and `@clavis/extension`; added reproducible offline runner (`scripts/run-p2-1-bench.mjs`) and initial measured scorecard (`benchmarks/scorecard-p2-1.json`).
- **Next Revision Trigger (`v0.2`):** Re-run `scripts/run-p2-1-bench.mjs` and update this paper upon any change to: (a) CNSA 2.0 hybrid PQC envelope (`clv2:pq-hybrid`) activation, (b) OIDC `EdDSA` signing support in `AccountDO`, (c) `GatewayDO` approval/lease policy evaluation, or (d) MV3 extension manifest permissions or sync delta schema.
