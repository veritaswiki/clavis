# Clavis Formal Invariants

> **Status**: Living Specification (`v0.1`) · **Scope**: Zero-Knowledge Vault, Native OIDC & WebAuthn `202` HITL, Kleppmann Local-First Sync, and MV3 Extension Boundaries.

## 1. Zero-Knowledge Key Isolation & AEAD Binding (`INV-ZK`)
- **`INV-ZK-1` (Client-Only Key Derivation)**: Master vault keys (`deriveVaultKey`) are derived strictly on client isolates via Argon2id / PBKDF2-SHA256; the Cloudflare Worker and `VaultDO` never receive, store, or log raw passphrases or unwrapped vault keys.
- **`INV-ZK-2` (AAD Structural Binding)**: Every `AES-256-GCM` ciphertext envelope binds `(itemId, version, cryptoVersion)` via `vaultItemAadV2`; any 1-bit mutation in ciphertext, IV, or AAD MUST fail closed (`VaultError`).
- **`INV-ZK-3` (Blind Gateway Egress)**: `GatewayDO` unwraps upstream credentials strictly inside the Worker isolate for outbound request signing (`hmac-sha256`, `hmac-sha512`, `aws-sigv4`) and scrubs both raw and derived credentials from all responses and audit logs.

## 2. OIDC & WebAuthn `202` Single-Use State Machine (`INV-AUTH`)
- **`INV-AUTH-1` (Mandatory PKCE `S256` & Audience Binding)**: Authorization codes require `code_challenge_method = S256`, expire deterministically, and are single-use; replaying an authorization code revokes the issued token chain.
- **`INV-AUTH-2` (Fail-Closed Federated Claims)**: `memory_spaces` and `cardo_roles` are projected strictly from verified owner/federated policy mappings; unknown or escalated claim sets are rejected fail-closed.
- **`INV-AUTH-3` (Single-Use `202` HITL Approval)**: WebAuthn `confirm`-tier approvals verify `UP` + `UV (0x04)` + monotonic `signCount` + `query/body` digest binding and transition `pending -> approved -> consumed` atomically (0 replays accepted).

## 3. Kleppmann Local-First Sync Convergence (`INV-SYNC`)
- **`INV-SYNC-1` (CRDT Algebraic Laws)**: `reconcileVaultDelta` satisfies Commutativity (`merge(A, B) == merge(B, A)`), Associativity (`merge(merge(A, B), C) == merge(A, merge(B, C))`), and Idempotence (`merge(A, A) == A`) across concurrent device edits.
- **`INV-SYNC-2` (Mixed-Version Forward Compatibility)**: Unknown non-security extension fields (`tags`, `passkeyHint`, `schemaVersion`, `x_*`) survive decrypt-edit-encrypt roundtrips without loss, while prototype-pollution keys (`__proto__`, `constructor`, `prototype`) and security-override keys fail closed.
- **`INV-SYNC-3` (Monotonic Version & Audit Integrity)**: `VaultDO` rejects stale `aadVersion` / unsupported `cryptoVersion` payloads fail-closed.

## 4. MV3 Extension Permission Boundary (`INV-EXT`)
- **`INV-EXT-1` (Zero Wildcard Host Injection)**: `apps/extension` manifest declares `activeTab` user-gesture scope with `mandatoryHostPermissionsCount = 0` and zero static content scripts (`<all_urls>` forbidden).
- **`INV-EXT-2` (Origin/eTLD+1 Anti-Phishing)**: Autofill and one-tap sign-in match strictly against canonicalized origin / eTLD+1, preventing cross-origin credential leakage.

## Verification Matrix
| Invariant | Primary Source | Verified Test Suite |
| :--- | :--- | :--- |
| `INV-ZK-1..3` | `packages/shared/src/vault.ts`, `apps/worker/src/lib/redaction.ts` | `packages/shared/test/property-bugs.test.ts`, `p2-1-zk-localfirst-bench.test.ts` |
| `INV-AUTH-1..3` | `apps/worker/src/routes/oidc.ts`, `apps/worker/src/do/gateway-do.ts` | `apps/worker/test/p2-1-oidc-gateway-adversarial.test.ts`, `gateway.test.ts` |
| `INV-SYNC-1..3` | `packages/shared/src/localfirst-compat.ts`, `vault-password.ts` | `packages/shared/test/property-bugs.test.ts`, `wave6-localfirst-compat.test.ts` |
| `INV-EXT-1..2` | `apps/extension/manifest.config.ts`, `packages/shared/src/origin.ts` | `apps/extension/test/*`, `packages/shared/test/origin.test.ts` |
