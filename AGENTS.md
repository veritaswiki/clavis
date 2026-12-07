# Clavis Engineering Contract

## Mandatory Verification Gates
Run before claiming completion or committing locally:
- `node scripts/check-cf-security.mjs` — must report **0 error(s), 0 warning(s)**.
- `pnpm check:arch` — must report **0 violations** (boundaries, cycles, Zero-PII, LOC ratchets, SSOT).
- `pnpm typecheck` — must pass across all workspaces (`tsc --noEmit`).
- `pnpm test` — run affected packages (`@clavis/shared`, `@clavis/worker`, `clavis-cli`, etc.) or full suite; all tests must pass.

## Durable Objects (`apps/worker/src/durable/**`)
- **Constructor gate**: wrap SQLite schema init/migration in `this.ctx.blockConcurrencyWhile(async () => { ... })`; never run external `fetch()` or slow I/O inside `blockConcurrencyWhile()`.
- **SQLite atomicity**: group multi-statement writes in `this.ctx.storage.transactionSync(() => { ... })` with **no `await`** inside; bind all `sql.exec()` parameters with `?` placeholders (never interpolate untrusted input).
- **Strongly-typed DO RPC**: declare `Env` bindings as `DurableObjectNamespace<T>` using leaf interfaces in `apps/worker/src/durable/rpc-contracts.ts` (keep it acyclic — never import `env.ts` or concrete DO classes). Wrap calls with `doRpc()` for bounded deadlines.
- **Backward compatibility**: keep existing `fetch(request: Request)` routers sharing core domain helpers with RPC methods so HTTP-style tests and proxies stay intact. Never call `.bind()` on `workerd` RPC stub properties in test proxies (use `Reflect.apply`).
- **Migrations**: new DO classes must use `new_sqlite_classes` (never legacy `new_classes`).

## Worker Security & Fail-Closed Invariants (`apps/worker/src/**`, `packages/shared/src/**`)
- **`GATEWAY_KEK` fail-closed**: when `ENVIRONMENT === "production"` and `GATEWAY_KEK` is unset, `SecretBox` must fail closed unless `ALLOW_MANAGED_KEK === "true"` is explicitly opted in. Never add fail-open default secrets or `ctx.passThroughOnException()`.
- **Constant-time crypto**: use Web Crypto CSPRNG (`crypto.getRandomValues` / `crypto.randomUUID`); compare Worker secrets/HMACs by hashing to fixed-length `SHA-256` then calling `crypto.subtle.timingSafeEqual()` (avoid length-short-circuit JS loops).
- **Runtime hygiene**: never destructure `ctx.waitUntil`; consume or `cancel()` unused response bodies; prefer zero-hop bindings over Cloudflare REST API calls.
- **Zero prose comments**: production code must contain zero human prose comments (`//`, `/* */`, `#`); rely on self-explanatory naming, types, and structure, keeping ONLY machine-parsed compiler/L1 directives (`// cf-sec-ignore:`, `@ts-*`, `eslint-disable`, `SPDX`). Track `total_loc` and non-comment `code_sloc` separately during code-reduction accounting.

## Fan-Out, R2 & Observability
- **R2 batch delete**: always delete R2 objects in chunks of `<= 1000` keys via `bucket.delete(keys[])` (`deleteR2KeysBatch`), never per-key loops.
- **DO fan-out control**: batch cross-DO metadata sync (e.g., `/identities/mail-stats/sync-batch`) inside `transactionSync`; offload large async fan-outs to Queues/Alarms.
- **Observability**: emit structured JSON logs; keep `observability.traces` (`head_sampling_rate`) and `upload_source_maps: true` enabled in `wrangler.jsonc`. Do not use `Date.now()`/`performance.now()` for pure sync CPU/SQL micro-benchmarks in production.

## Delivery & Three-Lane SSOT
- **Green-lane PRs**: Reversible `feature`/`fix`/`chore` PRs are authorized to `git push`, squash-merge, and immediately clean up their worktree once all local gates, GitHub CI, and (for UI/layout changes) `xhigh` 2× DPR dual-state blind review pass (narrow explicit exemption only for pure computed-value-equivalent CSS token swaps).
- **Red-lane (explicit human approval required)**: `wrangler deploy`, `wrangler secret put`, or any live Cloudflare/online action; Kill Date `2026-12-13` protected `clavis-test` Worker; publishing releases.
- Never rename Durable Object classes or alter `wrangler.jsonc` `migrations` tags.
- Never print, log, commit, or hardcode secrets, tokens, keys, or personal PII.
- Before deleting security checks or modifying auth/crypto/quota code, check `git blame`, assess blast radius, and add deterministic regression tests.
