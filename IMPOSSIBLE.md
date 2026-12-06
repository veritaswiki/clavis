# IMPOSSIBLE.md — Verified Frontier Limits & Unlock Conditions

This ledger records hard physical, cryptographic, and platform boundaries encountered in `clavis` so agents and maintainers never waste cycles attempting impossible guarantees.

1. **Cloudflare Workers Free CPU/Memory Wall vs. Server-Side 64 MiB Argon2id**
   - *Limit*: Cloudflare Workers Free enforces strict CPU time (10 ms) and isolate memory (128 MiB) limits; running 64 MiB Argon2id KDFs inside the Worker isolate will OOM/exceed CPU limits.
   - *Unlock Condition*: Keep heavy Argon2id KDF strictly client-side (`INV-ZK-1`), or upgrade to Workers Paid / WebCrypto PBKDF2-HMAC-SHA256 for edge-only verifier checks.

2. **Browser-Side Plaintext Protection Against Compromised OS Rootkits**
   - *Limit*: Once a user unlocks the vault in a browser tab or extension memory, a compromised OS kernel / rootkit with process memory read access can inspect unlocked plaintext keys.
   - *Unlock Condition*: Hardware-isolated enclaves (Secure Enclave / TPM) with non-exportable WebAuthn PRF-bound keys for every individual secret read.

3. **Zero-Knowledge Server-Side Full-Text Search Without Client Index**
   - *Limit*: `VaultDO` stores opaque AEAD ciphertexts (`INV-ZK-1`); server-side substring/regex search over encrypted fields is cryptographically impossible without leaking index tokens or breaking zero-knowledge.
   - *Unlock Condition*: Client-side encrypted search index or Order-Preserving/SSE schemes with explicit leakage budgets.

4. **Server-Side Field-Level CRDT Merge Over Opaque Ciphertext**
   - *Limit*: `VaultDO` cannot perform field-level JSON merges on encrypted items without decrypting them.
   - *Unlock Condition*: Client-side `reconcileVaultDelta` (`INV-SYNC-1`) resolves conflicts locally after decryption and re-encrypts a new envelope.
