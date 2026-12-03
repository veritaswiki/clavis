# Contributing to Clavis

Thanks for helping improve Clavis. This project handles authentication and credentials, so changes are reviewed with a security-first lens.

## Ground rules

- **Clean-room.** Do not copy code, comments, or assets from another project. If you reference an external design or specification, link it in the pull request and implement it independently.
- **No plaintext credential paths.** The Worker must never receive vault plaintext, master passphrases, or decrypted items. If a change seems to require it, stop and open a design discussion.
- **Do not weaken origin, sender, or AI custody checks.** Exact-origin autofill, sibling-subdomain confirmation, first-header DMARC trust, fail-closed URL path canonicalization, TLS-only edge request signing, and fail-closed `GATEWAY_KEK` separation are invariants, not preferences.
- **Small, focused changes.** Match the existing structure; avoid unrelated refactors in security-sensitive pull requests.

## Development

```bash
pnpm install
pnpm check:arch
pnpm typecheck
pnpm test
pnpm build
```

- `packages/shared`: pure logic, path policy, and WebCrypto (runtime-pure — no `node:*`, `cloudflare:*`, `hono`, or `react`); add unit tests for parser/origin/vault/gateway changes.
- `packages/varlock-plugin`: `clavis-varlock-plugin` for Varlock `.env.schema`; keep bundled output self-contained and add unit tests for lease/approval flows.
- `apps/worker`: Hono routes, edge request signing, and Durable Objects; add Worker-runtime tests (`apps/worker/test`) for API/DO/email changes. Tests use real Miniflare Durable Objects and R2.
- `apps/web`: React console; verify affected states and all 5 locales in a browser.
- `apps/extension`: Chromium & Firefox MV3; verify the content script in a real page, including the confirmation and phishing-warning paths.
- `apps/cli`: Node ESM CLI (`clavis-cli` / `clavis`); add unit tests in `apps/cli/test` and verify `pnpm smoke:cli`.

## Pull requests

Include:

- what changed and why,
- the security impact (especially origin binding, auth, vault, mail rendering),
- commands run and their results,
- screenshots or recordings for UI changes,
- migration notes for any Durable Object schema change.

## Licensing & Developer Certificate of Origin (DCO)

By submitting a pull request, patch, issue comment with code, or other contribution to Clavis, you certify and agree to the following:

1. **Apache-2.0 inbound license.** Your contribution is licensed under the [Apache License, Version 2.0](LICENSE) (the same license as this repository), with no additional terms or restrictions, and may be redistributed by the maintainers in official open-source, self-hosted, and commercial Clavis offerings.
2. **Developer Certificate of Origin (DCO 1.1).** You confirm that:
   - (a) The contribution was created in whole or in part by you and you have the right to submit it under the Apache-2.0 license; or
   - (b) The contribution is based upon previous work that, to the best of your knowledge, is covered under a compatible open-source license and you have the right to submit the modified work under Apache-2.0; or
   - (c) The contribution was provided directly to you by someone who certified (a) or (b) and you have not modified it; and
   - (d) You understand and agree that this project and the contribution are public and that a record of the contribution (including any metadata you submit with it) is maintained indefinitely and may be redistributed consistent with this project or the Apache-2.0 license.

You may include a `Signed-off-by: Name <email>` trailer on commits to explicitly record DCO sign-off. Submitting a pull request constitutes agreement to these terms.
