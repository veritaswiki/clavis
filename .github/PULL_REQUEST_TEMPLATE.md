## Summary

<!-- Briefly describe what changed and why. Link any related issues (e.g. Fixes #123). -->

## Security & Architecture Impact

<!-- Note any impact on origin binding, auth/CSRF, zero-knowledge vault crypto, mail sanitization, URL path policies, edge request signing, GATEWAY_KEK, or Durable Object schema migrations. -->

- [ ] No security invariants weakened (see [SECURITY.md](https://github.com/veritaswiki/clavis/blob/main/SECURITY.md))
- [ ] Clean-room implementation (no code or assets copied from external projects)
- [ ] Durable Object schema migration notes included *(if applicable)*

## Verification Checklist

- [ ] `pnpm check:arch` passes (0 architecture, boundary, SSOT, LOC ratchet, and Zero-PII violations)
- [ ] `pnpm typecheck` passes across all workspaces
- [ ] `pnpm test` passes (shared, varlock-plugin, web, extension, Worker Miniflare, CLI, deploy)
- [ ] `pnpm build` passes (and `pnpm smoke:cli` / `pnpm test:e2e` if relevant)
- [ ] **5-locale i18n parity verified** (`en`, `zh-CN`, `ja`, `ko`, `es`) for any UI string changes in `apps/web` or `apps/extension`
- [ ] **Zero-PII check verified:** no personal emails, personal names/handles, private domains, real tokens/secrets, or Cloudflare account IDs anywhere in code, tests, docs, or screenshots (use `example.com` and `clavis.wiki` only)

## Screenshots / Test Output

<!-- Attach screenshots for UI changes (using example.com mock data only) or paste key command output. -->

## License & DCO

By submitting this pull request, I confirm my contribution complies with the Apache-2.0 license and Developer Certificate of Origin (DCO 1.1) described in [CONTRIBUTING.md](https://github.com/veritaswiki/clavis/blob/main/CONTRIBUTING.md).
