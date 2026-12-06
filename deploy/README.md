# Clavis CLI Isolated Install & Auto-Update Suite

Physically isolates the installed `clavis` CLI runtime (`~/.local/share/clavis-cli/releases/<ver>` + atomic `current` and `~/.local/bin/clavis` symlinks) from any local development repository. Every update verifies 64-hex SHA-256 checksums and tar path safety fail-closed, runs `<bin-dir>/clavis --version` as a post-switch smoke test, and automatically atomically rolls back to the previous release on failure.

> **Live Worker Deployment Notice**: Online Cloudflare Worker activation for `clavis.veritas.wiki` is **not** automated by this CLI updater and remains pending manual provisioning of `CLOUDFLARE_API_TOKEN`. This suite only manages the local `clavis` CLI binary/bundle.

## Prerequisites

- Node.js `>= 22` in `PATH` (for running the bundled ESM `dist/bin.js` entrypoint)
- `bash`, `tar`, `flock`, `sha256sum` (or `shasum`), and `curl` (for GitHub Release downloads)

## Manual One-Command Enablement (systemd user timer)

This repository never writes directly to `~/.config/systemd/user/`. Enable the isolated daily off-peak updater manually when ready:

```bash
install -d -m 0755 ~/.local/bin ~/.config/systemd/user && \
install -m 0755 deploy/clavis-cli-update.sh ~/.local/bin/clavis-cli-update.sh && \
install -m 0644 deploy/clavis-cli-update.service.template ~/.config/systemd/user/clavis-cli-update.service && \
install -m 0644 deploy/clavis-cli-update.timer.template ~/.config/systemd/user/clavis-cli-update.timer && \
systemctl --user daemon-reload && \
systemctl --user enable --now clavis-cli-update.timer
```

## Verify (Dry-Run & Timer Status)

```bash
~/.local/bin/clavis-cli-update.sh --dry-run
systemctl --user list-timers clavis-cli-update.timer
```

## Offline Local Bundle Install

Build and install directly from a local tarball + SHA-256 checksum without coupling to the development checkout:

```bash
pnpm build:cli
tar -czf /tmp/clavis-cli-0.2.5.tar.gz -C apps/cli package.json dist
(cd /tmp && sha256sum clavis-cli-0.2.5.tar.gz > clavis-cli-0.2.5.tar.gz.sha256)
deploy/clavis-cli-update.sh \
  --local-bundle /tmp/clavis-cli-0.2.5.tar.gz \
  --sha256-file /tmp/clavis-cli-0.2.5.tar.gz.sha256 \
  --version 0.2.5
clavis --version
```

## Manual Rollback

Atomically switch `current` and `~/.local/bin/clavis` back to the previous verified release:

```bash
~/.local/bin/clavis-cli-update.sh --rollback
```

## Offline Sandbox Self-Test

Runs a self-contained deterministic test suite inside an ephemeral `/tmp` sandbox (automatically cleaned up on exit):

```bash
bash deploy/test-clavis-cli-update.sh
```
