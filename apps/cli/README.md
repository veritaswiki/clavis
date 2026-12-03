# clavis-cli

Unified CLI for a self-hosted [Clavis](https://clavis.wiki) AI Key-Custody Gateway: plaintext-free HTTP/probe/mail tool calls via Remote MCP (`clavis tool`), controlled JIT environment leases (`clavis run`), and Git-safe Varlock `.env.schema` generation (`clavis varlock-schema`).

Requires **Node.js >= 22**.

## Quick Start

Run directly with `npx`:

```bash
npx clavis-cli --version
npx clavis-cli --help
```

Or install globally to use the `clavis` binary directly:

```bash
npm install -g clavis-cli
clavis --version
```

## Authentication (`clavis login`)

Create an Agent token (`clv_ag_...`) in your Clavis Console (**AI Gateway → Agents**), then authenticate via stdin (recommended so the token never enters shell history):

```bash
printf '%s' "$CLAVIS_TOKEN" | clavis login --url https://clavis.example.com --token-stdin
```

Credentials are stored in `~/.config/clavis/config.json` (`0700` directory, `0600` file). Remote origins require `https://` (`http://` is permitted only for `localhost` / loopback).

You can also configure Clavis purely via environment variables without writing a config file:

```bash
export CLAVIS_URL=https://clavis.example.com
export CLAVIS_TOKEN=clv_ag_...
```

## Commands

### `clavis status` & `clavis mcp-config`

Check gateway connectivity and list accessible services (fingerprints only, never plaintext secrets):

```bash
clavis status
clavis mcp-config
```

### `clavis tool`

Invoke Clavis Remote MCP custody tools without exposing upstream API keys to the local environment:

```bash
# List visible services and policy metadata
clavis tool list

# Probe a service credential from the Cloudflare edge
clavis tool probe GitHub --url https://api.github.com/user

# Execute an authenticated HTTP request at the edge (with optional Touch ID / Face ID approval polling)
clavis tool http Cloudflare GET https://api.cloudflare.com/client/v4/zones --wait

# Read inbox messages or create a mail draft for a Clavis email identity
clavis tool mail-read --identity <identity-id> --limit 10
clavis tool mail-draft --identity <identity-id> --to ops@example.com --subject "Status" --body "All green"
```

### `clavis run`

Request a short-lived JIT secret lease and inject it **only** into the child process's in-memory environment (`CLAVIS_TOKEN` is stripped from the child, nothing is written to disk, and the child is terminated when the lease TTL expires):

```bash
clavis run --service Tailscale --ttl 300 --wait -- tailscale status
```

### `clavis varlock-schema`

Generate a Git-safe [Varlock](https://varlock.dev) `.env.schema` wired to [`clavis-varlock-plugin`](https://www.npmjs.com/package/clavis-varlock-plugin) with `@sensitive` and `@proxy` annotations derived from your gateway policy metadata (zero plaintext secrets):

```bash
clavis varlock-schema --proxy --ttl 300 --wait --out .env.schema
```

## Links

- Website & Docs: https://clavis.wiki
- Source Repository: https://github.com/veritaswiki/clavis
- License: Apache-2.0
