# clavis-varlock-plugin

[Varlock](https://varlock.dev) plugin that loads controlled, time-bounded JIT secrets from a self-hosted [Clavis](https://clavis.wiki) AI Key-Custody Gateway (`POST /api/v1/gateway/lease`) with optional Touch ID / Face ID approval polling (`GET /api/v1/gateway/approvals/:id/status`) and zero external CLI dependencies.

## Usage in `.env.schema`

```env-spec
# @plugin(clavis-varlock-plugin)
# @initClavis(url=$CLAVIS_URL, token=$CLAVIS_TOKEN, ttl=900, waitForApproval=true, cacheTtl="5m")
# ---

# @type=clavisUrl @internal
CLAVIS_URL=

# @type=clavisToken @sensitive @internal
CLAVIS_TOKEN=

# @sensitive
# @proxy(domain="api.openai.com")
OPENAI_API_KEY=clavis("OpenAI")

# Override lease TTL per secret
# @sensitive
# @proxy(domain="api.stripe.com")
STRIPE_API_KEY=clavis("Stripe", ttl=300)
```

### Multiple Instances

```env-spec
# @plugin(clavis-varlock-plugin)
# @initClavis(id=dev, url=$CLAVIS_DEV_URL, token=$CLAVIS_DEV_TOKEN)
# @initClavis(id=prod, url=$CLAVIS_PROD_URL, token=$CLAVIS_PROD_TOKEN, waitForApproval=true)
# ---

OPENAI_API_KEY=clavis(prod, "OpenAI")
```

### Fallback to `clavis login` Config

When `url` or `token` is omitted from `@initClavis()`, the plugin falls back to `CLAVIS_URL` / `CLAVIS_TOKEN` environment variables and then `~/.config/clavis/config.json` (written by `clavis login`).

## Generating `.env.schema` Automatically

Run:

```bash
npx clavis-cli varlock-schema --proxy --out .env.schema
# or, if installed globally (`npm install -g clavis-cli`):
clavis varlock-schema --proxy --out .env.schema
```

to generate a ready-to-use `.env.schema` directly from your Clavis service catalog (using only service metadata and `allowedDomains`, never plaintext keys).
