# Mobile Sync, Alias Endpoints & Native OIDC Identity Provider

Extend your self-hosted Clavis deployment to iOS and Android via Bitwarden-compatible vault sync, SimpleLogin & Addy.io alias generators, encrypted Web Push, and native OpenID Connect (OIDC) SSO for self-hosted apps.

---

## Bitwarden Mobile App Sync (iOS and Android)

`VaultDO` implements a clean-room Bitwarden-compatible zero-knowledge sync protocol (`/identity/*`, `/api/*`, `/notifications/*`), letting you use the official **Bitwarden iOS, Android, Desktop, and CLI apps** directly against your Clavis Worker.

### Step 1: Enable Bitwarden Sync in Clavis Console

1. Open **Settings → Bitwarden mobile sync** in your Clavis Web Console (`https://clavis.example.com/settings`).
2. Unlock your native Clavis Vault first if you want the **Vault Bridge** enabled (automatically linking your Clavis Vault and Bitwarden symmetric keys via an encrypted bridge key).
3. Enter:
   - **Account email:** defaults to your Clavis owner email (e.g., `admin@example.com`).
   - **KDF:** choose **Argon2id (64 MiB, 3 iterations, parallelism 4)** *(recommended)* or **PBKDF2-SHA256 (600,000 iterations)**.
   - **Sync master password:** at least 12 characters. Key derivation and encryption happen 100% client-side before sending the encrypted symmetric key and password hash to `VaultDO`.
4. Click **Enable sync**.

### Step 2: Sign In from the Bitwarden Mobile App

1. Install the official **Bitwarden** app on iOS or Android.
2. On the sign-in screen, tap **Logging in on: bitwarden.com** and switch to **Self-hosted**.
3. Enter your Clavis Server URL:

   ```text
   https://clavis.example.com
   ```

4. Tap **Save**, then sign in using the **Account email** and **Sync master password** configured in Step 1.
5. Enable system-wide AutoFill:
   - **iOS:** Settings → General → AutoFill & Passwords → toggle **Bitwarden** on.
   - **Android:** Settings → Passwords, passkeys & accounts → select **Bitwarden**.

### Managing Sync Security

- **Rotate sync password:** Click **Rotate password** in Settings to re-wrap your symmetric key without losing stored ciphers.
- **Revoke mobile sessions:** Click **Revoke sessions** to immediately invalidate all active Bitwarden refresh/access tokens.
- **Mobile OTP alerts:** Under **Settings → Mobile notifications**, enable **Encrypted Web Push** (RFC 8291 `aes128gcm` + RFC 8292 VAPID; raw OTP codes are never included in push payloads) or **Verified OTP email forwarding** (fail-closed, DMARC-verified senders only).

---

## SimpleLogin & Addy.io Compatible Alias Endpoints

Generate new per-site Clavis aliases straight from mobile password managers (including Bitwarden's built-in username generator) without exposing your inbox, vault, or admin API.

### Step 1: Create a Scoped `alias_gen` API Key

1. Open **Settings → Mobile alias API keys**.
2. Enter a label (e.g., `Bitwarden iOS Alias Generator`) and click **Create key**.
3. Copy the one-time scoped key (`clv_ag_...`).

> **Strict least-privilege boundary:** `alias_gen` keys can **only** call the SimpleLogin and Addy.io alias-creation/listing endpoints. They cannot read mail, access your vault, or call any Clavis admin or AI Gateway route.

### Option A: SimpleLogin Compatibility (Recommended for Bitwarden Mobile)

In the **Bitwarden** app → **Generator → Username → Forwarded email alias → SimpleLogin**:

- **API Key:** paste your `clv_ag_...` alias key
- **Self-host server URL:** `https://clavis.example.com`

Supported endpoints (accepts `Authentication: <key>` or `Authorization: Bearer <key>`):
- `POST /api/alias/random/new` (optional `?hostname=shop.example.com` or JSON `{ "hostname": "...", "note": "..." }`)
- `POST /api/alias/custom/new` (JSON `{ "alias_prefix": "shop", "hostname": "...", "note": "..." }`)
- `GET /api/v2/aliases`

Quick `curl` test:

```bash
curl -X POST "https://clavis.example.com/api/alias/random/new?hostname=shop.example.com" \
  -H "Authentication: ${CLAVIS_ALIAS_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"note":"Shop example.com"}'
```

### Option B: Addy.io Compatibility

In **Bitwarden** → **Generator → Username → Forwarded email alias → addy.io**:

- **API Access Token:** paste your `clv_ag_...` alias key
- **Self-host server URL:** `https://clavis.example.com`
- **Domain:** your Clavis mail domain (e.g., `example.com`)

Supported endpoints (accepts `Authorization: Bearer <key>`):
- `POST /api/v1/aliases` (JSON `{ "domain_hint": "shop.example.com", "description": "...", "local_part": "..." }`)
- `GET /api/v1/aliases`

Quick `curl` test:

```bash
curl -X POST "https://clavis.example.com/api/v1/aliases" \
  -H "Authorization: Bearer ${CLAVIS_ALIAS_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"domain_hint":"shop.example.com","description":"Shop account"}'
```

If an active alias already exists for the exact supplied site origin, Clavis reuses it automatically to preserve 1-site-1-alias isolation.

---

## Native OIDC Identity Provider (SSO for Self-Hosted Apps)

Clavis includes a standards-compliant **OpenID Connect (OIDC) Identity Provider** backed by `AccountDO`, allowing you to sign into self-hosted apps with your Clavis Passkey/passphrase and isolate each app behind its own Clavis email alias.

### Protocol & Endpoint Reference

| Property | Value |
| --- | --- |
| **Issuer** | `https://clavis.example.com` |
| **Discovery URL** | `https://clavis.example.com/.well-known/openid-configuration` |
| **Authorization Endpoint** | `https://clavis.example.com/oauth/authorize` |
| **Token Endpoint** | `https://clavis.example.com/oauth/token` |
| **UserInfo Endpoint** | `https://clavis.example.com/oauth/userinfo` |
| **JWKS URI** | `https://clavis.example.com/oauth/jwks` |
| **Grant & Response Types** | `authorization_code` / `code` |
| **PKCE** | **Mandatory `S256`** (`code_challenge_method=S256`) |
| **ID Token Signing** | **ES256** (P-256 key wrapped by `GATEWAY_KEK`) |
| **Client Auth Methods** | `none` (public), `client_secret_post`, `client_secret_basic` |
| **Scopes** | `openid`, `email`, `profile` |
| **Claims** | `sub`, `email`, `email_verified`, `preferred_username`, `iss`, `aud`, `exp`, `iat`, `nonce`, `auth_time` |

### Step 1: Register an OIDC Client in Clavis

1. Open **Settings → OIDC Identity Provider**.
2. Enter the application **Client name** (e.g., `Grafana`).
3. *(Recommended)* Choose a dedicated **Default alias** (e.g., `grafana.x9k2m4pq1z@example.com`) so the app receives an isolated alias instead of your primary owner email. You can also override the alias on the consent screen.
4. Paste one or more exact **Redirect URIs** (one per line).
5. Check **Confidential client** for server-side web apps (Grafana, Gitea, Outline) so Clavis issues a one-time `client_secret`. Leave unchecked for public SPA/native PKCE clients.
6. Click **Register client** and copy the `client_id` and one-time `client_secret`.

---

### Example 1: Grafana

1. Register a **Confidential** OIDC client in Clavis with Redirect URI:
   `https://grafana.example.com/login/generic_oauth`
2. Add the following to `grafana.ini` (or equivalent `GF_AUTH_GENERIC_OAUTH_*` environment variables):

```ini
[auth.generic_oauth]
enabled = true
name = Clavis
allow_sign_up = true
client_id = clv_oidc_REPLACE_WITH_CLIENT_ID
client_secret = REPLACE_WITH_CLIENT_SECRET
scopes = openid email profile
auth_url = https://clavis.example.com/oauth/authorize
token_url = https://clavis.example.com/oauth/token
api_url = https://clavis.example.com/oauth/userinfo
use_pkce = true
email_attribute_path = email
login_attribute_path = preferred_username
name_attribute_path = preferred_username
```

3. Restart Grafana and click **Sign in with Clavis**.

---

### Example 2: Gitea

1. Register a **Confidential** OIDC client in Clavis with Redirect URI:
   `https://git.example.com/user/oauth2/clavis/callback`
2. Configure Gitea either in **Site Administration → Authentication Sources → Add Authentication Source** or via CLI:

```bash
gitea admin auth add-oauth \
  --name clavis \
  --provider openidConnect \
  --key "clv_oidc_REPLACE_WITH_CLIENT_ID" \
  --secret "REPLACE_WITH_CLIENT_SECRET" \
  --auto-discover-url "https://clavis.example.com/.well-known/openid-configuration" \
  --scopes "openid email profile"
```

> **PKCE note:** Ensure your Gitea version supports OIDC PKCE `S256` (Gitea ≥ 1.22 enables PKCE automatically when advertised by `code_challenge_methods_supported: ["S256"]` in Clavis's discovery document).

---

### Example 3: Outline (Team Wiki)

1. Register a **Confidential** OIDC client in Clavis with Redirect URI:
   `https://wiki.example.com/auth/oidc.callback`
2. Configure Outline's `.env` / container environment variables:

```env
OIDC_CLIENT_ID=clv_oidc_REPLACE_WITH_CLIENT_ID
OIDC_CLIENT_SECRET=REPLACE_WITH_CLIENT_SECRET
OIDC_AUTH_URI=https://clavis.example.com/oauth/authorize
OIDC_TOKEN_URI=https://clavis.example.com/oauth/token
OIDC_USERINFO_URI=https://clavis.example.com/oauth/userinfo
OIDC_DISPLAY_NAME=Clavis
OIDC_SCOPES=openid email profile
OIDC_USERNAME_CLAIM=preferred_username
```

3. Restart Outline. When signing in, Clavis prompts you on `/oauth/consent` to review the app name, requested scopes, and chosen alias before issuing the ES256-signed ID token.
