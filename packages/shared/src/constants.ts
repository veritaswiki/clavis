/**
 * Shared protocol, session, vault, and email size/TTL constants.
 *
 * Note: `CLAVIS_VERSION`, `API_PREFIX`, and `API_PATHS` remain declared in
 * `types.ts` to preserve `check:arch` version/prefix SSOT anchors.
 */

export const SESSION_COOKIE = 'clavis_session';
export const HOST_SESSION_COOKIE = '__Host-clavis_session';
export const SESSION_TTL_SECONDS = 8 * 60 * 60;
export const SESSION_IDLE_TTL_SECONDS = 7200;
export const EXTENSION_TOKEN_TTL_SECONDS = 30 * 24 * 60 * 60;
export const PAIRING_TTL_SECONDS = 10 * 60;
export const REALTIME_TICKET_TTL_SECONDS = 60;
export const DEFAULT_VAULT_AUTO_LOCK_MINUTES = 15;
export const MAX_VAULT_BLOB_BYTES = 32 * 1024;
export const MAX_RAW_EMAIL_BYTES = 25 * 1024 * 1024;
export const MAX_TEXT_BODY_CHARS = 100_000;

/** Domains owned by Cloudflare Email Routing prepend this authserv-id. */
export const CLOUDFLARE_AUTHSERV_ID = 'mx.cloudflare.net';
