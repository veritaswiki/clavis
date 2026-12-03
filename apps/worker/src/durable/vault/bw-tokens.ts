import {
  BW_KDF_PBKDF2,
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToHex,
  timingSafeEqual,
  utf8,
  type BwPreloginResponse,
  type BwTokenResponse,
} from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import { futureIso, nowIso, randomToken, sha256Hex } from '../../lib/ids';
import { normalizeEmail } from './cipher-codec';
import {
  ACCESS_TOKEN_TTL_SECONDS,
  MAX_LOGIN_FAILURES,
  REFRESH_TOKEN_TTL_SECONDS,
  type AccountRow,
  type BwJwtClaims,
  type RefreshTokenRow,
  type VaultDb,
} from './context';

/**
 * Bitwarden OAuth token lifecycle (`prelogin`, `password` + `refresh_token` grants),
 * HS256 sync JWT signing/verification, and salted HMAC-SHA256 master hash helpers.
 */

export async function hmacHex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    utf8(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, utf8(message));
  return bytesToHex(new Uint8Array(sig));
}

async function signJwt(claims: BwJwtClaims, secret: string): Promise<string> {
  const header = bytesToBase64Url(utf8(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
  const payload = bytesToBase64Url(utf8(JSON.stringify(claims)));
  const signingInput = `${header}.${payload}`;
  const key = await crypto.subtle.importKey(
    'raw',
    utf8(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, utf8(signingInput));
  return `${signingInput}.${bytesToBase64Url(new Uint8Array(sig))}`;
}

async function verifyJwt(token: string, secret: string): Promise<BwJwtClaims | null> {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, payload, signature] = parts;
  if (!header || !payload || !signature) return null;
  try {
    const key = await crypto.subtle.importKey(
      'raw',
      utf8(secret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    const expectedSig = await crypto.subtle.sign('HMAC', key, utf8(`${header}.${payload}`));
    const expectedB64 = bytesToBase64Url(new Uint8Array(expectedSig));
    if (!timingSafeEqual(signature, expectedB64)) return null;
    const decoded = JSON.parse(new TextDecoder().decode(base64UrlToBytes(payload))) as Partial<BwJwtClaims>;
    if (
      typeof decoded.sub !== 'string' ||
      typeof decoded.email !== 'string' ||
      typeof decoded.sstamp !== 'string' ||
      typeof decoded.exp !== 'number' ||
      decoded.exp <= Math.floor(Date.now() / 1000)
    ) {
      return null;
    }
    return decoded as BwJwtClaims;
  } catch {
    return null;
  }
}

async function buildTokenResponse(acc: AccountRow, refreshToken: string): Promise<BwTokenResponse> {
  const nowSec = Math.floor(Date.now() / 1000);
  const claims: BwJwtClaims = {
    sub: acc.user_id,
    email: acc.email,
    sstamp: acc.security_stamp,
    scope: 'api offline_access',
    clavis_kind: 'bitwarden',
    iat: nowSec,
    exp: nowSec + ACCESS_TOKEN_TTL_SECONDS,
  };
  const accessToken = await signJwt(claims, acc.jwt_secret);
  return {
    access_token: accessToken,
    expires_in: ACCESS_TOKEN_TTL_SECONDS,
    token_type: 'Bearer',
    refresh_token: refreshToken,
    Key: acc.enc_key,
    PrivateKey: acc.enc_private_key,
    Kdf: acc.kdf,
    KdfIterations: acc.kdf_iterations,
    KdfMemory: acc.kdf_memory,
    KdfParallelism: acc.kdf_parallelism,
    ForcePasswordReset: false,
    ResetMasterPassword: false,
    scope: 'api offline_access',
    unofficialServer: true,
  };
}

export class BwTokenService {
  constructor(private readonly db: VaultDb) {}

  prelogin(body: { email?: string }): Response {
    const acc = this.db.account();
    const email = normalizeEmail(body.email);
    // Do not leak whether an email matches the configured owner account.
    if (!acc || !email || acc.email !== email) {
      return internalJson({
        kdf: BW_KDF_PBKDF2,
        kdfIterations: 600_000,
        kdfMemory: null,
        kdfParallelism: null,
      } satisfies BwPreloginResponse);
    }
    return internalJson({
      kdf: acc.kdf,
      kdfIterations: acc.kdf_iterations,
      kdfMemory: acc.kdf_memory,
      kdfParallelism: acc.kdf_parallelism,
    } satisfies BwPreloginResponse);
  }

  async issueToken(body: {
    grantType?: string;
    username?: string;
    password?: string;
    refreshToken?: string;
    deviceIdentifier?: string;
    deviceName?: string;
    ip?: string;
  }): Promise<Response> {
    const acc = this.db.account();
    if (!acc) {
      return internalError(
        400,
        'invalid_grant',
        'Bitwarden-compatible sync is not configured on this Clavis instance',
      );
    }

    const rateKey = `bw_login:${body.ip ?? 'unknown'}`;
    if (body.grantType === 'password') {
      const check = this.db.rateLimiter.check(rateKey, MAX_LOGIN_FAILURES);
      if (!check.allowed) {
        return internalError(
          429,
          'rate_limited',
          `Too many failed attempts. Try again in ${check.retryAfter}s.`,
        );
      }
      const email = normalizeEmail(body.username);
      const hash = typeof body.password === 'string' ? body.password : '';
      const computed = await hmacHex(acc.master_hash_salt, hash);
      const ok = Boolean(email && email === acc.email && timingSafeEqual(computed, acc.master_hash_verifier));
      if (!ok) {
        this.db.rateLimiter.recordFailure(rateKey, MAX_LOGIN_FAILURES);
        return internalError(400, 'invalid_grant', 'Invalid username or master password hash');
      }
      this.db.rateLimiter.clear(rateKey);

      const refreshToken = randomToken(40);
      const refreshHash = await sha256Hex(refreshToken);
      const now = nowIso();
      this.db.sql.exec(
        `INSERT INTO bw_refresh_tokens (token_hash, device_id, device_name, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?)`,
        refreshHash,
        (body.deviceIdentifier ?? crypto.randomUUID()).slice(0, 128),
        body.deviceName ? body.deviceName.slice(0, 100) : null,
        now,
        futureIso(REFRESH_TOKEN_TTL_SECONDS),
      );
      return internalJson(await buildTokenResponse(acc, refreshToken));
    }

    if (body.grantType === 'refresh_token') {
      const token = typeof body.refreshToken === 'string' ? body.refreshToken : '';
      if (!token) return internalError(400, 'invalid_grant', 'Refresh token is required');
      const tokenHash = await sha256Hex(token);
      // Precompute replacement token hash before touching SQLite so no await separates check and revocation.
      const nextRefresh = randomToken(40);
      const nextHash = await sha256Hex(nextRefresh);
      const now = nowIso();
      let rotated = false;
      this.db.transaction(() => {
        const row = this.db.sql.one<RefreshTokenRow>(
          'SELECT * FROM bw_refresh_tokens WHERE token_hash = ?',
          tokenHash,
        );
        if (!row || row.revoked_at || Date.parse(row.expires_at) <= Date.now()) {
          return;
        }
        this.db.sql.exec(
          'UPDATE bw_refresh_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL',
          now,
          tokenHash,
        );
        this.db.sql.exec(
          `INSERT INTO bw_refresh_tokens (token_hash, device_id, device_name, created_at, expires_at)
           VALUES (?, ?, ?, ?, ?)`,
          nextHash,
          row.device_id,
          row.device_name,
          now,
          futureIso(REFRESH_TOKEN_TTL_SECONDS),
        );
        rotated = true;
      });
      if (!rotated) {
        return internalError(400, 'invalid_grant', 'Refresh token is invalid or expired');
      }
      return internalJson(await buildTokenResponse(acc, nextRefresh));
    }

    return internalError(400, 'unsupported_grant_type', 'Unsupported grant_type');
  }

  async verifyToken(body: { token?: string }): Promise<Response> {
    const acc = this.db.account();
    if (!acc || typeof body.token !== 'string') {
      return internalJson({ valid: false });
    }
    const claims = await verifyJwt(body.token, acc.jwt_secret);
    if (
      !claims ||
      claims.clavis_kind !== 'bitwarden' ||
      claims.sub !== acc.user_id ||
      claims.sstamp !== acc.security_stamp
    ) {
      return internalJson({ valid: false });
    }
    return internalJson({ valid: true, claims });
  }
}
