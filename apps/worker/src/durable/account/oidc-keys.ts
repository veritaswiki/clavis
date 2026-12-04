import { bytesToBase64Url, randomBytes, utf8 } from '@clavis/shared';
import { internalJson } from '../../lib/do';
import { nowIso } from '../../lib/ids';
import { EnvelopeWrapManager, MANAGED_PREFIX, WRAPPED_V2_PREFIX } from '../../lib/kek-wrap';
import type { AccountStore } from './types';

const OIDC_META_TABLE = 'meta';
const MANAGED_OIDC_WRAP_META_KEY = 'oidc_wrap_key_v1';
const OIDC_WRAP_DOMAIN_SEP = 'clavis:oidc-key-wrap:v1';

interface OidcKeyRow {
  kid: string;
  public_jwk_json: string;
  private_jwk_ct: string;
  private_jwk_iv: string;
  created_at: string;
}

export interface PublicJwk {
  kty: 'EC';
  crv: 'P-256';
  x: string;
  y: string;
  kid: string;
  use: 'sig';
  alg: 'ES256';
}

export interface LoadedSigningKey {
  kid: string;
  publicJwk: PublicJwk;
  privateKey: CryptoKey;
}

const inFlightByStore = new WeakMap<AccountStore, Promise<LoadedSigningKey>>();

/**
 * Manages the AccountDO ES256 OIDC signing keypair using the canonical
 * `EnvelopeWrapManager` (`GATEWAY_KEK` external or DO-managed wrapping key).
 */
export class OidcKeyManager {
  private readonly wrap: EnvelopeWrapManager;

  constructor(private readonly store: AccountStore) {
    this.wrap = new EnvelopeWrapManager({
      metaTable: OIDC_META_TABLE,
      managedMetaKey: MANAGED_OIDC_WRAP_META_KEY,
      domainSep: OIDC_WRAP_DOMAIN_SEP,
      sql: store.db,
      storage: store.storage,
      label: 'OIDC signing keys',
      managedLabel: 'OIDC',
    });
  }

  private async loadExisting(existing: OidcKeyRow): Promise<LoadedSigningKey> {
    const aad = utf8(`clavis:oidc-private-jwk:v1:${existing.kid}`);
    const isManaged = existing.private_jwk_ct.startsWith(MANAGED_PREFIX);
    const isV2 = existing.private_jwk_ct.startsWith(WRAPPED_V2_PREFIX);
    const ctB64 = isManaged
      ? existing.private_jwk_ct.slice(MANAGED_PREFIX.length)
      : isV2
        ? existing.private_jwk_ct.slice(WRAPPED_V2_PREFIX.length)
        : existing.private_jwk_ct;

    const plain = await this.wrap.unwrapParts({
      ivB64: existing.private_jwk_iv,
      ctB64,
      isManaged,
      version: isV2 ? 'v2' : 'v1',
      aad,
      env: this.store.env,
      onUpgrade: ({ ivB64, ctB64: upgradedCtB64 }) => {
        this.store.db.exec(
          'UPDATE oidc_keys SET private_jwk_ct = ?, private_jwk_iv = ? WHERE kid = ?',
          `${WRAPPED_V2_PREFIX}${upgradedCtB64}`,
          ivB64,
          existing.kid,
        );
        const remainingManaged = this.store.db.one<{ cnt: number }>(
          'SELECT COUNT(*) AS cnt FROM oidc_keys WHERE private_jwk_ct LIKE ?',
          `${MANAGED_PREFIX}%`,
        );
        if (!remainingManaged || remainingManaged.cnt === 0) {
          this.wrap.deleteManagedWrapKey();
        }
      },
    });

    const privateJwk = JSON.parse(new TextDecoder().decode(plain)) as JsonWebKey;
    const privateKey = await crypto.subtle.importKey(
      'jwk',
      privateJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign'],
    );
    return {
      kid: existing.kid,
      publicJwk: JSON.parse(existing.public_jwk_json) as PublicJwk,
      privateKey,
    };
  }

  async ensureSigningKey(): Promise<LoadedSigningKey> {
    const existing = this.store.db.one<OidcKeyRow>(
      'SELECT * FROM oidc_keys ORDER BY created_at DESC LIMIT 1',
    );
    if (existing) {
      return this.loadExisting(existing);
    }

    const pair = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const rawPub = (await crypto.subtle.exportKey('jwk', pair.publicKey)) as JsonWebKey;
    const rawPriv = (await crypto.subtle.exportKey('jwk', pair.privateKey)) as JsonWebKey;
    const kid = `clv-es256-${bytesToBase64Url(randomBytes(8))}`;
    const publicJwk: PublicJwk = {
      kty: 'EC',
      crv: 'P-256',
      x: rawPub.x ?? '',
      y: rawPub.y ?? '',
      kid,
      use: 'sig',
      alg: 'ES256',
    };
    const aad = utf8(`clavis:oidc-private-jwk:v1:${kid}`);
    const wrapped = await this.wrap.wrapParts(utf8(JSON.stringify(rawPriv)), aad, this.store.env);
    const storedCt =
      wrapped.mode === 'managed'
        ? `${MANAGED_PREFIX}${wrapped.ctB64}`
        : `${WRAPPED_V2_PREFIX}${wrapped.ctB64}`;

    const racedExisting = this.wrap.runTx((): OidcKeyRow | null => {
      const current = this.store.db.one<OidcKeyRow>(
        'SELECT * FROM oidc_keys ORDER BY created_at DESC LIMIT 1',
      );
      if (current) return current;
      this.store.db.exec(
        `INSERT INTO oidc_keys (kid, public_jwk_json, private_jwk_ct, private_jwk_iv, created_at)
         VALUES (?, ?, ?, ?, ?)`,
        kid,
        JSON.stringify(publicJwk),
        storedCt,
        wrapped.ivB64,
        nowIso(),
      );
      return null;
    });

    if (racedExisting) {
      return this.loadExisting(racedExisting);
    }

    const privateKey = await crypto.subtle.importKey(
      'jwk',
      rawPriv,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign'],
    );
    return { kid, publicJwk, privateKey };
  }
}

export async function ensureOidcSigningKey(store: AccountStore): Promise<LoadedSigningKey> {
  const pending = inFlightByStore.get(store);
  if (pending) return pending;

  const task = new OidcKeyManager(store).ensureSigningKey().finally(() => {
    inFlightByStore.delete(store);
  });
  inFlightByStore.set(store, task);
  return task;
}

export async function getOidcJwks(store: AccountStore): Promise<Response> {
  const key = await ensureOidcSigningKey(store);
  return internalJson({ keys: [key.publicJwk] });
}

export async function signEs256Jwt(
  key: LoadedSigningKey,
  payload: Record<string, unknown>,
): Promise<string> {
  const headerB64 = bytesToBase64Url(
    utf8(JSON.stringify({ alg: 'ES256', typ: 'JWT', kid: key.kid })),
  );
  const payloadB64 = bytesToBase64Url(utf8(JSON.stringify(payload)));
  const signingInput = `${headerB64}.${payloadB64}`;
  const sigBuf = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    key.privateKey,
    utf8(signingInput),
  );
  return `${signingInput}.${bytesToBase64Url(new Uint8Array(sigBuf))}`;
}
