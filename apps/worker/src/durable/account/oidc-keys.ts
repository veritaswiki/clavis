import { bytesToBase64Url, randomBytes, utf8 } from '@clavis/shared';
import { internalJson } from '../../lib/do';
import { nowIso } from '../../lib/ids';
import { EnvelopeWrapManager, MANAGED_PREFIX, WRAPPED_V2_PREFIX } from '../../lib/kek-wrap';
import type { AccountStore } from './types';

const LATEST_OIDC_KEY_SQL = 'SELECT * FROM oidc_keys ORDER BY created_at DESC LIMIT 1';
const ES256_KEY_PARAMS = { name: 'ECDSA', namedCurve: 'P-256' } as const;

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

const oidcPrivateKeyAad = (kid: string) => utf8(`clavis:oidc-private-jwk:v1:${kid}`);

const importEs256PrivateKey = (jwk: JsonWebKey): Promise<CryptoKey> =>
  crypto.subtle.importKey('jwk', jwk, ES256_KEY_PARAMS, false, ['sign']);

const encodeJsonB64Url = (value: Record<string, unknown>): string =>
  bytesToBase64Url(utf8(JSON.stringify(value)));

function parseWrappedCiphertext(stored: string): {
  ctB64: string;
  isManaged: boolean;
  version: 'v1' | 'v2';
} {
  if (stored.startsWith(MANAGED_PREFIX)) {
    return { ctB64: stored.slice(MANAGED_PREFIX.length), isManaged: true, version: 'v1' };
  }
  if (stored.startsWith(WRAPPED_V2_PREFIX)) {
    return { ctB64: stored.slice(WRAPPED_V2_PREFIX.length), isManaged: false, version: 'v2' };
  }
  return { ctB64: stored, isManaged: false, version: 'v1' };
}

export class OidcKeyManager {
  private readonly wrap: EnvelopeWrapManager;

  constructor(private readonly store: AccountStore) {
    this.wrap = new EnvelopeWrapManager({
      metaTable: 'meta',
      managedMetaKey: 'oidc_wrap_key_v1',
      domainSep: 'clavis:oidc-key-wrap:v1',
      sql: store.db,
      storage: store.storage,
      label: 'OIDC signing keys',
      managedLabel: 'OIDC',
    });
  }

  private async loadExisting(existing: OidcKeyRow): Promise<LoadedSigningKey> {
    const parsed = parseWrappedCiphertext(existing.private_jwk_ct);
    const plain = await this.wrap.unwrapParts({
      ivB64: existing.private_jwk_iv,
      ...parsed,
      aad: oidcPrivateKeyAad(existing.kid),
      env: this.store.env,
      onUpgrade: ({ ivB64, ctB64 }) => {
        this.store.db.exec(
          'UPDATE oidc_keys SET private_jwk_ct = ?, private_jwk_iv = ? WHERE kid = ?',
          `${WRAPPED_V2_PREFIX}${ctB64}`,
          ivB64,
          existing.kid,
        );
        const remaining = this.store.db.one<{ cnt: number }>(
          'SELECT COUNT(*) AS cnt FROM oidc_keys WHERE private_jwk_ct LIKE ?',
          `${MANAGED_PREFIX}%`,
        );
        if (!remaining || remaining.cnt === 0) {
          this.wrap.deleteManagedWrapKey();
        }
      },
    });
    const privateJwk = JSON.parse(new TextDecoder().decode(plain)) as JsonWebKey;
    return {
      kid: existing.kid,
      publicJwk: JSON.parse(existing.public_jwk_json) as PublicJwk,
      privateKey: await importEs256PrivateKey(privateJwk),
    };
  }

  async ensureSigningKey(): Promise<LoadedSigningKey> {
    const existing = this.store.db.one<OidcKeyRow>(LATEST_OIDC_KEY_SQL);
    if (existing) return this.loadExisting(existing);

    const pair = (await crypto.subtle.generateKey(ES256_KEY_PARAMS, true, [
      'sign',
      'verify',
    ])) as CryptoKeyPair;
    const rawPub = (await crypto.subtle.exportKey('jwk', pair.publicKey)) as JsonWebKey;
    const rawPriv = (await crypto.subtle.exportKey('jwk', pair.privateKey)) as JsonWebKey;
    if (!rawPub.x || !rawPub.y) {
      throw new Error('Generated P-256 public JWK is missing required coordinates');
    }

    const kid = `clv-es256-${bytesToBase64Url(randomBytes(8))}`;
    const publicJwk: PublicJwk = {
      kty: 'EC',
      crv: 'P-256',
      x: rawPub.x,
      y: rawPub.y,
      kid,
      use: 'sig',
      alg: 'ES256',
    };
    const wrapped = await this.wrap.wrapParts(
      utf8(JSON.stringify(rawPriv)),
      oidcPrivateKeyAad(kid),
      this.store.env,
    );
    const storedCt = `${wrapped.mode === 'managed' ? MANAGED_PREFIX : WRAPPED_V2_PREFIX}${wrapped.ctB64}`;

    const racedExisting = this.wrap.runTx((): OidcKeyRow | null => {
      const current = this.store.db.one<OidcKeyRow>(LATEST_OIDC_KEY_SQL);
      if (current) return current;
      this.store.db.exec(
        'INSERT INTO oidc_keys (kid, public_jwk_json, private_jwk_ct, private_jwk_iv, created_at) VALUES (?, ?, ?, ?, ?)',
        kid,
        JSON.stringify(publicJwk),
        storedCt,
        wrapped.ivB64,
        nowIso(),
      );
      return null;
    });
    if (racedExisting) return this.loadExisting(racedExisting);

    return { kid, publicJwk, privateKey: await importEs256PrivateKey(rawPriv) };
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
  const signingInput = `${encodeJsonB64Url({ alg: 'ES256', typ: 'JWT', kid: key.kid })}.${encodeJsonB64Url(payload)}`;
  const sigBuf = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    key.privateKey,
    utf8(signingInput),
  );
  return `${signingInput}.${bytesToBase64Url(new Uint8Array(sigBuf))}`;
}
