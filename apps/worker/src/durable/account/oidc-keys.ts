import {
  base64ToBytes,
  bytesToBase64,
  bytesToBase64Url,
  randomBytes,
  utf8,
} from '@clavis/shared';
import { internalJson } from '../../lib/do';
import { nowIso } from '../../lib/ids';
import { resolveGatewayKekSecret } from '../../lib/secret-env';
import { getMeta, setMeta, type AccountStore } from './types';

const MANAGED_CT_PREFIX = 'managed:v1:';
const MANAGED_OIDC_WRAP_META_KEY = 'oidc_wrap_key_v1';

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

async function deriveExternalOidcWrapKey(material: string): Promise<CryptoKey> {
  const derived = await crypto.subtle.digest(
    'SHA-256',
    utf8(`clavis:oidc-key-wrap:v1:${material}`),
  );
  return crypto.subtle.importKey('raw', derived, { name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
    'decrypt',
  ]);
}

async function importManagedWrapKey(raw: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
    'decrypt',
  ]);
}

const inFlightByStore = new WeakMap<AccountStore, Promise<LoadedSigningKey>>();

async function loadOrCreateManagedOidcWrapKey(store: AccountStore): Promise<CryptoKey> {
  const b64 = store.storage.transactionSync(() => {
    const existing = getMeta(store, MANAGED_OIDC_WRAP_META_KEY);
    if (existing) return existing;
    const raw = randomBytes(32);
    const encoded = bytesToBase64(raw);
    setMeta(store, MANAGED_OIDC_WRAP_META_KEY, encoded);
    return encoded;
  });
  return importManagedWrapKey(base64ToBytes(b64));
}

async function loadExistingSigningKey(
  store: AccountStore,
  existing: OidcKeyRow,
  configured: string | null,
  hasExternal: boolean,
  isNonProd: boolean,
): Promise<LoadedSigningKey> {
  const aad = utf8(`clavis:oidc-private-jwk:v1:${existing.kid}`);
  const isManaged = existing.private_jwk_ct.startsWith(MANAGED_CT_PREFIX);
  let plain: ArrayBuffer;
  if (isManaged) {
    const managedB64 = getMeta(store, MANAGED_OIDC_WRAP_META_KEY);
    if (!managedB64) {
      throw new Error('Managed OIDC wrapping key is missing');
    }
    const managedWrapKey = await importManagedWrapKey(base64ToBytes(managedB64));
    plain = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: base64ToBytes(existing.private_jwk_iv),
        additionalData: aad,
        tagLength: 128,
      },
      managedWrapKey,
      base64ToBytes(existing.private_jwk_ct.slice(MANAGED_CT_PREFIX.length)),
    );
    if (hasExternal && configured) {
      // Transparent one-way upgrade to external GATEWAY_KEK wrapping when configured later.
      const externalWrapKey = await deriveExternalOidcWrapKey(configured);
      const newIv = randomBytes(12);
      const newCt = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: newIv, additionalData: aad, tagLength: 128 },
        externalWrapKey,
        plain,
      );
      store.storage.transactionSync(() => {
        store.db.exec(
          'UPDATE oidc_keys SET private_jwk_ct = ?, private_jwk_iv = ? WHERE kid = ?',
          bytesToBase64(new Uint8Array(newCt)),
          bytesToBase64(newIv),
          existing.kid,
        );
        const remainingManaged = store.db.one<{ cnt: number }>(
          'SELECT COUNT(*) AS cnt FROM oidc_keys WHERE private_jwk_ct LIKE ?',
          `${MANAGED_CT_PREFIX}%`,
        );
        if (!remainingManaged || remainingManaged.cnt === 0) {
          store.db.exec('DELETE FROM meta WHERE key = ?', MANAGED_OIDC_WRAP_META_KEY);
        }
      });
    }
  } else {
    if (!hasExternal && !isNonProd) {
      throw new Error(
        'Existing OIDC signing keys are wrapped with an external GATEWAY_KEK secret; restore GATEWAY_KEK (>=32 characters) to unlock.',
      );
    }
    const wrapKey = await deriveExternalOidcWrapKey(configured || 'clavis-dev-fallback:local');
    plain = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: base64ToBytes(existing.private_jwk_iv),
        additionalData: aad,
        tagLength: 128,
      },
      wrapKey,
      base64ToBytes(existing.private_jwk_ct),
    );
  }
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

async function ensureOidcSigningKeyInternal(store: AccountStore): Promise<LoadedSigningKey> {
  const { configured, hasExternal, isNonProd } = await resolveGatewayKekSecret(store.env);
  const existing = store.db.one<OidcKeyRow>(
    'SELECT * FROM oidc_keys ORDER BY created_at DESC LIMIT 1',
  );
  if (existing) {
    return loadExistingSigningKey(store, existing, configured, hasExternal, isNonProd);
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
  const iv = randomBytes(12);
  const aad = utf8(`clavis:oidc-private-jwk:v1:${kid}`);
  const useExternalOrDev = hasExternal || isNonProd;
  const wrapKey = useExternalOrDev
    ? await deriveExternalOidcWrapKey(configured || 'clavis-dev-fallback:local')
    : await loadOrCreateManagedOidcWrapKey(store);
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
    wrapKey,
    utf8(JSON.stringify(rawPriv)),
  );
  const storedCt = useExternalOrDev
    ? bytesToBase64(new Uint8Array(ct))
    : `${MANAGED_CT_PREFIX}${bytesToBase64(new Uint8Array(ct))}`;

  const racedExisting = store.storage.transactionSync((): OidcKeyRow | null => {
    const current = store.db.one<OidcKeyRow>(
      'SELECT * FROM oidc_keys ORDER BY created_at DESC LIMIT 1',
    );
    if (current) return current;
    store.db.exec(
      `INSERT INTO oidc_keys (kid, public_jwk_json, private_jwk_ct, private_jwk_iv, created_at)
       VALUES (?, ?, ?, ?, ?)`,
      kid,
      JSON.stringify(publicJwk),
      storedCt,
      bytesToBase64(iv),
      nowIso(),
    );
    return null;
  });

  if (racedExisting) {
    return loadExistingSigningKey(store, racedExisting, configured, hasExternal, isNonProd);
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

export async function ensureOidcSigningKey(store: AccountStore): Promise<LoadedSigningKey> {
  const pending = inFlightByStore.get(store);
  if (pending) return pending;

  const task = ensureOidcSigningKeyInternal(store).finally(() => {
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
