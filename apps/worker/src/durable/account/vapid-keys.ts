import { bytesToBase64Url, utf8 } from '@clavis/shared';
import { internalJson } from '../../lib/do';
import { EnvelopeWrapManager, MANAGED_PREFIX, WRAPPED_PREFIX } from '../../lib/kek-wrap';
import { getVapidConfig, resolveVapidSubject, type VapidConfig } from '../../lib/webpush';
import { getMeta, setMeta, type AccountStore } from './types';

const VAPID_META_TABLE = 'meta';
const VAPID_PUBLIC_META_KEY = 'vapid_public_key_v1';
const VAPID_PRIVATE_META_KEY = 'vapid_private_key_v1';
const MANAGED_VAPID_WRAP_META_KEY = 'vapid_wrap_key_v1';
const VAPID_WRAP_DOMAIN_SEP = 'clavis:vapid-key-wrap:v1';

export interface ResolvedVapidRecord extends VapidConfig {
  source: 'env' | 'managed';
}

const inFlightByStore = new WeakMap<AccountStore, Promise<ResolvedVapidRecord>>();

function createVapidWrapManager(store: AccountStore): EnvelopeWrapManager {
  return new EnvelopeWrapManager({
    metaTable: VAPID_META_TABLE,
    managedMetaKey: MANAGED_VAPID_WRAP_META_KEY,
    domainSep: VAPID_WRAP_DOMAIN_SEP,
    sql: store.db,
    storage: store.storage,
    label: 'VAPID push keys',
    managedLabel: 'VAPID',
  });
}

function vapidPrivateAad(publicKey: string): Uint8Array<ArrayBuffer> {
  return utf8(`clavis:vapid-private-key:v1:${publicKey}`);
}

function isWrappedVapidPrivateKey(value: string): boolean {
  return value.startsWith(WRAPPED_PREFIX) || value.startsWith(MANAGED_PREFIX);
}

async function loadOrUpgradeStoredVapid(
  store: AccountStore,
  wrap: EnvelopeWrapManager,
  storedPublic: string,
  storedPrivate: string,
  subject: string,
): Promise<ResolvedVapidRecord | null> {
  if (isWrappedVapidPrivateKey(storedPrivate)) {
    const plainBytes = await wrap.unwrapCombined(
      storedPrivate,
      vapidPrivateAad(storedPublic),
      store.env,
      (upgraded) => {
        if (getMeta(store, VAPID_PUBLIC_META_KEY) === storedPublic) {
          setMeta(store, VAPID_PRIVATE_META_KEY, upgraded);
          wrap.deleteManagedWrapKey();
        }
      },
    );
    const plainPrivate = new TextDecoder().decode(plainBytes);
    const validated = getVapidConfig({
      VAPID_PUBLIC_KEY: storedPublic,
      VAPID_PRIVATE_KEY: plainPrivate,
      VAPID_SUBJECT: subject,
    });
    if (!validated) {
      throw new Error('Decrypted VAPID private key is invalid');
    }
    return { ...validated, source: 'managed' };
  }

  // Legacy plaintext private key in AccountDO.meta: validate and transparently re-wrap in place.
  const validated = getVapidConfig({
    VAPID_PUBLIC_KEY: storedPublic,
    VAPID_PRIVATE_KEY: storedPrivate,
    VAPID_SUBJECT: subject,
  });
  if (!validated) return null;

  const wrapped = await wrap.wrapCombined(
    utf8(validated.privateKey),
    vapidPrivateAad(validated.publicKey),
    store.env,
  );
  store.storage.transactionSync(() => {
    const currentPub = getMeta(store, VAPID_PUBLIC_META_KEY);
    const currentPriv = getMeta(store, VAPID_PRIVATE_META_KEY);
    if (currentPub === storedPublic && currentPriv === storedPrivate) {
      setMeta(store, VAPID_PRIVATE_META_KEY, wrapped);
    }
  });
  return { ...validated, source: 'managed' };
}

export function deriveDefaultVapidSubject(
  store: AccountStore,
  requestOrigin?: string | null,
): string {
  return resolveVapidSubject({
    env: store.env,
    storedMailDomain: getMeta(store, 'domain'),
    storedCustomDomain: getMeta(store, 'custom_domain'),
    customDomainClearedEnv: getMeta(store, 'custom_domain_cleared_env'),
    requestOrigin,
  });
}

async function resolveOrGenerateManagedVapid(
  store: AccountStore,
  requestOrigin?: string | null,
): Promise<ResolvedVapidRecord> {
  const fromEnv = getVapidConfig(store.env);
  if (fromEnv) {
    return { ...fromEnv, source: 'env' };
  }

  const subject = deriveDefaultVapidSubject(store, requestOrigin);
  const wrap = createVapidWrapManager(store);
  const storedPublic = getMeta(store, VAPID_PUBLIC_META_KEY);
  const storedPrivate = getMeta(store, VAPID_PRIVATE_META_KEY);
  if (storedPublic && storedPrivate) {
    const loaded = await loadOrUpgradeStoredVapid(store, wrap, storedPublic, storedPrivate, subject);
    if (loaded) return loaded;
  }

  const pair = (await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const rawPub = new Uint8Array(
    (await crypto.subtle.exportKey('raw', pair.publicKey)) as ArrayBuffer,
  );
  const jwk = (await crypto.subtle.exportKey('jwk', pair.privateKey)) as JsonWebKey;
  if (!jwk.d) {
    throw new Error('Failed to export generated VAPID P-256 private key');
  }
  const generatedPublicKey = bytesToBase64Url(rawPub);
  const generatedPrivateKey = jwk.d;
  const wrappedPrivateKey = await wrap.wrapCombined(
    utf8(generatedPrivateKey),
    vapidPrivateAad(generatedPublicKey),
    store.env,
  );

  const raced = store.storage.transactionSync(
    (): { publicKey: string; storedPrivate: string } | null => {
      const existingPub = getMeta(store, VAPID_PUBLIC_META_KEY);
      const existingPriv = getMeta(store, VAPID_PRIVATE_META_KEY);
      if (existingPub && existingPriv) {
        return { publicKey: existingPub, storedPrivate: existingPriv };
      }
      setMeta(store, VAPID_PUBLIC_META_KEY, generatedPublicKey);
      setMeta(store, VAPID_PRIVATE_META_KEY, wrappedPrivateKey);
      return null;
    },
  );

  if (raced) {
    const resolved = await loadOrUpgradeStoredVapid(
      store,
      wrap,
      raced.publicKey,
      raced.storedPrivate,
      subject,
    );
    if (resolved) return resolved;
    store.storage.transactionSync(() => {
      setMeta(store, VAPID_PUBLIC_META_KEY, generatedPublicKey);
      setMeta(store, VAPID_PRIVATE_META_KEY, wrappedPrivateKey);
    });
  }

  return {
    publicKey: generatedPublicKey,
    privateKey: generatedPrivateKey,
    subject,
    source: 'managed',
  };
}

export async function ensureVapidRecord(
  store: AccountStore,
  requestOrigin?: string | null,
): Promise<ResolvedVapidRecord> {
  const fromEnv = getVapidConfig(store.env);
  if (fromEnv) {
    return { ...fromEnv, source: 'env' };
  }
  const pending = inFlightByStore.get(store);
  if (pending) {
    const resolved = await pending;
    return { ...resolved, subject: deriveDefaultVapidSubject(store, requestOrigin) };
  }

  const task = resolveOrGenerateManagedVapid(store, requestOrigin).finally(() => {
    inFlightByStore.delete(store);
  });
  inFlightByStore.set(store, task);
  return task;
}

export async function getVapidPublicResponse(
  store: AccountStore,
  requestOrigin?: string | null,
): Promise<Response> {
  const record = await ensureVapidRecord(store, requestOrigin);
  return internalJson({
    publicKey: record.publicKey,
    subject: record.subject,
    source: record.source,
  });
}

export async function getVapidInternalResponse(
  store: AccountStore,
  requestOrigin?: string | null,
): Promise<Response> {
  const record = await ensureVapidRecord(store, requestOrigin);
  return internalJson(record);
}
