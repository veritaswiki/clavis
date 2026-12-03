import { bytesToBase64Url } from '@clavis/shared';
import { internalJson } from '../../lib/do';
import {
  DEFAULT_VAPID_SUBJECT,
  getVapidConfig,
  normalizeVapidDomain,
  normalizeVapidOrigin,
  type VapidConfig,
} from '../../lib/webpush';
import { getMeta, setMeta, type AccountStore } from './types';

const VAPID_PUBLIC_META_KEY = 'vapid_public_key_v1';
const VAPID_PRIVATE_META_KEY = 'vapid_private_key_v1';

export interface ResolvedVapidRecord extends VapidConfig {
  source: 'env' | 'managed';
}

const inFlightByStore = new WeakMap<AccountStore, Promise<ResolvedVapidRecord>>();

export function deriveDefaultVapidSubject(
  store: AccountStore,
  requestOrigin?: string | null,
): string {
  const explicit = store.env.VAPID_SUBJECT?.trim();
  if (explicit) {
    return explicit.startsWith('mailto:') || explicit.startsWith('https://')
      ? explicit
      : `mailto:${explicit}`;
  }
  const mailDomain =
    normalizeVapidDomain(getMeta(store, 'domain')) || normalizeVapidDomain(store.env.MAIL_DOMAIN);
  if (mailDomain) return `mailto:noreply@${mailDomain}`;
  const customDomain =
    normalizeVapidDomain(getMeta(store, 'custom_domain')) ||
    normalizeVapidDomain(store.env.APP_DOMAIN) ||
    normalizeVapidDomain(store.env.CUSTOM_DOMAIN);
  if (customDomain) return `https://${customDomain}`;
  const origin = normalizeVapidOrigin(requestOrigin);
  if (origin) return origin;
  return DEFAULT_VAPID_SUBJECT;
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
  const storedPublic = getMeta(store, VAPID_PUBLIC_META_KEY);
  const storedPrivate = getMeta(store, VAPID_PRIVATE_META_KEY);
  if (storedPublic && storedPrivate) {
    const validated = getVapidConfig({
      VAPID_PUBLIC_KEY: storedPublic,
      VAPID_PRIVATE_KEY: storedPrivate,
      VAPID_SUBJECT: subject,
    });
    if (validated) {
      return { ...validated, source: 'managed' };
    }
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

  const persisted = store.storage.transactionSync(() => {
    const existingPub = getMeta(store, VAPID_PUBLIC_META_KEY);
    const existingPriv = getMeta(store, VAPID_PRIVATE_META_KEY);
    if (existingPub && existingPriv) {
      const validated = getVapidConfig({
        VAPID_PUBLIC_KEY: existingPub,
        VAPID_PRIVATE_KEY: existingPriv,
        VAPID_SUBJECT: subject,
      });
      if (validated) {
        return { publicKey: validated.publicKey, privateKey: validated.privateKey };
      }
    }
    setMeta(store, VAPID_PUBLIC_META_KEY, generatedPublicKey);
    setMeta(store, VAPID_PRIVATE_META_KEY, generatedPrivateKey);
    return { publicKey: generatedPublicKey, privateKey: generatedPrivateKey };
  });

  return { ...persisted, subject, source: 'managed' };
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
