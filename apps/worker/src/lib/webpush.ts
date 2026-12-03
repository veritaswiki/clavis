import {
  base64UrlToBytes,
  bytesToBase64Url,
  concatBytes,
  isIpAddress,
  isPrivateOrReservedHost,
  matchesDomainWhitelist,
  randomBytes,
  utf8,
  type PushTestResultDTO,
} from '@clavis/shared';
import type { Env } from '../env';
import { getAccountStub } from './account';
import { doJson } from './do';

export interface StoredPushSubscription {
  id: string;
  endpoint: string;
  endpointHost: string;
  p256dh: string;
  auth: string;
}

export interface WebPushPayload {
  title: string;
  body: string;
  url: string;
  tag: string;
}

export interface VapidConfig {
  publicKey: string;
  privateKey: string;
  subject: string;
}

const ALLOWED_PUSH_DOMAINS: readonly string[] = [
  'fcm.googleapis.com',
  'android.googleapis.com',
  'updates.push.services.mozilla.com',
  'web.push.apple.com',
  '*.push.apple.com',
  '*.push.services.mozilla.com',
  '*.notify.windows.com',
  '*.wns.windows.com',
  '*.push.samsungosp.com',
];

/**
 * Strictly canonicalize and validate a Web Push subscription endpoint (F7).
 * Rejects non-HTTPS, credentials, non-443 ports, raw IPv4/IPv6/numeric literals
 * (including bracketed IPv6 loopback `[::1]`, private/link-local/metadata IPs),
 * and any host outside the reviewed browser Web Push provider allowlist.
 */
export function validatePushEndpoint(
  endpoint: string,
): { ok: true; url: URL; host: string } | { ok: false; error: string } {
  const trimmed = endpoint.trim();
  if (!trimmed || trimmed.length > 2048) {
    return { ok: false, error: 'Push endpoint URL is missing or too long' };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: 'Push endpoint is not a valid URL' };
  }
  if (parsed.protocol !== 'https:') {
    return { ok: false, error: 'Push endpoint must use HTTPS' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: 'Push endpoint must not include credentials' };
  }
  if (parsed.port !== '' && parsed.port !== '443') {
    return { ok: false, error: 'Push endpoint must use standard HTTPS port 443' };
  }
  const rawHost = parsed.hostname.toLowerCase();
  const unbracketed = rawHost.replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (
    !unbracketed ||
    rawHost.startsWith('[') ||
    unbracketed.includes(':') ||
    isIpAddress(rawHost) ||
    isIpAddress(unbracketed) ||
    isPrivateOrReservedHost(rawHost) ||
    /^\d+(\.\d+)*$/.test(unbracketed)
  ) {
    return { ok: false, error: 'Push endpoint must use a public push-provider hostname, not an IP address' };
  }
  if (!matchesDomainWhitelist(unbracketed, ALLOWED_PUSH_DOMAINS)) {
    return {
      ok: false,
      error: 'Push endpoint host is not a supported browser Web Push provider',
    };
  }
  return { ok: true, url: parsed, host: unbracketed };
}

export const DEFAULT_VAPID_SUBJECT = 'https://clavis.example';

const RESERVED_VAPID_SUFFIXES = ['.local', '.localhost', '.internal', '.lan', '.home.arpa'];

export function normalizeVapidDomain(raw: string | null | undefined): string | null {
  const value = raw?.trim().toLowerCase().replace(/\.$/, '') ?? '';
  if (!value || !value.includes('.') || /[/?#:@\s]/.test(value)) return null;
  if (value === 'localhost' || /^\d{1,3}(\.\d{1,3}){3}$/.test(value)) return null;
  if (RESERVED_VAPID_SUFFIXES.some((suffix) => value.endsWith(suffix))) return null;
  return value;
}

export function normalizeVapidOrigin(raw: string | null | undefined): string | null {
  const value = raw?.trim() ?? '';
  if (!value) return null;
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password) return null;
  if (!normalizeVapidDomain(parsed.hostname)) return null;
  return parsed.origin;
}

export function getVapidConfig(
  env: Pick<
    Env,
    'VAPID_PUBLIC_KEY' | 'VAPID_PRIVATE_KEY' | 'VAPID_SUBJECT' | 'MAIL_DOMAIN' | 'APP_DOMAIN' | 'CUSTOM_DOMAIN'
  >,
): VapidConfig | null {
  const publicKey = env.VAPID_PUBLIC_KEY?.trim() ?? '';
  const privateKey = env.VAPID_PRIVATE_KEY?.trim() ?? '';
  if (!publicKey || !privateKey) return null;
  try {
    const pub = base64UrlToBytes(publicKey);
    const priv = base64UrlToBytes(privateKey);
    if (pub.length !== 65 || pub[0] !== 0x04 || priv.length !== 32) return null;
  } catch {
    return null;
  }
  const explicit = env.VAPID_SUBJECT?.trim();
  const mailDomain = normalizeVapidDomain(env.MAIL_DOMAIN);
  const customDomain = normalizeVapidDomain(env.APP_DOMAIN) || normalizeVapidDomain(env.CUSTOM_DOMAIN);
  const rawSubject =
    explicit ||
    (mailDomain ? `mailto:noreply@${mailDomain}` : null) ||
    (customDomain ? `https://${customDomain}` : null) ||
    DEFAULT_VAPID_SUBJECT;
  const subject =
    rawSubject.startsWith('mailto:') || rawSubject.startsWith('https://')
      ? rawSubject
      : `mailto:${rawSubject}`;
  return { publicKey, privateKey, subject };
}

export function isWebPushConfigured(
  env: Pick<
    Env,
    'VAPID_PUBLIC_KEY' | 'VAPID_PRIVATE_KEY' | 'VAPID_SUBJECT' | 'MAIL_DOMAIN' | 'APP_DOMAIN' | 'CUSTOM_DOMAIN'
  >,
): boolean {
  return getVapidConfig(env) !== null;
}

/**
 * Resolve VAPID configuration from explicit Worker Secrets if provided,
 * falling back to AccountDO's auto-generated P-256 keypair so Web Push works
 * out of the box on zero-configuration one-click Cloudflare deploys.
 */
export async function resolveVapidConfig(
  env: Env,
  requestOrigin?: string | null,
): Promise<VapidConfig | null> {
  const fromEnv = getVapidConfig(env);
  if (fromEnv) return fromEnv;
  try {
    const suffix = requestOrigin ? `?origin=${encodeURIComponent(requestOrigin)}` : '';
    const managed = await doJson<VapidConfig>(getAccountStub(env), `/push/vapid/internal${suffix}`);
    return getVapidConfig({
      VAPID_PUBLIC_KEY: managed.publicKey,
      VAPID_PRIVATE_KEY: managed.privateKey,
      VAPID_SUBJECT: managed.subject,
    });
  } catch {
    return null;
  }
}

export async function resolveVapidPublicKey(
  env: Env,
  requestOrigin?: string | null,
): Promise<string | null> {
  const fromEnv = getVapidConfig(env);
  if (fromEnv) return fromEnv.publicKey;
  try {
    const suffix = requestOrigin ? `?origin=${encodeURIComponent(requestOrigin)}` : '';
    const managed = await doJson<{ publicKey?: string }>(getAccountStub(env), `/push/vapid${suffix}`);
    return typeof managed.publicKey === 'string' && managed.publicKey.length > 0
      ? managed.publicKey
      : null;
  } catch {
    return null;
  }
}

function toView(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(bytes.length));
  out.set(bytes);
  return out;
}

async function hmacSha256(keyBytes: Uint8Array, data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const key = await crypto.subtle.importKey(
    'raw',
    toView(keyBytes),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, toView(data));
  return new Uint8Array(sig);
}

async function hkdfExtract(salt: Uint8Array, ikm: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  return hmacSha256(salt, ikm);
}

async function hkdfExpand(
  prk: Uint8Array,
  info: Uint8Array,
  length: number,
): Promise<Uint8Array<ArrayBuffer>> {
  if (length > 32) throw new Error('HKDF expand length exceeds 32 bytes');
  const full = await hmacSha256(prk, concatBytes(info, new Uint8Array([0x01])));
  return toView(full.subarray(0, length));
}

/** Build RFC 8292 `Authorization: vapid t=<jwt>, k=<pubkey>` header. */
export async function buildVapidAuthorization(
  endpoint: string,
  vapid: VapidConfig,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<string> {
  const audience = new URL(endpoint).origin;
  const pubBytes = base64UrlToBytes(vapid.publicKey);
  const x = bytesToBase64Url(pubBytes.subarray(1, 33));
  const y = bytesToBase64Url(pubBytes.subarray(33, 65));

  const signingKey = await crypto.subtle.importKey(
    'jwk',
    {
      kty: 'EC',
      crv: 'P-256',
      x,
      y,
      d: vapid.privateKey,
      ext: false,
    },
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );

  const headerB64 = bytesToBase64Url(utf8(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const payloadB64 = bytesToBase64Url(
    utf8(
      JSON.stringify({
        aud: audience,
        exp: nowSec + 12 * 60 * 60,
        sub: vapid.subject,
      }),
    ),
  );
  const signingInput = `${headerB64}.${payloadB64}`;
  const sigBuf = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    signingKey,
    utf8(signingInput),
  );
  const jwt = `${signingInput}.${bytesToBase64Url(new Uint8Array(sigBuf))}`;
  return `vapid t=${jwt}, k=${vapid.publicKey}`;
}

/** Encrypt a Web Push message body using RFC 8291 (`aes128gcm`). */
export async function encryptWebPushPayload(
  payload: WebPushPayload,
  subscriberP256dhB64Url: string,
  subscriberAuthB64Url: string,
): Promise<Uint8Array<ArrayBuffer>> {
  const uaPub = base64UrlToBytes(subscriberP256dhB64Url);
  const authSecret = base64UrlToBytes(subscriberAuthB64Url);
  if (uaPub.length !== 65 || uaPub[0] !== 0x04) {
    throw new Error('Invalid subscriber p256dh key');
  }
  if (authSecret.length !== 16) {
    throw new Error('Invalid subscriber auth secret');
  }

  const uaPubKey = await crypto.subtle.importKey(
    'raw',
    uaPub,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );

  const ephemeral = (await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  )) as CryptoKeyPair;
  const asPub = new Uint8Array(
    (await crypto.subtle.exportKey('raw', ephemeral.publicKey)) as ArrayBuffer,
  );
  const ecdhBits = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: uaPubKey } as unknown as SubtleCryptoDeriveKeyAlgorithm,
    ephemeral.privateKey,
    256,
  );
  const ecdhSecret = new Uint8Array(ecdhBits);

  const prkKey = await hkdfExtract(authSecret, ecdhSecret);
  const keyInfo = concatBytes(utf8('WebPush: info\0'), uaPub, asPub);
  const ikm = await hkdfExpand(prkKey, keyInfo, 32);

  const salt = randomBytes(16);
  const prk = await hkdfExtract(salt, ikm);
  const cek = await hkdfExpand(prk, utf8('Content-Encoding: aes128gcm\0'), 16);
  const nonce = await hkdfExpand(prk, utf8('Content-Encoding: nonce\0'), 12);

  const plaintextRecord = concatBytes(utf8(JSON.stringify(payload)), new Uint8Array([0x02]));
  const aesKey = await crypto.subtle.importKey('raw', cek, { name: 'AES-GCM' }, false, ['encrypt']);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, tagLength: 128 },
      aesKey,
      plaintextRecord,
    ),
  );

  // RFC 8188 coding header: salt(16) || rs(uint32be = 4096) || idlen(1 = 65) || asPub(65)
  const rsBytes = new Uint8Array(4);
  new DataView(rsBytes.buffer).setUint32(0, 4096, false);
  const header = concatBytes(salt, rsBytes, new Uint8Array([asPub.length]), asPub);
  return concatBytes(header, ciphertext);
}

/**
 * RFC 8291 (`aes128gcm`) decryptor used for end-to-end cryptographic
 * verification of encrypted Web Push deliveries.
 */
export async function decryptWebPushPayload(
  encryptedBody: Uint8Array,
  subscriberPrivateKey: CryptoKey,
  subscriberPublicKeyRaw: Uint8Array,
  subscriberAuthSecret: Uint8Array,
): Promise<WebPushPayload> {
  if (encryptedBody.length < 86 + 17) {
    throw new Error('Encrypted Web Push payload is too short');
  }
  const salt = encryptedBody.subarray(0, 16);
  const idLen = encryptedBody[20]!;
  if (idLen !== 65) throw new Error('Unexpected sender public key length');
  const asPub = encryptedBody.subarray(21, 21 + idLen);
  const ciphertext = encryptedBody.subarray(21 + idLen);

  const asPubKey = await crypto.subtle.importKey(
    'raw',
    toView(asPub),
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
  const ecdhBits = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: asPubKey } as unknown as SubtleCryptoDeriveKeyAlgorithm,
    subscriberPrivateKey,
    256,
  );
  const prkKey = await hkdfExtract(subscriberAuthSecret, new Uint8Array(ecdhBits));
  const keyInfo = concatBytes(utf8('WebPush: info\0'), subscriberPublicKeyRaw, asPub);
  const ikm = await hkdfExpand(prkKey, keyInfo, 32);

  const prk = await hkdfExtract(salt, ikm);
  const cek = await hkdfExpand(prk, utf8('Content-Encoding: aes128gcm\0'), 16);
  const nonce = await hkdfExpand(prk, utf8('Content-Encoding: nonce\0'), 12);

  const aesKey = await crypto.subtle.importKey('raw', cek, { name: 'AES-GCM' }, false, ['decrypt']);
  const plainBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: nonce, tagLength: 128 },
    aesKey,
    toView(ciphertext),
  );
  const plain = new Uint8Array(plainBuf);
  let end = plain.length;
  while (end > 0 && plain[end - 1] === 0x00) end -= 1;
  if (end === 0 || plain[end - 1] !== 0x02) {
    throw new Error('Invalid RFC 8188 record delimiter');
  }
  return JSON.parse(new TextDecoder().decode(plain.subarray(0, end - 1))) as WebPushPayload;
}

/** Send one encrypted, VAPID-signed Web Push message to a subscription endpoint. */
export async function sendWebPush(
  sub: StoredPushSubscription,
  payload: WebPushPayload,
  vapid: VapidConfig,
  fetchImpl: typeof fetch = fetch,
): Promise<{ ok: boolean; status: number; expired: boolean; error: string | null }> {
  const endpointCheck = validatePushEndpoint(sub.endpoint);
  if (!endpointCheck.ok) {
    return { ok: false, status: 400, expired: false, error: endpointCheck.error };
  }
  const [authorization, body] = await Promise.all([
    buildVapidAuthorization(endpointCheck.url.toString(), vapid),
    encryptWebPushPayload(payload, sub.p256dh, sub.auth),
  ]);
  const response = await fetchImpl(endpointCheck.url.toString(), {
    method: 'POST',
    redirect: 'manual',
    headers: {
      Authorization: authorization,
      'Content-Type': 'application/octet-stream',
      'Content-Encoding': 'aes128gcm',
      TTL: '300',
      Urgency: 'high',
    },
    body,
  });
  if (response.status >= 300 && response.status < 400) {
    return {
      ok: false,
      status: response.status,
      expired: false,
      error: `Push service redirect rejected (HTTP ${response.status})`,
    };
  }
  if (response.status >= 200 && response.status < 300) {
    return { ok: true, status: response.status, expired: false, error: null };
  }
  const expired = response.status === 404 || response.status === 410;
  const text = await response.text().catch(() => '');
  return {
    ok: false,
    status: response.status,
    expired,
    error: `HTTP ${response.status}${text ? `: ${text.slice(0, 120)}` : ''}`,
  };
}

/**
 * Deliver an encrypted Web Push notification to all registered owner devices,
 * updating delivery verification state and pruning expired (404/410) endpoints.
 */
export async function deliverWebPushToOwner(
  env: Env,
  payload: WebPushPayload,
  fetchImpl: typeof fetch = fetch,
  requestOrigin?: string | null,
): Promise<PushTestResultDTO> {
  const account = getAccountStub(env);
  const subs = await doJson<StoredPushSubscription[]>(account, '/push/subscriptions/internal');
  if (subs.length === 0) {
    return {
      attempted: 0,
      delivered: 0,
      removedExpired: 0,
      errors: [],
    };
  }
  const vapid = await resolveVapidConfig(env, requestOrigin);
  if (!vapid) {
    return {
      attempted: 0,
      delivered: 0,
      removedExpired: 0,
      errors: ['VAPID keys could not be initialized'],
    };
  }
  let delivered = 0;
  let removedExpired = 0;
  const errors: string[] = [];

  for (const sub of subs) {
    try {
      const result = await sendWebPush(sub, payload, vapid, fetchImpl);
      if (result.ok) {
        delivered += 1;
        await doJson(account, `/push/subscriptions/${encodeURIComponent(sub.id)}/delivery`, {
          method: 'POST',
          body: JSON.stringify({ ok: true }),
        }).catch(() => undefined);
      } else if (result.expired) {
        removedExpired += 1;
        await doJson(account, `/push/subscriptions/${encodeURIComponent(sub.id)}`, {
          method: 'DELETE',
        }).catch(() => undefined);
        errors.push(`${sub.endpointHost}: expired (${result.status}), removed`);
      } else {
        errors.push(`${sub.endpointHost}: ${result.error ?? `HTTP ${result.status}`}`);
        await doJson(account, `/push/subscriptions/${encodeURIComponent(sub.id)}/delivery`, {
          method: 'POST',
          body: JSON.stringify({ ok: false, error: result.error }),
        }).catch(() => undefined);
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Push network error';
      errors.push(`${sub.endpointHost}: ${message}`);
      await doJson(account, `/push/subscriptions/${encodeURIComponent(sub.id)}/delivery`, {
        method: 'POST',
        body: JSON.stringify({ ok: false, error: message }),
      }).catch(() => undefined);
    }
  }

  return {
    attempted: subs.length,
    delivered,
    removedExpired,
    errors,
  };
}
