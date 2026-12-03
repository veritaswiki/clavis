import { base64ToBytes, bytesToBase64, randomBytes, utf8 } from '@clavis/shared';
import type { Env } from '../../env';
import type { DoSql } from '../../lib/do-sql';
import { resolveGatewayKekSecret } from '../../lib/secret-env';
import type { CredentialRow } from './types';

const WRAPPED_PREFIX = 'wrapped:v1:';
const MANAGED_PREFIX = 'managed:v1:';
const MANAGED_WRAP_META_KEY = 'gateway_wrap_key_v1';

/**
 * Envelope encryption box for GatewayDO credentials at rest.
 *
 * Wraps the per-DO AES-256-GCM Key Encryption Key (KEK) under `env.GATEWAY_KEK`
 * when configured, or automatically generates and persists a random 256-bit
 * DO-managed wrapping key for zero-configuration one-click Cloudflare deploys.
 * Adding `env.GATEWAY_KEK` later transparently upgrades managed keys to external
 * wrapping without data loss; removing an external `env.GATEWAY_KEK` fails closed.
 */
export class SecretBox {
  private kekCache: CryptoKey | null = null;
  private kekPromise: Promise<CryptoKey> | null = null;

  constructor(
    private readonly sql: DoSql,
    private readonly env: Env,
  ) {}

  private async deriveExternalWrapKey(material: string): Promise<CryptoKey> {
    const derived = await crypto.subtle.digest(
      'SHA-256',
      utf8(`clavis:gateway-kek-wrap:v1:${material}`),
    );
    return crypto.subtle.importKey('raw', derived, { name: 'AES-GCM', length: 256 }, false, [
      'encrypt',
      'decrypt',
    ]);
  }

  private async importRawWrapKey(raw: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
    return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, [
      'encrypt',
      'decrypt',
    ]);
  }

  private async loadOrCreateManagedWrapKey(): Promise<CryptoKey> {
    const existing = this.sql.one<{ value: string }>(
      'SELECT value FROM gateway_meta WHERE key = ?',
      MANAGED_WRAP_META_KEY,
    )?.value;
    if (existing) {
      return this.importRawWrapKey(base64ToBytes(existing));
    }
    const raw = randomBytes(32);
    this.sql.exec(
      'INSERT OR REPLACE INTO gateway_meta (key, value) VALUES (?, ?)',
      MANAGED_WRAP_META_KEY,
      bytesToBase64(raw),
    );
    return this.importRawWrapKey(raw);
  }

  private async wrapAndPersistKek(
    rawKekBytes: Uint8Array<ArrayBuffer>,
    wrapAad: Uint8Array<ArrayBuffer>,
    prefix: typeof WRAPPED_PREFIX | typeof MANAGED_PREFIX,
    wrapKey: CryptoKey,
  ): Promise<void> {
    const iv = randomBytes(12);
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: wrapAad, tagLength: 128 },
      wrapKey,
      rawKekBytes,
    );
    this.sql.exec(
      'INSERT OR REPLACE INTO gateway_meta (key, value) VALUES (?, ?)',
      'gateway_kek_v1',
      `${prefix}${bytesToBase64(iv)}.${bytesToBase64(new Uint8Array(ct))}`,
    );
  }

  private async unwrapKek(
    encoded: string,
    wrapAad: Uint8Array<ArrayBuffer>,
    wrapKey: CryptoKey,
  ): Promise<Uint8Array<ArrayBuffer>> {
    const dot = encoded.indexOf('.');
    if (dot <= 0 || dot === encoded.length - 1) {
      throw new Error('Malformed wrapped gateway KEK');
    }
    const iv = base64ToBytes(encoded.slice(0, dot));
    const ct = base64ToBytes(encoded.slice(dot + 1));
    const unwrapped = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: wrapAad, tagLength: 128 },
      wrapKey,
      ct,
    );
    return new Uint8Array(unwrapped);
  }

  private async getKek(): Promise<CryptoKey> {
    if (this.kekCache) return this.kekCache;
    if (!this.kekPromise) {
      this.kekPromise = this.loadOrCreateKek().then(
        (key) => {
          this.kekCache = key;
          return key;
        },
        (error) => {
          this.kekPromise = null;
          throw error;
        },
      );
    }
    return this.kekPromise;
  }

  private async loadOrCreateKek(): Promise<CryptoKey> {
    const { configured, hasExternal, isNonProd } = await resolveGatewayKekSecret(this.env);
    const wrapAad = utf8('clavis:gateway-kek:v1');
    const stored = this.sql.one<{ value: string }>(
      'SELECT value FROM gateway_meta WHERE key = ?',
      'gateway_kek_v1',
    )?.value;

    let rawKekBytes: Uint8Array<ArrayBuffer>;
    if (!stored) {
      rawKekBytes = randomBytes(32);
      if (hasExternal || isNonProd) {
        const wrapKey = await this.deriveExternalWrapKey(configured || 'clavis-dev-fallback:local');
        await this.wrapAndPersistKek(rawKekBytes, wrapAad, WRAPPED_PREFIX, wrapKey);
      } else {
        const wrapKey = await this.loadOrCreateManagedWrapKey();
        await this.wrapAndPersistKek(rawKekBytes, wrapAad, MANAGED_PREFIX, wrapKey);
      }
    } else if (stored.startsWith(WRAPPED_PREFIX)) {
      if (!hasExternal && !isNonProd) {
        throw new Error(
          'Existing Gateway credentials are wrapped with an external GATEWAY_KEK secret; restore GATEWAY_KEK (>=32 characters) to unlock.',
        );
      }
      const wrapKey = await this.deriveExternalWrapKey(configured || 'clavis-dev-fallback:local');
      rawKekBytes = await this.unwrapKek(stored.slice(WRAPPED_PREFIX.length), wrapAad, wrapKey);
    } else if (stored.startsWith(MANAGED_PREFIX)) {
      const managedB64 = this.sql.one<{ value: string }>(
        'SELECT value FROM gateway_meta WHERE key = ?',
        MANAGED_WRAP_META_KEY,
      )?.value;
      if (!managedB64) {
        throw new Error('Managed Gateway wrapping key is missing');
      }
      const managedWrapKey = await this.importRawWrapKey(base64ToBytes(managedB64));
      rawKekBytes = await this.unwrapKek(
        stored.slice(MANAGED_PREFIX.length),
        wrapAad,
        managedWrapKey,
      );
      if (hasExternal && configured) {
        // Transparent one-way upgrade to external secret isolation once GATEWAY_KEK is provided.
        const externalWrapKey = await this.deriveExternalWrapKey(configured);
        await this.wrapAndPersistKek(rawKekBytes, wrapAad, WRAPPED_PREFIX, externalWrapKey);
        this.sql.exec('DELETE FROM gateway_meta WHERE key = ?', MANAGED_WRAP_META_KEY);
      }
    } else {
      // Legacy unwrapped KEK in a local dev DB: immediately migrate to wrapped form
      rawKekBytes = base64ToBytes(stored);
      if (hasExternal || isNonProd) {
        const wrapKey = await this.deriveExternalWrapKey(configured || 'clavis-dev-fallback:local');
        await this.wrapAndPersistKek(rawKekBytes, wrapAad, WRAPPED_PREFIX, wrapKey);
      } else {
        const wrapKey = await this.loadOrCreateManagedWrapKey();
        await this.wrapAndPersistKek(rawKekBytes, wrapAad, MANAGED_PREFIX, wrapKey);
      }
    }

    return crypto.subtle.importKey(
      'raw',
      rawKekBytes,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
  }

  async encryptSecret(
    credentialId: string,
    service: string,
    plaintext: string,
  ): Promise<{ ciphertext: string; iv: string }> {
    const kek = await this.getKek();
    const iv = randomBytes(12);
    const aad = utf8(`clavis:gateway-secret:v1:${credentialId}:${service}`);
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
      kek,
      utf8(plaintext),
    );
    return {
      ciphertext: bytesToBase64(new Uint8Array(ct)),
      iv: bytesToBase64(iv),
    };
  }

  async decryptSecret(row: CredentialRow): Promise<string> {
    const kek = await this.getKek();
    const aad = utf8(`clavis:gateway-secret:v1:${row.id}:${row.service}`);
    const plain = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: base64ToBytes(row.secret_iv),
        additionalData: aad,
        tagLength: 128,
      },
      kek,
      base64ToBytes(row.secret_ciphertext),
    );
    return new TextDecoder().decode(plain);
  }
}
