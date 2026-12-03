import { base64ToBytes, bytesToBase64, randomBytes, utf8 } from '@clavis/shared';
import type { Env } from '../../env';
import type { DoSql } from '../../lib/do-sql';
import {
  EnvelopeWrapManager,
  MANAGED_PREFIX,
  WRAPPED_PREFIX,
  type TransactionStorage,
} from '../../lib/kek-wrap';
import type { CredentialRow } from './types';

const GATEWAY_META_TABLE = 'gateway_meta';
const KEK_META_KEY = 'gateway_kek_v1';
const MANAGED_WRAP_META_KEY = 'gateway_wrap_key_v1';
const KEK_WRAP_DOMAIN_SEP = 'clavis:gateway-kek-wrap:v1';
const KEK_WRAP_AAD = 'clavis:gateway-kek:v1';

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
  private readonly wrap: EnvelopeWrapManager;
  private kekCache: CryptoKey | null = null;
  private kekPromise: Promise<CryptoKey> | null = null;

  constructor(
    private readonly sql: DoSql,
    private readonly env: Env,
    storage?: TransactionStorage,
  ) {
    this.wrap = new EnvelopeWrapManager({
      metaTable: GATEWAY_META_TABLE,
      managedMetaKey: MANAGED_WRAP_META_KEY,
      domainSep: KEK_WRAP_DOMAIN_SEP,
      sql,
      storage,
      label: 'Gateway credentials',
      managedLabel: 'Gateway',
    });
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

  private async unwrapStoredKek(
    stored: string,
    wrapAad: Uint8Array<ArrayBuffer>,
  ): Promise<Uint8Array<ArrayBuffer>> {
    return this.wrap.unwrapCombined(stored, wrapAad, this.env, (upgraded) => {
      this.sql.setMeta(GATEWAY_META_TABLE, KEK_META_KEY, upgraded);
      this.wrap.deleteManagedWrapKey();
    });
  }

  private async loadOrCreateKek(): Promise<CryptoKey> {
    const wrapAad = utf8(KEK_WRAP_AAD);
    const stored = this.sql.getMeta(GATEWAY_META_TABLE, KEK_META_KEY);

    let rawKekBytes: Uint8Array<ArrayBuffer>;
    if (!stored) {
      const candidate = randomBytes(32);
      const encoded = await this.wrap.wrapCombined(candidate, wrapAad, this.env);
      const racedExisting = this.wrap.runTx((): string | null => {
        const current = this.sql.getMeta(GATEWAY_META_TABLE, KEK_META_KEY);
        if (current) return current;
        this.sql.setMeta(GATEWAY_META_TABLE, KEK_META_KEY, encoded);
        return null;
      });
      rawKekBytes = racedExisting
        ? await this.unwrapStoredKek(racedExisting, wrapAad)
        : candidate;
    } else if (stored.startsWith(WRAPPED_PREFIX) || stored.startsWith(MANAGED_PREFIX)) {
      rawKekBytes = await this.unwrapStoredKek(stored, wrapAad);
    } else {
      // Legacy unwrapped KEK in a local dev DB: immediately migrate to wrapped form
      rawKekBytes = base64ToBytes(stored);
      const encoded = await this.wrap.wrapCombined(rawKekBytes, wrapAad, this.env);
      this.wrap.runTx(() => {
        this.sql.setMeta(GATEWAY_META_TABLE, KEK_META_KEY, encoded);
      });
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
