import { base64ToBytes, bytesToBase64, randomBytes, utf8 } from '@clavis/shared';
import type { Env } from '../env';
import type { DoSql } from './do-sql';
import { resolveGatewayKekSecret } from './secret-env';

export const WRAPPED_PREFIX = 'wrapped:v1:';
export const MANAGED_PREFIX = 'managed:v1:';
const DEV_FALLBACK_KEK = 'clavis-dev-fallback:local';

export type TransactionStorage = Pick<DurableObjectStorage, 'transactionSync'>;

export interface EnvelopeWrapConfig {
  metaTable: 'gateway_meta' | 'meta';
  managedMetaKey: string;
  domainSep: string;
  sql: DoSql;
  storage?: TransactionStorage;
  /** Label used in fail-closed error messages when external GATEWAY_KEK is missing. */
  label?: string;
  /** Label used when a DO-managed wrapping key row is unexpectedly absent. */
  managedLabel?: string;
}

export interface WrappedEnvelopeParts {
  ivB64: string;
  ctB64: string;
  mode: 'external' | 'managed';
}

export interface UnwrapPartsInput {
  ivB64: string;
  ctB64: string;
  isManaged: boolean;
  aad: Uint8Array<ArrayBuffer>;
  env: Pick<Env, 'GATEWAY_KEK' | 'ENVIRONMENT'>;
  onUpgrade?: (upgraded: { ivB64: string; ctB64: string }) => void;
}

/**
 * Canonical AES-256-GCM envelope key wrapping manager shared by GatewayDO (`SecretBox`)
 * and AccountDO (`OidcKeyManager`).
 *
 * Security invariants:
 * - Uses external `env.GATEWAY_KEK` (or local dev/test fallback in non-prod) when present.
 * - Auto-provisions a 256-bit DO-managed wrapping key inside `transactionSync` for
 *   zero-configuration production deploys without `GATEWAY_KEK`.
 * - Performs transparent one-way upgrade (`managed:v1:` -> external) inside `transactionSync`
 *   once an external `GATEWAY_KEK` is configured, and fails closed if an external key is removed.
 */
export class EnvelopeWrapManager {
  private readonly metaTable: 'gateway_meta' | 'meta';
  private readonly managedMetaKey: string;
  private readonly domainSep: string;
  private readonly sql: DoSql;
  private readonly storage?: TransactionStorage;
  private readonly label: string;
  private readonly managedLabel: string;

  constructor(config: EnvelopeWrapConfig) {
    this.metaTable = config.metaTable;
    this.managedMetaKey = config.managedMetaKey;
    this.domainSep = config.domainSep;
    this.sql = config.sql;
    this.storage = config.storage;
    this.label = config.label ?? 'envelope keys';
    this.managedLabel = config.managedLabel ?? 'envelope';
  }

  runTx<T>(fn: () => T): T {
    return this.storage ? this.storage.transactionSync(fn) : fn();
  }

  private async deriveExternalWrapKey(material: string): Promise<CryptoKey> {
    const derived = await crypto.subtle.digest(
      'SHA-256',
      utf8(`${this.domainSep}:${material}`),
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
    const b64 = this.runTx(() => {
      const existing = this.sql.getMeta(this.metaTable, this.managedMetaKey);
      if (existing) return existing;
      const encoded = bytesToBase64(randomBytes(32));
      this.sql.setMeta(this.metaTable, this.managedMetaKey, encoded);
      return encoded;
    });
    return this.importRawWrapKey(base64ToBytes(b64));
  }

  private async loadExistingManagedWrapKey(): Promise<CryptoKey> {
    const existing = this.sql.getMeta(this.metaTable, this.managedMetaKey);
    if (!existing) {
      throw new Error(`Managed ${this.managedLabel} wrapping key is missing`);
    }
    return this.importRawWrapKey(base64ToBytes(existing));
  }

  deleteManagedWrapKey(): void {
    this.sql.deleteMeta(this.metaTable, this.managedMetaKey);
  }

  async wrapParts(
    plaintext: Uint8Array<ArrayBuffer>,
    aad: Uint8Array<ArrayBuffer>,
    env: Pick<Env, 'GATEWAY_KEK' | 'ENVIRONMENT'>,
  ): Promise<WrappedEnvelopeParts> {
    const { configured, hasExternal, isNonProd } = await resolveGatewayKekSecret(env);
    const useExternalOrDev = hasExternal || isNonProd;
    const wrapKey = useExternalOrDev
      ? await this.deriveExternalWrapKey(configured || DEV_FALLBACK_KEK)
      : await this.loadOrCreateManagedWrapKey();
    const iv = randomBytes(12);
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
      wrapKey,
      plaintext,
    );
    return {
      ivB64: bytesToBase64(iv),
      ctB64: bytesToBase64(new Uint8Array(ct)),
      mode: useExternalOrDev ? 'external' : 'managed',
    };
  }

  async wrapCombined(
    plaintext: Uint8Array<ArrayBuffer>,
    aad: Uint8Array<ArrayBuffer>,
    env: Pick<Env, 'GATEWAY_KEK' | 'ENVIRONMENT'>,
  ): Promise<string> {
    const wrapped = await this.wrapParts(plaintext, aad, env);
    const prefix = wrapped.mode === 'external' ? WRAPPED_PREFIX : MANAGED_PREFIX;
    return `${prefix}${wrapped.ivB64}.${wrapped.ctB64}`;
  }

  async unwrapParts(input: UnwrapPartsInput): Promise<Uint8Array<ArrayBuffer>> {
    const { configured, hasExternal, isNonProd } = await resolveGatewayKekSecret(input.env);
    if (input.isManaged) {
      const managedKey = await this.loadExistingManagedWrapKey();
      const plainBuf = await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: base64ToBytes(input.ivB64),
          additionalData: input.aad,
          tagLength: 128,
        },
        managedKey,
        base64ToBytes(input.ctB64),
      );
      const plain = new Uint8Array(plainBuf);
      if (hasExternal && configured && input.onUpgrade) {
        const externalKey = await this.deriveExternalWrapKey(configured);
        const newIv = randomBytes(12);
        const newCt = await crypto.subtle.encrypt(
          { name: 'AES-GCM', iv: newIv, additionalData: input.aad, tagLength: 128 },
          externalKey,
          plain,
        );
        const upgraded = {
          ivB64: bytesToBase64(newIv),
          ctB64: bytesToBase64(new Uint8Array(newCt)),
        };
        this.runTx(() => input.onUpgrade!(upgraded));
      }
      return plain;
    }

    if (!hasExternal && !isNonProd) {
      throw new Error(
        `Existing ${this.label} are wrapped with an external GATEWAY_KEK secret; restore GATEWAY_KEK (>=32 characters) to unlock.`,
      );
    }
    const wrapKey = await this.deriveExternalWrapKey(configured || DEV_FALLBACK_KEK);
    const plainBuf = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: base64ToBytes(input.ivB64),
        additionalData: input.aad,
        tagLength: 128,
      },
      wrapKey,
      base64ToBytes(input.ctB64),
    );
    return new Uint8Array(plainBuf);
  }

  async unwrapCombined(
    encoded: string,
    aad: Uint8Array<ArrayBuffer>,
    env: Pick<Env, 'GATEWAY_KEK' | 'ENVIRONMENT'>,
    onUpgrade?: (upgradedCombined: string) => void,
  ): Promise<Uint8Array<ArrayBuffer>> {
    let isManaged: boolean;
    let payload: string;
    if (encoded.startsWith(WRAPPED_PREFIX)) {
      isManaged = false;
      payload = encoded.slice(WRAPPED_PREFIX.length);
    } else if (encoded.startsWith(MANAGED_PREFIX)) {
      isManaged = true;
      payload = encoded.slice(MANAGED_PREFIX.length);
    } else {
      throw new Error('Malformed wrapped gateway KEK');
    }

    const dot = payload.indexOf('.');
    if (dot <= 0 || dot === payload.length - 1) {
      throw new Error('Malformed wrapped gateway KEK');
    }

    return this.unwrapParts({
      ivB64: payload.slice(0, dot),
      ctB64: payload.slice(dot + 1),
      isManaged,
      aad,
      env,
      onUpgrade: onUpgrade
        ? ({ ivB64, ctB64 }) => onUpgrade(`${WRAPPED_PREFIX}${ivB64}.${ctB64}`)
        : undefined,
    });
  }
}
