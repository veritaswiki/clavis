import { base64ToBytes, bytesToBase64, randomBytes, utf8 } from '@clavis/shared';
import type { Env } from '../env';
import type { DoSql } from './do-sql';
import { resolveGatewayKekPreviousSecret, resolveGatewayKekSecret } from './secret-env';

export const WRAPPED_PREFIX = 'wrapped:v1:';
export const WRAPPED_V2_PREFIX = 'wrapped:v2:';
export const MANAGED_PREFIX = 'managed:v1:';
const KEK_HKDF_V2_SALT = 'clavis:kek-hkdf-v2';
const DEV_FALLBACK_KEK = 'clavis-dev-fallback:local';

export type TransactionStorage = Pick<DurableObjectStorage, 'transactionSync'>;
export type KekEnv = Pick<
  Env,
  'GATEWAY_KEK' | 'GATEWAY_KEK_PREVIOUS' | 'ALLOW_MANAGED_KEK' | 'ENVIRONMENT'
>;
export type EnvelopeVersion = 'v1' | 'v2';

export interface EnvelopeWrapConfig {
  metaTable: 'gateway_meta' | 'meta';
  managedMetaKey: string;
  domainSep: string;
  sql: DoSql;
  storage?: TransactionStorage;
  label?: string;
  managedLabel?: string;
  requireExternalInProd?: boolean;
}

export interface WrappedEnvelopeParts {
  ivB64: string;
  ctB64: string;
  mode: 'external' | 'managed';
  version: 'v2' | 'managed';
}

export interface UnwrapPartsInput {
  ivB64: string;
  ctB64: string;
  isManaged: boolean;
  version?: EnvelopeVersion;
  aad: Uint8Array<ArrayBuffer>;
  env: KekEnv;
  onUpgrade?: (upgraded: { ivB64: string; ctB64: string; version: 'v2' }) => void;
}

export interface KekPosture {
  kekMode: 'external' | 'managed' | 'dev-fallback';
  kekVersion: 'v2-hkdf-sha512';
  kekRotationReady: boolean;
}

export function isWrappedEnvelope(value: string): boolean {
  return (
    value.startsWith(WRAPPED_V2_PREFIX) ||
    value.startsWith(WRAPPED_PREFIX) ||
    value.startsWith(MANAGED_PREFIX)
  );
}

export function isManagedKekAllowed(env: Pick<Env, 'ALLOW_MANAGED_KEK'>): boolean {
  return env.ALLOW_MANAGED_KEK?.trim().toLowerCase() === 'true';
}

export async function getKekPosture(env: KekEnv): Promise<KekPosture> {
  const [{ hasExternal, isNonProd }, { hasPrevious }] = await Promise.all([
    resolveGatewayKekSecret(env),
    resolveGatewayKekPreviousSecret(env),
  ]);
  const kekMode: KekPosture['kekMode'] = hasExternal
    ? 'external'
    : isNonProd
      ? 'dev-fallback'
      : 'managed';
  return {
    kekMode,
    kekVersion: 'v2-hkdf-sha512',
    kekRotationReady: hasPrevious,
  };
}

export class EnvelopeWrapManager {
  private readonly metaTable: 'gateway_meta' | 'meta';
  private readonly managedMetaKey: string;
  private readonly domainSep: string;
  private readonly sql: DoSql;
  private readonly storage?: TransactionStorage;
  private readonly label: string;
  private readonly managedLabel: string;
  private readonly requireExternalInProd: boolean;

  constructor(config: EnvelopeWrapConfig) {
    this.metaTable = config.metaTable;
    this.managedMetaKey = config.managedMetaKey;
    this.domainSep = config.domainSep;
    this.sql = config.sql;
    this.storage = config.storage;
    this.label = config.label ?? 'envelope keys';
    this.managedLabel = config.managedLabel ?? 'envelope';
    this.requireExternalInProd = config.requireExternalInProd ?? false;
  }

  private assertExternalInProd(hasExternal: boolean, isNonProd: boolean, env: KekEnv): void {
    if (this.requireExternalInProd && !hasExternal && !isNonProd && !isManagedKekAllowed(env)) {
      throw new Error(
        `${this.label} require GATEWAY_KEK (>=32 characters) in production; set ALLOW_MANAGED_KEK=true to explicitly allow DO-managed wrapping keys.`,
      );
    }
  }

  runTx<T>(fn: () => T): T {
    return this.storage ? this.storage.transactionSync(fn) : fn();
  }

  private async deriveExternalWrapKeyV2(material: string): Promise<CryptoKey> {
    const ikm = await crypto.subtle.importKey('raw', utf8(material), 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-512',
        salt: utf8(KEK_HKDF_V2_SALT),
        info: utf8(this.domainSep),
      },
      ikm,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
  }

  private async deriveExternalWrapKeyV1(material: string): Promise<CryptoKey> {
    const derived = await crypto.subtle.digest(
      'SHA-256',
      utf8(`${this.domainSep}:${material}`),
    );
    return crypto.subtle.importKey('raw', derived, { name: 'AES-GCM', length: 256 }, false, [
      'encrypt',
      'decrypt',
    ]);
  }

  private async deriveExternalWrapKey(
    material: string,
    version: EnvelopeVersion,
  ): Promise<CryptoKey> {
    return version === 'v2'
      ? this.deriveExternalWrapKeyV2(material)
      : this.deriveExternalWrapKeyV1(material);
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

  private async encryptWithKey(
    wrapKey: CryptoKey,
    plaintext: Uint8Array<ArrayBuffer>,
    aad: Uint8Array<ArrayBuffer>,
  ): Promise<{ ivB64: string; ctB64: string }> {
    const iv = randomBytes(12);
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
      wrapKey,
      plaintext,
    );
    return {
      ivB64: bytesToBase64(iv),
      ctB64: bytesToBase64(new Uint8Array(ct)),
    };
  }

  private async decryptWithKey(
    wrapKey: CryptoKey,
    ivB64: string,
    ctB64: string,
    aad: Uint8Array<ArrayBuffer>,
  ): Promise<Uint8Array<ArrayBuffer>> {
    const plainBuf = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: base64ToBytes(ivB64),
        additionalData: aad,
        tagLength: 128,
      },
      wrapKey,
      base64ToBytes(ctB64),
    );
    return new Uint8Array(plainBuf);
  }

  private async commitRewrapV2(
    material: string,
    plain: Uint8Array<ArrayBuffer>,
    aad: Uint8Array<ArrayBuffer>,
    onUpgrade: NonNullable<UnwrapPartsInput['onUpgrade']>,
  ): Promise<void> {
    const nextKey = await this.deriveExternalWrapKeyV2(material);
    const { ivB64, ctB64 } = await this.encryptWithKey(nextKey, plain, aad);
    this.runTx(() => onUpgrade({ ivB64, ctB64, version: 'v2' }));
  }

  async wrapParts(
    plaintext: Uint8Array<ArrayBuffer>,
    aad: Uint8Array<ArrayBuffer>,
    env: KekEnv,
  ): Promise<WrappedEnvelopeParts> {
    const { configured, hasExternal, isNonProd } = await resolveGatewayKekSecret(env);
    this.assertExternalInProd(hasExternal, isNonProd, env);
    const useExternalOrDev = hasExternal || isNonProd;
    const wrapKey = useExternalOrDev
      ? await this.deriveExternalWrapKeyV2(configured || DEV_FALLBACK_KEK)
      : await this.loadOrCreateManagedWrapKey();
    const { ivB64, ctB64 } = await this.encryptWithKey(wrapKey, plaintext, aad);
    return {
      ivB64,
      ctB64,
      mode: useExternalOrDev ? 'external' : 'managed',
      version: useExternalOrDev ? 'v2' : 'managed',
    };
  }

  async wrapCombined(
    plaintext: Uint8Array<ArrayBuffer>,
    aad: Uint8Array<ArrayBuffer>,
    env: KekEnv,
  ): Promise<string> {
    const wrapped = await this.wrapParts(plaintext, aad, env);
    const prefix = wrapped.mode === 'external' ? WRAPPED_V2_PREFIX : MANAGED_PREFIX;
    return `${prefix}${wrapped.ivB64}.${wrapped.ctB64}`;
  }

  async unwrapParts(input: UnwrapPartsInput): Promise<Uint8Array<ArrayBuffer>> {
    const { configured, hasExternal, isNonProd } = await resolveGatewayKekSecret(input.env);
    if (input.isManaged) {
      this.assertExternalInProd(hasExternal, isNonProd, input.env);
      const managedKey = await this.loadExistingManagedWrapKey();
      const plain = await this.decryptWithKey(managedKey, input.ivB64, input.ctB64, input.aad);
      if (hasExternal && configured && input.onUpgrade) {
        await this.commitRewrapV2(configured, plain, input.aad, input.onUpgrade);
      }
      return plain;
    }

    if (!hasExternal && !isNonProd) {
      throw new Error(
        `Existing ${this.label} are wrapped with an external GATEWAY_KEK secret; restore GATEWAY_KEK (>=32 characters) to unlock.`,
      );
    }

    const currentMaterial = configured || DEV_FALLBACK_KEK;
    const envVersion: EnvelopeVersion = input.version ?? 'v1';

    let primaryError: unknown;
    try {
      const wrapKey = await this.deriveExternalWrapKey(currentMaterial, envVersion);
      const plain = await this.decryptWithKey(wrapKey, input.ivB64, input.ctB64, input.aad);
      if (envVersion === 'v1' && input.onUpgrade) {
        await this.commitRewrapV2(currentMaterial, plain, input.aad, input.onUpgrade);
      }
      return plain;
    } catch (error) {
      primaryError = error;
    }

    const previous = await resolveGatewayKekPreviousSecret(input.env);
    if (previous.hasPrevious && previous.configured && previous.configured !== currentMaterial) {
      const versionsToTry: EnvelopeVersion[] =
        envVersion === 'v2' ? ['v2', 'v1'] : ['v1', 'v2'];
      for (const candidateVersion of versionsToTry) {
        try {
          const prevKey = await this.deriveExternalWrapKey(previous.configured, candidateVersion);
          const plain = await this.decryptWithKey(prevKey, input.ivB64, input.ctB64, input.aad);
          if (input.onUpgrade) {
            await this.commitRewrapV2(currentMaterial, plain, input.aad, input.onUpgrade);
          }
          return plain;
        } catch (candidateError) {
          primaryError ??= candidateError;
        }
      }
    }

    throw primaryError;
  }

  async unwrapCombined(
    encoded: string,
    aad: Uint8Array<ArrayBuffer>,
    env: KekEnv,
    onUpgrade?: (upgradedCombined: string) => void,
  ): Promise<Uint8Array<ArrayBuffer>> {
    let isManaged = false;
    let version: EnvelopeVersion = 'v1';
    let payload: string;

    if (encoded.startsWith(WRAPPED_V2_PREFIX)) {
      isManaged = false;
      version = 'v2';
      payload = encoded.slice(WRAPPED_V2_PREFIX.length);
    } else if (encoded.startsWith(WRAPPED_PREFIX)) {
      isManaged = false;
      version = 'v1';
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
      version,
      aad,
      env,
      onUpgrade: onUpgrade
        ? ({ ivB64, ctB64 }) => onUpgrade(`${WRAPPED_V2_PREFIX}${ivB64}.${ctB64}`)
        : undefined,
    });
  }
}
