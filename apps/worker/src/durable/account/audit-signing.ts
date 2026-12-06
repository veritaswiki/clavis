import {
  utf8,
  type AuditCheckpointPayloadDTO,
  type HybridAuditPublicKeyDTO,
  type HybridAuditSignatureDTO,
  type HybridSigAlgorithm,
} from '@clavis/shared';
import {
  CNSA2_SIG_ALGORITHM,
  generateCnsa2SigningKeypair,
  PQ_HYBRID_SIG_ALGORITHM,
  signCnsa2Payload,
  signHybridAuditPayload,
  verifyCnsa2Payload,
  verifyHybridAuditPayload,
  type HybridAuditPrivateKey,
  type HybridAuditSigningKeypair,
} from '@clavis/shared/pq';
import { internalError, internalJson } from '../../lib/do';
import { EnvelopeWrapManager, isWrappedEnvelope } from '../../lib/kek-wrap';
import { getMeta, setMeta, type AccountStore } from './types';

const AUDIT_PQ_META_TABLE = 'meta';
const AUDIT_PQ_PRIV_META_KEY = 'audit_pq_signing_key_v1';
const AUDIT_PQ_PUB_META_KEY = 'audit_pq_signing_pub_v1';
const AUDIT_PQ_MANAGED_WRAP_META_KEY = 'audit_pq_signing_wrap_key_v1';
const AUDIT_PQ_WRAP_DOMAIN_SEP = 'clavis:audit-pq-signing:v1';

const SUPPORTED_SIG_ALGORITHMS = new Set<HybridSigAlgorithm>([
  CNSA2_SIG_ALGORITHM,
  PQ_HYBRID_SIG_ALGORITHM,
]);

const inFlightByStore = new WeakMap<AccountStore, Promise<HybridAuditSigningKeypair>>();

function createAuditSigningWrapManager(store: AccountStore): EnvelopeWrapManager {
  return new EnvelopeWrapManager({
    metaTable: AUDIT_PQ_META_TABLE,
    managedMetaKey: AUDIT_PQ_MANAGED_WRAP_META_KEY,
    domainSep: AUDIT_PQ_WRAP_DOMAIN_SEP,
    sql: store.db,
    storage: store.storage,
    label: 'audit PQ signing key',
    managedLabel: 'audit PQ signing',
  });
}

function auditSigningPrivateAad(keyId: string): Uint8Array<ArrayBuffer> {
  return utf8(`clavis:audit-pq-signing-priv:v1:${keyId}`);
}

function isSupportedSigAlgorithm(value: unknown): value is HybridSigAlgorithm {
  return typeof value === 'string' && SUPPORTED_SIG_ALGORITHMS.has(value as HybridSigAlgorithm);
}

function parsePublicKey(raw: string | null): HybridAuditPublicKeyDTO | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<HybridAuditPublicKeyDTO>;
    if (
      typeof parsed.keyId === 'string' &&
      parsed.keyId.length > 0 &&
      isSupportedSigAlgorithm(parsed.algorithm) &&
      typeof parsed.ecdsaSpkiB64u === 'string' &&
      typeof parsed.mlDsaPubB64u === 'string' &&
      typeof parsed.createdAt === 'string'
    ) {
      return parsed as HybridAuditPublicKeyDTO;
    }
    return null;
  } catch {
    return null;
  }
}

async function loadExistingSigningKeypair(
  store: AccountStore,
  wrap: EnvelopeWrapManager,
  publicKey: HybridAuditPublicKeyDTO,
  storedPrivate: string,
): Promise<HybridAuditSigningKeypair> {
  if (!isWrappedEnvelope(storedPrivate)) {
    throw new Error('Audit PQ signing private key envelope is malformed');
  }
  const plainBytes = await wrap.unwrapCombined(
    storedPrivate,
    auditSigningPrivateAad(publicKey.keyId),
    store.env,
    (upgraded) => {
      const currentPub = parsePublicKey(getMeta(store, AUDIT_PQ_PUB_META_KEY));
      if (currentPub?.keyId === publicKey.keyId) {
        setMeta(store, AUDIT_PQ_PRIV_META_KEY, upgraded);
        wrap.deleteManagedWrapKey();
      }
    },
  );
  const privateKey = JSON.parse(new TextDecoder().decode(plainBytes)) as HybridAuditPrivateKey;
  if (
    !privateKey ||
    privateKey.keyId !== publicKey.keyId ||
    privateKey.algorithm !== publicKey.algorithm
  ) {
    throw new Error('Decrypted audit PQ signing private key does not match public key metadata');
  }
  return {
    keyId: publicKey.keyId,
    algorithm: publicKey.algorithm,
    publicKey,
    privateKey,
  };
}

async function resolveOrGenerateSigningKeypair(
  store: AccountStore,
): Promise<HybridAuditSigningKeypair> {
  const wrap = createAuditSigningWrapManager(store);
  const storedPub = parsePublicKey(getMeta(store, AUDIT_PQ_PUB_META_KEY));
  const storedPriv = getMeta(store, AUDIT_PQ_PRIV_META_KEY);
  if (storedPub && storedPriv) {
    return loadExistingSigningKeypair(store, wrap, storedPub, storedPriv);
  }

  // Provision NSA CNSA Suite 2.0 (ECDSA-P384 + ML-DSA-87) by default for all fresh instances.
  const generated = await generateCnsa2SigningKeypair();
  const wrappedPriv = await wrap.wrapCombined(
    utf8(JSON.stringify(generated.privateKey)),
    auditSigningPrivateAad(generated.keyId),
    store.env,
  );
  const serializedPub = JSON.stringify(generated.publicKey);

  const raced = store.storage.transactionSync(
    (): { publicKey: HybridAuditPublicKeyDTO; storedPrivate: string } | null => {
      const existingPub = parsePublicKey(getMeta(store, AUDIT_PQ_PUB_META_KEY));
      const existingPriv = getMeta(store, AUDIT_PQ_PRIV_META_KEY);
      if (existingPub && existingPriv) {
        return { publicKey: existingPub, storedPrivate: existingPriv };
      }
      setMeta(store, AUDIT_PQ_PUB_META_KEY, serializedPub);
      setMeta(store, AUDIT_PQ_PRIV_META_KEY, wrappedPriv);
      return null;
    },
  );

  if (raced) {
    return loadExistingSigningKeypair(store, wrap, raced.publicKey, raced.storedPrivate);
  }
  return generated;
}

/**
 * Load or auto-provision the persistent AccountDO NSA CNSA Suite 2.0
 * (`ECDSA-P384+ML-DSA-87`) hybrid audit checkpoint signing keypair (private key
 * encrypted at rest), while remaining backward-compatible with persisted v1
 * (`ECDSA-P256+ML-DSA-65`) keys.
 */
export async function ensureHybridAuditSigningKeypair(
  store: AccountStore,
): Promise<HybridAuditSigningKeypair> {
  const pending = inFlightByStore.get(store);
  if (pending) return pending;

  const task = resolveOrGenerateSigningKeypair(store).finally(() => {
    inFlightByStore.delete(store);
  });
  inFlightByStore.set(store, task);
  return task;
}

/**
 * Return the persisted hybrid audit signing public key metadata without unwrapping
 * private key material if already provisioned; auto-provisions once on cold start.
 */
export async function ensureHybridAuditPublicKey(
  store: AccountStore,
): Promise<HybridAuditPublicKeyDTO> {
  const existingPub = parsePublicKey(getMeta(store, AUDIT_PQ_PUB_META_KEY));
  const existingPriv = getMeta(store, AUDIT_PQ_PRIV_META_KEY);
  if (existingPub && existingPriv && isWrappedEnvelope(existingPriv)) {
    return existingPub;
  }
  const keypair = await ensureHybridAuditSigningKeypair(store);
  return keypair.publicKey;
}

function isAuditCheckpointPayload(value: unknown): value is AuditCheckpointPayloadDTO {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.issuedAt === 'string' &&
    typeof v.accountHeadSeq === 'number' &&
    typeof v.accountHeadHash === 'string' &&
    typeof v.accountChainedEntries === 'number' &&
    typeof v.gatewayHeadSeq === 'number' &&
    typeof v.gatewayHeadHash === 'string' &&
    typeof v.gatewayChainedEntries === 'number'
  );
}

export async function signAuditCheckpointResult(
  store: AccountStore,
  body: unknown,
): Promise<{
  ok: boolean;
  status?: 400 | 500;
  code?: string;
  error?: string;
  signature?: HybridAuditSignatureDTO;
  publicKey?: HybridAuditPublicKeyDTO;
  algorithm?: HybridSigAlgorithm;
  verified?: boolean;
}> {
  if (!isAuditCheckpointPayload(body)) {
    return { ok: false, status: 400, code: 'invalid_checkpoint', error: 'Audit checkpoint payload is invalid' };
  }
  const keypair = await ensureHybridAuditSigningKeypair(store);
  const isCnsa2 = keypair.algorithm === CNSA2_SIG_ALGORITHM;
  const signature = isCnsa2
    ? await signCnsa2Payload(body, keypair.privateKey)
    : await signHybridAuditPayload(body, keypair.privateKey);
  const selfVerified = isCnsa2
    ? await verifyCnsa2Payload(body, signature, keypair.publicKey)
    : await verifyHybridAuditPayload(body, signature, keypair.publicKey);
  if (!selfVerified) {
    return {
      ok: false,
      status: 500,
      code: 'signature_self_check_failed',
      error: 'Hybrid audit signature self-check failed',
    };
  }
  return {
    ok: true,
    signature,
    publicKey: keypair.publicKey,
    algorithm: keypair.algorithm,
    verified: true,
  };
}

export async function signAuditCheckpointResponse(
  store: AccountStore,
  body: unknown,
): Promise<Response> {
  const res = await signAuditCheckpointResult(store, body);
  if (!res.ok) {
    return internalError(
      res.status ?? 400,
      res.code ?? 'invalid_checkpoint',
      res.error ?? 'Audit checkpoint payload is invalid',
    );
  }
  return internalJson({
    signature: res.signature,
    publicKey: res.publicKey,
    algorithm: res.algorithm,
    verified: res.verified,
  });
}
