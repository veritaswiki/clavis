import {
  utf8,
  type AuditCheckpointPayloadDTO,
  type HybridAuditPublicKeyDTO,
} from '@clavis/shared';
import {
  generateHybridAuditSigningKeypair,
  PQ_HYBRID_SIG_ALGORITHM,
  signHybridAuditPayload,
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

function parsePublicKey(raw: string | null): HybridAuditPublicKeyDTO | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<HybridAuditPublicKeyDTO>;
    if (
      typeof parsed.keyId === 'string' &&
      parsed.keyId.length > 0 &&
      parsed.algorithm === PQ_HYBRID_SIG_ALGORITHM &&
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
    privateKey.algorithm !== PQ_HYBRID_SIG_ALGORITHM
  ) {
    throw new Error('Decrypted audit PQ signing private key does not match public key metadata');
  }
  return {
    keyId: publicKey.keyId,
    algorithm: PQ_HYBRID_SIG_ALGORITHM,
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

  const generated = await generateHybridAuditSigningKeypair();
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
 * Load or auto-provision the persistent AccountDO `ECDSA-P256+ML-DSA-65`
 * hybrid audit checkpoint signing keypair (private key encrypted at rest).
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

export async function signAuditCheckpointResponse(
  store: AccountStore,
  body: unknown,
): Promise<Response> {
  if (!isAuditCheckpointPayload(body)) {
    return internalError(400, 'invalid_checkpoint', 'Audit checkpoint payload is invalid');
  }
  const keypair = await ensureHybridAuditSigningKeypair(store);
  const signature = await signHybridAuditPayload(body, keypair.privateKey);
  const selfVerified = await verifyHybridAuditPayload(body, signature, keypair.publicKey);
  if (!selfVerified) {
    return internalError(500, 'signature_self_check_failed', 'Hybrid audit signature self-check failed');
  }
  return internalJson({
    signature,
    publicKey: keypair.publicKey,
    verified: true,
  });
}
