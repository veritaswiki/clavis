/** Zero-knowledge vault, KDF, delta sync, and mobile Bitwarden bridge contracts. */

import type { BwCipherDTO } from './bitwarden-types';

export type VaultItemKind = 'password' | 'passkey';

export interface VaultKdf {
  /** `Argon2id` is supported for client-side KDF descriptors (including Bitwarden sync); Worker never runs heavy KDFs. */
  name: 'PBKDF2-SHA256' | 'Argon2id';
  iterations: number;
  /** Base64-encoded random salt. */
  salt: string;
  /** Argon2id memory in MiB (e.g. 64). */
  memory?: number;
  /** Argon2id parallelism (e.g. 4). */
  parallelism?: number;
}

export type CryptoVersion = 'clv1:aes256gcm' | 'clv2:pq-hybrid';

export interface VaultBlobDTO {
  v: 1;
  alg: 'AES-256-GCM';
  /** Base64-encoded 12-byte IV. */
  iv: string;
  /** Base64-encoded AES-GCM ciphertext. */
  ciphertext: string;
  /** Optional AAD schema version (`1` = identity+item, `2` = account+identity+origin+item+cryptoVersion). */
  aadVersion?: 1 | 2;
  /** Crypto-agile versioned ciphertext envelope (`clv1:aes256gcm:aad2:<iv>.<ct>`). */
  envelope?: string;
}

/**
 * Client-side plaintext shape. It must never be sent to the server.
 * Unknown optional non-security extension fields written by newer clients are
 * preserved across mixed-version decrypt/edit/encrypt roundtrips.
 */
export interface VaultItemPlaintext {
  label: string;
  username: string;
  password: string;
  url?: string;
  notes?: string;
  totp?: string;
  [extensionKey: string]: unknown;
}

export interface VaultItemDTO {
  id: string;
  identityId: string;
  kind: VaultItemKind;
  blob: VaultBlobDTO;
  /** Monotonic canonical item revision across native and mobile sync APIs (`baseRevision`). */
  revision: number;
  /** True when a mobile Bitwarden-compatible edit advanced this item and native ciphertext awaits client reconciliation. */
  nativeStale?: boolean;
  /** True when this item also has a synchronized mobile cipher record. */
  bwSynced?: boolean;
  /** Present when `nativeStale` is true so an unlocked client with the bridge key can decrypt and reconcile locally. */
  syncCipher?: BwCipherDTO | null;
  createdAt: string;
  updatedAt: string;
}

export interface VaultSyncDeltaDTO {
  revision: number;
  items: VaultItemDTO[];
  deletedIds: string[];
  /** Phone-created mobile ciphers changed since `since` that do not yet have a native vault item. */
  pendingSyncCiphers?: Array<{ cipher: BwCipherDTO; revision: number }>;
}

export interface BitwardenStatusDTO {
  configured: boolean;
  email: string | null;
  kdf: 0 | 1;
  kdfIterations: number;
  kdfMemory: number | null;
  kdfParallelism: number | null;
  cipherCount: number;
  folderCount: number;
  revision: number;
  updatedAt: string | null;
  hasPrivateKey?: boolean;
  hasBridgeKey?: boolean;
}

export interface BitwardenKeyMaterialDTO {
  email: string;
  kdf: 0 | 1;
  kdfIterations: number;
  kdfMemory: number | null;
  kdfParallelism: number | null;
  key: string;
  privateKey: string | null;
  publicKey: string | null;
  cipherCount: number;
  folderCount: number;
  revision: number;
  bridgeKey: VaultBlobDTO | null;
}

export interface VaultKeyDTO {
  accountId?: string;
  kdf: VaultKdf;
  check: VaultBlobDTO;
  createdAt: string;
  bridgeKey?: VaultBlobDTO | null;
}
