/**
 * Leaf wire-contract types and protocol constants for Bitwarden-compatible
 * sync and SimpleLogin / Addy.io alias compatibility.
 *
 * Kept free of runtime/crypto imports so `@clavis/shared` maintains a strictly
 * acyclic module graph (`types.ts` -> `bitwarden-types.ts`).
 */

export const BW_KDF_PBKDF2 = 0 as const;
export const BW_KDF_ARGON2ID = 1 as const;
export type BwKdfType = typeof BW_KDF_PBKDF2 | typeof BW_KDF_ARGON2ID;

export const BW_CIPHER_TYPE_LOGIN = 1;
export const BW_CIPHER_TYPE_SECURE_NOTE = 2;
export const BW_CIPHER_TYPE_CARD = 3;
export const BW_CIPHER_TYPE_IDENTITY = 4;
export const BW_CIPHER_TYPE_SSH_KEY = 5;

export interface BwPreloginResponse {
  kdf: BwKdfType;
  kdfIterations: number;
  kdfMemory: number | null;
  kdfParallelism: number | null;
}

export interface BwTokenResponse {
  access_token: string;
  expires_in: number;
  token_type: 'Bearer';
  refresh_token: string;
  Key: string;
  PrivateKey: string | null;
  Kdf: BwKdfType;
  KdfIterations: number;
  KdfMemory: number | null;
  KdfParallelism: number | null;
  ForcePasswordReset: boolean;
  ResetMasterPassword: boolean;
  scope: string;
  unofficialServer: true;
}

export interface BwFolderDTO {
  id: string;
  name: string;
  revisionDate: string;
  object: 'folder';
}

export interface BwAttachmentDTO {
  id: string;
  url: string | null;
  fileName: string;
  size: string;
  sizeName: string;
  key: string | null;
  object: 'attachment';
}

export interface BwCipherDTO {
  id: string;
  organizationId: null;
  folderId: string | null;
  type: number;
  name: string;
  notes: string | null;
  favorite: boolean;
  reprompt: number;
  /** Optional per-item encrypted symmetric key (CipherString). */
  key?: string | null;
  login: Record<string, unknown> | null;
  secureNote: Record<string, unknown> | null;
  card: Record<string, unknown> | null;
  identity: Record<string, unknown> | null;
  sshKey?: Record<string, unknown> | null;
  fields: Array<Record<string, unknown>> | null;
  passwordHistory: Array<Record<string, unknown>> | null;
  attachments: BwAttachmentDTO[] | null;
  organizationUseTotp: boolean;
  edit: boolean;
  viewPassword: boolean;
  revisionDate: string;
  creationDate: string;
  deletedDate: string | null;
  collectionIds: string[];
  object: 'cipherDetails' | 'cipher';
  /** Clavis optimistic concurrency extension; ignored by standard clients. */
  clavisRevision?: number;
}

export interface BwProfileDTO {
  id: string;
  name: string | null;
  email: string;
  emailVerified: boolean;
  premium: boolean;
  masterPasswordHint: string | null;
  culture: string;
  twoFactorEnabled: boolean;
  key: string;
  privateKey: string | null;
  securityStamp: string;
  forcePasswordReset: boolean;
  usesKeyConnector: boolean;
  organizations: [];
  object: 'profile';
}

export interface BwSyncResponse {
  profile: BwProfileDTO;
  folders: BwFolderDTO[];
  collections: [];
  ciphers: BwCipherDTO[];
  domains: {
    equivalentDomains: string[][];
    globalEquivalentDomains: [];
    object: 'domains';
  };
  policies: [];
  sends: [];
  object: 'sync';
}

export interface BwKdfConfig {
  kdf: BwKdfType;
  kdfIterations: number;
  kdfMemory?: number | null;
  kdfParallelism?: number | null;
}

export type BwLoginCipherPayload = {
  id?: string;
  type: typeof BW_CIPHER_TYPE_LOGIN;
  folderId: null;
  name: string;
  notes: string | null;
  favorite: boolean;
  reprompt: number;
  login: {
    username: string | null;
    password: string | null;
    totp: string | null;
    uris: Array<{ uri: string; match: null }>;
  };
};

export interface SimpleLoginAliasDTO {
  id: string;
  email: string;
  enabled: boolean;
  note: string | null;
  creation_timestamp: number;
  creation_date: string;
  nb_forward: number;
  nb_block: number;
  nb_reply: number;
  pinned: boolean;
  support_pgp: boolean;
}

export interface AddyAliasDTO {
  id: string;
  email: string;
  domain: string;
  local_part: string;
  description: string | null;
  active: boolean;
  emails_forwarded: number;
  emails_blocked: number;
  emails_replied: number;
  emails_sent: number;
  created_at: string;
  updated_at: string;
}
