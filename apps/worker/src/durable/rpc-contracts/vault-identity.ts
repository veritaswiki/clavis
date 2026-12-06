import type {
  AliasStatus,
  BitwardenKeyMaterialDTO,
  BitwardenStatusDTO,
  IdentityDTO,
  MailDetailDTO,
  MailSummaryDTO,
  MailView,
  RealtimeEvent,
  TraceSenderDTO,
  VaultKeyDTO,
} from '@clavis/shared';
import type { InboundMailRecord } from '../../email/types';
import type { BwJwtClaims } from '../vault/context';
import type { UpdateIdentityRpcResult } from './account';

export interface VaultTokenVerifyRpcResult {
  valid: boolean;
  claims?: BwJwtClaims;
}

export interface VaultRevisionRpcResult {
  revision: number;
  revisionDateMs: number;
  updatedAt: string;
}

export interface VaultKeyRpcResult {
  ok: boolean;
  status?: 404;
  code?: string;
  error?: string;
  key?: VaultKeyDTO & { revision?: number };
}

export interface BitwardenKeyMaterialRpcResult {
  ok: boolean;
  status?: 404;
  code?: string;
  error?: string;
  material?: BitwardenKeyMaterialDTO;
}

export interface BitwardenConfigureRpcResult {
  ok: boolean;
  status?: number;
  code?: string;
  error?: string;
  vaultStatus?: BitwardenStatusDTO;
}

export interface BitwardenRotateRpcResult {
  ok: boolean;
  status?: number;
  code?: string;
  error?: string;
  vaultStatus?: BitwardenStatusDTO;
  previousSecurityStamp?: string;
  securityStamp?: string;
}

export interface VaultDORpc extends Rpc.DurableObjectBranded {
  verifyTokenRpc(token: string): Promise<VaultTokenVerifyRpcResult>;
  getRevisionRpc(): Promise<VaultRevisionRpcResult | null>;
  getNativeKeyRpc(): Promise<VaultKeyRpcResult>;
  getBitwardenStatusRpc(): Promise<BitwardenStatusDTO>;
  getBitwardenKeyMaterialRpc(): Promise<BitwardenKeyMaterialRpcResult>;
  configureBitwardenRpc(payloadJson: string): Promise<BitwardenConfigureRpcResult>;
  rotateBitwardenRpc(payloadJson: string): Promise<BitwardenRotateRpcResult>;
  revokeBitwardenSessionsRpc(): Promise<{ ok: boolean }>;
  resetLegacyMigrationRpc(identityId?: string | null): Promise<{ ok: boolean }>;
}

export interface RealtimeBroadcastRpcResult {
  ok: boolean;
  websockets: number;
  sse: number;
}

export interface RealtimeDisconnectRpcResult {
  ok: boolean;
  closed: number;
}

export interface RealtimeDORpc extends Rpc.DurableObjectBranded {
  broadcastRpc(event: RealtimeEvent): Promise<RealtimeBroadcastRpcResult>;
  disconnectTagRpc(tag: string, reason?: string): Promise<RealtimeDisconnectRpcResult>;
}

export interface InsertMailRpcResult {
  ok: boolean;
  duplicate?: boolean;
  message?: MailSummaryDTO;
  identity?: IdentityDTO;
  status?: 400 | 404 | 409;
  code?: string;
  error?: string;
}

export interface ListMailRpcInput {
  limit?: number | string | null;
  cursor?: string | null;
  view?: MailView | string | null;
}

export interface GetMailRpcResult {
  ok: boolean;
  status?: 400 | 404;
  code?: string;
  error?: string;
  detail?: MailDetailDTO & { attachmentsIndexed: boolean };
}

export interface MarkReadRpcResult {
  ok: boolean;
  status?: 400 | 404;
  code?: string;
  error?: string;
  message?: MailSummaryDTO;
}

export interface UpdateLocalIdentityRpcInput {
  status?: AliasStatus;
  label?: string;
}

export interface IdentityDORpc extends Rpc.DurableObjectBranded {
  updateIdentityRpc(input: UpdateLocalIdentityRpcInput): Promise<UpdateIdentityRpcResult>;
  insertMailRpc(message: InboundMailRecord): Promise<InsertMailRpcResult>;
  listMailRpc(options?: ListMailRpcInput): Promise<{ items: MailSummaryDTO[]; nextCursor: string | null }>;
  getMailRpc(id: string): Promise<GetMailRpcResult>;
  markReadRpc(id: string): Promise<MarkReadRpcResult>;
  latestOtpRpc(): Promise<MailSummaryDTO | null>;
  traceSendersRpc(): Promise<TraceSenderDTO[]>;
}
