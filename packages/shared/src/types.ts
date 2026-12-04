/**
 * Clavis shared contracts.
 *
 * These types are the single source of truth for the Worker API, the web
 * console, the Chrome extension, the CLI, and the Varlock plugin. Nothing in
 * this file is secret: the server never receives plaintext vault material.
 */

import type { IdentityDTO } from './identity-types';
import type { MailSummaryDTO } from './mail-types';

export const CLAVIS_VERSION = '0.2.4';

export const API_PREFIX = '/api/v1';
export const API_PATHS = {
  health: `${API_PREFIX}/health`,
  realtimeWs: `${API_PREFIX}/realtime/ws`,
  realtimeSse: `${API_PREFIX}/realtime/sse`,
  gatewayLease: `${API_PREFIX}/gateway/lease`,
  gatewayApprovalStatus: (approvalId: string): string =>
    `${API_PREFIX}/gateway/approvals/${encodeURIComponent(approvalId)}/status`,
  securityPosture: `${API_PREFIX}/security/posture`,
  auditVerify: `${API_PREFIX}/audit/verify`,
  authSessions: `${API_PREFIX}/auth/sessions`,
  authRevokeOtherSessions: `${API_PREFIX}/auth/sessions/revoke-others`,
  mcp: '/mcp',
} as const;

export type RealtimeEvent =
  | {
      type: 'mail.received';
      identityId: string;
      identityAlias: string;
      message: MailSummaryDTO;
    }
  | {
      type: 'mail.updated';
      identityId: string;
      message: MailSummaryDTO;
    }
  | {
      type: 'mail.deleted';
      identityId: string;
      messageId: string;
    }
  | { type: 'identity.updated'; identity: IdentityDTO }
  | { type: 'vault.changed'; revision: number; scope: 'clavis' | 'bitwarden'; itemId?: string }
  | {
      type: 'gateway.approval_requested';
      approvalId: string;
      agentName: string;
      service: string;
      scopeSummary: string;
      expiresAt: string;
    }
  | {
      type: 'gateway.approval_resolved';
      approvalId: string;
      status: 'approved' | 'refused' | 'expired';
    }
  | {
      type: 'gateway.activity';
      auditId: string;
      outcome: 'worked' | 'refused' | 'pending_approval';
      service: string;
      agentName: string;
      toolName: string;
    }
  | { type: 'ready'; at: string }
  | { type: 'pong'; at: string };

export * from './constants';
export * from './identity-types';
export * from './mail-types';
export * from './vault-types';
export * from './domain-types';
export * from './oidc-types';
export * from './security-types';
