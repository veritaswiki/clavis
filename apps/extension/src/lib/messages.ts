import type {
  AgentConnectionDTO,
  ApprovalRequestDTO,
  AuthInjectionMode,
  CredentialOwnerMode,
  IdentityDTO,
  IdentityLookupDTO,
  LocalePreference,
  RealtimeEvent,
  ServiceCredentialDTO,
} from '@clavis/shared';

export interface CaptureKeyPayload {
  service: string;
  groupName?: string;
  label: string;
  ownerMode: CredentialOwnerMode;
  assignedAgentId?: string | null;
  allowedDomains: string[];
  envVarName?: string;
  authInjectionMode?: AuthInjectionMode;
  authHeaderName?: string;
  secretValue: string;
}

export type ExtensionRequest =
  | { type: 'PAIR'; apiBaseUrl: string; code: string; label: string }
  | { type: 'GET_STATUS' }
  | { type: 'LOOKUP'; origin: string }
  | { type: 'CONTINUE'; origin: string; label?: string }
  | { type: 'FILL_CREDENTIAL'; origin: string; identityId: string }
  | { type: 'GENERATE_PASSWORD'; origin: string; identityId: string }
  | { type: 'WATCH_IDENTITY'; origin: string; identityId: string }
  | { type: 'GET_LATEST_OTP'; identityId: string }
  | { type: 'OPEN_URL'; url: string }
  | { type: 'OPEN_CONSOLE'; path?: string }
  | { type: 'UNLOCK'; passphrase: string }
  | { type: 'LOCK' }
  | { type: 'SET_COPILOT_MODE'; enabled: boolean }
  | { type: 'SET_LOCALE'; locale: LocalePreference }
  | { type: 'GATEWAY_LIST_AGENTS' }
  | { type: 'GATEWAY_CAPTURE_KEY'; payload: CaptureKeyPayload }
  | { type: 'GATEWAY_LIST_APPROVALS' }
  | { type: 'UNPAIR' }
  | { type: 'PING' };

export type GatewayAgentsResult = { items: AgentConnectionDTO[] };
export type GatewayCaptureResult = ServiceCredentialDTO;
export type GatewayApprovalsResult = { items: ApprovalRequestDTO[] };

export interface ExtensionStatus {
  paired: boolean;
  ownerEmail: string | null;
  apiBaseUrl: string | null;
  label: string | null;
  vaultUnlocked: boolean;
  copilotMode: boolean;
  localePreference: LocalePreference;
  realtimeConnected: boolean;
  lastError: string | null;
}

export interface ContinueResult {
  match: IdentityLookupDTO['match'];
  identity: IdentityDTO;
  created: boolean;
}

export interface CredentialResult {
  username: string;
  password: string;
}

export type ExtensionResponse<T> =
  | { ok: true; data: T }
  | { ok: false; error: { code: string; message: string } };

export interface MailPush {
  type: 'CLAVIS_MAIL';
  event: RealtimeEvent;
}

export interface StatusPush {
  type: 'CLAVIS_STATUS';
  status: ExtensionStatus;
}

export interface ApprovalPush {
  type: 'CLAVIS_APPROVAL';
  event: Extract<RealtimeEvent, { type: 'gateway.approval_requested' }>;
}

export interface ApprovalResolvedPush {
  type: 'CLAVIS_APPROVAL_RESOLVED';
  event: Extract<RealtimeEvent, { type: 'gateway.approval_resolved' }>;
}
