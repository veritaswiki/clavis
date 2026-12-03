import type {
  AgentConnectionDTO,
  ApprovalRequestDTO,
  AuthInjectionMode,
  CredentialOwnerMode,
  ServiceCredentialDTO,
} from '@clavis/shared/gateway/types';
import type { LocalePreference } from '@clavis/shared/i18n';
import type { AutofillDecision } from '@clavis/shared/origin';
import type {
  IdentityDTO,
  IdentityLookupDTO,
  MailSummaryDTO,
  RealtimeEvent,
} from '@clavis/shared/types';
import type { ContentStringsMap } from '../i18n/content';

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

export type GatewayAgentsResult = { items: AgentConnectionDTO[] };
export type GatewayCaptureResult = ServiceCredentialDTO;
export type GatewayApprovalsResult = { items: ApprovalRequestDTO[] };
export type GeneratePasswordResult = { password: string };
export type LatestMailResult = { latest: MailSummaryDTO | null };
export type OpenTabResult = { opened: true };

export interface ExtensionStatus {
  paired: boolean;
  ownerEmail: string | null;
  apiBaseUrl: string | null;
  label: string | null;
  vaultUnlocked: boolean;
  copilotMode: boolean;
  localePreference: LocalePreference;
  /** Active non-English content-script strings pushed by background SW (omitted for `en`). */
  contentStrings?: ContentStringsMap;
  realtimeConnected: boolean;
  lastError: string | null;
}

export interface ContinueResult {
  match: IdentityLookupDTO['match'];
  identity: IdentityDTO;
  created: boolean;
  decision: AutofillDecision;
}

export interface CredentialResult {
  username: string;
  password: string;
}

export interface ExtensionRequestMap {
  PAIR: {
    request: { type: 'PAIR'; apiBaseUrl: string; code: string; label: string };
    response: ExtensionStatus;
  };
  GET_STATUS: {
    request: { type: 'GET_STATUS' };
    response: ExtensionStatus;
  };
  LOOKUP: {
    request: { type: 'LOOKUP'; origin: string };
    response: IdentityLookupDTO;
  };
  CONTINUE: {
    request: { type: 'CONTINUE'; origin: string; label?: string };
    response: ContinueResult;
  };
  FILL_CREDENTIAL: {
    request: { type: 'FILL_CREDENTIAL'; origin: string; identityId: string };
    response: CredentialResult | null;
  };
  GENERATE_PASSWORD: {
    request: { type: 'GENERATE_PASSWORD'; origin: string; identityId: string };
    response: GeneratePasswordResult;
  };
  WATCH_IDENTITY: {
    request: { type: 'WATCH_IDENTITY'; origin: string; identityId: string };
    response: LatestMailResult;
  };
  GET_LATEST_OTP: {
    request: { type: 'GET_LATEST_OTP'; identityId: string };
    response: LatestMailResult;
  };
  OPEN_URL: {
    request: { type: 'OPEN_URL'; url: string };
    response: OpenTabResult;
  };
  OPEN_CONSOLE: {
    request: { type: 'OPEN_CONSOLE'; path?: string };
    response: OpenTabResult;
  };
  UNLOCK: {
    request: { type: 'UNLOCK'; passphrase: string };
    response: ExtensionStatus;
  };
  LOCK: {
    request: { type: 'LOCK' };
    response: ExtensionStatus;
  };
  SET_COPILOT_MODE: {
    request: { type: 'SET_COPILOT_MODE'; enabled: boolean };
    response: ExtensionStatus;
  };
  SET_LOCALE: {
    request: { type: 'SET_LOCALE'; locale: LocalePreference };
    response: ExtensionStatus;
  };
  GATEWAY_LIST_AGENTS: {
    request: { type: 'GATEWAY_LIST_AGENTS' };
    response: GatewayAgentsResult;
  };
  GATEWAY_CAPTURE_KEY: {
    request: { type: 'GATEWAY_CAPTURE_KEY'; payload: CaptureKeyPayload };
    response: GatewayCaptureResult;
  };
  GATEWAY_LIST_APPROVALS: {
    request: { type: 'GATEWAY_LIST_APPROVALS' };
    response: GatewayApprovalsResult;
  };
  UNPAIR: {
    request: { type: 'UNPAIR' };
    response: ExtensionStatus;
  };
}

export type ExtensionRequestType = keyof ExtensionRequestMap;
export type ExtensionRequest<K extends ExtensionRequestType = ExtensionRequestType> =
  ExtensionRequestMap[K]['request'];
export type ExtensionResult<K extends ExtensionRequestType = ExtensionRequestType> =
  ExtensionRequestMap[K]['response'];
export type ExtensionRequestHandlerMap = {
  [K in ExtensionRequestType]: (
    message: ExtensionRequestMap[K]['request'],
    sender: chrome.runtime.MessageSender,
  ) => Promise<ExtensionRequestMap[K]['response']>;
};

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

export type ExtensionPushMessage =
  | MailPush
  | StatusPush
  | ApprovalPush
  | ApprovalResolvedPush;
