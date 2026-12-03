import {
  normalizePathPattern,
  type AuthInjectionConfig,
  type AuthInjectionMode,
  type DetectedApiKey,
  type GatewayServicePreset,
  type HmacKeyEncoding,
  type HmacSignatureEncoding,
  type HmacTimestampFormat,
  type ServiceCredentialDTO,
} from '@clavis/shared';

export const DEFAULT_HMAC_STRING_TO_SIGN = '{timestamp}\n{method}\n{pathWithQuery}\n{body}';
export const DEFAULT_HMAC_SIGNATURE_HEADER = 'X-Signature';
export const DEFAULT_HMAC_TIMESTAMP_HEADER = 'X-Timestamp';
export const DEFAULT_HMAC_KEY_HEADER = 'X-API-Key';

const HTTP_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const ENV_VAR_RE = /^[A-Z_][A-Z0-9_]{0,63}$/;
const AWS_IDENT_RE = /^[a-z0-9-]+$/i;

export interface CredentialPolicyFormState {
  allowedPathsText: string;
  deniedPathsText: string;
  mode: AuthInjectionMode;
  envVarName: string;
  headerName: string;
  prefix: string;
  queryParam: string;
  signatureHeader: string;
  stringToSign: string;
  timestampHeader: string;
  timestampFormat: HmacTimestampFormat;
  encoding: HmacSignatureEncoding;
  keyEncoding: HmacKeyEncoding;
  keyId: string;
  keyHeader: string;
  hmacPrefix: string;
  accessKeyId: string;
  awsRegion: string;
  awsService: string;
}

export type CredentialPolicyValidationError =
  | { key: 'gwCred.errPathInvalid'; params: { pattern: string } }
  | { key: 'gwCred.errEnvVarInvalid' }
  | { key: 'gwCred.errHeaderNameInvalid'; params: { header: string } }
  | { key: 'gwCred.errQueryParamRequired' }
  | { key: 'gwCred.errSigV4Required' }
  | { key: 'gwCred.errSigV4Format' };

export type CredentialPolicyBuildResult =
  | {
      ok: true;
      allowedPaths: string[];
      deniedPaths: string[];
      authInjection: AuthInjectionConfig;
    }
  | {
      ok: false;
      error: CredentialPolicyValidationError;
    };

export function isEdgeSigningMode(
  mode: AuthInjectionMode,
): mode is 'hmac-sha256' | 'hmac-sha512' | 'aws-sigv4' {
  return mode === 'hmac-sha256' || mode === 'hmac-sha512' || mode === 'aws-sigv4';
}

export function isHmacSigningMode(
  mode: AuthInjectionMode,
): mode is 'hmac-sha256' | 'hmac-sha512' {
  return mode === 'hmac-sha256' || mode === 'hmac-sha512';
}

export function createDefaultCredentialPolicyState(
  preset?: GatewayServicePreset,
): CredentialPolicyFormState {
  return {
    allowedPathsText: '',
    deniedPathsText: '',
    mode: preset?.headerMode ?? 'bearer',
    envVarName: preset?.envVar ?? '',
    headerName: preset?.headerName ?? 'Authorization',
    prefix: '',
    queryParam: 'api_key',
    signatureHeader: '',
    stringToSign: '',
    timestampHeader: '',
    timestampFormat: 'unix-seconds',
    encoding: 'hex',
    keyEncoding: 'raw',
    keyId: '',
    keyHeader: '',
    hmacPrefix: '',
    accessKeyId: '',
    awsRegion: '',
    awsService: '',
  };
}

export function credentialPolicyStateFromDto(
  cred: ServiceCredentialDTO,
): CredentialPolicyFormState {
  const auth = cred.authInjection;
  return {
    allowedPathsText: (cred.allowedPaths ?? []).join('\n'),
    deniedPathsText: (cred.deniedPaths ?? []).join('\n'),
    mode: auth.mode,
    envVarName: auth.envVarName ?? '',
    headerName: auth.headerName ?? 'Authorization',
    prefix: auth.mode === 'header' ? (auth.prefix ?? '') : '',
    queryParam: auth.queryParam ?? 'api_key',
    signatureHeader: auth.signatureHeader ?? '',
    stringToSign: auth.stringToSign ?? '',
    timestampHeader: auth.timestampHeader ?? '',
    timestampFormat: auth.timestampFormat ?? 'unix-seconds',
    encoding: auth.encoding ?? 'hex',
    keyEncoding: auth.keyEncoding ?? 'raw',
    keyId: auth.keyId ?? '',
    keyHeader: auth.keyHeader ?? '',
    hmacPrefix: isHmacSigningMode(auth.mode) ? (auth.prefix ?? '') : '',
    accessKeyId: auth.accessKeyId ?? '',
    awsRegion: auth.awsRegion ?? '',
    awsService: auth.awsService ?? '',
  };
}

export function applyDetectedProviderToPolicyState(
  prev: CredentialPolicyFormState,
  match: DetectedApiKey,
): CredentialPolicyFormState {
  return {
    ...prev,
    mode: match.suggestedHeaderMode,
    ...(match.suggestedEnvVar ? { envVarName: match.suggestedEnvVar } : {}),
    ...(match.suggestedHeaderName ? { headerName: match.suggestedHeaderName } : {}),
  };
}

export function shouldAutoExpandPolicySection(cred: ServiceCredentialDTO): boolean {
  const hasPaths = (cred.allowedPaths?.length ?? 0) > 0 || (cred.deniedPaths?.length ?? 0) > 0;
  return hasPaths || cred.authInjection.mode !== 'bearer';
}

export function parsePathPatterns(raw: string): { valid: string[]; invalid: string[] } {
  const valid: string[] = [];
  const seen = new Set<string>();
  const invalid: string[] = [];
  for (const part of raw.split(/[\r\n,]+/)) {
    const token = part.trim();
    if (!token) continue;
    const normalized = normalizePathPattern(token);
    if (!normalized) {
      invalid.push(token);
      continue;
    }
    if (!seen.has(normalized)) {
      seen.add(normalized);
      valid.push(normalized);
    }
  }
  return { valid, invalid };
}

export function validateAndBuildCredentialPolicy(
  state: CredentialPolicyFormState,
): CredentialPolicyBuildResult {
  const allowed = parsePathPatterns(state.allowedPathsText);
  if (allowed.invalid.length > 0) {
    return {
      ok: false,
      error: { key: 'gwCred.errPathInvalid', params: { pattern: allowed.invalid[0]! } },
    };
  }
  const denied = parsePathPatterns(state.deniedPathsText);
  if (denied.invalid.length > 0) {
    return {
      ok: false,
      error: { key: 'gwCred.errPathInvalid', params: { pattern: denied.invalid[0]! } },
    };
  }

  const cleanEnvVar = state.envVarName.trim().toUpperCase();
  if (cleanEnvVar && !ENV_VAR_RE.test(cleanEnvVar)) {
    return { ok: false, error: { key: 'gwCred.errEnvVarInvalid' } };
  }

  const authInjection: AuthInjectionConfig = {
    mode: state.mode,
    ...(cleanEnvVar ? { envVarName: cleanEnvVar } : {}),
  };

  if (state.mode === 'header') {
    const headerName = state.headerName.trim() || 'X-API-Key';
    if (!HTTP_TOKEN_RE.test(headerName)) {
      return {
        ok: false,
        error: { key: 'gwCred.errHeaderNameInvalid', params: { header: headerName } },
      };
    }
    authInjection.headerName = headerName;
    const prefix = state.prefix.trim();
    if (prefix) authInjection.prefix = prefix;
  } else if (state.mode === 'query') {
    const queryParam = state.queryParam.trim();
    if (!queryParam) {
      return { ok: false, error: { key: 'gwCred.errQueryParamRequired' } };
    }
    authInjection.queryParam = queryParam;
  } else if (isHmacSigningMode(state.mode)) {
    const sigHeader = state.signatureHeader.trim();
    if (sigHeader) {
      if (!HTTP_TOKEN_RE.test(sigHeader)) {
        return {
          ok: false,
          error: { key: 'gwCred.errHeaderNameInvalid', params: { header: sigHeader } },
        };
      }
      authInjection.signatureHeader = sigHeader;
    }
    const tsHeader = state.timestampHeader.trim();
    if (tsHeader) {
      if (!HTTP_TOKEN_RE.test(tsHeader)) {
        return {
          ok: false,
          error: { key: 'gwCred.errHeaderNameInvalid', params: { header: tsHeader } },
        };
      }
      authInjection.timestampHeader = tsHeader;
    }
    const keyHeader = state.keyHeader.trim();
    if (keyHeader) {
      if (!HTTP_TOKEN_RE.test(keyHeader)) {
        return {
          ok: false,
          error: { key: 'gwCred.errHeaderNameInvalid', params: { header: keyHeader } },
        };
      }
      authInjection.keyHeader = keyHeader;
    }
    authInjection.timestampFormat = state.timestampFormat;
    authInjection.encoding = state.encoding;
    authInjection.keyEncoding = state.keyEncoding;
    const normalizedTemplate = state.stringToSign.replace(/\r\n/g, '\n');
    if (normalizedTemplate.length > 0) {
      authInjection.stringToSign = normalizedTemplate;
    }
    const keyId = state.keyId.trim();
    if (keyId) authInjection.keyId = keyId;
    if (state.hmacPrefix) authInjection.prefix = state.hmacPrefix;
  } else if (state.mode === 'aws-sigv4') {
    const accessKeyId = state.accessKeyId.trim();
    const awsRegion = state.awsRegion.trim();
    const awsService = state.awsService.trim();
    if (!accessKeyId || !awsRegion || !awsService) {
      return { ok: false, error: { key: 'gwCred.errSigV4Required' } };
    }
    if (!AWS_IDENT_RE.test(awsRegion) || !AWS_IDENT_RE.test(awsService)) {
      return { ok: false, error: { key: 'gwCred.errSigV4Format' } };
    }
    authInjection.accessKeyId = accessKeyId;
    authInjection.awsRegion = awsRegion;
    authInjection.awsService = awsService;
  }

  return {
    ok: true,
    allowedPaths: allowed.valid,
    deniedPaths: denied.valid,
    authInjection,
  };
}

export function formatAuthModeSummary(state: CredentialPolicyFormState): string {
  switch (state.mode) {
    case 'bearer':
      return 'Bearer';
    case 'header':
      return state.headerName.trim() || 'X-API-Key';
    case 'query':
      return `?${state.queryParam.trim() || 'api_key'}`;
    case 'basic':
      return 'Basic';
    case 'hmac-sha256':
      return 'HMAC-SHA256';
    case 'hmac-sha512':
      return 'HMAC-SHA512';
    case 'aws-sigv4':
      return state.awsService.trim() ? `SigV4 (${state.awsService.trim()})` : 'AWS SigV4';
  }
}

export function formatPathPolicySummary(
  allowCount: number,
  denyCount: number,
  t: (
    key: 'gwSvc.pathPolicyBoth' | 'gwSvc.pathPolicyAllow' | 'gwSvc.pathPolicyDeny',
    params: Record<string, number>,
  ) => string,
): string | null {
  if (allowCount > 0 && denyCount > 0) {
    return t('gwSvc.pathPolicyBoth', { allow: allowCount, deny: denyCount });
  }
  if (allowCount > 0) return t('gwSvc.pathPolicyAllow', { allow: allowCount });
  if (denyCount > 0) return t('gwSvc.pathPolicyDeny', { deny: denyCount });
  return null;
}
