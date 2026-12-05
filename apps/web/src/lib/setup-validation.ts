import {
  errorMessage,
  isIpAddress,
  isLocalhost,
  normalizeUserDomain,
  suggestCustomDomainFromEmail,
} from '@clavis/shared';

export const EMAIL_LOCAL_RE = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}$/;
const SIMPLE_EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export type SetupFieldKey =
  | 'emailPrefix'
  | 'email'
  | 'domain'
  | 'secret'
  | 'confirmSecret'
  | 'vaultMaster'
  | 'confirmVaultMaster';

export type SetupErrorKey =
  | 'setup.errEmailPrefixInvalid'
  | 'setup.errEmailInvalid'
  | 'setup.errDomainInvalid'
  | 'setup.errOwnerMin'
  | 'setup.errPassMismatch'
  | 'setup.errMasterMin'
  | 'setup.errMasterMismatch';

export interface SetupValidationIssue {
  field: SetupFieldKey;
  messageKey: SetupErrorKey;
  openAdvanced?: boolean;
}

export type SetupValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; issue: SetupValidationIssue };

export type SetupMailReadinessStatus =
  | 'aligned'
  | 'external_owner_email'
  | 'missing_domain'
  | 'invalid_domain';

export interface SetupSelfCheckReport {
  domain: string;
  domainValid: boolean;
  email: string;
  emailDomain: string | null;
  mailReadiness: SetupMailReadinessStatus;
  matchesDomain: boolean;
  advisory: string | null;
}

export type SetupErrorKind =
  | 'already_initialized'
  | 'invalid_domain'
  | 'rate_limited'
  | 'network'
  | 'server'
  | 'unknown';

export interface ActionableSetupError {
  kind: SetupErrorKind;
  summary: string;
  guidance: string;
  message: string;
}

export interface ResolveSetupInput {
  defaultDomain: string;
  domainInput: string;
  emailPrefix: string;
  useCustomEmail: boolean;
  fullEmail: string;
}

export interface SetupFormValues extends Omit<ResolveSetupInput, 'defaultDomain'> {
  secret: string;
  confirmSecret: string;
  separateVaultPass: boolean;
  vaultMaster: string;
  confirmVaultMaster: string;
}

export type OneStepSetupInput = ResolveSetupInput & SetupFormValues;

export interface ResolvedSetupIdentity {
  cleanedDomain: string;
  prefixMode: boolean;
  resolvedEmail: string;
  suggestedDomain: string | null;
}

export interface ValidatedOneStepSetup {
  email: string;
  domain: string;
  secret: string;
  vaultPass: string;
}

export interface ResumeSetupInput {
  needDomain: boolean;
  existingDomain?: string | null;
  domainInput: string;
  needVault: boolean;
  vaultMaster: string;
  confirmVaultMaster: string;
}

export interface ValidatedResumeSetup {
  targetDomain: string | null;
  vaultPass: string | null;
}

export const SETUP_FIELD_ERROR_MAP: Partial<Record<keyof SetupFormValues, SetupFieldKey>> = {
  emailPrefix: 'emailPrefix',
  fullEmail: 'email',
  domainInput: 'domain',
  secret: 'secret',
  confirmSecret: 'confirmSecret',
  vaultMaster: 'vaultMaster',
  confirmVaultMaster: 'confirmVaultMaster',
};

export function createInitialSetupValues(defaultDomain: string): SetupFormValues {
  return {
    emailPrefix: 'admin',
    useCustomEmail: false,
    fullEmail: '',
    domainInput: defaultDomain,
    secret: '',
    confirmSecret: '',
    separateVaultPass: false,
    vaultMaster: '',
    confirmVaultMaster: '',
  };
}

export function isValidSetupDomain(raw: string): boolean {
  const normalized = normalizeUserDomain(raw);
  if (!normalized || normalized.length > 253 || isIpAddress(normalized) || isLocalhost(normalized)) {
    return false;
  }
  const labels = normalized.split('.');
  if (labels.length < 2) return false;
  for (const label of labels) {
    if (!label || label.length > 63 || !DOMAIN_LABEL_RE.test(label)) return false;
  }
  return !/^\d+$/.test(labels[labels.length - 1] ?? '');
}

export function resolveSetupEmailAndDomain(input: ResolveSetupInput): ResolvedSetupIdentity {
  const suggestedDomain = suggestCustomDomainFromEmail(input.fullEmail);
  const explicit = normalizeUserDomain(input.domainInput);
  const cleanedDomain =
    explicit || (input.useCustomEmail || !input.defaultDomain ? (suggestedDomain ?? '') : '');
  const prefixMode = Boolean(cleanedDomain && !input.useCustomEmail && input.defaultDomain);
  const resolvedEmail = prefixMode
    ? `${input.emailPrefix.trim().toLowerCase() || 'admin'}@${cleanedDomain}`
    : input.fullEmail.trim().toLowerCase();
  return { cleanedDomain, prefixMode, resolvedEmail, suggestedDomain };
}

function fail(
  field: SetupFieldKey,
  messageKey: SetupErrorKey,
  openAdvanced = false,
): { ok: false; issue: SetupValidationIssue } {
  return { ok: false, issue: openAdvanced ? { field, messageKey, openAdvanced } : { field, messageKey } };
}

export function validateOneStepSetup(
  input: OneStepSetupInput,
): SetupValidationResult<ValidatedOneStepSetup> {
  const { cleanedDomain, prefixMode, resolvedEmail } = resolveSetupEmailAndDomain(input);
  if (prefixMode) {
    if (!EMAIL_LOCAL_RE.test(input.emailPrefix.trim() || 'admin')) {
      return fail('emailPrefix', 'setup.errEmailPrefixInvalid');
    }
  } else if (!resolvedEmail || !SIMPLE_EMAIL_RE.test(resolvedEmail)) {
    return fail('email', 'setup.errEmailInvalid');
  }
  if (!cleanedDomain || !isValidSetupDomain(cleanedDomain)) {
    return fail('domain', 'setup.errDomainInvalid', Boolean(input.defaultDomain && !input.useCustomEmail));
  }
  if (input.secret.length < 12) return fail('secret', 'setup.errOwnerMin');
  if (input.secret !== input.confirmSecret) return fail('confirmSecret', 'setup.errPassMismatch');

  const vaultPass = input.separateVaultPass ? input.vaultMaster : input.secret;
  if (input.separateVaultPass) {
    if (input.vaultMaster.length < 12) return fail('vaultMaster', 'setup.errMasterMin', true);
    if (input.vaultMaster !== input.confirmVaultMaster) {
      return fail('confirmVaultMaster', 'setup.errMasterMismatch', true);
    }
  }
  return { ok: true, value: { email: resolvedEmail, domain: cleanedDomain, secret: input.secret, vaultPass } };
}

export function validateResumeSetup(
  input: ResumeSetupInput,
): SetupValidationResult<ValidatedResumeSetup> {
  const targetDomain = input.needDomain
    ? normalizeUserDomain(input.domainInput)
    : (input.existingDomain ?? null);
  if (input.needDomain && (!targetDomain || !isValidSetupDomain(targetDomain))) {
    return fail('domain', 'setup.errDomainInvalid');
  }
  if (input.needVault) {
    if (input.vaultMaster.length < 12) return fail('vaultMaster', 'setup.errMasterMin');
    if (input.vaultMaster !== input.confirmVaultMaster) {
      return fail('confirmVaultMaster', 'setup.errMasterMismatch');
    }
  }
  return { ok: true, value: { targetDomain: targetDomain || null, vaultPass: input.needVault ? input.vaultMaster : null } };
}

export function evaluateSetupMailReadiness(input: {
  domain: string;
  email: string;
}): SetupSelfCheckReport {
  const domain = normalizeUserDomain(input.domain);
  const email = input.email.trim().toLowerCase();
  const atIdx = email.lastIndexOf('@');
  const emailDomain = atIdx > 0 ? normalizeUserDomain(email.slice(atIdx + 1)) || null : null;

  if (!domain) {
    return {
      domain: '', domainValid: false, email, emailDomain, mailReadiness: 'missing_domain', matchesDomain: false,
      advisory: 'Enter the domain you control so Clavis can route aliases and mail.',
    };
  }
  if (!isValidSetupDomain(domain)) {
    return {
      domain, domainValid: false, email, emailDomain, mailReadiness: 'invalid_domain', matchesDomain: false,
      advisory: 'Enter a valid hostname such as example.com or mail.example.com.',
    };
  }
  const matchesDomain = Boolean(
    emailDomain && (emailDomain === domain || emailDomain.endsWith(`.${domain}`) || domain.endsWith(`.${emailDomain}`)),
  );
  if (matchesDomain || !emailDomain) {
    return { domain, domainValid: true, email, emailDomain, mailReadiness: 'aligned', matchesDomain, advisory: null };
  }
  return {
    domain, domainValid: true, email, emailDomain, mailReadiness: 'external_owner_email', matchesDomain: false,
    advisory: `Console sign-in uses ${emailDomain}, while Clavis aliases and inbound/outbound mail routing will use ${domain}.`,
  };
}

function buildActionableError(kind: SetupErrorKind, summary: string, guidance: string): ActionableSetupError {
  const clean = summary.trim();
  const message = !clean
    ? guidance
    : clean.toLowerCase().includes(guidance.toLowerCase())
      ? clean
      : `${clean}${/[.!?]$/.test(clean) ? ' ' : '. '}${guidance}`;
  return { kind, summary, guidance, message };
}

export function formatActionableSetupError(cause: unknown): ActionableSetupError {
  const rec = typeof cause === 'object' && cause !== null ? (cause as { status?: unknown; code?: unknown }) : null;
  const status = typeof rec?.status === 'number' ? rec.status : null;
  const code = typeof rec?.code === 'string' ? rec.code.toLowerCase() : '';
  const summary = errorMessage(cause, 'Setup request failed');
  const lower = summary.toLowerCase();

  if (status === 409 || code === 'already_initialized' || /already\s+(initialized|configured|exists|created)/i.test(summary)) {
    return buildActionableError('already_initialized', summary, 'This instance already has an owner account. Go to sign in instead.');
  }
  if (status === 429 || code === 'rate_limited' || /rate.?limit|too many/i.test(lower)) {
    return buildActionableError('rate_limited', summary, 'Wait a moment before trying setup again.');
  }
  if (code === 'invalid_domain' || /invalid.*domain|domain.*invalid/i.test(lower)) {
    return buildActionableError('invalid_domain', summary, 'Check the domain hostname (for example example.com) with no scheme or path.');
  }
  if (cause instanceof TypeError || /failed to fetch|network|offline|load failed|err_connection|connection refused/i.test(lower)) {
    return buildActionableError('network', summary, 'Check your network connection and verify the Clavis Worker is reachable.');
  }
  if ((status !== null && status >= 500) || /timeout|timed out|internal server|bad gateway|service unavailable/i.test(lower)) {
    return buildActionableError('server', summary, 'The Worker returned a temporary server error. Wait a few seconds and retry.');
  }
  return buildActionableError('unknown', summary, 'Review your inputs and try again.');
}
