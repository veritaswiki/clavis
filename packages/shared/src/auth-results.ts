import { CLOUDFLARE_AUTHSERV_ID } from './types';
import type { AuthVerdict, AuthVerdicts, SenderAlignment, TrustLevel } from './types';

/**
 * Authentication-Results parsing.
 *
 * Cloudflare Email Routing prepends one `Authentication-Results` header from
 * `mx.cloudflare.net` before invoking an Email Worker. Senders can also add
 * their own header, so only the FIRST header may be considered, and only when
 * its authserv-id is exactly the expected receiving MX. This mirrors
 * Cloudflare's documented guidance.
 *
 * SPF is reported twice by Cloudflare (HELO and MAIL FROM). Only the MAIL FROM
 * result speaks about the envelope sender, so it is preferred.
 */

export interface RawHeader {
  key: string;
  value: string;
}

interface SpfEntry {
  result: AuthVerdict;
  mailfrom: string | null;
  helo: string | null;
}

export function parseAuthenticationResults(
  headers: RawHeader[],
  trustedAuthserv = CLOUDFLARE_AUTHSERV_ID,
): AuthVerdicts {
  const candidates = headers.filter((h) => h.key.trim().toLowerCase() === 'authentication-results');
  const untrustedHeaderCount = Math.max(0, candidates.length - 1);
  const first = candidates[0];

  if (!first) {
    return unknownResult(null, untrustedHeaderCount, null);
  }

  const raw = unfold(first.value).slice(0, 4000);
  const parts = raw
    .split(';')
    .map((part) => part.trim())
    .filter(Boolean);
  const authservToken = parts.shift() ?? '';
  const authservId = authservToken.split(/\s+/)[0]?.replace(/\.$/, '').toLowerCase() || null;

  if (!authservId || authservId !== trustedAuthserv.toLowerCase()) {
    return unknownResult(authservId, untrustedHeaderCount, raw);
  }

  const spfEntries: SpfEntry[] = [];
  const dkimEntries: Array<{ result: AuthVerdict; domain: string | null }> = [];
  let dmarc: { result: AuthVerdict; domain: string | null } | null = null;

  for (const part of parts) {
    const tokens = part
      .replace(/\([^)]*\)/g, ' ')
      .trim()
      .split(/\s+/)
      .filter(Boolean);
    const methodToken = tokens.shift();
    if (!methodToken) continue;
    const methodMatch = /^([a-z][a-z0-9_-]*)=([a-z]+)$/i.exec(methodToken);
    if (!methodMatch) continue;

    const method = methodMatch[1].toLowerCase();
    const result = normalizeVerdict(methodMatch[2]);
    const props = parseProps(tokens);

    if (method === 'spf') {
      spfEntries.push({
        result,
        mailfrom: props.get('smtp.mailfrom') ?? null,
        helo: props.get('smtp.helo') ?? null,
      });
    } else if (method === 'dkim') {
      const domain = props.get('header.d') ?? domainFromIdentity(props.get('header.i'));
      dkimEntries.push({ result, domain: domain ? domain.toLowerCase() : null });
    } else if (method === 'dmarc' && !dmarc) {
      const domain = props.get('header.from') ?? props.get('header.i');
      dmarc = { result, domain: domain ? domain.toLowerCase() : null };
    }
  }

  const spfSelected = spfEntries.find((entry) => entry.mailfrom !== null) ?? spfEntries[0] ?? null;
  const dkimPass = dkimEntries.find((entry) => entry.result === 'pass');
  const dkimSelected = dkimPass ?? dkimEntries[0] ?? null;

  return {
    present: true,
    trusted: true,
    authservId,
    spf: spfSelected?.result ?? 'none',
    spfDomain: spfSelected?.mailfrom ? domainFromAddress(spfSelected.mailfrom) : null,
    dkim: dkimEntries.some((entry) => entry.result === 'pass')
      ? 'pass'
      : dkimSelected?.result ?? 'none',
    dkimDomain: dkimSelected?.domain ?? null,
    dmarc: dmarc?.result ?? 'none',
    dmarcDomain: dmarc?.domain ?? null,
    untrustedHeaderCount,
    raw,
  };
}

/** Deterministic trust level used for the sender badge. */
export function classifyTrust(auth: Pick<AuthVerdicts, 'present' | 'trusted' | 'dmarc' | 'dkim'>): TrustLevel {
  if (!auth.present || !auth.trusted) return 'untrusted';
  if (auth.dmarc === 'pass') return 'verified';
  if (auth.dkim === 'pass') return 'dkim_only';
  return 'unverified';
}

/** True when the UI should show a warning before any user action. */
export function isSuspiciousSender(trust: TrustLevel, alignment: SenderAlignment): boolean {
  return trust !== 'verified' || alignment === 'mismatch' || alignment === 'unknown';
}

/**
 * Strict fail-closed gate for optional OTP forwarding to an external mailbox.
 * Requires a trusted Cloudflare Authentication-Results header where SPF, DKIM,
 * and DMARC ALL pass, valid sender-to-site alignment (exact or subdomain), and
 * a valid high-confidence OTP.
 */
export function canForwardOtpMail(input: {
  auth: Pick<AuthVerdicts, 'present' | 'trusted' | 'spf' | 'dkim' | 'dmarc'>;
  trust: TrustLevel;
  senderAlignment: SenderAlignment;
  otp: { code: string; confidence: number } | null | undefined;
}): boolean {
  if (!input.otp || !input.otp.code || input.otp.confidence < 65) return false;
  if (!input.auth.present || !input.auth.trusted) return false;
  if (input.auth.spf !== 'pass' || input.auth.dkim !== 'pass' || input.auth.dmarc !== 'pass') {
    return false;
  }
  if (input.trust !== 'verified') return false;
  if (input.senderAlignment !== 'aligned' && input.senderAlignment !== 'subdomain') {
    return false;
  }
  return true;
}

export function trustLabel(trust: TrustLevel): string {
  switch (trust) {
    case 'verified':
      return 'Sender verified';
    case 'dkim_only':
      return 'DKIM only';
    case 'unverified':
      return 'Not verified';
    case 'untrusted':
      return 'Untrusted headers';
  }
}

function parseProps(tokens: string[]): Map<string, string> {
  const props = new Map<string, string>();
  for (const token of tokens) {
    const eq = token.indexOf('=');
    if (eq <= 0) continue;
    const key = token.slice(0, eq).toLowerCase();
    const value = token.slice(eq + 1).replace(/^["']|["']$/g, '');
    if (!props.has(key)) props.set(key, value);
  }
  return props;
}

function unfold(value: string): string {
  return value.replace(/\r?\n[ \t]+/g, ' ').replace(/\s+/g, ' ').trim();
}

function normalizeVerdict(value: string): AuthVerdict {
  const v = value.toLowerCase();
  if (
    v === 'pass' ||
    v === 'fail' ||
    v === 'softfail' ||
    v === 'neutral' ||
    v === 'none' ||
    v === 'temperror' ||
    v === 'permerror'
  ) {
    return v;
  }
  return 'unknown';
}

function domainFromAddress(value: string): string | null {
  const cleaned = value.trim().replace(/^<|>$/g, '');
  const at = cleaned.lastIndexOf('@');
  if (at < 0 || at === cleaned.length - 1) return null;
  const domain = cleaned.slice(at + 1).replace(/[>;,]+$/g, '').toLowerCase();
  return domain || null;
}

function domainFromIdentity(value: string | undefined): string | null {
  if (!value) return null;
  const at = value.lastIndexOf('@');
  return at >= 0 ? value.slice(at + 1).toLowerCase() : value.toLowerCase();
}

function unknownResult(authservId: string | null, untrustedCount: number, raw: string | null): AuthVerdicts {
  return {
    present: raw !== null,
    trusted: false,
    authservId,
    spf: 'unknown',
    spfDomain: null,
    dkim: 'unknown',
    dkimDomain: null,
    dmarc: 'unknown',
    dmarcDomain: null,
    untrustedHeaderCount: untrustedCount,
    raw,
  };
}
