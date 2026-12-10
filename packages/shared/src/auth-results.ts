import { CLOUDFLARE_AUTHSERV_ID } from './types';
import type { AuthVerdict, AuthVerdicts, SenderAlignment, TrustLevel } from './types';

export interface RawHeader {
  key: string;
  value: string;
}

interface SpfEntry {
  result: AuthVerdict;
  mailfrom: string | null;
  helo: string | null;
}

const VALID_VERDICTS = new Set<AuthVerdict>([
  'pass',
  'fail',
  'softfail',
  'neutral',
  'none',
  'temperror',
  'permerror',
]);

export function parseAuthenticationResults(
  headers: RawHeader[],
  trustedAuthserv = CLOUDFLARE_AUTHSERV_ID,
): AuthVerdicts {
  const candidates = headers.filter((h) => h.key.trim().toLowerCase() === 'authentication-results');
  const untrustedHeaderCount = Math.max(0, candidates.length - 1);
  const first = candidates[0];
  if (!first) return unknownResult(null, untrustedHeaderCount, null);

  const raw = unfold(first.value).slice(0, 4000);
  const parts = raw
    .split(';')
    .map((part) => part.trim())
    .filter(Boolean);
  const authservToken = parts.shift() ?? '';
  const authservId = authservToken.split(/\s+/)[0]?.replace(/\.$/, '').toLowerCase() || null;
  const expectedAuthserv = trustedAuthserv.trim().replace(/\.$/, '').toLowerCase();

  if (!authservId || !expectedAuthserv || authservId !== expectedAuthserv) {
    return unknownResult(authservId, untrustedHeaderCount, raw);
  }

  const spfEntries: SpfEntry[] = [];
  const dkimEntries: Array<{ result: AuthVerdict; domain: string | null }> = [];
  let dmarc: { result: AuthVerdict; domain: string | null } | null = null;

  for (const part of parts) {
    const tokens = part.replace(/\([^)]*\)/g, ' ').match(/(?:[^\s"']|"[^"]*"?|'[^']*'?)+/g) ?? [];
    const methodToken = tokens.shift();
    if (!methodToken) continue;
    const methodMatch = /^([a-z][a-z0-9_-]*)=([a-z]+)$/i.exec(methodToken);
    if (!methodMatch?.[1] || !methodMatch[2]) continue;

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
      const domain =
        extractDomain(props.get('header.d'), false) ?? extractDomain(props.get('header.i'), false);
      dkimEntries.push({ result, domain });
    } else if (method === 'dmarc' && !dmarc) {
      const domain =
        extractDomain(props.get('header.from'), false) ?? extractDomain(props.get('header.i'), false);
      dmarc = { result, domain };
    }
  }

  const spfSelected = spfEntries.find((entry) => entry.mailfrom !== null) ?? spfEntries[0] ?? null;
  const dkimSelected = dkimEntries.find((entry) => entry.result === 'pass') ?? dkimEntries[0] ?? null;

  return {
    present: true,
    trusted: true,
    authservId,
    spf: spfSelected?.result ?? 'none',
    spfDomain: extractDomain(spfSelected?.mailfrom ?? undefined, true),
    dkim: dkimSelected?.result ?? 'none',
    dkimDomain: dkimSelected?.domain ?? null,
    dmarc: dmarc?.result ?? 'none',
    dmarcDomain: dmarc?.domain ?? null,
    untrustedHeaderCount,
    raw,
  };
}

export function classifyTrust(auth: Pick<AuthVerdicts, 'present' | 'trusted' | 'dmarc' | 'dkim'>): TrustLevel {
  if (!auth.present || !auth.trusted) return 'untrusted';
  if (auth.dmarc === 'pass') return 'verified';
  if (auth.dkim === 'pass') return 'dkim_only';
  return 'unverified';
}

export function isSuspiciousSender(trust: TrustLevel, alignment: SenderAlignment): boolean {
  return trust !== 'verified' || alignment === 'mismatch' || alignment === 'unknown';
}

export function canForwardOtpMail(input: {
  auth: Pick<AuthVerdicts, 'present' | 'trusted' | 'spf' | 'dkim' | 'dmarc'>;
  trust: TrustLevel;
  senderAlignment: SenderAlignment;
  otp: { code: string; confidence: number } | null | undefined;
}): boolean {
  if (
    !input.otp ||
    input.otp.code.trim().length === 0 ||
    !Number.isFinite(input.otp.confidence) ||
    input.otp.confidence < 65
  ) {
    return false;
  }
  if (!input.auth.present || !input.auth.trusted) return false;
  if (input.auth.spf !== 'pass' || input.auth.dkim !== 'pass' || input.auth.dmarc !== 'pass') {
    return false;
  }
  if (input.trust !== 'verified') return false;
  return input.senderAlignment === 'aligned' || input.senderAlignment === 'subdomain';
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
  const v = value.toLowerCase() as AuthVerdict;
  return VALID_VERDICTS.has(v) ? v : 'unknown';
}

function extractDomain(value: string | undefined, requireAt: boolean): string | null {
  if (!value) return null;
  const cleaned = value.trim().replace(/^<|>$/g, '');
  const at = cleaned.lastIndexOf('@');
  if (requireAt && at < 0) return null;
  const rawDomain = at >= 0 ? cleaned.slice(at + 1) : cleaned;
  const domain = rawDomain.replace(/[>;,]+$/g, '').toLowerCase();
  return domain || null;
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
