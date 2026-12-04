/**
 * Zero-dependency domain validation and mail-domain derivation for `scripts/deploy.mjs`.
 * Preserves PD-09: stays zero-dep without importing `tldts` so `node scripts/deploy.mjs`
 * works directly without a TypeScript build step.
 */

const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const RESERVED_SUFFIXES = [
  '.local',
  '.localhost',
  '.internal',
  '.lan',
  '.localdomain',
  '.home.arpa',
  '.arpa',
];

/** Common two-label public suffixes so we reject bare suffixes without external deps. */
const COMMON_TWO_LABEL_SUFFIXES = new Set([
  'co.uk',
  'org.uk',
  'ac.uk',
  'gov.uk',
  'com.au',
  'net.au',
  'org.au',
  'co.jp',
  'ne.jp',
  'or.jp',
  'com.cn',
  'net.cn',
  'org.cn',
  'com.br',
  'com.mx',
  'co.nz',
  'co.in',
  'com.sg',
  'com.hk',
  'com.tw',
  'co.kr',
  'workers.dev',
  'pages.dev',
]);

function isIpv4(hostname) {
  if (!IPV4_RE.test(hostname)) return false;
  return hostname.split('.').every((part) => {
    const n = Number(part);
    return Number.isInteger(n) && n >= 0 && n <= 255;
  });
}

export function isWorkersDevHost(hostname) {
  const host = String(hostname ?? '').trim().toLowerCase().replace(/\.$/, '');
  return host === 'workers.dev' || host.endsWith('.workers.dev');
}

/**
 * Validate and canonicalize a domain for deployment (`role: 'app' | 'mail'`).
 * Matches `packages/shared/src/domain.ts` rules using zero external deps.
 */
export function validateDeployDomain(input, role = 'app') {
  const example = role === 'app' ? 'clavis.example.com' : 'example.com';
  const trimmed = String(input ?? '').trim();
  if (!trimmed) {
    return { ok: false, error: `Enter a domain name, for example ${example}` };
  }
  if (/\s/.test(trimmed)) {
    return { ok: false, error: 'Domain name cannot contain whitespace' };
  }
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) {
    return {
      ok: false,
      error: `Enter a bare hostname without http:// or https:// (for example ${example})`,
    };
  }
  if (trimmed.includes('@')) {
    return { ok: false, error: 'Enter a domain name only, without an email local part or credentials' };
  }
  if (trimmed.includes('*')) {
    return { ok: false, error: 'Wildcard domains are not supported; enter an exact hostname' };
  }
  if (/[/?#]/.test(trimmed)) {
    return { ok: false, error: 'Enter a hostname only (no path, query string, or fragment)' };
  }
  if (trimmed.includes(':')) {
    return { ok: false, error: 'Enter a hostname only without a port or IPv6 literal' };
  }

  const normalized = trimmed.toLowerCase().replace(/\.$/, '');
  if (!normalized || normalized.startsWith('.') || normalized.endsWith('.') || normalized.includes('..')) {
    return { ok: false, error: `Enter a valid hostname, for example ${example}` };
  }
  if (normalized.length > 253) {
    return { ok: false, error: 'Domain name exceeds the 253-character DNS limit' };
  }
  if (isIpv4(normalized)) {
    return { ok: false, error: 'IP addresses are not supported; enter a domain name' };
  }
  if (
    normalized === 'localhost' ||
    RESERVED_SUFFIXES.some((suffix) => normalized.endsWith(suffix))
  ) {
    return { ok: false, error: 'Local or internal hostnames cannot be bound as a public domain' };
  }

  const labels = normalized.split('.');
  if (labels.length < 2) {
    return { ok: false, error: `Enter a full domain name, for example ${example}` };
  }
  for (const label of labels) {
    if (!label || label.length > 63 || !LABEL_RE.test(label)) {
      return {
        ok: false,
        error: 'Each domain label must use letters, digits, or internal hyphens (max 63 chars)',
      };
    }
  }
  const tld = labels[labels.length - 1];
  if (/^\d+$/.test(tld)) {
    return { ok: false, error: 'Top-level domain cannot be purely numeric' };
  }

  if (role === 'app' && isWorkersDevHost(normalized)) {
    return {
      ok: false,
      error:
        'workers.dev is Cloudflare’s default Worker domain; enter your own domain (for example clavis.example.com)',
    };
  }

  if (COMMON_TWO_LABEL_SUFFIXES.has(normalized)) {
    return { ok: false, error: 'Enter a registrable domain, not a bare public suffix' };
  }

  const lastTwo = labels.slice(-2).join('.');
  const registrableDomain =
    labels.length >= 3 && COMMON_TWO_LABEL_SUFFIXES.has(lastTwo)
      ? labels.slice(-3).join('.')
      : lastTwo;

  const zoneCandidates = [];
  for (let i = 0; i <= labels.length - 2; i += 1) {
    const candidate = labels.slice(i).join('.');
    if (!COMMON_TWO_LABEL_SUFFIXES.has(candidate)) {
      zoneCandidates.push(candidate);
    }
  }

  return {
    ok: true,
    hostname: normalized,
    registrableDomain,
    origin: `https://${normalized}`,
    zoneCandidates,
  };
}

/**
 * Suggest a default console subdomain prefix for a Cloudflare zone without
 * duplicating its leading label (e.g. `clavis.wiki` -> `app`, `example.com` -> `clavis`).
 */
export function suggestSubdomainPrefixForZone(zoneName) {
  const cleaned = String(zoneName ?? '').trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  const firstLabel = cleaned.split('.')[0] || '';
  return firstLabel === 'clavis' ? 'app' : 'clavis';
}

/**
 * Derive the default root mail domain from a custom app domain (e.g. clavis.example.com -> example.com).
 */
export function deriveMailDomainFromCustomDomain(customDomain) {
  if (!customDomain) return null;
  const check = validateDeployDomain(customDomain, 'app');
  return check.ok ? check.registrableDomain : null;
}

/**
 * Resolve the effective deploy-time mail domain:
 * explicit `--mail-domain` wins, otherwise auto-derive the root domain from `--domain`.
 */
export function resolveEffectiveDeployMailDomain(customDomain, explicitMailDomain) {
  if (explicitMailDomain) return explicitMailDomain;
  return deriveMailDomainFromCustomDomain(customDomain) ?? undefined;
}
