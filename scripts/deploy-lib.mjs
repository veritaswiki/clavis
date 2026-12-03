import { createECDH, randomBytes } from 'node:crypto';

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

export const REQUIRED_SECRET_NAMES = [
  'GATEWAY_KEK',
  'VAPID_PUBLIC_KEY',
  'VAPID_PRIVATE_KEY',
  'VAPID_SUBJECT',
];

const FORBIDDEN_VAR_KEYS = new Set([
  ...REQUIRED_SECRET_NAMES,
  'CLOUDFLARE_API_TOKEN',
]);

/**
 * Strip `//` and `/* ... *\/` comments and trailing commas from JSONC text
 * without touching string literals.
 */
export function stripJsonc(text) {
  let out = '';
  let inString = false;
  let escaped = false;
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    const next = text[i + 1];
    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === '/' && next === '/') {
      while (i < text.length && text[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) i += 1;
      i += 2;
      continue;
    }
    out += ch;
    i += 1;
  }

  // Remove trailing commas before `}` or `]` outside strings.
  let cleaned = '';
  inString = false;
  escaped = false;
  for (let j = 0; j < out.length; j += 1) {
    const ch = out[j];
    if (inString) {
      cleaned += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      cleaned += ch;
      continue;
    }
    if (ch === ',') {
      let k = j + 1;
      while (k < out.length && /\s/.test(out[k])) k += 1;
      if (out[k] === '}' || out[k] === ']') {
        continue;
      }
    }
    cleaned += ch;
  }
  return cleaned;
}

export function parseJsonc(text) {
  return JSON.parse(stripJsonc(text));
}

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

/**
 * Parse active Cloudflare zones from a `/client/v4/zones?status=active` response payload.
 */
export function parseActiveZonesResponse(payload) {
  if (!payload?.success || !Array.isArray(payload.result)) return [];
  const seen = new Set();
  const zones = [];
  for (const item of payload.result) {
    const id = typeof item?.id === 'string' ? item.id.trim() : '';
    const name = typeof item?.name === 'string' ? item.name.trim().toLowerCase() : '';
    if (!id || !name || seen.has(name)) continue;
    seen.add(name);
    zones.push({ id, name });
  }
  return zones.sort((a, b) => a.name.localeCompare(b.name));
}

/**
 * Parse Cloudflare Email Routing destination addresses from `/accounts/{id}/email/routing/addresses`.
 */
export function parseEmailDestinationsResponse(payload) {
  if (!payload?.success || !Array.isArray(payload.result)) return [];
  const seen = new Set();
  const items = [];
  for (const item of payload.result) {
    const email = typeof item?.email === 'string' ? item.email.trim().toLowerCase() : '';
    if (!email || seen.has(email)) continue;
    seen.add(email);
    items.push({
      id: typeof item?.id === 'string' ? item.id : '',
      email,
      verified: Boolean(item?.verified),
    });
  }
  return items.sort((a, b) => {
    if (a.verified !== b.verified) return a.verified ? -1 : 1;
    return a.email.localeCompare(b.email);
  });
}

/**
 * Decide how to handle a requested `notifyEmail` (`"auto"` or explicit address)
 * against Cloudflare Email Routing's existing destination addresses.
 */
export function resolveNotifyDestinationPlan(destinations, notifyEmailInput) {
  const raw = String(notifyEmailInput ?? '').trim();
  if (!raw) return { action: 'skip', email: null, needsRegistration: false };

  const list = Array.isArray(destinations) ? destinations : [];
  if (raw.toLowerCase() === 'auto') {
    const firstVerified = list.find((item) => item.verified);
    if (firstVerified) {
      return { action: 'ready', email: firstVerified.email, needsRegistration: false };
    }
    return { action: 'none_verified', email: null, needsRegistration: false };
  }

  const normalized = raw.toLowerCase();
  const match = list.find((item) => item.email.toLowerCase() === normalized);
  if (match?.verified) {
    return { action: 'ready', email: match.email, needsRegistration: false };
  }
  if (match) {
    return { action: 'await_verification', email: match.email, needsRegistration: false };
  }
  return { action: 'register_and_verify', email: normalized, needsRegistration: true };
}

/** Generate a strong 20-character URL/clipboard-friendly initial admin login password. */
export function generateInitialAdminPassword() {
  return randomBytes(15).toString('base64url');
}

/** Resolve the initial owner admin login email for automated bootstrap. */
export function resolveBootstrapAdminEmail({ adminEmail, mailDomain, notifyEmail }) {
  if (adminEmail) return adminEmail.trim().toLowerCase();
  if (mailDomain) return `admin@${mailDomain.trim().toLowerCase()}`;
  return notifyEmail ? notifyEmail.trim().toLowerCase() : null;
}

/** Fetch Cloudflare Email Routing destination addresses for an account (best-effort). */
export async function fetchEmailDestinations(apiToken, accountId) {
  const token = String(apiToken ?? '').trim();
  if (!token || !accountId) return { ok: false, permissionDenied: false, items: [] };
  try {
    const res = await fetch(
      `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(accountId)}/email/routing/addresses?per_page=50`,
      {
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/json',
        },
        signal: AbortSignal.timeout(8000),
      },
    );
    if (!res.ok) {
      return { ok: false, permissionDenied: res.status === 401 || res.status === 403, items: [] };
    }
    const data = await res.json();
    return { ok: true, permissionDenied: false, items: parseEmailDestinationsResponse(data) };
  } catch {
    return { ok: false, permissionDenied: false, items: [] };
  }
}

/** Register a new Cloudflare Email Routing destination address (triggers official verification email). */
export async function registerEmailDestination(apiToken, accountId, email) {
  const token = String(apiToken ?? '').trim();
  if (!token || !accountId || !email) {
    return { ok: false, verified: false, error: 'Missing Cloudflare API token or account ID' };
  }
  try {
    const res = await fetch(
      `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(accountId)}/email/routing/addresses`,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({ email }),
        signal: AbortSignal.timeout(10000),
      },
    );
    const data = await res.json().catch(() => null);
    if (res.ok && data?.success) {
      return { ok: true, verified: Boolean(data.result?.verified), email };
    }
    const msg =
      data?.errors?.map((e) => e.message).join('; ') || `Cloudflare API returned HTTP ${res.status}`;
    return { ok: false, verified: false, error: msg };
  } catch (err) {
    return { ok: false, verified: false, error: err instanceof Error ? err.message : String(err) };
  }
}

/**
 * Fetch active zones from Cloudflare API when an API token is available (best-effort, non-fatal).
 */
export async function fetchActiveCloudflareZones(apiToken, accountId) {
  const token = String(apiToken ?? '').trim();
  if (!token) return [];
  const params = new URLSearchParams({ status: 'active', per_page: '50' });
  if (accountId) params.set('account.id', accountId);
  try {
    const res = await fetch(`https://api.cloudflare.com/client/v4/zones?${params.toString()}`, {
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: 'application/json',
      },
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) return [];
    const data = await res.json();
    return parseActiveZonesResponse(data);
  } catch {
    return [];
  }
}

/**
 * Parse CLI arguments for `scripts/deploy.mjs`.
 */
export function parseDeployArgs(argv) {
  const opts = {
    domain: undefined,
    noDomain: false,
    mailDomain: undefined,
    notifyEmail: undefined,
    noNotify: false,
    adminEmail: undefined,
    workerName: undefined,
    r2Bucket: undefined,
    accountId: undefined,
    vapidSubject: undefined,
    dryRun: false,
    yes: false,
    skipBuild: false,
    skipSecrets: false,
    skipR2: false,
    skipVerify: false,
    keepConfig: false,
    help: false,
  };

  const valueFlags = new Map([
    ['--domain', 'domain'],
    ['-d', 'domain'],
    ['--mail-domain', 'mailDomain'],
    ['-m', 'mailDomain'],
    ['--notify-email', 'notifyEmail'],
    ['--admin-email', 'adminEmail'],
    ['--worker-name', 'workerName'],
    ['--r2-bucket', 'r2Bucket'],
    ['--account-id', 'accountId'],
    ['--vapid-subject', 'vapidSubject'],
  ]);

  const boolFlags = new Map([
    ['--no-domain', 'noDomain'],
    ['--no-notify', 'noNotify'],
    ['--dry-run', 'dryRun'],
    ['--yes', 'yes'],
    ['-y', 'yes'],
    ['--skip-build', 'skipBuild'],
    ['--skip-secrets', 'skipSecrets'],
    ['--skip-r2', 'skipR2'],
    ['--skip-verify', 'skipVerify'],
    ['--keep-config', 'keepConfig'],
    ['--help', 'help'],
    ['-h', 'help'],
  ]);

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--') continue;

    if (boolFlags.has(token)) {
      opts[boolFlags.get(token)] = true;
      continue;
    }

    const eqIndex = token.indexOf('=');
    const flag = eqIndex !== -1 ? token.slice(0, eqIndex) : token;
    const inlineValue = eqIndex !== -1 ? token.slice(eqIndex + 1) : undefined;

    if (valueFlags.has(flag)) {
      let value = inlineValue;
      if (value === undefined) {
        const next = argv[i + 1];
        if (next === undefined || next.startsWith('-')) {
          throw new Error(`Missing value for ${flag}`);
        }
        value = next;
        i += 1;
      }
      opts[valueFlags.get(flag)] = value.trim();
      continue;
    }

    throw new Error(`Unknown option: ${token} (run with --help for usage)`);
  }

  if (opts.domain && opts.noDomain) {
    throw new Error('Cannot combine --domain with --no-domain');
  }
  if (opts.notifyEmail && opts.noNotify) {
    throw new Error('Cannot combine --notify-email with --no-notify');
  }

  const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (opts.notifyEmail !== undefined) {
    const lower = opts.notifyEmail.toLowerCase();
    if (lower !== 'auto' && !EMAIL_RE.test(lower)) {
      throw new Error('Invalid --notify-email: enter a valid email address or "auto"');
    }
    opts.notifyEmail = lower;
  }
  if (opts.adminEmail !== undefined) {
    const lower = opts.adminEmail.toLowerCase();
    if (!EMAIL_RE.test(lower)) {
      throw new Error('Invalid --admin-email: enter a valid email address');
    }
    opts.adminEmail = lower;
  }

  if (opts.domain !== undefined) {
    const check = validateDeployDomain(opts.domain, 'app');
    if (!check.ok) throw new Error(`Invalid --domain: ${check.error}`);
    opts.domain = check.hostname;
  }

  if (opts.mailDomain !== undefined) {
    const check = validateDeployDomain(opts.mailDomain, 'mail');
    if (!check.ok) throw new Error(`Invalid --mail-domain: ${check.error}`);
    opts.mailDomain = check.hostname;
  }

  if (opts.workerName !== undefined && !/^[a-z0-9][a-z0-9-]{0,62}$/.test(opts.workerName)) {
    throw new Error('Invalid --worker-name: use lowercase letters, digits, and hyphens (max 63 chars)');
  }

  if (opts.r2Bucket !== undefined && !/^[a-z0-9][a-z0-9-]{1,62}$/.test(opts.r2Bucket)) {
    throw new Error('Invalid --r2-bucket: use lowercase letters, digits, and hyphens (2-63 chars)');
  }

  if (opts.accountId !== undefined && !/^[a-f0-9]{32}$/i.test(opts.accountId)) {
    throw new Error('Invalid --account-id: expected a 32-character hexadecimal Cloudflare Account ID');
  }

  return opts;
}

/**
 * Build an ephemeral Wrangler deploy configuration from the tracked `wrangler.jsonc`
 * without mutating the source file or embedding any secrets.
 */
export function buildEphemeralWranglerConfig(baseConfig, options = {}) {
  const config = structuredClone(baseConfig);

  // Always keep workers.dev enabled so the owner never loses fallback access during domain cutover.
  config.workers_dev = true;

  if (options.workerName) {
    config.name = options.workerName;
  }

  if (options.accountId) {
    config.account_id = options.accountId;
  }

  if (options.r2Bucket) {
    const buckets = Array.isArray(config.r2_buckets) ? config.r2_buckets : [];
    const mailBucket = buckets.find((b) => b && b.binding === 'MAIL_BUCKET');
    if (mailBucket) {
      mailBucket.bucket_name = options.r2Bucket;
    } else {
      buckets.push({ binding: 'MAIL_BUCKET', bucket_name: options.r2Bucket });
    }
    config.r2_buckets = buckets;
  }

  const vars = { ...(config.vars ?? {}) };
  for (const forbidden of FORBIDDEN_VAR_KEYS) {
    delete vars[forbidden];
  }

  if (options.customDomain) {
    const check = validateDeployDomain(options.customDomain, 'app');
    if (!check.ok) {
      throw new Error(`Invalid custom domain: ${check.error}`);
    }
    const existingRoutes = Array.isArray(config.routes) ? [...config.routes] : [];
    const alreadyPresent = existingRoutes.some(
      (r) =>
        typeof r === 'object' &&
        r !== null &&
        r.custom_domain === true &&
        String(r.pattern ?? '').toLowerCase() === check.hostname,
    );
    if (!alreadyPresent) {
      existingRoutes.push({ pattern: check.hostname, custom_domain: true });
    }
    config.routes = existingRoutes;
    vars.APP_DOMAIN = check.hostname;
  }

  if (options.mailDomain) {
    const check = validateDeployDomain(options.mailDomain, 'mail');
    if (!check.ok) {
      throw new Error(`Invalid mail domain: ${check.error}`);
    }
    vars.MAIL_DOMAIN = check.hostname;
  }

  config.vars = vars;
  return config;
}

/** Generate a cryptographically random base64url secret (default 32 bytes -> 43 chars). */
export function generateRandomSecret(byteLength = 32) {
  return randomBytes(byteLength).toString('base64url');
}

/**
 * Generate an uncompressed P-256 VAPID keypair matching `apps/worker/src/lib/webpush.ts`:
 * - `publicKey`: base64url of 65-byte uncompressed SEC1 point (0x04 || X || Y)
 * - `privateKey`: base64url of 32-byte raw private scalar
 */
export function generateVapidKeyPair() {
  const ecdh = createECDH('prime256v1');
  ecdh.generateKeys();
  const pubRaw = ecdh.getPublicKey(null, 'uncompressed');
  const privRaw = ecdh.getPrivateKey();
  const privPadded =
    privRaw.length === 32
      ? privRaw
      : Buffer.concat([Buffer.alloc(32 - privRaw.length), privRaw]);
  return {
    publicKey: pubRaw.toString('base64url'),
    privateKey: privPadded.toString('base64url'),
  };
}

/**
 * Compute ONLY the missing Worker secrets to provision.
 * Existing secrets are NEVER overwritten.
 */
export function computeMissingSecrets(existingNames, options = {}) {
  const existing = new Set(Array.from(existingNames ?? [], (name) => String(name).trim()));
  const toUpload = {};
  const skipped = [];
  const warnings = [];

  const secretGen = options.generateSecret ?? generateRandomSecret;
  const vapidGen = options.generateVapid ?? generateVapidKeyPair;

  if (existing.has('GATEWAY_KEK')) {
    skipped.push('GATEWAY_KEK');
  } else {
    toUpload.GATEWAY_KEK = secretGen(32);
  }

  const hasVapidPub = existing.has('VAPID_PUBLIC_KEY');
  const hasVapidPriv = existing.has('VAPID_PRIVATE_KEY');
  if (hasVapidPub && hasVapidPriv) {
    skipped.push('VAPID_PUBLIC_KEY', 'VAPID_PRIVATE_KEY');
  } else if (!hasVapidPub && !hasVapidPriv) {
    const pair = vapidGen();
    toUpload.VAPID_PUBLIC_KEY = pair.publicKey;
    toUpload.VAPID_PRIVATE_KEY = pair.privateKey;
  } else {
    if (hasVapidPub) skipped.push('VAPID_PUBLIC_KEY');
    if (hasVapidPriv) skipped.push('VAPID_PRIVATE_KEY');
    warnings.push(
      'Only one of VAPID_PUBLIC_KEY / VAPID_PRIVATE_KEY is currently set; skipping VAPID generation to avoid overwriting an existing key.',
    );
  }

  if (existing.has('VAPID_SUBJECT')) {
    skipped.push('VAPID_SUBJECT');
  } else {
    const subjectHost = options.mailDomain || options.customDomain || '';
    const rawSubject =
      options.vapidSubject?.trim() ||
      (subjectHost ? `mailto:noreply@${subjectHost}` : 'https://clavis.example');
    toUpload.VAPID_SUBJECT =
      rawSubject.startsWith('mailto:') || rawSubject.startsWith('https://')
        ? rawSubject
        : `mailto:${rawSubject}`;
  }

  return { toUpload, skipped, warnings };
}

/**
 * Parse account name/id pairs from `wrangler whoami` output.
 */
export function parseAccountsFromWhoami(output) {
  const accounts = [];
  const seen = new Set();
  const text = String(output ?? '');

  // Table rows: │ Account Name │ 32-hex-id │
  const tableRowRe = /[│|]\s*([^│|\n]+?)\s*[│|]\s*([a-f0-9]{32})\s*[│|]/gi;
  for (const match of text.matchAll(tableRowRe)) {
    const name = match[1].trim();
    const id = match[2].toLowerCase();
    if (!seen.has(id)) {
      seen.add(id);
      accounts.push({ name, id });
    }
  }

  // Fallback: "Account ID: <32-hex>"
  if (accounts.length === 0) {
    const idLineRe = /account\s*id\s*[:=]\s*([a-f0-9]{32})/gi;
    for (const match of text.matchAll(idLineRe)) {
      const id = match[1].toLowerCase();
      if (!seen.has(id)) {
        seen.add(id);
        accounts.push({ name: 'Cloudflare Account', id });
      }
    }
  }

  return accounts;
}

/**
 * Parse bucket names from `wrangler r2 bucket list` output.
 */
export function parseR2BucketNames(output) {
  const text = String(output ?? '').trim();
  if (!text) return [];
  try {
    const parsed = JSON.parse(text);
    if (Array.isArray(parsed)) {
      return parsed
        .map((item) => (typeof item === 'string' ? item : item?.name))
        .filter((name) => typeof name === 'string' && name.length > 0);
    }
  } catch {
    // Plain text output from wrangler r2 bucket list
  }
  const names = [];
  for (const match of text.matchAll(/^\s*name:\s*([a-z0-9-]+)\s*$/gim)) {
    names.push(match[1]);
  }
  return names;
}

/**
 * Extract the deployed `*.workers.dev` URL from `wrangler deploy` output if present.
 */
export function parseWorkersDevUrl(output) {
  const match = String(output ?? '').match(/https:\/\/[a-z0-9.-]+\.workers\.dev/i);
  return match ? match[0].toLowerCase() : null;
}

function tryParseSecretJsonArray(text) {
  try {
    const parsed = JSON.parse(text);
    if (Array.isArray(parsed)) {
      return parsed
        .map((entry) => (typeof entry === 'string' ? entry : entry?.name))
        .filter((name) => typeof name === 'string' && name.length > 0);
    }
  } catch {
    // Ignore non-JSON preamble and try extracting JSON array slice.
    const start = text.indexOf('[');
    const end = text.lastIndexOf(']');
    if (start !== -1 && end > start) {
      try {
        const sliced = JSON.parse(text.slice(start, end + 1));
        if (Array.isArray(sliced)) {
          return sliced
            .map((entry) => (typeof entry === 'string' ? entry : entry?.name))
            .filter((name) => typeof name === 'string' && name.length > 0);
        }
      } catch {
        return null;
      }
    }
  }
  return null;
}

/**
 * Parse secret names from `wrangler secret list --format json` output.
 */
export function parseSecretNames(output) {
  const text = String(output ?? '').trim();
  if (!text) return [];
  return tryParseSecretJsonArray(text) ?? [];
}

/**
 * Fail-closed parser for `wrangler secret list --format json` execution results.
 * Never falls back to `[]` on non-zero exit status, spawn failure, or unparseable
 * output so transient Wrangler/Cloudflare failures can never overwrite existing
 * live secrets (such as `GATEWAY_KEK`).
 */
export function resolveExistingSecretNames(result) {
  if (!result || result.status !== 0) {
    const exitLabel =
      typeof result?.status === 'number'
        ? `exit code ${result.status}`
        : result?.signal
          ? `signal ${result.signal}`
          : 'spawn error';
    const detail = [result?.stderr, result?.stdout, result?.error?.message]
      .filter((part) => typeof part === 'string' && part.trim().length > 0)
      .map((part) => part.trim())
      .join('\n');
    throw new Error(
      `Refusing to provision Worker secrets because "wrangler secret list" failed (${exitLabel}). ` +
        `Aborting to prevent overwriting existing live secrets (such as GATEWAY_KEK).` +
        (detail ? `\n${detail}` : ''),
    );
  }

  const text = String(result.stdout ?? '').trim();
  if (!text) {
    throw new Error(
      'Refusing to provision Worker secrets because "wrangler secret list --format json" returned empty output. ' +
        'Aborting to prevent overwriting existing live secrets (such as GATEWAY_KEK).',
    );
  }

  const names = tryParseSecretJsonArray(text);
  if (names === null) {
    throw new Error(
      'Refusing to provision Worker secrets because "wrangler secret list --format json" returned unparseable output. ' +
        'Aborting to prevent overwriting existing live secrets (such as GATEWAY_KEK).',
    );
  }

  return names;
}

export function isWorkersCi(env = process.env) {
  const value = String(env?.WORKERS_CI ?? '').trim().toLowerCase();
  return value === '1' || value === 'true';
}

export function isGitHubActions(env = process.env) {
  return String(env?.GITHUB_ACTIONS ?? '').trim().toLowerCase() === 'true';
}

/**
 * Emit GitHub Actions `::add-mask::` directives for every non-empty secret value
 * so accidental echo is redacted by the Actions runner.
 */
export function buildGitHubMaskLines(secrets) {
  if (!secrets) return [];
  const rawValues = Array.isArray(secrets) ? secrets : Object.values(secrets);
  const seen = new Set();
  const lines = [];
  for (const raw of rawValues) {
    if (typeof raw !== 'string') continue;
    for (const part of raw.split(/\r?\n/)) {
      const value = part.trim();
      if (value && !seen.has(value)) {
        seen.add(value);
        lines.push(`::add-mask::${value}`);
      }
    }
  }
  return lines;
}

/**
 * Render a clean, secret-free Markdown Job Summary for `$GITHUB_STEP_SUMMARY`.
 */
/**
 * Format a clear terminal recovery notice when `/api/v1/setup` created the owner
 * account but the welcome handover email could not be delivered, preventing lockout.
 */
export function formatHandoverFailureRecovery({
  adminEmail,
  initialPassword,
  loginUrl,
  error,
  inCi = false,
}) {
  const lines = [
    '',
    '======================================================================',
    'ACTION REQUIRED: Admin Account Created — Handover Email Failed',
    '======================================================================',
    `Reason:           ${error || 'SEND_EMAIL delivery failed'}`,
    `Login URL:        ${loginUrl || '(see Worker URL above)'}`,
    `Admin Email:      ${adminEmail}`,
  ];
  if (inCi) {
    lines.push(
      'Initial Password: (withheld from CI logs for security)',
      'Recovery:         The owner account was created, so /api/v1/setup cannot be re-run.',
      '                  Verify your Cloudflare Email Routing destination & SEND_EMAIL binding,',
      '                  or reset the AccountDO and re-run deploy locally to receive credentials.',
    );
  } else {
    lines.push(
      `Initial Password: ${initialPassword}`,
      '',
      'IMPORTANT: Save this password now — /api/v1/setup is locked after owner creation.',
      'Sign in at the Login URL above, create your local Vault passphrase, and rotate',
      'your admin login password in Settings immediately.',
    );
  }
  lines.push('======================================================================', '');
  return lines;
}

export function formatGitHubStepSummary({
  dryRun = false,
  workerName = 'clavis',
  r2Bucket = 'clavis-mail',
  customDomain = null,
  workersDevUrl = null,
  mailDomain = null,
  provisionedSecrets = [],
  preservedSecrets = [],
  healthOk = null,
  healthVersion = null,
  setupPending = false,
  welcomeEmail = null,
}) {
  const primaryUrl = customDomain ? `https://${customDomain}` : workersDevUrl;
  const title = dryRun ? '## Clavis Deploy — Dry Run' : '## Clavis Deployed to Cloudflare';
  const lines = [title, ''];

  lines.push('| Setting | Value |');
  lines.push('| --- | --- |');
  lines.push(`| Mode | ${dryRun ? 'Dry run (no live Cloudflare changes)' : 'Live deploy'} |`);
  lines.push(`| Worker | \`${workerName}\` |`);
  lines.push(
    `| Primary URL | ${primaryUrl ? `[${primaryUrl}](${primaryUrl})` : dryRun ? '_(resolved on live deploy)_' : '_(see Wrangler output)_'} |`,
  );
  if (customDomain) {
    lines.push(`| Custom Domain | \`${customDomain}\` (\`custom_domain: true\`) |`);
  } else {
    lines.push('| Custom Domain | _(none — using `*.workers.dev`)_ |');
  }
  if (workersDevUrl) {
    lines.push(`| \`workers.dev\` URL | [${workersDevUrl}](${workersDevUrl}) |`);
  }
  lines.push(`| Mail Domain | ${mailDomain ? `\`${mailDomain}\`` : '_(configure in `/setup`)_'} |`);
  lines.push(`| R2 Mail Bucket | \`${r2Bucket}\` |`);

  if (!dryRun) {
    const secretParts = [];
    if (provisionedSecrets.length > 0) {
      secretParts.push(`provisioned ${provisionedSecrets.map((s) => `\`${s}\``).join(', ')}`);
    }
    if (preservedSecrets.length > 0) {
      secretParts.push(`preserved ${preservedSecrets.map((s) => `\`${s}\``).join(', ')}`);
    }
    if (secretParts.length > 0) {
      lines.push(`| Worker Secrets | ${secretParts.join('; ')} |`);
    }
    if (healthOk === true) {
      lines.push(
        `| Health Check | Passed (\`/healthz\` OK${healthVersion ? `, Clavis v${healthVersion}` : ''}) |`,
      );
    } else if (healthOk === false) {
      lines.push(
        '| Health Check | Pending (Cloudflare Custom Domain DNS/TLS can take 30–60s on first bind) |',
      );
    }
    if (welcomeEmail) {
      if (welcomeEmail.status === 'sent') {
        lines.push(
          `| Handover Email | Sent to \`${welcomeEmail.to}\` (admin: \`${welcomeEmail.adminEmail}\`, password never printed in logs) |`,
        );
      } else if (welcomeEmail.status === 'pending_verification') {
        lines.push(
          `| Handover Email | Verification link sent to \`${welcomeEmail.to}\` — click it, then re-run deploy |`,
        );
      } else if (welcomeEmail.status === 'skipped_initialized') {
        lines.push('| Handover Email | Skipped (owner account already exists) |');
      } else if (welcomeEmail.status === 'failed') {
        const detail = welcomeEmail.ownerCreated
          ? `Admin account \`${welcomeEmail.adminEmail}\` created, but delivery failed (${welcomeEmail.error || 'check Email Routing destination'})`
          : `Delivery failed (${welcomeEmail.error || 'check Email Routing destination'})`;
        lines.push(`| Handover Email | ${detail} |`);
      }
    }
  }

  lines.push('', '### Next steps', '');
  if (dryRun) {
    lines.push(
      '- Re-run **Deploy to Cloudflare** with `dry_run` unchecked to publish live to Cloudflare.',
    );
  } else {
    if (welcomeEmail?.status === 'sent' && primaryUrl) {
      lines.push(
        `- Check **${welcomeEmail.to}** for your initial Clavis admin credentials, then sign in at [${primaryUrl}/login](${primaryUrl}/login) to set your zero-knowledge Vault passphrase and rotate the login password.`,
      );
    } else if (welcomeEmail?.status === 'pending_verification') {
      lines.push(
        `- Open **${welcomeEmail.to}** and click the Cloudflare Email Routing verification link, then re-run **Deploy to Cloudflare** to auto-create the admin account and send the handover email (or finish manually at [${primaryUrl}/setup](${primaryUrl}/setup)).`,
      );
    } else if (setupPending && primaryUrl) {
      lines.push(`- Open [${primaryUrl}/setup](${primaryUrl}/setup) to finish owner and vault onboarding.`);
    } else if (primaryUrl) {
      lines.push(`- Open [${primaryUrl}](${primaryUrl}) to access your Clavis console.`);
    }
    lines.push(
      `- Ensure **Cloudflare Dashboard → Email → Email Routing → Routing rules → Catch-all** forwards to Worker \`${workerName}\`.`,
    );
    lines.push(
      '- **Privacy notice (outbound mail):** Cloudflare Email Sending enables **`Email preview`** (7-day sent-body retention in Cloudflare logs) by default on newly onboarded sending domains. Disable **`Email preview`** in **Cloudflare Dashboard → Email → Email Sending → Domain settings** for zero-retention privacy.',
    );
  }
  lines.push('');
  return lines.join('\n');
}

export const CLOUDFLARE_R2_DASHBOARD_URL = 'https://dash.cloudflare.com/?to=/:account/r2/overview';

const CLOUDFLARE_ACCOUNT_ID_RE = /^[0-9a-f]{32}$/i;

/**
 * Detect Cloudflare API error 10042 ("Please enable R2 through the Cloudflare Dashboard").
 * Cloudflare blocks automated R2 opt-in via API, Wrangler, and the Deploy to Cloudflare button
 * until the account activates R2 once in the Dashboard UI.
 */
export function isR2NotEnabledError(output) {
  const text = String(output || '');
  return (
    /please enable r2 through the cloudflare dashboard/i.test(text) ||
    /r2 is not enabled/i.test(text) ||
    /\[code:\s*10042\]/i.test(text) ||
    /"code"\s*:\s*10042\b/i.test(text) ||
    /\berror\s*(?:code\s*)?10042\b/i.test(text)
  );
}

/**
 * Build a direct Cloudflare Dashboard deep link to activate R2 and step-by-step recovery copy.
 */
export function formatR2ActivationGuide(accountId) {
  const trimmed = typeof accountId === 'string' ? accountId.trim() : '';
  const url = CLOUDFLARE_ACCOUNT_ID_RE.test(trimmed)
    ? `https://dash.cloudflare.com/${trimmed}/r2/overview`
    : CLOUDFLARE_R2_DASHBOARD_URL;
  return [
    'Cloudflare R2 is not activated on this account yet (Cloudflare error 10042).',
    'Cloudflare requires a one-time manual click in the Dashboard before Wrangler or the Deploy button can create buckets (includes 10 GB/month free tier; requires a card or PayPal on file):',
    `  1. Open: ${url}`,
    '  2. Click "Activate R2" (takes ~5 seconds).',
    '  3. Re-run `pnpm run deploy` (or retry the Deploy to Cloudflare button).',
  ].join('\n');
}

export function formatDeployHelp() {
  return `Clavis Turnkey Guided Deploy

Usage:
  pnpm run deploy [options]
  pnpm run deploy -- --domain clavis.example.com

Options:
  -d, --domain <host>        Bind a Cloudflare Workers Custom Domain (e.g. clavis.example.com).
                             Automatically provisions proxied DNS + TLS and keeps workers.dev working.
      --no-domain            Deploy to *.workers.dev without prompting for a custom domain.
      --notify-email <addr>  Zero-cost Cloudflare handover email recipient on fresh deploy (verified email or "auto").
      --admin-email <addr>   Override auto-bootstrap admin login email (default: admin@<mail-domain>).
      --no-notify            Skip welcome handover email prompt.
  -m, --mail-domain <domain> Set default email routing domain for @domain aliases (e.g. example.com).
      --worker-name <name>   Override Worker name from wrangler.jsonc (default: clavis).
      --r2-bucket <name>     Override R2 bucket name from wrangler.jsonc (default: clavis-mail).
      --account-id <id>      Cloudflare Account ID (auto-discovered via wrangler whoami if omitted).
      --vapid-subject <uri>  VAPID subject for Web Push (default: mailto:noreply@<domain>).
      --dry-run              Run preflight, generate ephemeral config, and run wrangler --dry-run
                             without mutating live Cloudflare resources.
  -y, --yes                  Non-interactive mode; accept defaults without prompting.
      --skip-build           Skip rebuilding apps/web before deploying.
      --skip-r2              Skip checking/creating the R2 bucket.
      --skip-secrets         Skip checking/provisioning missing Worker secrets.
      --skip-verify          Skip post-deploy /healthz and /api/v1/setup/status checks.
      --keep-config          Keep the gitignored .wrangler.deploy.jsonc file after exit.
  -h, --help                 Show this help message.

Examples:
  pnpm run deploy
  pnpm run deploy -- --domain clavis.example.com
  pnpm run deploy -- --domain clavis.example.com --mail-domain example.com --yes
  pnpm run deploy -- --domain clavis.example.com --dry-run --yes
`;
}
