import { createECDH, randomBytes } from 'node:crypto';

export const REQUIRED_SECRET_NAMES = [
  'GATEWAY_KEK',
  'VAPID_PUBLIC_KEY',
  'VAPID_PRIVATE_KEY',
  'VAPID_SUBJECT',
];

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

function tryParseSecretJsonArray(text) {
  try {
    const parsed = JSON.parse(text);
    if (Array.isArray(parsed)) {
      return parsed
        .map((entry) => (typeof entry === 'string' ? entry : entry?.name))
        .filter((name) => typeof name === 'string' && name.length > 0);
    }
  } catch {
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
