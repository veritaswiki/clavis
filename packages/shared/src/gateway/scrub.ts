import { bytesToBase64, utf8 } from '../encoding';

/** Produce a safe masked fingerprint (e.g. `sk-proj-...9f2a`) for UI display without exposing plaintext. */
export function fingerprintSecret(secret: string): string {
  const trimmed = secret.trim();
  if (!trimmed) return '****';
  if (trimmed.length <= 8) return `${trimmed.slice(0, 2)}••••`;
  const prefixLen = Math.min(6, Math.max(3, Math.floor(trimmed.length * 0.15)));
  const suffix = trimmed.slice(-4);
  return `${trimmed.slice(0, prefixLen)}••••${suffix}`;
}

const SENSITIVE_RESPONSE_HEADERS = /*#__PURE__*/ new Set([
  'authorization',
  'proxy-authorization',
  'x-api-key',
  'api-key',
  'x-auth-token',
  'set-cookie',
  'cookie',
  'x-amz-security-token',
  'x-amz-signature',
]);

export function scrubResponseHeaders(
  headers: Headers,
  secret?: string,
  extraSecrets?: readonly string[],
): { headers: Record<string, string>; redactions: number } {
  const safe: Record<string, string> = {};
  let redactions = 0;
  const hasAnySecret = Boolean(secret) || Boolean(extraSecrets && extraSecrets.length > 0);
  headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (SENSITIVE_RESPONSE_HEADERS.has(lower)) return;
    if (lower.includes('token') || lower.includes('secret') || lower.includes('key')) return;
    if (hasAnySecret) {
      const scrubbed = scrubSecretFromText(value, secret ?? '', extraSecrets);
      safe[key] = scrubbed.scrubbed;
      redactions += scrubbed.redactions;
    } else {
      safe[key] = value;
    }
  });
  return { headers: safe, redactions };
}

/** Scrub any accidental echo of the managed secret (raw, URL-encoded, Base64, or derived auth/key variants) from upstream responses. */
export function scrubSecretFromText(
  text: string,
  secret: string,
  extraSecrets?: readonly string[],
): { scrubbed: string; redactions: number } {
  if (!text) return { scrubbed: text, redactions: 0 };
  const variants = new Set<string>();
  const addSecretVariants = (value: string) => {
    if (!value || value.length < 6) return;
    variants.add(value);
    variants.add(encodeURIComponent(value));
    try {
      variants.add(bytesToBase64(utf8(value)));
    } catch {
      // ignore
    }
  };
  addSecretVariants(secret);
  if (extraSecrets) {
    for (const extra of extraSecrets) {
      if (extra && extra.length >= 6) {
        variants.add(extra);
        variants.add(encodeURIComponent(extra));
      }
    }
  }
  if (variants.size === 0) return { scrubbed: text, redactions: 0 };

  const ordered = [...variants].filter((v) => v.length >= 6).sort((a, b) => b.length - a.length);
  let output = text;
  let redactions = 0;
  for (const variant of ordered) {
    let idx = output.indexOf(variant);
    while (idx !== -1) {
      output = `${output.slice(0, idx)}[REDACTED_BY_CLAVIS]${output.slice(idx + variant.length)}`;
      redactions += 1;
      idx = output.indexOf(variant, idx + '[REDACTED_BY_CLAVIS]'.length);
    }
  }
  return { scrubbed: output, redactions };
}
