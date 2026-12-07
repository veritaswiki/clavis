/**
 * Universal PII and secret redaction primitives for logs, error payloads,
 * telemetry spans, and audit `detail_json` records.
 *
 * Pure module with zero Node/Cloudflare/DOM dependencies.
 */

export const REDACTED_MARKER = '[REDACTED]' as const;
export const CYCLE_MARKER = '[Circular]' as const;
export const DEPTH_LIMIT_MARKER = '[MaxDepth]' as const;

export interface RedactOptions {
  /** Replacement string for redacted values (default `'[REDACTED]'`). */
  replacement?: string;
  /** Maximum recursion depth for object redaction (default `12`). */
  maxDepth?: number;
  /** Redact email addresses in free-form strings (default `true`). */
  redactEmails?: boolean;
  /** Redact IPv4 and IPv6 addresses in free-form strings (default `true`). */
  redactIps?: boolean;
  /** Extra case-insensitive property key substrings to redact. */
  extraSensitiveKeys?: readonly string[];
  /** Extra RegExp patterns to redact in strings. */
  extraPatterns?: readonly RegExp[];
}

const DEFAULT_SENSITIVE_KEY_TOKENS: readonly string[] = [
  'password',
  'passwd',
  'passphrase',
  'secret',
  'token',
  'apikey',
  'api_key',
  'authorization',
  'cookie',
  'set-cookie',
  'privatekey',
  'private_key',
  'client_secret',
  'clientsecret',
  'masterkey',
  'master_key',
  'sessionid',
  'session_id',
  'credential',
  'ssn',
  'creditcard',
  'credit_card',
  'cvv',
  'bearer',
  'x-api-key',
  'x-goog-api-key',
];

const PEM_BLOCK_RE =
  /-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|ENCRYPTED PRIVATE KEY|RSA PRIVATE KEY|EC PRIVATE KEY|OPENSSH PRIVATE KEY)-----[\s\S]*?-----END [A-Z0-9 ]*(?:PRIVATE KEY|ENCRYPTED PRIVATE KEY|RSA PRIVATE KEY|EC PRIVATE KEY|OPENSSH PRIVATE KEY)-----/g;

const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;

const BEARER_RE = /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi;

const KNOWN_SECRET_TOKEN_RE =
  /\b(?:sk-(?:proj|svcacct|admin|ant-api\d{2}|ant-admin\d{2}|live|test)-[A-Za-z0-9_-]{16,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{36,}|AIza[0-9A-Za-z_-]{35}|cf_(?:pat|api)_[A-Za-z0-9_-]{24,}|tskey-(?:api|auth|client)-[A-Za-z0-9_-]{20,}|lin_api_[A-Za-z0-9]{24,}|xox[baprs]-[0-9]{8,}-[0-9]{8,}-[A-Za-z0-9]{16,}|re_[A-Za-z0-9_]{24,}|AKIA[0-9A-Z]{16}|clv(?:at|s|k|a)_[A-Za-z0-9_-]{16,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,})\b/g;

const URL_CREDENTIALS_RE =
  /\b([a-z][a-z0-9+.-]*:\/\/)(?:[^/\s:@?#]+:[^/\s@?#]*|:[^/\s@?#]+)@/gi;

const COOKIE_HEADER_RE = /\b(cookie|set-cookie)\s*[:=]\s*([^\r\n]+)/gi;

const KV_SECRET_RE =
  /\b(password|passwd|passphrase|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|session[_-]?id|private[_-]?key)\s*([:=])\s*("[^"]*"|'[^']*'|[^\s&,;]+)/gi;

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

const IPV4_RE =
  /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;

const IPV6_RE =
  /(?<![0-9A-Fa-f:])(?:(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4}::(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4}|::(?:ffff:)?(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4})(?![0-9A-Fa-f:])/gi;

const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-goog-api-key',
  'x-auth-token',
  'x-csrf-token',
  'x-clavis-token',
  'x-forwarded-for',
  'cf-connecting-ip',
  'x-real-ip',
]);

function normalizeKey(key: string): string {
  return key.trim().toLowerCase().replace(/[^a-z0-9_-]/g, '');
}

/** True when a property key name indicates a secret or PII field. */
export function isSensitiveKey(
  key: string,
  extraSensitiveKeys?: readonly string[],
): boolean {
  const norm = normalizeKey(key);
  if (!norm) return false;
  for (const token of DEFAULT_SENSITIVE_KEY_TOKENS) {
    if (norm === token || norm.includes(token)) return true;
  }
  if (extraSensitiveKeys) {
    for (const extra of extraSensitiveKeys) {
      const e = normalizeKey(extra);
      if (e && (norm === e || norm.includes(e))) return true;
    }
  }
  return false;
}

/**
 * Redact secrets (PEM blocks, JWTs, Bearer/Basic auth, API keys, cookies,
 * key=value passwords) and PII (emails, IPv4, IPv6) from a string.
 */
export function redactString(input: string, options: RedactOptions = {}): string {
  if (!input) return input;
  const marker = options.replacement ?? REDACTED_MARKER;
  const redactEmails = options.redactEmails ?? true;
  const redactIps = options.redactIps ?? true;

  let out = input
    .replace(PEM_BLOCK_RE, marker)
    .replace(JWT_RE, marker)
    .replace(BEARER_RE, (_m, scheme: string) => `${scheme} ${marker}`)
    .replace(KNOWN_SECRET_TOKEN_RE, marker)
    .replace(URL_CREDENTIALS_RE, (_m, scheme: string) => `${scheme}${marker}@`)
    .replace(COOKIE_HEADER_RE, (_m, header: string) => `${header}: ${marker}`)
    .replace(KV_SECRET_RE, (_m, key: string, sep: string) => `${key}${sep}${marker}`);

  if (redactEmails) {
    out = out.replace(EMAIL_RE, marker);
  }
  if (redactIps) {
    out = out.replace(IPV4_RE, marker).replace(IPV6_RE, marker);
  }
  if (options.extraPatterns) {
    for (const pattern of options.extraPatterns) {
      const flags = pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`;
      const cloned = new RegExp(pattern.source, flags);
      out = out.replace(cloned, marker);
    }
  }
  return out;
}

/** True if `input` contains any detectable secret or PII pattern. */
export function containsSensitiveData(input: string, options: RedactOptions = {}): boolean {
  if (!input) return false;
  return redactString(input, options) !== input;
}

/**
 * Recursively redact an arbitrary value (objects, arrays, Errors, Maps, Sets,
 * primitives) with cycle protection (`WeakSet`) and depth limiting.
 */
export function redactObject<T>(value: T, options: RedactOptions = {}): T {
  const marker = options.replacement ?? REDACTED_MARKER;
  const maxDepth = options.maxDepth ?? 12;
  const seen = new WeakSet<object>();

  const walk = (node: unknown, depth: number): unknown => {
    if (node === null || node === undefined) return node;
    if (typeof node === 'string') return redactString(node, options);
    if (typeof node !== 'object') return node;
    if (node instanceof Date) return new Date(node.getTime());
    if (node instanceof RegExp) return new RegExp(node.source, node.flags);

    if (depth > maxDepth) return DEPTH_LIMIT_MARKER;
    if (seen.has(node)) return CYCLE_MARKER;
    seen.add(node);

    try {
      if (Array.isArray(node)) {
        return node.map((item) => walk(item, depth + 1));
      }
      if (node instanceof Error) {
        const redactedErr: Record<string, unknown> = {
          name: node.name,
          message: redactString(node.message, options),
        };
        if (node.stack) {
          redactedErr.stack = redactString(node.stack, options);
        }
        return redactedErr;
      }
      if (node instanceof Map) {
        const out = new Map<unknown, unknown>();
        for (const [k, v] of node.entries()) {
          const keyStr = typeof k === 'string' ? k : String(k);
          out.set(
            typeof k === 'string' ? redactString(k, options) : k,
            isSensitiveKey(keyStr, options.extraSensitiveKeys) ? marker : walk(v, depth + 1),
          );
        }
        return out;
      }
      if (node instanceof Set) {
        const out = new Set<unknown>();
        for (const item of node.values()) {
          out.add(walk(item, depth + 1));
        }
        return out;
      }
      if (typeof Headers !== 'undefined' && node instanceof Headers) {
        const out: Record<string, string> = {};
        node.forEach((v, k) => {
          out[k] =
            SENSITIVE_HEADER_NAMES.has(k.toLowerCase()) ||
            isSensitiveKey(k, options.extraSensitiveKeys)
              ? marker
              : redactString(v, options);
        });
        return out;
      }
      if (typeof URLSearchParams !== 'undefined' && node instanceof URLSearchParams) {
        const out: Record<string, string | string[]> = {};
        node.forEach((v, k) => {
          const redactedVal = isSensitiveKey(k, options.extraSensitiveKeys)
            ? marker
            : redactString(v, options);
          const existing = out[k];
          if (existing === undefined) {
            out[k] = redactedVal;
          } else if (Array.isArray(existing)) {
            existing.push(redactedVal);
          } else {
            out[k] = [existing, redactedVal];
          }
        });
        return out;
      }

      const record = node as Record<string, unknown>;
      const out: Record<string, unknown> = {};
      for (const key of Object.keys(record)) {
        const val = record[key];
        if (isSensitiveKey(key, options.extraSensitiveKeys)) {
          out[key] = marker;
        } else {
          out[key] = walk(val, depth + 1);
        }
      }
      return out;
    } finally {
      seen.delete(node);
    }
  };

  return walk(value, 0) as T;
}

/**
 * Redact a JSON string (such as audit `detail_json`). Parses, recursively
 * redacts keys and string values, and re-serializes. Falls back to string
 * redaction if the input is not valid JSON.
 */
export function redactJson(rawJson: string, options: RedactOptions = {}): string {
  if (!rawJson) return rawJson;
  try {
    const parsed: unknown = JSON.parse(rawJson);
    return JSON.stringify(redactObject(parsed, options));
  } catch {
    return redactString(rawJson, options);
  }
}

/** Redact sensitive HTTP headers while preserving non-sensitive header values. */
export function redactHeaders(
  headers: Readonly<Record<string, string>>,
  options: RedactOptions = {},
): Record<string, string> {
  const marker = options.replacement ?? REDACTED_MARKER;
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    const lower = key.toLowerCase();
    if (
      SENSITIVE_HEADER_NAMES.has(lower) ||
      isSensitiveKey(key, options.extraSensitiveKeys)
    ) {
      out[key] = marker;
    } else {
      out[key] = redactString(value, options);
    }
  }
  return out;
}
