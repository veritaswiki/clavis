import type { VaultItemPlaintext } from './vault-types';

/** Vault error class, plaintext validator, password generator, and entropy estimator. */

export class VaultError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'VaultError';
    this.code = code;
  }
}

export function validateVaultItemPlaintext(value: unknown): VaultItemPlaintext {
  if (!value || typeof value !== 'object') {
    throw new VaultError('invalid_plaintext', 'Vault item must be an object');
  }
  const item = value as Record<string, unknown>;
  const required = ['label', 'username', 'password'] as const;
  for (const field of required) {
    if (typeof item[field] !== 'string' || (item[field] as string).length > 4096) {
      throw new VaultError('invalid_plaintext', `Vault item field "${field}" is invalid`);
    }
  }
  const optional = ['url', 'notes', 'totp'] as const;
  for (const field of optional) {
    if (item[field] !== undefined && (typeof item[field] !== 'string' || (item[field] as string).length > 8192)) {
      throw new VaultError('invalid_plaintext', `Vault item field "${field}" is invalid`);
    }
  }
  return {
    label: item.label as string,
    username: item.username as string,
    password: item.password as string,
    ...(typeof item.url === 'string' ? { url: item.url } : {}),
    ...(typeof item.notes === 'string' ? { notes: item.notes } : {}),
    ...(typeof item.totp === 'string' ? { totp: item.totp } : {}),
  };
}

export interface PasswordStrength {
  score: 0 | 1 | 2 | 3 | 4;
  label: string;
  entropyBits: number;
}

export function generatePassword(length = 20): string {
  if (!Number.isInteger(length) || length < 12 || length > 128) {
    throw new VaultError('invalid_length', 'Password length must be between 12 and 128');
  }
  const sets = [
    'abcdefghijkmnopqrstuvwxyz',
    'ABCDEFGHJKLMNPQRSTUVWXYZ',
    '23456789',
    '!@#$%^&*()-_=+[]{};:,.?',
  ];
  const all = sets.join('');
  const chars: string[] = sets.map((set) => set[randomInt(set.length)]);
  while (chars.length < length) chars.push(all[randomInt(all.length)]);
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = randomInt(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }
  return chars.join('');
}

export function passwordStrength(password: string): PasswordStrength {
  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/\d/.test(password)) pool += 10;
  if (/[^A-Za-z0-9]/.test(password)) pool += 32;
  const entropyBits = password.length > 0 && pool > 0 ? Math.round(password.length * Math.log2(pool)) : 0;
  const score: PasswordStrength['score'] =
    entropyBits >= 100 ? 4 : entropyBits >= 75 ? 3 : entropyBits >= 55 ? 2 : entropyBits >= 35 ? 1 : 0;
  const labels = ['Very weak', 'Weak', 'Fair', 'Strong', 'Excellent'] as const;
  return { score, label: labels[score], entropyBits };
}

function randomInt(maxExclusive: number): number {
  if (maxExclusive <= 0) return 0;
  const limit = 256 - (256 % maxExclusive);
  const buffer = new Uint8Array(1);
  for (;;) {
    crypto.getRandomValues(buffer);
    if (buffer[0] < limit) return buffer[0] % maxExclusive;
  }
}
