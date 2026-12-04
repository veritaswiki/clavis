import type { Env, SecretsStoreSecret } from '../env';

/**
 * Helpers for resolving Cloudflare Worker secrets that may be provided as either
 * a classic `string` Worker Secret or a Cloudflare Secrets Store binding
 * (`{ get(): Promise<string> }`), while preserving zero-config DO-managed fallbacks.
 */

export type SecretBinding = string | SecretsStoreSecret | undefined;

export function isSecretsStoreSecret(value: unknown): value is SecretsStoreSecret {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as { get?: unknown }).get === 'function'
  );
}

/**
 * Resolve an optional secret binding to a trimmed non-empty string or `null`.
 * Errors thrown by a Secrets Store binding propagate so callers fail closed.
 */
export async function resolveSecretBinding(binding: SecretBinding): Promise<string | null> {
  if (typeof binding === 'string') {
    const trimmed = binding.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (isSecretsStoreSecret(binding)) {
    const value = await binding.get();
    if (typeof value !== 'string') return null;
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  return null;
}

export function isNonProdEnv(env: Pick<Env, 'ENVIRONMENT'>): boolean {
  const envMode = (env.ENVIRONMENT ?? 'production').toLowerCase();
  return envMode === 'test' || envMode === 'development';
}

/**
 * Resolve `env.GATEWAY_KEK` (string secret, Cloudflare Secrets Store binding, or unset)
 * and enforce fail-closed validation (non-empty for explicit Secrets Store bindings,
 * >= 32 chars in production when an external secret is present).
 */
export async function resolveGatewayKekSecret(
  env: Pick<Env, 'GATEWAY_KEK' | 'ENVIRONMENT'>,
): Promise<{ configured: string | null; hasExternal: boolean; isNonProd: boolean }> {
  const isStoreBinding = isSecretsStoreSecret(env.GATEWAY_KEK);
  const configured = await resolveSecretBinding(env.GATEWAY_KEK);
  if (isStoreBinding && !configured) {
    throw new Error('GATEWAY_KEK Cloudflare Secrets Store binding returned an empty value.');
  }
  const isNonProd = isNonProdEnv(env);
  if (!isNonProd && configured && configured.length < 32) {
    throw new Error(
      'GATEWAY_KEK Cloudflare Worker secret or Secrets Store binding must be at least 32 characters.',
    );
  }
  const hasExternal = Boolean(configured && configured.length >= 32);
  return { configured, hasExternal, isNonProd };
}

/**
 * Resolve optional `env.GATEWAY_KEK_PREVIOUS` for zero-downtime rolling key rotation.
 * Enforces the same fail-closed validation rules as `GATEWAY_KEK` when present.
 */
export async function resolveGatewayKekPreviousSecret(
  env: Pick<Env, 'GATEWAY_KEK_PREVIOUS' | 'ENVIRONMENT'>,
): Promise<{ configured: string | null; hasPrevious: boolean }> {
  const isStoreBinding = isSecretsStoreSecret(env.GATEWAY_KEK_PREVIOUS);
  const configured = await resolveSecretBinding(env.GATEWAY_KEK_PREVIOUS);
  if (isStoreBinding && !configured) {
    throw new Error(
      'GATEWAY_KEK_PREVIOUS Cloudflare Secrets Store binding returned an empty value.',
    );
  }
  const isNonProd = isNonProdEnv(env);
  if (!isNonProd && configured && configured.length < 32) {
    throw new Error(
      'GATEWAY_KEK_PREVIOUS Cloudflare Worker secret or Secrets Store binding must be at least 32 characters.',
    );
  }
  const hasPrevious = Boolean(configured && (configured.length >= 32 || isNonProd));
  return { configured: hasPrevious ? configured : null, hasPrevious };
}
