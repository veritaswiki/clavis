import type { Context } from 'hono';
import type { z } from 'zod';
import type { AppEnv } from '../env';
import { ApiError, safeJsonObject } from './http';

export async function parseJson<T extends z.ZodType>(
  c: Context<AppEnv>,
  schema: T,
): Promise<z.infer<T>> {
  let raw: unknown;
  try {
    raw = await c.req.json();
  } catch {
    throw new ApiError(400, 'invalid_json', 'Request body must be valid JSON');
  }
  const parsed = schema.safeParse(raw);
  if (!parsed.success) {
    throw new ApiError(400, 'invalid_request', 'Invalid request body', parsed.error.flatten());
  }
  return parsed.data;
}

/**
 * Parse an optional JSON object body (treating empty or non-JSON bodies as `{}`)
 * and validate it against a Zod schema.
 */
export async function parseOptionalJson<T extends z.ZodType>(
  c: Context<AppEnv>,
  schema: T,
  options: { code?: string; fallbackMessage?: string } = {},
): Promise<z.infer<T>> {
  const raw = await safeJsonObject(c);
  const parsed = schema.safeParse(raw);
  if (!parsed.success) {
    throw new ApiError(
      400,
      options.code ?? 'invalid_request',
      parsed.error.issues[0]?.message ?? options.fallbackMessage ?? 'Invalid request body',
    );
  }
  return parsed.data;
}

/**
 * Parse OAuth 2.0 / Bitwarden token endpoint parameters accepting either
 * `application/x-www-form-urlencoded` or `application/json` payloads.
 */
export async function parseOAuthFormOrJson(c: Context<AppEnv>): Promise<Record<string, string>> {
  const contentType = (c.req.header('content-type') ?? '').toLowerCase();
  const out: Record<string, string> = {};

  if (contentType.includes('application/json')) {
    const raw = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
      for (const [k, v] of Object.entries(raw)) {
        if (typeof v === 'string') out[k] = v;
      }
    }
    return out;
  }

  const text = await c.req.text();
  if (!contentType.includes('application/x-www-form-urlencoded') && text.trimStart().startsWith('{')) {
    try {
      const raw = JSON.parse(text) as unknown;
      if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
        for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
          if (typeof v === 'string') out[k] = v;
        }
        return out;
      }
    } catch {
      // Fall through to form-urlencoded parsing.
    }
  }

  const form = new URLSearchParams(text);
  for (const [k, v] of form.entries()) {
    out[k] = v;
  }
  return out;
}
