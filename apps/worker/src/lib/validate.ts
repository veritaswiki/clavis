import type { Context } from 'hono';
import type { z } from 'zod';
import type { AppEnv } from '../env';
import { ApiError } from './http';

export const DEFAULT_MAX_JSON_BODY_BYTES = 1 * 1024 * 1024;
export const MAX_OAUTH_FORM_BYTES = 64 * 1024;

const utf8Decoder = new TextDecoder();

export async function readBoundedRequestBytes(
  request: Request,
  maxBytes: number,
): Promise<{ bytes: Uint8Array; exceeded: boolean }> {
  const cap = Math.max(0, Math.trunc(maxBytes));
  const contentLengthHeader = request.headers.get('content-length');
  if (contentLengthHeader !== null) {
    const parsedLength = Number(contentLengthHeader.trim());
    if (Number.isFinite(parsedLength) && Number.isInteger(parsedLength) && parsedLength > cap) {
      await request.body?.cancel().catch(() => undefined);
      return { bytes: new Uint8Array(0), exceeded: true };
    }
  }

  if (request.body) {
    const reader = request.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        total += value.byteLength;
        if (total > cap) {
          await reader.cancel().catch(() => undefined);
          return { bytes: new Uint8Array(0), exceeded: true };
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    const bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return { bytes, exceeded: false };
  }

  const fallback = new Uint8Array(await request.arrayBuffer());
  if (fallback.byteLength > cap) {
    return { bytes: new Uint8Array(0), exceeded: true };
  }
  return { bytes: fallback, exceeded: false };
}

async function readBoundedText(request: Request, maxBytes: number): Promise<string> {
  const { bytes, exceeded } = await readBoundedRequestBytes(request, maxBytes);
  if (exceeded) {
    throw new ApiError(413, 'payload_too_large', 'Request body exceeds maximum allowed size');
  }
  return utf8Decoder.decode(bytes);
}

function collectStringFields(raw: unknown): Record<string, string> | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof v === 'string') out[k] = v;
  }
  return out;
}

export async function parseJson<T extends z.ZodType>(
  c: Context<AppEnv>,
  schema: T,
  options?: { maxBytes?: number },
): Promise<z.infer<T>> {
  const text = await readBoundedText(c.req.raw, options?.maxBytes ?? DEFAULT_MAX_JSON_BODY_BYTES);
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new ApiError(400, 'invalid_json', 'Request body must be valid JSON');
  }
  const parsed = schema.safeParse(raw);
  if (!parsed.success) {
    throw new ApiError(400, 'invalid_request', 'Invalid request body', parsed.error.flatten());
  }
  return parsed.data;
}

export async function parseOptionalJson<T extends z.ZodType>(
  c: Context<AppEnv>,
  schema: T,
  options: { code?: string; fallbackMessage?: string; maxBytes?: number } = {},
): Promise<z.infer<T>> {
  const text = await readBoundedText(c.req.raw, options.maxBytes ?? DEFAULT_MAX_JSON_BODY_BYTES);
  let raw: Record<string, unknown> = {};
  if (text.trim().length > 0) {
    try {
      const candidate = JSON.parse(text) as unknown;
      if (candidate && typeof candidate === 'object' && !Array.isArray(candidate)) {
        raw = candidate as Record<string, unknown>;
      }
    } catch {
      raw = {};
    }
  }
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

export async function parseOAuthFormOrJson(c: Context<AppEnv>): Promise<Record<string, string>> {
  const contentType = (c.req.header('content-type') ?? '').toLowerCase();
  const text = await readBoundedText(c.req.raw, MAX_OAUTH_FORM_BYTES);

  if (contentType.includes('application/json')) {
    try {
      return collectStringFields(JSON.parse(text)) ?? {};
    } catch {
      return {};
    }
  }

  if (!contentType.includes('application/x-www-form-urlencoded') && text.trimStart().startsWith('{')) {
    let parsedFields: Record<string, string> | null = null;
    try {
      parsedFields = collectStringFields(JSON.parse(text));
    } catch {
      parsedFields = null;
    }
    if (parsedFields) return parsedFields;
  }

  const out: Record<string, string> = {};
  for (const [k, v] of new URLSearchParams(text).entries()) {
    out[k] = v;
  }
  return out;
}
