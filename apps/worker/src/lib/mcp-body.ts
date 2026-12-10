export const MCP_MAX_REQUEST_BODY_BYTES = 262_144;
export const MCP_MAX_JSON_DEPTH = 32;

export type BoundedJsonBodyResult =
  | { ok: true; value: unknown }
  | { ok: false; reason: 'too_large' | 'too_deep' | 'invalid_json' };

const encoder = new TextEncoder();

export function utf8ByteLength(text: string): number {
  return encoder.encode(text).byteLength;
}

export function isWithinJsonDepth(value: unknown, maxDepth = MCP_MAX_JSON_DEPTH): boolean {
  const stack: Array<{ node: unknown; depth: number }> = [{ node: value, depth: 0 }];
  while (stack.length > 0) {
    const current = stack.pop()!;
    if (current.depth > maxDepth) return false;
    const node = current.node;
    if (!node || typeof node !== 'object') continue;
    const children = Array.isArray(node) ? node : Object.values(node as Record<string, unknown>);
    for (let i = 0; i < children.length; i += 1) {
      stack.push({ node: children[i], depth: current.depth + 1 });
    }
  }
  return true;
}

export function isValidJsonRpcId(id: unknown): id is string | number | null | undefined {
  return (
    id === undefined ||
    id === null ||
    typeof id === 'string' ||
    (typeof id === 'number' && Number.isFinite(id))
  );
}

export async function readBoundedJsonBody(
  request: Request,
  maxBytes = MCP_MAX_REQUEST_BODY_BYTES,
): Promise<BoundedJsonBodyResult> {
  const limit = Number.isFinite(maxBytes) ? Math.max(0, maxBytes) : MCP_MAX_REQUEST_BODY_BYTES;
  const contentLengthHeader = request.headers.get('content-length');
  if (contentLengthHeader !== null) {
    const trimmed = contentLengthHeader.trim();
    const parsedLength = trimmed.length > 0 ? Number(trimmed) : Number.NaN;
    if (Number.isFinite(parsedLength) && parsedLength >= 0 && parsedLength > limit) {
      await request.body?.cancel().catch(() => undefined);
      return { ok: false, reason: 'too_large' };
    }
  }

  let rawText: string;
  try {
    if (request.body) {
      const reader = request.body.getReader();
      const chunks: Uint8Array[] = [];
      let totalBytes = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value) continue;
          totalBytes += value.byteLength;
          if (totalBytes > limit) {
            await reader.cancel().catch(() => undefined);
            return { ok: false, reason: 'too_large' };
          }
          chunks.push(value);
        }
      } finally {
        reader.releaseLock();
      }
      const combined = new Uint8Array(totalBytes);
      let offset = 0;
      for (const chunk of chunks) {
        combined.set(chunk, offset);
        offset += chunk.byteLength;
      }
      rawText = new TextDecoder().decode(combined);
    } else {
      rawText = await request.text();
      if (utf8ByteLength(rawText) > limit) {
        return { ok: false, reason: 'too_large' };
      }
    }
  } catch {
    return { ok: false, reason: 'invalid_json' };
  }

  try {
    const parsed = JSON.parse(rawText) as unknown;
    if (!isWithinJsonDepth(parsed, MCP_MAX_JSON_DEPTH)) {
      return { ok: false, reason: 'too_deep' };
    }
    return { ok: true, value: parsed };
  } catch {
    return { ok: false, reason: 'invalid_json' };
  }
}
