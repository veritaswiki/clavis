import { DurableObject } from 'cloudflare:workers';
import type { RealtimeEvent } from '@clavis/shared';
import type { Env } from '../env';
import { internalError, internalJson } from '../lib/do';
import type {
  RealtimeBroadcastRpcResult,
  RealtimeDORpc,
  RealtimeDisconnectRpcResult,
} from './rpc-contracts';

const SIGNALR_RS = '\x1e';
const MAX_SIGNALR_FRAMES_PER_MESSAGE = 32;

interface SocketAttachment {
  scope: 'clavis' | 'bitwarden';
  sstamp: string | null;
  exp: number | null;
  signalr: boolean;
}

/**
 * RealtimeDO is a single-owner fan-out hub. The Worker validates a short-lived,
 * single-use ticket (for Clavis console/extension) or scoped sync JWT (for
 * Bitwarden sync notifications) before forwarding here.
 *
 * WebSockets use the hibernation API with scoped tags and serialized
 * expiry/revocation metadata; SSE streams use in-memory controllers with an
 * alarm-driven keepalive.
 */
export class RealtimeDO extends DurableObject<Env> implements RealtimeDORpc {
  private readonly streams = new Set<ReadableStreamDefaultController<Uint8Array>>();
  private readonly encoder = new TextEncoder();

  // Strongly-typed hot-path DO RPC methods (share core logic with fetch()).
  async broadcastRpc(event: RealtimeEvent): Promise<RealtimeBroadcastRpcResult> {
    if (
      !event ||
      typeof event !== 'object' ||
      typeof (event as { type?: unknown }).type !== 'string' ||
      !(event as { type: string }).type.trim()
    ) {
      return { ok: false, websockets: 0, sse: 0 };
    }
    const counts = this.broadcast(event);
    return { ok: true, ...counts };
  }

  async disconnectTagRpc(tag: string, reason?: string): Promise<RealtimeDisconnectRpcResult> {
    const cleanTag = typeof tag === 'string' ? tag.trim() : '';
    if (!cleanTag) return { ok: false, closed: 0 };
    const closed = this.disconnectTag(cleanTag, reason ?? 'session revoked');
    return { ok: true, closed };
  }

  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname.endsWith('/ws')) {
      return this.handleConnect(request, url);
    }
    if (url.pathname.endsWith('/sse')) return this.sse();
    if (url.pathname.endsWith('/broadcast') && request.method === 'POST') {
      const body = (await request.json().catch(() => null)) as { event?: RealtimeEvent } | null;
      if (!body?.event) return internalError(400, 'invalid_event', 'Realtime event is required');
      const counts = this.broadcast(body.event);
      return internalJson({ ok: true, ...counts });
    }
    if (url.pathname.endsWith('/disconnect') && request.method === 'POST') {
      const body = (await request.json().catch(() => null)) as {
        tag?: string;
        reason?: string;
      } | null;
      const tag = typeof body?.tag === 'string' && body.tag.trim() ? body.tag.trim() : null;
      if (!tag) return internalError(400, 'invalid_tag', 'Disconnect tag is required');
      const closed = this.disconnectTag(tag, body?.reason ?? 'session revoked');
      return internalJson({ ok: true, closed });
    }
    return internalError(404, 'not_found', 'Unknown realtime operation');
  }

  private handleConnect(request: Request, url: URL): Response {
    if (request.headers.get('upgrade')?.toLowerCase() !== 'websocket') {
      return internalError(426, 'upgrade_required', 'WebSocket upgrade required');
    }
    const rawScope = url.searchParams.get('scope');
    const scope: 'clavis' | 'bitwarden' = rawScope === 'bitwarden' ? 'bitwarden' : 'clavis';
    const sstamp = url.searchParams.get('sstamp')?.trim() || null;
    const expParam = url.searchParams.get('exp');
    const expParsed = expParam ? Number.parseInt(expParam, 10) : NaN;
    const exp = Number.isFinite(expParsed) && expParsed > 0 ? expParsed : null;
    const signalr = url.searchParams.get('protocol') === 'signalr';
    const tags = [`scope:${scope}`];
    if (sstamp) tags.push(`sstamp:${sstamp}`);

    if (exp !== null && Date.now() >= exp) {
      return internalError(401, 'token_expired', 'Notification token has expired');
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    this.ctx.acceptWebSocket(server, tags);
    server.serializeAttachment({ scope, sstamp, exp, signalr } satisfies SocketAttachment);
    if (!signalr) {
      server.send(
        JSON.stringify({ type: 'ready', at: new Date().toISOString() } satisfies RealtimeEvent),
      );
    }
    if (exp !== null) {
      void this.scheduleNextAlarm(exp);
    }
    return new Response(null, { status: 101, webSocket: client });
  }

  private async sse(): Promise<Response> {
    let controllerRef: ReadableStreamDefaultController<Uint8Array> | null = null;
    const stream = new ReadableStream<Uint8Array>({
      start: (controller) => {
        controllerRef = controller;
        this.streams.add(controller);
        controller.enqueue(
          this.encoder.encode(
            `data: ${JSON.stringify({ type: 'ready', at: new Date().toISOString() })}\n\n`,
          ),
        );
      },
      cancel: () => {
        if (controllerRef) this.streams.delete(controllerRef);
      },
    });
    await this.scheduleNextAlarm(Date.now() + 20_000);
    return new Response(stream, {
      headers: {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
      },
    });
  }

  private readAttachment(socket: WebSocket): SocketAttachment {
    const raw = socket.deserializeAttachment() as Partial<SocketAttachment> | null;
    return {
      scope: raw?.scope === 'bitwarden' ? 'bitwarden' : 'clavis',
      sstamp: typeof raw?.sstamp === 'string' ? raw.sstamp : null,
      exp: typeof raw?.exp === 'number' ? raw.exp : null,
      signalr: raw?.signalr === true,
    };
  }

  private isExpired(meta: SocketAttachment, now = Date.now()): boolean {
    return meta.exp !== null && now >= meta.exp;
  }

  private async scheduleNextAlarm(targetMs: number): Promise<void> {
    const current = await this.ctx.storage.getAlarm();
    const desired = Math.max(Date.now() + 1000, targetMs);
    if (current === null || desired < current) {
      await this.ctx.storage.setAlarm(desired);
    }
  }

  private broadcast(event: RealtimeEvent): { websockets: number; sse: number } {
    const payload = JSON.stringify(event);
    const now = Date.now();
    const includeBitwarden = event.type === 'vault.changed' && event.scope === 'bitwarden';
    const recipients = new Set<WebSocket>(this.ctx.getWebSockets('scope:clavis'));
    if (includeBitwarden) {
      for (const socket of this.ctx.getWebSockets('scope:bitwarden')) {
        recipients.add(socket);
      }
    }
    let websockets = 0;
    for (const socket of recipients) {
      const meta = this.readAttachment(socket);
      if (this.isExpired(meta, now)) {
        try {
          socket.close(4001, 'token expired');
        } catch {
          // ignore
        }
        continue;
      }
      try {
        if (meta.scope === 'bitwarden' && meta.signalr && event.type === 'vault.changed') {
          const signalrFrame =
            JSON.stringify({
              type: 1,
              target: 'ReceiveMessage',
              arguments: [
                {
                  type: event.itemId ? 0 : 5,
                  payload: {
                    id: event.itemId ?? null,
                    revisionDate: new Date().toISOString(),
                  },
                },
              ],
            }) + SIGNALR_RS;
          socket.send(signalrFrame);
        } else {
          socket.send(payload);
        }
        websockets += 1;
      } catch {
        try {
          socket.close(1011, 'send failed');
        } catch {
          // ignore
        }
      }
    }
    let sse = 0;
    const frame = this.encoder.encode(`data: ${payload}\n\n`);
    for (const controller of [...this.streams]) {
      try {
        controller.enqueue(frame);
        sse += 1;
      } catch {
        this.streams.delete(controller);
      }
    }
    return { websockets, sse };
  }

  private disconnectTag(tag: string, reason: string): number {
    let closed = 0;
    for (const socket of this.ctx.getWebSockets(tag)) {
      try {
        socket.close(4001, reason.slice(0, 120));
        closed += 1;
      } catch {
        // already closed
      }
    }
    return closed;
  }

  override webSocketMessage(socket: WebSocket, message: string | ArrayBuffer): void {
    const meta = this.readAttachment(socket);
    if (this.isExpired(meta)) {
      try {
        socket.close(4001, 'token expired');
      } catch {
        // ignore
      }
      return;
    }
    if (typeof message !== 'string') return;
    if (meta.scope === 'bitwarden' && message.includes(SIGNALR_RS)) {
      const frames = message.split(SIGNALR_RS).filter(Boolean).slice(0, MAX_SIGNALR_FRAMES_PER_MESSAGE);
      for (const frame of frames) {
        try {
          const parsed = JSON.parse(frame) as { protocol?: string; version?: number; type?: number };
          if (parsed.protocol === 'json' && parsed.version === 1) {
            socket.serializeAttachment({ ...meta, signalr: true } satisfies SocketAttachment);
            socket.send(`{}${SIGNALR_RS}`);
          } else if (parsed.type === 6) {
            // SignalR ping -> pong
            socket.send(`${JSON.stringify({ type: 6 })}${SIGNALR_RS}`);
          }
        } catch {
          // ignore malformed SignalR frame
        }
      }
      return;
    }
    if (message === 'ping' || message === '{"type":"ping"}') {
      try {
        socket.send(JSON.stringify({ type: 'pong', at: new Date().toISOString() }));
      } catch {
        // ignore
      }
    }
  }

  override webSocketClose(socket: WebSocket, code: number, reason: string): void {
    try {
      socket.close(code, reason);
    } catch {
      // already closed
    }
  }

  override webSocketError(socket: WebSocket): void {
    try {
      socket.close(1011, 'realtime error');
    } catch {
      // already closed
    }
  }

  override async alarm(): Promise<void> {
    const now = Date.now();
    let earliestExp: number | null = null;
    for (const socket of this.ctx.getWebSockets()) {
      const meta = this.readAttachment(socket);
      if (this.isExpired(meta, now)) {
        try {
          socket.close(4001, 'token expired');
        } catch {
          // ignore
        }
      } else if (meta.exp !== null && (earliestExp === null || meta.exp < earliestExp)) {
        earliestExp = meta.exp;
      }
    }

    if (this.streams.size > 0) {
      const ping = this.encoder.encode(': ping\n\n');
      for (const controller of [...this.streams]) {
        try {
          controller.enqueue(ping);
        } catch {
          this.streams.delete(controller);
        }
      }
    }

    let nextAlarm: number | null = null;
    if (this.streams.size > 0) {
      nextAlarm = now + 20_000;
    }
    if (earliestExp !== null && (nextAlarm === null || earliestExp < nextAlarm)) {
      nextAlarm = Math.max(now + 1000, earliestExp);
    }
    if (nextAlarm !== null) {
      await this.ctx.storage.setAlarm(nextAlarm);
    }
  }
}
