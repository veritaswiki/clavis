import { beforeEach, describe, expect, it } from 'vitest';
import { SELF } from 'cloudflare:test';
import {
  TEST_ORIGIN,
  api,
  buildEmail,
  createIdentity,
  deliverEmail,
  readJson,
  resetState,
  seedOwner,
} from './helpers';

beforeEach(async () => {
  await resetState();
});

async function ticket(cookie: string): Promise<string> {
  const response = await api('/api/v1/realtime/ticket', { method: 'POST', cookie });
  expect(response.status).toBe(200);
  return (await readJson<{ ticket: string }>(response)).ticket;
}

async function readWithTimeout(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  timeoutMs = 5000,
): Promise<string> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const result = await Promise.race([
      reader.read(),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error('SSE read timed out')), timeoutMs);
      }),
    ]);
    if (result.done) throw new Error('SSE stream ended');
    return new TextDecoder().decode(result.value);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

describe('authenticated realtime stream', () => {
  it('requires a valid single-use ticket', async () => {
    const { cookie } = await seedOwner();
    const first = await ticket(cookie);

    const noTicket = await api('/api/v1/realtime/sse');
    expect(noTicket.status).toBe(401);

    const response = await SELF.fetch(`${TEST_ORIGIN}/api/v1/realtime/sse?ticket=${first}`);
    expect(response.status).toBe(200);
    const reader = response.body!.getReader();
    await readWithTimeout(reader);
    await reader.cancel();

    const replay = await SELF.fetch(`${TEST_ORIGIN}/api/v1/realtime/sse?ticket=${first}`);
    expect(replay.status).toBe(401);
  });

  it('pushes a mail.received event over SSE', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie);
    const currentTicket = await ticket(cookie);
    const response = await SELF.fetch(
      `${TEST_ORIGIN}/api/v1/realtime/sse?ticket=${currentTicket}`,
    );
    expect(response.status).toBe(200);
    const reader = response.body!.getReader();
    const ready = await readWithTimeout(reader);
    expect(ready).toContain('"type":"ready"');

    await deliverEmail(
      buildEmail({
        to: identity.alias,
        subject: 'Your verification code',
        text: 'Your verification code is 918273',
      }),
    );

    const event = await readWithTimeout(reader);
    expect(event).toContain('"type":"mail.received"');
    expect(event).toContain(identity.id);
    expect(event).toContain('918273');
    await reader.cancel();
  });

  it('pushes a mail.received event over WebSocket', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie);
    const currentTicket = await ticket(cookie);
    const response = await SELF.fetch(
      `${TEST_ORIGIN}/api/v1/realtime/ws?ticket=${currentTicket}`,
      { headers: { Upgrade: 'websocket' } },
    );
    expect(response.status).toBe(101);
    const socket = response.webSocket;
    expect(socket).toBeTruthy();
    socket!.accept();

    const messages: string[] = [];
    const waitFor = (needle: string) =>
      new Promise<string>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`timed out waiting for ${needle}`)), 5000);
        const listener = (event: MessageEvent) => {
          const data = typeof event.data === 'string' ? event.data : '';
          messages.push(data);
          if (data.includes(needle)) {
            clearTimeout(timer);
            socket!.removeEventListener('message', listener);
            resolve(data);
          }
        };
        socket!.addEventListener('message', listener);
      });

    const ready = waitFor('"type":"ready"');
    await ready;

    const event = waitFor('mail.received');
    await deliverEmail(
      buildEmail({
        to: identity.alias,
        subject: 'Your verification code',
        text: 'Your verification code is 564738',
      }),
    );
    const payload = await event;
    expect(payload).toContain(identity.id);
    expect(payload).toContain('564738');
    socket!.close(1000, 'done');
  });

  it('ignores client-injected scope/sstamp/exp query params on /realtime/ws (P1-1)', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie);
    const currentTicket = await ticket(cookie);
    // Attempt to inject bitwarden scope + already-expired exp=1 into RealtimeDO query string
    const response = await SELF.fetch(
      `${TEST_ORIGIN}/api/v1/realtime/ws?ticket=${currentTicket}&scope=bitwarden&sstamp=spoofed&exp=1&protocol=signalr`,
      { headers: { Upgrade: 'websocket' } },
    );
    // Rewritten to scope=clavis without exp/protocol, so upgrade succeeds and sends Clavis ready event
    expect(response.status).toBe(101);
    const socket = response.webSocket!;
    socket.accept();

    const firstMsg = await new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('timed out')), 5000);
      socket.addEventListener('message', (event) => {
        clearTimeout(timer);
        resolve(String(event.data));
      });
    });
    expect(firstMsg).toContain('"type":"ready"');

    const mailPromise = new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('timed out waiting for mail.received')), 5000);
      socket.addEventListener('message', (event) => {
        const text = String(event.data);
        if (text.includes('mail.received')) {
          clearTimeout(timer);
          resolve(text);
        }
      });
    });
    await deliverEmail(
      buildEmail({
        to: identity.alias,
        subject: 'Scope check',
        text: 'Code 112233',
      }),
    );
    expect(await mailPromise).toContain('112233');
    socket.close(1000, 'done');
  });
});
