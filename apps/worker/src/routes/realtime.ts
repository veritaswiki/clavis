import { Hono } from 'hono';
import type { AppEnv } from '../env';
import { getAccountStub, getRealtimeStub } from '../lib/account';
import { doJson } from '../lib/do';
import { ApiError } from '../lib/http';
import { requireAuth } from '../middleware';

const realtime = new Hono<AppEnv>();

realtime.post('/ticket', requireAuth, async (c) => {
  const ticket = await doJson<{ ticket: string; expiresAt: string }>(
    getAccountStub(c.env),
    '/realtime/ticket',
    { method: 'POST' },
  );
  return c.json(ticket);
});

realtime.get('/ws', async (c) => {
  await consumeTicket(c);
  return getRealtimeStub(c.env).fetch(
    new Request('https://clavis.internal/ws?scope=clavis', { headers: c.req.raw.headers }),
  );
});

realtime.get('/sse', async (c) => {
  await consumeTicket(c);
  return getRealtimeStub(c.env).fetch(
    new Request('https://clavis.internal/sse?scope=clavis', { headers: c.req.raw.headers }),
  );
});

async function consumeTicket(c: Parameters<typeof requireAuth>[0]): Promise<void> {
  const ticket = c.req.query('ticket');
  if (!ticket) throw new ApiError(401, 'ticket_required', 'A realtime ticket is required');
  try {
    await doJson(getAccountStub(c.env), '/realtime/consume', {
      method: 'POST',
      body: JSON.stringify({ ticket }),
    });
  } catch {
    throw new ApiError(401, 'invalid_ticket', 'Realtime ticket is invalid or expired');
  }
}

export default realtime;
