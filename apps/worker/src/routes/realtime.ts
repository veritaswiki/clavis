import { Hono } from 'hono';
import type { AppEnv } from '../env';
import { getAccountStub, getRealtimeStub } from '../lib/account';
import { doPost, doRpc, doUpgrade } from '../lib/do';
import { ApiError } from '../lib/http';
import { requireAuth } from '../middleware';

const realtime = new Hono<AppEnv>();

realtime.post('/ticket', requireAuth, async (c) => {
  const ticket = await doPost<{ ticket: string; expiresAt: string }>(
    getAccountStub(c.env),
    '/realtime/ticket',
  );
  return c.json(ticket);
});

realtime.get('/ws', async (c) => {
  await consumeTicket(c);
  return doUpgrade(getRealtimeStub(c.env), '/ws?scope=clavis', c.req.raw.headers);
});

realtime.get('/sse', async (c) => {
  await consumeTicket(c);
  return doUpgrade(getRealtimeStub(c.env), '/sse?scope=clavis', c.req.raw.headers);
});

async function consumeTicket(c: Parameters<typeof requireAuth>[0]): Promise<void> {
  const ticket = c.req.query('ticket');
  if (!ticket) throw new ApiError(401, 'ticket_required', 'A realtime ticket is required');
  const res = await doRpc('account.consumeRealtimeTicket', () =>
    getAccountStub(c.env).consumeRealtimeTicketRpc(ticket),
  );
  if (!res.ok) {
    throw new ApiError(401, 'invalid_ticket', 'Realtime ticket is invalid or expired');
  }
}

export default realtime;
