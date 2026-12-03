import { createApp } from './app';
import { handleInboundEmail } from './email/inbound';
import type { Env } from './env';
import { runMailRetentionPurge } from './lib/mail-ops';

export { AccountDO } from './durable/account';
export { IdentityDO } from './durable/identity';
export { RealtimeDO } from './durable/realtime';
export { VaultDO } from './durable/vault';
export { GatewayDO } from './durable/gateway';

const app = createApp();

export default {
  fetch(request: Request, env: Env, ctx: ExecutionContext): Response | Promise<Response> {
    return app.fetch(request, env, ctx);
  },
  email(message: ForwardableEmailMessage, env: Env, ctx: ExecutionContext): Promise<void> {
    return handleInboundEmail(message, env, ctx);
  },
  scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): void {
    ctx.waitUntil(
      runMailRetentionPurge(env, { actor: 'cron', ip: null }).catch((error) => {
        console.error(
          'Scheduled mail retention purge failed',
          error instanceof Error ? error.message : 'unknown',
        );
      }),
    );
  },
} satisfies ExportedHandler<Env>;
