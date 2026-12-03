import type {
  IdentityDTO,
  MailRetentionPurgeResultDTO,
  MailRetentionSettingsDTO,
  MailSummaryDTO,
} from '@clavis/shared';
import type { Env } from '../env';
import { getAccountStub, getIdentityStub } from './account';
import { doJson } from './do';
import { broadcastRealtime, recordAudit } from './effects';
import { nowIso } from './ids';

/**
 * Shared mail mutation and retention-purge operations used by HTTP mail routes,
 * AI custody tools (`mail.manage`), and the scheduled Cron retention worker.
 */

export async function setIdentityMailArchived(
  env: Env,
  input: {
    identityId: string;
    messageId: string;
    archived: boolean;
    actor: string;
    ip: string | null;
  },
): Promise<MailSummaryDTO> {
  const summary = await doJson<MailSummaryDTO>(
    getIdentityStub(env, input.identityId),
    `/mail/${encodeURIComponent(input.messageId)}/archive`,
    {
      method: 'POST',
      body: JSON.stringify({ archived: input.archived }),
    },
  );
  await recordAudit(env, {
    event: input.archived ? 'mail.archived' : 'mail.unarchived',
    actor: input.actor,
    ip: input.ip,
    detail: { identityId: input.identityId, messageId: input.messageId },
  });
  await broadcastRealtime(env, {
    type: 'mail.updated',
    identityId: input.identityId,
    message: summary,
  });
  return summary;
}

export async function deleteIdentityMail(
  env: Env,
  input: {
    identityId: string;
    messageId: string;
    actor: string;
    ip: string | null;
  },
): Promise<{ ok: true; deletedId: string; r2ObjectsDeleted: number; messageCount: number }> {
  const result = await doJson<{
    ok: true;
    deletedId: string;
    r2Keys: string[];
    messageCount: number;
    lastReceivedAt: string | null;
  }>(getIdentityStub(env, input.identityId), `/mail/${encodeURIComponent(input.messageId)}`, {
    method: 'DELETE',
  });

  if (result.r2Keys.length > 0) {
    await Promise.all(result.r2Keys.map((key) => env.MAIL_BUCKET.delete(key).catch(() => undefined)));
  }

  await doJson(
    getAccountStub(env),
    `/identities/${encodeURIComponent(input.identityId)}/mail-stats/sync`,
    {
      method: 'POST',
      body: JSON.stringify({
        messageCount: result.messageCount,
        lastReceivedAt: result.lastReceivedAt,
      }),
    },
  );

  await recordAudit(env, {
    event: 'mail.deleted',
    actor: input.actor,
    ip: input.ip,
    detail: {
      identityId: input.identityId,
      messageId: input.messageId,
      r2ObjectsDeleted: result.r2Keys.length,
    },
  });

  await broadcastRealtime(env, {
    type: 'mail.deleted',
    identityId: input.identityId,
    messageId: input.messageId,
  });

  return {
    ok: true,
    deletedId: result.deletedId,
    r2ObjectsDeleted: result.r2Keys.length,
    messageCount: result.messageCount,
  };
}

export async function runMailRetentionPurge(
  env: Env,
  options: { actor: string; ip: string | null; nowMs?: number } = { actor: 'cron', ip: null },
): Promise<MailRetentionPurgeResultDTO> {
  const account = getAccountStub(env);
  const settings = await doJson<MailRetentionSettingsDTO>(account, '/settings/mail-retention');
  if (settings.retentionDays <= 0) {
    return {
      retentionDays: 0,
      cutoffIso: null,
      identitiesScanned: 0,
      messagesDeleted: 0,
      r2ObjectsDeleted: 0,
    };
  }

  const nowMs = options.nowMs ?? Date.now();
  const cutoffIso = new Date(nowMs - settings.retentionDays * 24 * 60 * 60 * 1000).toISOString();
  const identities = await doJson<IdentityDTO[]>(account, '/identities');

  let messagesDeleted = 0;
  let r2ObjectsDeleted = 0;

  for (const identity of identities) {
    if (identity.messageCount <= 0) continue;
    const purged = await doJson<{
      deletedCount: number;
      deletedIds: string[];
      r2Keys: string[];
      messageCount: number;
      lastReceivedAt: string | null;
    }>(getIdentityStub(env, identity.id), '/mail/purge', {
      method: 'POST',
      body: JSON.stringify({ cutoffIso }),
    });

    if (purged.deletedCount === 0) continue;

    if (purged.r2Keys.length > 0) {
      // Delete R2 keys in bounded chunks
      for (let i = 0; i < purged.r2Keys.length; i += 25) {
        const slice = purged.r2Keys.slice(i, i + 25);
        await Promise.all(slice.map((key) => env.MAIL_BUCKET.delete(key).catch(() => undefined)));
      }
      r2ObjectsDeleted += purged.r2Keys.length;
    }

    messagesDeleted += purged.deletedCount;
    await doJson(account, `/identities/${encodeURIComponent(identity.id)}/mail-stats/sync`, {
      method: 'POST',
      body: JSON.stringify({
        messageCount: purged.messageCount,
        lastReceivedAt: purged.lastReceivedAt,
      }),
    });
  }

  await doJson(account, '/settings/mail-retention/record-purge', {
    method: 'POST',
    body: JSON.stringify({ deletedCount: messagesDeleted, at: nowIso() }),
  });

  if (messagesDeleted > 0 || options.actor !== 'cron') {
    await recordAudit(env, {
      event: 'mail.retention_purged',
      actor: options.actor,
      ip: options.ip,
      detail: {
        retentionDays: settings.retentionDays,
        cutoffIso,
        identitiesScanned: identities.length,
        messagesDeleted,
        r2ObjectsDeleted,
      },
    });
  }

  return {
    retentionDays: settings.retentionDays,
    cutoffIso,
    identitiesScanned: identities.length,
    messagesDeleted,
    r2ObjectsDeleted,
  };
}
