import type {
  MailRetentionPurgeResultDTO,
  MailSummaryDTO,
} from '@clavis/shared';
import type { Env } from '../env';
import { getAccountStub, getIdentityStub } from './account';
import { doRpc, doRpcJson } from './do';
import { broadcastRealtime, recordAudit } from './effects';
import { nowIso } from './ids';

/**
 * Shared mail mutation and retention-purge operations used by HTTP mail routes,
 * AI custody tools (`mail.manage`), and the scheduled Cron retention worker.
 */

export const R2_DELETE_BATCH_SIZE = 1000;
export const MAIL_STATS_SYNC_BATCH_SIZE = 500;

export async function deleteR2KeysBatch(
  bucket: R2Bucket,
  keys: readonly string[],
): Promise<number> {
  if (keys.length === 0) return 0;
  for (let i = 0; i < keys.length; i += R2_DELETE_BATCH_SIZE) {
    const chunk = keys.slice(i, i + R2_DELETE_BATCH_SIZE);
    await bucket.delete(chunk).catch(() => undefined);
  }
  return keys.length;
}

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
  const summary = await doRpcJson<MailSummaryDTO>('identity.setMailArchived', () =>
    getIdentityStub(env, input.identityId).setMailArchivedRpc(input.messageId, input.archived),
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
  const result = await doRpcJson<{
    ok: true;
    deletedId: string;
    r2Keys: string[];
    messageCount: number;
    lastReceivedAt: string | null;
  }>('identity.deleteMail', () =>
    getIdentityStub(env, input.identityId).deleteMailRpc(input.messageId),
  );

  const bucket = env.MAIL_BUCKET;
  const r2ObjectsDeleted = bucket ? await deleteR2KeysBatch(bucket, result.r2Keys) : 0;

  await doRpcJson('account.syncMailStats', () =>
    getAccountStub(env).syncMailStatsRpc(
      input.identityId,
      JSON.stringify({
        messageCount: result.messageCount,
        lastReceivedAt: result.lastReceivedAt,
      }),
    ),
  );

  await recordAudit(env, {
    event: 'mail.deleted',
    actor: input.actor,
    ip: input.ip,
    detail: {
      identityId: input.identityId,
      messageId: input.messageId,
      r2ObjectsDeleted,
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
    r2ObjectsDeleted,
    messageCount: result.messageCount,
  };
}

export async function runMailRetentionPurge(
  env: Env,
  options: { actor: string; ip: string | null; nowMs?: number } = { actor: 'cron', ip: null },
): Promise<MailRetentionPurgeResultDTO> {
  const account = getAccountStub(env);
  const settings = await doRpc('account.getMailRetention', () => account.getMailRetentionRpc());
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
  const identities = await doRpc('account.listIdentities', () => account.listIdentitiesRpc());

  const bucket = env.MAIL_BUCKET;
  let messagesDeleted = 0;
  let r2ObjectsDeleted = 0;
  const mailStatsUpdates: Array<{
    id: string;
    messageCount: number;
    lastReceivedAt: string | null;
  }> = [];

  for (const identity of identities) {
    if (identity.messageCount <= 0) continue;
    const purged = await doRpcJson<{
      deletedCount: number;
      deletedIds: string[];
      r2Keys: string[];
      messageCount: number;
      lastReceivedAt: string | null;
    }>('identity.purgeMailBefore', () =>
      getIdentityStub(env, identity.id).purgeMailBeforeRpc(cutoffIso),
    );

    if (purged.deletedCount === 0) continue;

    if (bucket && purged.r2Keys.length > 0) {
      r2ObjectsDeleted += await deleteR2KeysBatch(bucket, purged.r2Keys);
    }

    messagesDeleted += purged.deletedCount;
    mailStatsUpdates.push({
      id: identity.id,
      messageCount: purged.messageCount,
      lastReceivedAt: purged.lastReceivedAt,
    });
  }

  for (let i = 0; i < mailStatsUpdates.length; i += MAIL_STATS_SYNC_BATCH_SIZE) {
    const chunk = mailStatsUpdates.slice(i, i + MAIL_STATS_SYNC_BATCH_SIZE);
    await doRpcJson('account.syncMailStatsBatch', () => account.syncMailStatsBatchRpc(JSON.stringify({ entries: chunk })));
  }

  await doRpcJson('account.recordMailRetentionPurge', () =>
    account.recordMailRetentionPurgeRpc(
      JSON.stringify({ deletedCount: messagesDeleted, at: nowIso() }),
    ),
  );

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
