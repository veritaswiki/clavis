import { createExecutionContext } from 'cloudflare:test';
import { beforeEach, describe, expect, it } from 'vitest';
import worker from '../src';
import { env, TEST_ORIGIN } from './helpers';
import {
  buildEmail,
  createIdentity,
  deliverEmail,
  readJson,
  resetState,
  seedOwner,
  api,
} from './helpers';

beforeEach(async () => {
  await resetState();
});

describe('inbound mail processing', () => {
  it('stores raw mail in R2, extracts OTP + magic link, and verifies the sender', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie);
    const html = [
      '<div style="font-family: sans-serif">',
      '<p>Your GitHub verification code is <b>482913</b>. It expires in 10 minutes.</p>',
      '<p><a href="https://github.com/account/verify?token=abc123">Verify email</a></p>',
      '<img src="https://tracker.example/pixel.png" onerror="alert(1)">',
      '<script>alert("xss")</script>',
      '</div>',
    ].join('');

    await deliverEmail(
      buildEmail({
        to: identity.alias,
        from: 'noreply@github.com',
        fromName: 'GitHub',
        subject: 'Your GitHub verification code',
        html,
        messageId: '<verified-1@github.com>',
      }),
    );

    const listResponse = await api(`/api/v1/mail?identityId=${identity.id}`, { cookie });
    expect(listResponse.status).toBe(200);
    const list = await readJson<{
      items: Array<{
        id: string;
        trust: string;
        senderAlignment: string;
        otp: { code: string; confidence: number } | null;
        linkCount: number;
        from: { address: string; name: string | null };
        auth: { spf: string; dkim: string; dmarc: string; trusted: boolean };
      }>;
      nextCursor: string | null;
    }>(listResponse);
    expect(list.items).toHaveLength(1);
    const message = list.items[0];
    expect(message.trust).toBe('verified');
    expect(message.senderAlignment).toBe('aligned');
    expect(message.otp?.code).toBe('482913');
    expect(message.linkCount).toBe(1);
    expect(message.from).toEqual({ address: 'noreply@github.com', name: 'GitHub' });
    expect(message.auth).toMatchObject({ spf: 'pass', dkim: 'pass', dmarc: 'pass', trusted: true });

    const detailResponse = await api(
      `/api/v1/mail/${message.id}?identityId=${identity.id}`,
      { cookie },
    );
    const detail = await readJson<{
      links: Array<{ url: string; requiresUserAction: boolean; host: string }>;
      textBody: string;
    }>(detailResponse);
    expect(detail.links[0]).toMatchObject({
      url: 'https://github.com/account/verify?token=abc123',
      host: 'github.com',
      requiresUserAction: true,
    });
    expect(detail.textBody).toContain('482913');

    const rawKey = `mail/${identity.id}/${message.id}.eml`;
    const raw = await env.MAIL_BUCKET!.get(rawKey);
    expect(raw).not.toBeNull();
    const rawText = await raw!.text();
    expect(rawText).toContain('482913');
    expect(rawText).toContain('Authentication-Results: mx.cloudflare.net');

    const rawResponse = await api(
      `/api/v1/mail/${message.id}/raw?identityId=${identity.id}`,
      { cookie },
    );
    expect(rawResponse.status).toBe(200);
    expect(rawResponse.headers.get('content-type')).toContain('message/rfc822');
    expect(await rawResponse.text()).toContain('482913');

    const latest = await api(
      `/api/v1/mail/latest-otp?identityId=${identity.id}`,
      { cookie },
    );
    const latestBody = await readJson<{ message: { otp: { code: string } } | null }>(latest);
    expect(latestBody.message?.otp.code).toBe('482913');

    const identityResponse = await api(`/api/v1/identities/${identity.id}`, { cookie });
    const identityBody = await readJson<{ messageCount: number; lastReceivedAt: string | null }>(
      identityResponse,
    );
    expect(identityBody.messageCount).toBe(1);
    expect(identityBody.lastReceivedAt).toBeTruthy();

    const traceResponse = await api(`/api/v1/identities/${identity.id}/trace`, { cookie });
    const trace = await readJson<{
      senders: Array<{ address: string; count: number; verifiedCount: number }>;
    }>(traceResponse);
    expect(trace.senders[0]).toMatchObject({
      address: 'noreply@github.com',
      count: 1,
      verifiedCount: 1,
    });
  });

  it('sanitizes HTML and blocks remote images by default', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie);
    await deliverEmail(
      buildEmail({
        to: identity.alias,
        subject: 'Your verification code',
        html: [
          '<p onclick="steal()">Code: <b>731944</b></p>',
          '<a href="https://github.com/verify?token=1" target="_blank">Verify</a>',
          '<img src="https://tracker.example/pixel.gif" srcset="https://tracker.example/2x.gif 2x">',
          '<iframe src="https://evil.example"></iframe>',
          '<div style="background-image:url(https://tracker.example/bg.png)">x</div>',
          '<script>alert(1)</script>',
        ].join(''),
      }),
    );

    const list = await readJson<{ items: Array<{ id: string }> }>(
      await api(`/api/v1/mail?identityId=${identity.id}`, { cookie }),
    );
    const id = list.items[0].id;

    const blockedResponse = await api(
      `/api/v1/mail/${id}/body?identityId=${identity.id}`,
      { cookie },
    );
    const blocked = await readJson<{ html: string; imagesBlocked: boolean }>(blockedResponse);
    expect(blocked.imagesBlocked).toBe(true);
    expect(blocked.html).not.toContain('<script');
    expect(blocked.html).not.toContain('onerror');
    expect(blocked.html).not.toContain('onclick');
    expect(blocked.html).not.toContain('srcset');
    expect(blocked.html).not.toContain('<iframe');
    expect(blocked.html).not.toContain('url(https://tracker');
    expect(blocked.html).not.toContain('<a href=');
    expect(blocked.html).toContain('data-clavis-href="https://github.com/verify?token=1"');
    expect(blocked.html).toContain('data-clavis-blocked-src="https://tracker.example/pixel.gif"');
    expect(blocked.html).toContain("img-src 'none'");

    const imagesResponse = await api(
      `/api/v1/mail/${id}/body?images=1&identityId=${identity.id}`,
      { cookie },
    );
    const withImages = await readJson<{ html: string; imagesBlocked: boolean }>(imagesResponse);
    expect(withImages.imagesBlocked).toBe(false);
    expect(withImages.html).toContain('src="https://tracker.example/pixel.gif"');
    expect(withImages.html).toContain('img-src https:');
  });

  it('marks messages read and deduplicates by Message-ID', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie);
    const message = buildEmail({
      to: identity.alias,
      subject: 'Your verification code',
      text: 'Your verification code is 555111',
      messageId: '<dedupe@example.com>',
    });
    await deliverEmail(message);
    await deliverEmail(message);

    const list = await readJson<{ items: Array<{ id: string; readAt: string | null }> }>(
      await api(`/api/v1/mail?identityId=${identity.id}`, { cookie }),
    );
    expect(list.items).toHaveLength(1);
    expect(list.items[0].readAt).toBeNull();
    const r2Objects = await env.MAIL_BUCKET!.list({ prefix: `mail/${identity.id}/` });
    expect(r2Objects.objects).toHaveLength(1);

    const read = await api(`/api/v1/mail/${list.items[0].id}/read?identityId=${identity.id}`, {
      method: 'POST',
      cookie,
    });
    expect(read.status).toBe(200);
    expect((await readJson<{ readAt: string | null }>(read)).readAt).toBeTruthy();
  });

  it('paginates with a stable cursor', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie);
    for (let i = 0; i < 3; i += 1) {
      await deliverEmail(
        buildEmail({
          to: identity.alias,
          subject: `Message ${i}`,
          text: `Your verification code is 10000${i}`,
          messageId: `<page-${i}@example.com>`,
        }),
      );
    }
    const first = await readJson<{
      items: Array<{ id: string }>;
      nextCursor: string | null;
    }>(await api(`/api/v1/mail?limit=2&identityId=${identity.id}`, { cookie }));
    expect(first.items).toHaveLength(2);
    expect(first.nextCursor).toBeTruthy();

    const second = await readJson<{ items: Array<{ id: string }>; nextCursor: string | null }>(
      await api(
        `/api/v1/mail?limit=2&cursor=${encodeURIComponent(first.nextCursor!)}&identityId=${identity.id}`,
        { cookie },
      ),
    );
    expect(second.items).toHaveLength(1);
    expect(second.nextCursor).toBeNull();
    expect(second.items[0].id).not.toBe(first.items[0].id);
  });

  it('drops mail for paused, revoked, unknown, and wrong-domain aliases', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie);

    await api(`/api/v1/identities/${identity.id}`, {
      method: 'PATCH',
      cookie,
      body: { status: 'paused' },
    });
    await deliverEmail(buildEmail({ to: identity.alias, text: 'Your verification code is 111111' }));
    await api(`/api/v1/identities/${identity.id}`, {
      method: 'PATCH',
      cookie,
      body: { status: 'active' },
    });
    await api(`/api/v1/identities/${identity.id}`, {
      method: 'PATCH',
      cookie,
      body: { status: 'revoked' },
    });
    await deliverEmail(buildEmail({ to: identity.alias, text: 'Your verification code is 222222' }));
    await deliverEmail(buildEmail({ to: 'nobody@example.com', text: 'Your verification code is 333333' }));
    await deliverEmail(buildEmail({ to: 'github.abcdef@other.test', text: 'Your verification code is 444444' }));

    const list = await readJson<{ items: unknown[] }>(
      await api(`/api/v1/mail?identityId=${identity.id}`, { cookie }),
    );
    expect(list.items).toHaveLength(0);
  });

  it('classifies missing, forged, failed, and mismatched authentication results', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie);

    await deliverEmail(
      buildEmail({
        to: identity.alias,
        subject: 'No auth header',
        text: 'Your verification code is 111222',
        messageId: '<no-auth@example.com>',
        authenticationResults: null,
      }),
    );
    await deliverEmail(
      buildEmail({
        to: identity.alias,
        subject: 'Forged auth header',
        text: 'Your verification code is 333444',
        messageId: '<forged@example.com>',
        authenticationResults: 'evil.example; spf=pass; dkim=pass; dmarc=pass',
      }),
    );
    await deliverEmail(
      buildEmail({
        to: identity.alias,
        subject: 'Failed auth',
        text: 'Your verification code is 555666',
        messageId: '<failed@example.com>',
        authenticationResults:
          'mx.cloudflare.net; spf=fail smtp.mailfrom=github.com; dkim=fail header.d=github.com; dmarc=fail header.from=github.com',
      }),
    );
    await deliverEmail(
      buildEmail({
        to: identity.alias,
        from: 'alerts@sendgrid.net',
        subject: 'Mismatched sender',
        text: 'Your verification code is 777888',
        messageId: '<mismatch@example.com>',
        authenticationResults:
          'mx.cloudflare.net; spf=pass smtp.mailfrom=sendgrid.net; dkim=pass header.d=sendgrid.net; dmarc=pass header.from=sendgrid.net',
      }),
    );

    const list = await readJson<{
      items: Array<{ trust: string; senderAlignment: string; subject: string }>;
    }>(await api(`/api/v1/mail?identityId=${identity.id}`, { cookie }));
    const bySubject = new Map(list.items.map((item) => [item.subject, item]));
    expect(bySubject.get('No auth header')?.trust).toBe('untrusted');
    expect(bySubject.get('Forged auth header')?.trust).toBe('untrusted');
    expect(bySubject.get('Failed auth')?.trust).toBe('unverified');
    expect(bySubject.get('Mismatched sender')?.trust).toBe('verified');
    expect(bySubject.get('Mismatched sender')?.senderAlignment).toBe('mismatch');
  });

  it('archives, unarchives, and permanently deletes messages including R2 blobs and stats', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie);
    await deliverEmail(
      buildEmail({
        to: identity.alias,
        subject: 'Invoice 1',
        html: '<p>Your code is 222333</p>',
        messageId: '<arch-1@github.com>',
      }),
    );

    const inbox1 = await readJson<{ items: Array<{ id: string; archivedAt: string | null }> }>(
      await api(`/api/v1/mail?identityId=${identity.id}&view=inbox`, { cookie }),
    );
    expect(inbox1.items).toHaveLength(1);
    const id = inbox1.items[0]!.id;
    expect(inbox1.items[0]!.archivedAt).toBeNull();

    // Archive -> moves out of inbox into archived view
    const archRes = await api(`/api/v1/mail/${id}/archive?identityId=${identity.id}`, {
      method: 'POST',
      cookie,
      body: { archived: true },
    });
    expect(archRes.status).toBe(200);
    const archivedItem = await readJson<{ archivedAt: string | null }>(archRes);
    expect(archivedItem.archivedAt).toBeTruthy();

    const inboxAfter = await readJson<{ items: unknown[] }>(
      await api(`/api/v1/mail?identityId=${identity.id}&view=inbox`, { cookie }),
    );
    expect(inboxAfter.items).toHaveLength(0);

    const archivedView = await readJson<{ items: Array<{ id: string }> }>(
      await api(`/api/v1/mail?identityId=${identity.id}&view=archived`, { cookie }),
    );
    expect(archivedView.items).toHaveLength(1);
    expect(archivedView.items[0]!.id).toBe(id);

    // Unarchive
    const unarchRes = await api(`/api/v1/mail/${id}/archive?identityId=${identity.id}`, {
      method: 'POST',
      cookie,
      body: { archived: false },
    });
    expect(unarchRes.status).toBe(200);
    expect((await readJson<{ archivedAt: string | null }>(unarchRes)).archivedAt).toBeNull();

    // Verify 3 R2 objects exist (.eml, .html, .images.html) before delete
    const beforeR2 = await env.MAIL_BUCKET!.list({ prefix: `mail/${identity.id}/${id}` });
    expect(beforeR2.objects.length).toBe(3);

    // Permanent delete removes metadata, R2 objects, and decrements identity messageCount
    const delRes = await api(`/api/v1/mail/${id}?identityId=${identity.id}`, {
      method: 'DELETE',
      cookie,
    });
    expect(delRes.status).toBe(200);
    const delBody = await readJson<{ ok: boolean; r2ObjectsDeleted: number; messageCount: number }>(delRes);
    expect(delBody).toMatchObject({ ok: true, r2ObjectsDeleted: 3, messageCount: 0 });

    const afterR2 = await env.MAIL_BUCKET!.list({ prefix: `mail/${identity.id}/${id}` });
    expect(afterR2.objects).toHaveLength(0);

    const identAfter = await readJson<{ messageCount: number; lastReceivedAt: string | null }>(
      await api(`/api/v1/identities/${identity.id}`, { cookie }),
    );
    expect(identAfter.messageCount).toBe(0);
    expect(identAfter.lastReceivedAt).toBeNull();
  });

  it('extracts multipart attachments, serves safe downloads & inline previews, and blocks unsafe inline SVGs', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie);
    const boundary = '----clavis-boundary-test';
    const txtB64 = btoa('hello attachment content');
    const svgB64 = btoa('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>');
    const rawMime = [
      'From: "Billing" <billing@github.com>',
      `To: ${identity.alias}`,
      'Subject: Receipt with attachments',
      'Message-ID: <att-1@github.com>',
      'MIME-Version: 1.0',
      'Authentication-Results: mx.cloudflare.net; spf=pass smtp.mailfrom=billing@github.com; dkim=pass header.d=github.com; dmarc=pass header.from=github.com',
      `Content-Type: multipart/mixed; boundary="${boundary}"`,
      '',
      `--${boundary}`,
      'Content-Type: text/plain; charset=utf-8',
      '',
      'See attached receipt.',
      `--${boundary}`,
      'Content-Type: text/plain; name="receipt.txt"',
      'Content-Disposition: attachment; filename="receipt.txt"',
      'Content-Transfer-Encoding: base64',
      '',
      txtB64,
      `--${boundary}`,
      'Content-Type: image/svg+xml; name="vector.svg"',
      'Content-Disposition: attachment; filename="vector.svg"',
      'Content-Transfer-Encoding: base64',
      '',
      svgB64,
      `--${boundary}--`,
      '',
    ].join('\r\n');
    const rawBytes = new TextEncoder().encode(rawMime);
    await deliverEmail({
      from: 'billing@github.com',
      to: identity.alias,
      headers: new Headers(),
      raw: new Response(rawBytes).body,
      rawSize: rawBytes.byteLength,
    } as unknown as ForwardableEmailMessage);

    const list = await readJson<{ items: Array<{ id: string; attachmentCount: number }> }>(
      await api(`/api/v1/mail?identityId=${identity.id}`, { cookie }),
    );
    expect(list.items).toHaveLength(1);
    expect(list.items[0]!.attachmentCount).toBe(2);
    const msgId = list.items[0]!.id;

    const detail = await readJson<{
      attachments: Array<{ index: number; filename: string; mimeType: string; size: number }>;
    }>(await api(`/api/v1/mail/${msgId}?identityId=${identity.id}`, { cookie }));
    expect(detail.attachments).toHaveLength(2);
    expect(detail.attachments[0]).toMatchObject({
      index: 0,
      filename: 'receipt.txt',
      mimeType: 'text/plain',
    });
    expect(detail.attachments[1]).toMatchObject({
      index: 1,
      filename: 'vector.svg',
      mimeType: 'image/svg+xml',
    });

    // Safe inline preview for text/plain
    const inlineTxt = await api(
      `/api/v1/mail/${msgId}/attachments/0?identityId=${identity.id}&inline=1`,
      { cookie },
    );
    expect(inlineTxt.status).toBe(200);
    expect(inlineTxt.headers.get('content-disposition')).toContain('inline;');
    expect(inlineTxt.headers.get('x-content-type-options')).toBe('nosniff');
    expect(inlineTxt.headers.get('content-security-policy')).toContain('sandbox');
    expect(await inlineTxt.text()).toBe('hello attachment content');

    // Unsafe SVG must NEVER be served inline even when inline=1 is requested
    const svgRes = await api(
      `/api/v1/mail/${msgId}/attachments/1?identityId=${identity.id}&inline=1`,
      { cookie },
    );
    expect(svgRes.status).toBe(200);
    expect(svgRes.headers.get('content-disposition')).toContain('attachment;');
    expect(svgRes.headers.get('content-type')).toBe('application/octet-stream');
  });

  it('configures mail retention policy and purges expired messages and R2 objects', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie);
    await deliverEmail(
      buildEmail({
        to: identity.alias,
        subject: 'Retention test mail',
        html: '<p>Hello retention</p>',
        messageId: '<ret-1@github.com>',
      }),
    );

    const initSettings = await readJson<{ retentionDays: number }>(
      await api('/api/v1/settings/mail-retention', { cookie }),
    );
    expect(initSettings.retentionDays).toBe(0);

    // Update retention to 7 days
    const updated = await readJson<{ retentionDays: number }>(
      await api('/api/v1/settings/mail-retention', {
        method: 'PUT',
        cookie,
        body: { retentionDays: 7 },
      }),
    );
    expect(updated.retentionDays).toBe(7);

    // Fresh message is NOT purged today
    const purgeToday = await readJson<{ messagesDeleted: number }>(
      await api('/api/v1/settings/mail-retention/purge', { method: 'POST', cookie }),
    );
    expect(purgeToday.messagesDeleted).toBe(0);

    // Simulate 10 days later via runMailRetentionPurge
    const { runMailRetentionPurge } = await import('../src/lib/mail-ops');
    const futureResult = await runMailRetentionPurge(env, {
      actor: 'cron',
      ip: null,
      nowMs: Date.now() + 10 * 24 * 60 * 60 * 1000,
    });
    expect(futureResult.messagesDeleted).toBe(1);
    expect(futureResult.r2ObjectsDeleted).toBe(3);

    const remaining = await readJson<{ items: unknown[] }>(
      await api(`/api/v1/mail?identityId=${identity.id}&view=all`, { cookie }),
    );
    expect(remaining.items).toHaveLength(0);
    const r2After = await env.MAIL_BUCKET!.list({ prefix: `mail/${identity.id}/` });
    expect(r2After.objects).toHaveLength(0);
  });

  it('degrades gracefully when MAIL_BUCKET is not bound (no R2)', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie);
    const envWithoutR2 = { ...env, MAIL_BUCKET: undefined };

    const message = buildEmail({
      to: identity.alias,
      from: 'noreply@github.com',
      fromName: 'GitHub',
      subject: 'Your verification code is 739104',
      html: '<p>Your code is <b>739104</b>.</p>',
      messageId: '<no-r2-1@github.com>',
    });

    // Inbound delivery and duplicate delivery must both succeed without R2
    await worker.email(message, envWithoutR2, createExecutionContext());
    await worker.email(message, envWithoutR2, createExecutionContext());

    const fetchNoR2 = (path: string, method = 'GET') =>
      worker.fetch(
        new Request(`${TEST_ORIGIN}${path}`, {
          method,
          headers: { origin: TEST_ORIGIN, cookie },
        }),
        envWithoutR2,
        createExecutionContext(),
      );

    const listRes = await fetchNoR2(`/api/v1/mail?identityId=${identity.id}`);
    expect(listRes.status).toBe(200);
    const list = await readJson<{
      items: Array<{ id: string; otp: { code: string; confidence: number } | null; hasHtml: boolean }>;
    }>(listRes);
    expect(list.items).toHaveLength(1);
    expect(list.items[0].otp?.code).toBe('739104');
    expect(list.items[0].hasHtml).toBe(false);

    const id = list.items[0].id;
    const bodyRes = await fetchNoR2(`/api/v1/mail/${id}/body?identityId=${identity.id}`);
    expect(bodyRes.status).toBe(200);
    const body = await readJson<{ html: string | null; text: string }>(bodyRes);
    expect(body.html).toBeNull();
    expect(body.text).toContain('739104');

    const rawRes = await fetchNoR2(`/api/v1/mail/${id}/raw?identityId=${identity.id}`);
    expect(rawRes.status).toBe(503);
    const rawErr = await readJson<{ error: { code: string } }>(rawRes);
    expect(rawErr.error.code).toBe('r2_not_configured');

    const delRes = await fetchNoR2(`/api/v1/mail/${id}?identityId=${identity.id}`, 'DELETE');
    expect(delRes.status).toBe(200);
    const delBody = await readJson<{ ok: boolean; r2ObjectsDeleted: number; messageCount: number }>(delRes);
    expect(delBody).toMatchObject({ ok: true, r2ObjectsDeleted: 0, messageCount: 0 });
  });
});
