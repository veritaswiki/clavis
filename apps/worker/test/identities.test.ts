import { beforeEach, describe, expect, it } from 'vitest';
import { resetState, seedOwner, api, createIdentity, readJson } from './helpers';

beforeEach(async () => {
  await resetState();
});

describe('identity aliases', () => {
  it('creates a strict per-origin alias', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie);
    expect(identity.origin).toBe('https://github.com');
    expect(identity.site).toBe('github.com');
    expect(identity.registrableDomain).toBe('github.com');
    expect(identity.alias).toMatch(/^github\.[a-z2-9]{10}@example\.com$/);

    const list = await api('/api/v1/identities', { cookie });
    const body = await readJson<{ items: Array<{ id: string; alias: string }> }>(list);
    expect(body.items).toHaveLength(1);
    expect(body.items[0].id).toBe(identity.id);
  });

  it('rejects duplicate origins and invalid origins', async () => {
    const { cookie } = await seedOwner();
    await createIdentity(cookie);
    const duplicate = await api('/api/v1/identities', {
      method: 'POST',
      cookie,
      body: { origin: 'https://github.com' },
    });
    expect(duplicate.status).toBe(409);

    for (const origin of [
      'http://github.com',
      'https://github.com/login',
      'javascript://github.com',
      'https://com',
    ]) {
      const response = await api('/api/v1/identities', {
        method: 'POST',
        cookie,
        body: { origin },
      });
      expect(response.status).toBe(400);
    }
  });

  it('requires a configured domain', async () => {
    const { cookie } = await seedOwner({ domain: null });
    const response = await api('/api/v1/identities', {
      method: 'POST',
      cookie,
      body: { origin: 'https://github.com' },
    });
    expect(response.status).toBe(409);
    const body = await readJson<{ error: { code: string } }>(response);
    expect(body.error.code).toBe('domain_not_configured');
  });

  it('looks up exact origins, sibling subdomains, and unrelated sites separately', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie, 'https://app.example.com');

    const exact = await api('/api/v1/identities/lookup?origin=https%3A%2F%2Fapp.example.com', {
      cookie,
    });
    const exactBody = await readJson<{ match: string; identity: { id: string } | null }>(exact);
    expect(exactBody.match).toBe('exact');
    expect(exactBody.identity?.id).toBe(identity.id);

    const sibling = await api('/api/v1/identities/lookup?origin=https%3A%2F%2Fwww.example.com', {
      cookie,
    });
    const siblingBody = await readJson<{ match: string; identity: { id: string } | null }>(sibling);
    expect(siblingBody.match).toBe('registrable');
    expect(siblingBody.identity?.id).toBe(identity.id);

    const unrelated = await api('/api/v1/identities/lookup?origin=https%3A%2F%2Fexample.org', {
      cookie,
    });
    const unrelatedBody = await readJson<{ match: string; identity: null }>(unrelated);
    expect(unrelatedBody.match).toBe('none');
    expect(unrelatedBody.identity).toBeNull();
  });

  it('enforces paused -> active and terminal revocation', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie);

    const paused = await api(`/api/v1/identities/${identity.id}`, {
      method: 'PATCH',
      cookie,
      body: { status: 'paused' },
    });
    expect(paused.status).toBe(200);
    expect((await readJson<{ status: string }>(paused)).status).toBe('paused');

    const lookupPaused = await api(
      '/api/v1/identities/lookup?origin=https%3A%2F%2Fgithub.com',
      { cookie },
    );
    expect((await readJson<{ identity: { status: string } }>(lookupPaused)).identity.status).toBe(
      'paused',
    );

    const active = await api(`/api/v1/identities/${identity.id}`, {
      method: 'PATCH',
      cookie,
      body: { status: 'active' },
    });
    expect(active.status).toBe(200);

    const revoked = await api(`/api/v1/identities/${identity.id}`, {
      method: 'PATCH',
      cookie,
      body: { status: 'revoked' },
    });
    expect(revoked.status).toBe(200);

    const reactivate = await api(`/api/v1/identities/${identity.id}`, {
      method: 'PATCH',
      cookie,
      body: { status: 'active' },
    });
    expect(reactivate.status).toBe(409);
  });

  it('supports localhost development origins', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie, 'http://localhost:3000');
    expect(identity.origin).toBe('http://localhost:3000');
    expect(identity.alias).toMatch(/^localhost\.[a-z2-9]{10}@example\.com$/);
  });

  it('isolates identities by owner session', async () => {
    const { cookie } = await seedOwner();
    await createIdentity(cookie);
    const noAuth = await api('/api/v1/identities');
    expect(noAuth.status).toBe(401);
  });
});
