import { beforeEach, describe, expect, it } from 'vitest';
import { SELF } from 'cloudflare:test';
import type {
  AddyAliasDTO,
  AliasKeyCreatedDTO,
  IdentityDTO,
  SimpleLoginAliasDTO,
} from '@clavis/shared';
import {
  extractHostFromNote,
  resolveAliasGenToken,
  sanitizeAliasPrefix,
  toAddyAlias,
  toSimpleLoginAlias,
} from '../src/lib/alias-compat';
import { TEST_ORIGIN, api, readJson, resetState, seedOwner } from './helpers';

const SAMPLE_IDENTITY: IdentityDTO = {
  id: 'id-1',
  label: 'Example',
  site: 'example.com',
  origin: 'https://example.com',
  registrableDomain: 'example.com',
  alias: 'shop.abc@mail.example.com',
  status: 'active',
  messageCount: 3,
  lastReceivedAt: null,
  vaultItemCount: 0,
  createdAt: '2026-01-01T00:00:00.000Z',
  updatedAt: '2026-01-02T00:00:00.000Z',
};

describe('alias-compat pure helpers hardening', () => {
  it('resolves protocol header precedence for simplelogin vs addy', () => {
    expect(resolveAliasGenToken('simplelogin', 'Bearer addy-tok', 'sl-tok')).toBe('sl-tok');
    expect(resolveAliasGenToken('simplelogin', 'Bearer addy-tok', '   ')).toBe('addy-tok');
    expect(resolveAliasGenToken('addy', 'Bearer addy-tok', 'sl-tok')).toBe('addy-tok');
    expect(resolveAliasGenToken('addy', undefined, 'sl-tok')).toBe('sl-tok');
    expect(resolveAliasGenToken('addy', undefined, undefined)).toBeNull();
  });

  it('sanitizes custom alias prefixes safely', () => {
    expect(sanitizeAliasPrefix('..My+Custom/Prefix!!..')).toBe('mycustomprefix');
    expect(sanitizeAliasPrefix('...')).toBe('');
    expect(sanitizeAliasPrefix('a'.repeat(40))).toHaveLength(24);
    expect(sanitizeAliasPrefix(null)).toBe('');
  });

  it('handles invalid createdAt in toSimpleLoginAlias and missing @ in toAddyAlias', () => {
    const beforeSec = Math.floor(Date.now() / 1000);
    const sl = toSimpleLoginAlias({ ...SAMPLE_IDENTITY, createdAt: 'not-a-date' });
    expect(Number.isFinite(sl.creation_timestamp)).toBe(true);
    expect(sl.creation_timestamp).toBeGreaterThanOrEqual(beforeSec - 1);

    const addy = toAddyAlias({ ...SAMPLE_IDENTITY, alias: 'local-only-no-at' });
    expect(addy.local_part).toBe('local-only-no-at');
    expect(addy.domain).toBe('');
  });

  it('extracts hostnames from notes safely without ReDoS', () => {
    expect(extractHostFromNote('Sign up on billing.example.com today')).toBe('billing.example.com');
    expect(extractHostFromNote(null)).toBeNull();
    expect(extractHostFromNote('')).toBeNull();
    expect(extractHostFromNote('no-dots-here')).toBeNull();
    expect(extractHostFromNote('a'.repeat(10000))).toBeNull();
  });
});

describe('alias-compat HTTP boundary hardening', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('rejects missing/invalid tokens and oversized :id parameters on delete routes', async () => {
    const { cookie } = await seedOwner({ domain: 'mail.example.com' });

    const missingSl = await SELF.fetch(`${TEST_ORIGIN}/api/alias/random/new`, { method: 'POST', headers: { origin: TEST_ORIGIN } });
    expect(missingSl.status).toBe(401);

    const badAddy = await SELF.fetch(`${TEST_ORIGIN}/api/v1/aliases`, {
      method: 'POST',
      headers: { authorization: 'Bearer clv_ag_invalid' },
    });
    expect(badAddy.status).toBe(401);

    const longId = 'k'.repeat(81);
    const badKeyDel = await api(`/api/v1/alias-keys/${longId}`, { method: 'DELETE', cookie });
    expect(badKeyDel.status).toBe(400);

    const badSubDel = await api(`/api/v1/settings/push/subscriptions/${longId}`, {
      method: 'DELETE',
      cookie,
    });
    expect(badSubDel.status).toBe(400);
  });

  it('handles malformed JSON, custom prefix sanitization, and exact origin reuse', async () => {
    const { cookie } = await seedOwner({ domain: 'mail.example.com' });
    const keyRes = await api('/api/v1/alias-keys', {
      method: 'POST',
      cookie,
      body: { label: 'Hardening Client' },
    });
    const aliasKey = await readJson<AliasKeyCreatedDTO>(keyRes);

    const malformedRes = await SELF.fetch(
      `${TEST_ORIGIN}/api/alias/random/new?hostname=example.com`,
      {
        method: 'POST',
        headers: {
          authentication: aliasKey.token,
          'content-type': 'application/json',
        },
        body: '{not-valid-json',
      },
    );
    expect(malformedRes.status).toBe(201);
    const firstAlias = await readJson<SimpleLoginAliasDTO>(malformedRes);

    const reuseRes = await SELF.fetch(
      `${TEST_ORIGIN}/api/alias/random/new?hostname=example.com`,
      {
        method: 'POST',
        headers: {
          authentication: aliasKey.token,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ note: 'Second request for same origin' }),
      },
    );
    expect(reuseRes.status).toBe(201);
    const reusedAlias = await readJson<SimpleLoginAliasDTO>(reuseRes);
    expect(reusedAlias.id).toBe(firstAlias.id);

    const customRes = await SELF.fetch(`${TEST_ORIGIN}/api/alias/custom/new`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${aliasKey.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        alias_prefix: '..News!!Letter..',
        note: 'x'.repeat(200),
      }),
    });
    expect(customRes.status).toBe(201);
    const customAlias = await readJson<SimpleLoginAliasDTO>(customRes);
    expect(customAlias.email.startsWith('newsletter.')).toBe(true);
    expect((customAlias.note ?? '').length).toBeLessThanOrEqual(60);

    const addyRes = await SELF.fetch(`${TEST_ORIGIN}/api/v1/aliases`, {
      method: 'POST',
      headers: {
        authentication: aliasKey.token,
        origin: TEST_ORIGIN,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ description: 'Account for shop.example.org', local_part: 'Shop!' }),
    });
    expect(addyRes.status).toBe(201);
    const addyBody = await readJson<{ data: AddyAliasDTO }>(addyRes);
    expect(addyBody.data.local_part.startsWith('shop.')).toBe(true);
    expect(addyBody.data.domain).toBe('mail.example.com');
  });
});
