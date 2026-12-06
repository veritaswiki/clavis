import { describe, expect, it, vi } from 'vitest';
import {
  bytesToBase64,
  bytesToBase64Url,
  fingerprintSecret,
  randomBytes,
  scrubResponseHeaders,
  scrubSecretFromText,
  utf8,
} from '@clavis/shared';
import chromeManifest from '../public/manifest.json';
import { transformManifestForFirefox } from '../scripts/firefox-manifest.mjs';
import { verifyContentAutofillDecision } from '../src/overlay/field-actions';
import type { ContinueResult } from '../src/lib/messages';

const FORBIDDEN_WILDCARD_HOSTS = new Set([
  '<all_urls>',
  '*://*/*',
  'http://*/*',
  'https://*/*',
]);

describe('P2-1 Dimension 4: MV3 activeTab Scope Hardening & Zero DOM/Console Plaintext Echo', () => {
  it('enforces zero wildcard host permissions and zero static content_scripts in both Chrome and Firefox MV3 manifests', () => {
    const firefoxManifest = transformManifestForFirefox(
      chromeManifest as unknown as Record<string, unknown>,
    );

    for (const [label, manifest] of [
      ['chrome', chromeManifest as unknown as Record<string, unknown>],
      ['firefox', firefoxManifest],
    ] as const) {
      expect(manifest.manifest_version, `${label} manifest_version`).toBe(3);

      const permissions = Array.isArray(manifest.permissions)
        ? (manifest.permissions as string[])
        : [];
      expect(permissions, `${label} must request activeTab`).toContain('activeTab');
      expect(permissions, `${label} must request scripting`).toContain('scripting');

      for (const perm of permissions) {
        expect(FORBIDDEN_WILDCARD_HOSTS.has(perm), `${label} forbidden perm ${perm}`).toBe(false);
        expect(perm.includes('://*/*'), `${label} wildcard in permissions`).toBe(false);
      }

      // Mandatory host_permissions must be absent or empty (only opt-in optional_host_permissions allowed)
      const hostPermissions = Array.isArray(manifest.host_permissions)
        ? (manifest.host_permissions as string[])
        : [];
      expect(hostPermissions, `${label} mandatory host_permissions must be empty`).toEqual([]);

      // Zero static content_scripts wildcard injection (strictly on-demand via activeTab + scripting)
      expect(manifest.content_scripts, `${label} static content_scripts must be undefined`).toBeUndefined();
    }
  });

  it('blocks insecure HTTP, cross-origin, paused, and revoked autofill before touching DOM fields', () => {
    const baseResult: ContinueResult = {
      identity: {
        id: 'id-1',
        origin: 'https://login.example.test',
        site: 'login.example.test',
        registrableDomain: 'example.test',
        label: 'Example',
        alias: 'login@example.test',
        status: 'active',
        messageCount: 0,
        vaultItemCount: 0,
        lastReceivedAt: null,
        createdAt: '2026-01-01T00:00:00.000Z',
        updatedAt: '2026-01-01T00:00:00.000Z',
      },
      match: 'exact',
      created: false,
      decision: { action: 'fill', reason: 'Exact origin match' },
    };

    // Valid exact HTTPS origin allows fill
    expect(verifyContentAutofillDecision(baseResult, 'https://login.example.test').action).toBe('fill');

    // Plain HTTP non-localhost blocked
    expect(verifyContentAutofillDecision(baseResult, 'http://login.example.test').action).toBe('block');

    // Cross-origin mismatch blocked
    expect(verifyContentAutofillDecision(baseResult, 'https://phish.example.test').action).toBe('block');

    // Paused & revoked aliases blocked
    expect(
      verifyContentAutofillDecision(
        { ...baseResult, identity: { ...baseResult.identity, status: 'paused' } },
        'https://login.example.test',
      ).action,
    ).toBe('block');
    expect(
      verifyContentAutofillDecision(
        { ...baseResult, identity: { ...baseResult.identity, status: 'revoked' } },
        'https://login.example.test',
      ).action,
    ).toBe('block');
  });

  it('guarantees zero plaintext secret echo in fingerprints, scrubbed output, headers, and console logs', () => {
    const dynamicSecret = `sk-clv-${bytesToBase64Url(randomBytes(24))}`;
    const b64Variant = bytesToBase64(utf8(dynamicSecret));
    const urlEncodedVariant = encodeURIComponent(dynamicSecret);

    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    try {
      // 1. Fingerprint never leaks plaintext or middle entropy
      const fp = fingerprintSecret(dynamicSecret);
      expect(fp).not.toContain(dynamicSecret);
      expect(fp).toContain('••••');
      expect(fp.length).toBeLessThan(dynamicSecret.length / 2);

      // 2. Body scrubber eliminates raw, URL-encoded, and Base64 forms
      const noisyBody = JSON.stringify({
        raw: dynamicSecret,
        enc: urlEncodedVariant,
        b64: b64Variant,
      });
      const scrubbed = scrubSecretFromText(noisyBody, dynamicSecret);
      expect(scrubbed.redactions).toBeGreaterThanOrEqual(3);
      expect(scrubbed.scrubbed).not.toContain(dynamicSecret);
      expect(scrubbed.scrubbed).not.toContain(urlEncodedVariant);
      expect(scrubbed.scrubbed).not.toContain(b64Variant);

      // 3. Header scrubber drops sensitive headers & scrubs secret from benign headers
      const headers = new Headers({
        authorization: `Bearer ${dynamicSecret}`,
        'x-api-key': dynamicSecret,
        location: `https://api.example.test/cb?leaked=${urlEncodedVariant}`,
        'content-type': 'application/json',
      });
      const headerResult = scrubResponseHeaders(headers, dynamicSecret);
      expect(headerResult.headers.authorization).toBeUndefined();
      expect(headerResult.headers['x-api-key']).toBeUndefined();
      expect(headerResult.headers.location).not.toContain(dynamicSecret);
      expect(headerResult.headers.location).not.toContain(urlEncodedVariant);

      // 4. Zero console secret echo
      for (const spy of [logSpy, warnSpy, errorSpy]) {
        const serialized = spy.mock.calls.map((args) => args.join(' ')).join('\n');
        expect(serialized).not.toContain(dynamicSecret);
      }
    } finally {
      logSpy.mockRestore();
      warnSpy.mockRestore();
      errorSpy.mockRestore();
    }
  });
});
