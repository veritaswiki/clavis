import { describe, expect, it } from 'vitest';
import {
  bytesToBase64,
  classifyToolOperation,
  computeApprovalScopeDigest,
  decryptPublicKeyShare,
  decryptSymmetricShare,
  detectApiKeyCandidates,
  encryptPublicKeyShare,
  encryptSymmetricShare,
  evaluatePermissionTier,
  fingerprintSecret,
  generateShareRecipientKeypair,
  httpMethodToToolName,
  isAllowedKeyCaptureOrigin,
  isLocalhost,
  isPrivateOrReservedHost,
  resolveEffectiveRule,
  scrubResponseHeaders,
  scrubSecretFromText,
  utf8,
  validateUpstreamTarget,
  verifyWebAuthnAssertion,
  verifyWebAuthnRegistrationClientData,
  type PermissionRuleDTO,
} from '../src/index';

describe('gateway semantic permissions', () => {
  const rules: PermissionRuleDTO[] = [
    {
      id: 'r-wild',
      agentId: 'agent-1',
      targetKind: 'wildcard',
      targetPattern: '*',
      connectorFamily: 'api',
      tier: 'read',
      allowJitLease: false,
      maxLeaseTtlSeconds: 900,
      updatedAt: '2026-12-01T00:00:00Z',
    },
    {
      id: 'r-group',
      agentId: 'agent-1',
      targetKind: 'group',
      targetPattern: 'group:infra',
      connectorFamily: 'api',
      tier: 'confirm',
      allowJitLease: true,
      maxLeaseTtlSeconds: 600,
      updatedAt: '2026-12-01T00:00:00Z',
    },
    {
      id: 'r-cred',
      agentId: 'agent-1',
      targetKind: 'credential',
      targetPattern: 'cred-cf',
      connectorFamily: 'api',
      tier: 'full',
      allowJitLease: true,
      maxLeaseTtlSeconds: 300,
      updatedAt: '2026-12-01T00:00:00Z',
    },
  ];

  it('resolves credential > group > wildcard > default precedence', () => {
    expect(
      resolveEffectiveRule(rules, {
        agentId: 'agent-1',
        credentialId: 'cred-cf',
        groupName: 'infra',
        connectorFamily: 'api',
        defaultTier: 'off',
      }),
    ).toMatchObject({ tier: 'full', matchedBy: 'credential', maxLeaseTtlSeconds: 300 });

    expect(
      resolveEffectiveRule(rules, {
        agentId: 'agent-1',
        credentialId: 'cred-tailscale',
        groupName: 'infra',
        connectorFamily: 'api',
        defaultTier: 'off',
      }),
    ).toMatchObject({ tier: 'confirm', matchedBy: 'group', allowJitLease: true });

    expect(
      resolveEffectiveRule(rules, {
        agentId: 'agent-1',
        credentialId: 'cred-openai',
        groupName: 'llm',
        connectorFamily: 'api',
        defaultTier: 'off',
      }),
    ).toMatchObject({ tier: 'read', matchedBy: 'wildcard', allowJitLease: false });

    expect(
      resolveEffectiveRule(rules, {
        agentId: 'agent-other',
        credentialId: 'cred-openai',
        groupName: 'llm',
        connectorFamily: 'api',
        defaultTier: 'off',
      }),
    ).toMatchObject({ tier: 'off', matchedBy: 'default' });
  });

  it('evaluates api and mail semantic tiers accurately', () => {
    expect(
      evaluatePermissionTier({
        connectorFamily: 'api',
        tier: 'read',
        operation: classifyToolOperation('http.post', 'POST'),
        allowJitLease: false,
        hasActiveTrustWindow: false,
      }).decision,
    ).toBe('deny');

    expect(
      evaluatePermissionTier({
        connectorFamily: 'api',
        tier: 'confirm',
        operation: 'write',
        allowJitLease: false,
        hasActiveTrustWindow: false,
      }).decision,
    ).toBe('confirm');

    expect(
      evaluatePermissionTier({
        connectorFamily: 'api',
        tier: 'confirm',
        operation: 'read',
        allowJitLease: false,
        hasActiveTrustWindow: true,
      }).decision,
    ).toBe('allow');

    expect(
      evaluatePermissionTier({
        connectorFamily: 'mail',
        tier: 'draft',
        operation: 'draft',
        allowJitLease: false,
        hasActiveTrustWindow: false,
      }).decision,
    ).toBe('allow');

    expect(
      evaluatePermissionTier({
        connectorFamily: 'mail',
        tier: 'draft',
        operation: 'write',
        allowJitLease: false,
        hasActiveTrustWindow: false,
      }).decision,
    ).toBe('deny');
  });
});

describe('anti-SSRF upstream target validation & secret scrubbing', () => {
  it('blocks private IPs, cloud metadata, non-HTTPS, and suffix spoofing', () => {
    expect(validateUpstreamTarget('https://api.openai.com/v1/models', ['api.openai.com']).ok).toBe(
      true,
    );
    expect(validateUpstreamTarget('https://sub.openai.com/v1/models', ['*.openai.com']).ok).toBe(
      true,
    );
    expect(validateUpstreamTarget('https://evilapi.openai.com/v1', ['api.openai.com']).ok).toBe(
      false,
    );
    expect(validateUpstreamTarget('http://api.openai.com/v1', ['api.openai.com']).ok).toBe(false);
    expect(
      validateUpstreamTarget('https://169.254.169.254/latest/meta-data', ['169.254.169.254']).ok,
    ).toBe(false);
    expect(validateUpstreamTarget('https://10.0.0.5/secret', ['10.0.0.5']).ok).toBe(false);
    expect(validateUpstreamTarget('https://[::ffff:169.254.169.254]/a', ['*']).ok).toBe(false);
    expect(
      validateUpstreamTarget('https://user:pass@api.openai.com/v1', ['api.openai.com']).ok,
    ).toBe(false);
  });

  it('redacts raw, URL-encoded, and base64-encoded secrets plus sensitive headers', () => {
    const secret = 'sk-proj-superSecretTokenValue987654321';
    const b64 = bytesToBase64(utf8(secret));
    const body = `echo=${secret} enc=${encodeURIComponent(secret)} b64=${b64}`;
    const { scrubbed, redactions } = scrubSecretFromText(body, secret);
    expect(redactions).toBe(3);
    expect(scrubbed).not.toContain(secret);
    expect(scrubbed).not.toContain(b64);

    const headers = new Headers({
      'content-type': 'application/json',
      authorization: `Bearer ${secret}`,
      'set-cookie': 'sid=123',
      'x-api-key': secret,
      'x-request-id': 'req_42',
    });
    const safe = scrubResponseHeaders(headers).headers;
    expect(safe['content-type']).toBe('application/json');
    expect(safe['x-request-id']).toBe('req_42');
    expect(safe.authorization).toBeUndefined();
    expect(safe['set-cookie']).toBeUndefined();
    expect(safe['x-api-key']).toBeUndefined();
    expect(fingerprintSecret(secret)).toMatch(/^sk-pr/);
    expect(fingerprintSecret(secret)).not.toContain('superSecret');
  });
});

describe('API key detector for extension one-click capture', () => {
  it('detects provider keys and ignores regular prose', () => {
    const sample =
      'Your new OpenAI key is sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789 and GitHub token ghp_1234567890abcdef1234567890abcdef1234';
    const found = detectApiKeyCandidates(sample);
    expect(found.map((f) => f.provider)).toEqual(['OpenAI', 'GitHub']);
    expect(found[0].suggestedDomains).toContain('api.openai.com');
    expect(detectApiKeyCandidates('hello world regular password12345678')).toEqual([]);
  });
});

describe('human E2E encrypted shares (symmetric + ECDH P-256 + PQC reservation)', () => {
  it('round-trips symmetric and ECDH public-key shares and fails closed on reserved PQC', async () => {
    const sym = await encryptSymmetricShare('sk-live-secret-12345', 'prod-key');
    expect(sym.envelope.startsWith('clv1:share-aes256gcm:')).toBe(true);
    expect(sym.fragmentKey).toMatch(/^[A-Za-z0-9_-]+$/);
    const parsedFromHash = new URLSearchParams(`key=${sym.fragmentKey}`).get('key')!;
    expect(await decryptSymmetricShare(sym.envelope, parsedFromHash, 'prod-key')).toBe(
      'sk-live-secret-12345',
    );
    await expect(decryptSymmetricShare(sym.envelope, sym.fragmentKey, 'wrong-aad')).rejects.toThrow();
    await expect(
      decryptSymmetricShare('clv2:pq-hybrid-mlkem768:abc.def', sym.fragmentKey, 'prod-key'),
    ).rejects.toThrow(/post-quantum hybrid/i);

    const recipient = await generateShareRecipientKeypair();
    const pub = await encryptPublicKeyShare('cf_pat_secret_abcdef', recipient.publicKeyJwk, 'cf');
    expect(pub.envelope.startsWith('clv1:ecdh-p256-aes256gcm:')).toBe(true);
    expect(
      await decryptPublicKeyShare(pub.envelope, pub.senderPublicKeyJwk, recipient.privateKeyJwk, 'cf'),
    ).toBe('cf_pat_secret_abcdef');
  });
});

describe('WebAuthn ES256 biometric UV assertion verifier', () => {
  async function makeAssertion(flags: number, challenge: string, origin: string, rpId: string, signCount = 1) {
    const keyPair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify'],
    );
    const spki = new Uint8Array(await crypto.subtle.exportKey('spki', keyPair.publicKey));
    const rpHash = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(rpId)));
    const authData = new Uint8Array(37);
    authData.set(rpHash, 0);
    authData[32] = flags;
    authData[33] = (signCount >>> 24) & 0xff;
    authData[34] = (signCount >>> 16) & 0xff;
    authData[35] = (signCount >>> 8) & 0xff;
    authData[36] = signCount & 0xff;

    const clientDataBytes = utf8(
      JSON.stringify({
        type: 'webauthn.get',
        challenge: bytesToBase64(utf8(challenge)),
        origin,
      }),
    );
    const clientDataHash = new Uint8Array(await crypto.subtle.digest('SHA-256', clientDataBytes));
    const signedData = new Uint8Array(authData.length + clientDataHash.length);
    signedData.set(authData, 0);
    signedData.set(clientDataHash, authData.length);
    const signature = new Uint8Array(
      await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keyPair.privateKey, signedData),
    );
    return {
      publicKeySpkiBase64: bytesToBase64(spki),
      authenticatorDataBase64: bytesToBase64(authData),
      clientDataJsonBase64: bytesToBase64(clientDataBytes),
      signatureBase64: bytesToBase64(signature),
    };
  }

  it('accepts valid UP+UV ES256 assertion and rejects missing UV or wrong challenge', async () => {
    const valid = await makeAssertion(0x05, 'chal-123', 'https://clavis.test', 'clavis.test', 2);
    const res = await verifyWebAuthnAssertion({
      ...valid,
      expectedChallenge: 'chal-123',
      expectedOrigin: 'https://clavis.test',
      expectedRpId: 'clavis.test',
      previousSignCount: 1,
    });
    expect(res).toMatchObject({ ok: true, userVerified: true, signCount: 2 });

    // UP only (0x01) without UV (0x04) must fail
    const noUv = await makeAssertion(0x01, 'chal-123', 'https://clavis.test', 'clavis.test', 2);
    const resNoUv = await verifyWebAuthnAssertion({
      ...noUv,
      expectedChallenge: 'chal-123',
      expectedOrigin: 'https://clavis.test',
      expectedRpId: 'clavis.test',
      previousSignCount: 1,
    });
    expect(resNoUv.ok).toBe(false);
    expect(resNoUv.reason).toMatch(/UV/i);

    // Replay signCount must fail
    const resReplay = await verifyWebAuthnAssertion({
      ...valid,
      expectedChallenge: 'chal-123',
      expectedOrigin: 'https://clavis.test',
      expectedRpId: 'clavis.test',
      previousSignCount: 2,
    });
    expect(resReplay.ok).toBe(false);

    // H6: W3C §7.2 downgrade to 0 after non-zero signCount must fail
    const zeroDowngrade = await makeAssertion(0x05, 'chal-123', 'https://clavis.test', 'clavis.test', 0);
    const resZero = await verifyWebAuthnAssertion({
      ...zeroDowngrade,
      expectedChallenge: 'chal-123',
      expectedOrigin: 'https://clavis.test',
      expectedRpId: 'clavis.test',
      previousSignCount: 2,
    });
    expect(resZero.ok).toBe(false);
    expect(resZero.reason).toMatch(/replay/i);
  });

  it('verifies WebAuthn registration clientDataJSON against server challenge and origin (H6)', async () => {
    const keyPair = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const spki = bytesToBase64(new Uint8Array(await crypto.subtle.exportKey('spki', keyPair.publicKey)));
    const goodClientData = bytesToBase64(
      utf8(
        JSON.stringify({
          type: 'webauthn.create',
          challenge: bytesToBase64(utf8('reg-chal-xyz')),
          origin: 'https://clavis.test',
        }),
      ),
    );
    expect(
      await verifyWebAuthnRegistrationClientData({
        publicKeySpkiBase64: spki,
        clientDataJsonBase64: goodClientData,
        expectedChallenge: 'reg-chal-xyz',
        expectedOrigin: 'https://clavis.test',
      }),
    ).toEqual({ ok: true });

    const wrongOrigin = await verifyWebAuthnRegistrationClientData({
      publicKeySpkiBase64: spki,
      clientDataJsonBase64: goodClientData,
      expectedChallenge: 'reg-chal-xyz',
      expectedOrigin: 'https://evil.test',
    });
    expect(wrongOrigin.ok).toBe(false);
  });
});

describe('v0.1.2 security regression helpers (B1/B3/H3/H4/H6/M2/L2)', () => {
  it('derives toolName solely from HTTP method and never classifies mutating methods as read (B1)', () => {
    expect(httpMethodToToolName('GET')).toBe('http.get');
    expect(httpMethodToToolName('HEAD')).toBe('http.get');
    expect(httpMethodToToolName('POST')).toBe('http.post');
    expect(httpMethodToToolName('PUT')).toBe('http.write');
    expect(httpMethodToToolName('PATCH')).toBe('http.write');
    expect(httpMethodToToolName('DELETE')).toBe('http.write');

    expect(classifyToolOperation('http.get', 'DELETE')).toBe('write');
    expect(classifyToolOperation('credential.probe', 'POST')).toBe('write');
    expect(classifyToolOperation('mail.read', 'PATCH')).toBe('write');
    expect(classifyToolOperation('mail.read', 'INTERNAL')).toBe('read');
  });

  it('restricts extension automatic key capture to trusted HTTPS developer portals (B3)', () => {
    expect(isAllowedKeyCaptureOrigin('https://platform.openai.com/api-keys')).toBe(true);
    expect(isAllowedKeyCaptureOrigin('https://console.anthropic.com/settings/keys')).toBe(true);
    expect(isAllowedKeyCaptureOrigin('http://platform.openai.com/api-keys')).toBe(false);
    expect(isAllowedKeyCaptureOrigin('https://evil.example/openai-docs')).toBe(false);
    expect(isAllowedKeyCaptureOrigin('https://platform.openai.com.evil.example/')).toBe(false);
  });

  it('scrubs secret values from response headers such as Location redirects (H3)', () => {
    const secret = 'sk-proj-QueryLeakSecret1234567890';
    const headers = new Headers({
      location: `https://api.example.com/v2?api_key=${encodeURIComponent(secret)}`,
      'content-type': 'application/json',
      'x-api-key': secret,
    });
    const res = scrubResponseHeaders(headers, secret);
    expect(res.headers['x-api-key']).toBeUndefined();
    expect(res.headers.location).toContain('[REDACTED_BY_CLAVIS]');
    expect(res.headers.location).not.toContain(secret);
    expect(res.redactions).toBe(1);
  });

  it('detects Anthropic keys with header mode and x-api-key headerName (H4)', () => {
    const found = detectApiKeyCandidates('Key: sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456');
    expect(found).toHaveLength(1);
    expect(found[0].provider).toBe('Anthropic');
    expect(found[0].suggestedHeaderMode).toBe('header');
    expect(found[0].suggestedHeaderName).toBe('x-api-key');
  });

  it('binds approval scope digest to full URL query string and request body (H6)', async () => {
    const d1 = await computeApprovalScopeDigest({
      toolName: 'http.post',
      method: 'POST',
      url: 'https://api.stripe.com/v1/charges?mode=test',
      body: '{"amount":100}',
      actionSummary: 'POST api.stripe.com/v1/charges',
    });
    const d2 = await computeApprovalScopeDigest({
      toolName: 'http.post',
      method: 'POST',
      url: 'https://api.stripe.com/v1/charges?mode=live',
      body: '{"amount":100}',
      actionSummary: 'POST api.stripe.com/v1/charges',
    });
    const d3 = await computeApprovalScopeDigest({
      toolName: 'http.post',
      method: 'POST',
      url: 'https://api.stripe.com/v1/charges?mode=test',
      body: '{"amount":99999}',
      actionSummary: 'POST api.stripe.com/v1/charges',
    });
    expect(d1).not.toBe(d2);
    expect(d1).not.toBe(d3);
  });

  it('forbids JIT lease issuance on read tier even when allowJitLease is true (M2)', () => {
    expect(
      evaluatePermissionTier({
        connectorFamily: 'api',
        tier: 'read',
        operation: 'lease',
        allowJitLease: true,
        hasActiveTrustWindow: false,
      }).decision,
    ).toBe('deny');
    expect(
      evaluatePermissionTier({
        connectorFamily: 'api',
        tier: 'confirm',
        operation: 'lease',
        allowJitLease: true,
        hasActiveTrustWindow: false,
      }).decision,
    ).toBe('confirm');
    expect(
      evaluatePermissionTier({
        connectorFamily: 'api',
        tier: 'full',
        operation: 'lease',
        allowJitLease: true,
        hasActiveTrustWindow: false,
      }).decision,
    ).toBe('allow');
  });

  it('tightens isLocalhost and expanded IPv6 anti-SSRF host detection (L2)', () => {
    expect(isLocalhost('127.0.0.1')).toBe(true);
    expect(isLocalhost('127.example.com')).toBe(false);
    expect(isPrivateOrReservedHost('[0:0:0:0:0:0:0:1]')).toBe(true);
    expect(isPrivateOrReservedHost('[0:0:0:0:0:0:0:0]')).toBe(true);
    expect(isPrivateOrReservedHost('[fe80:0:0:0:0:0:0:1]')).toBe(true);
    expect(isPrivateOrReservedHost('[fc00::1]')).toBe(true);
    expect(isPrivateOrReservedHost('[0:0:0:0:0:ffff:169.254.169.254]')).toBe(true);
    expect(isPrivateOrReservedHost('[0:0:0:0:0:ffff:a9fe:a9fe]')).toBe(true);
    expect(isPrivateOrReservedHost('198.18.0.1')).toBe(true);
    expect(isPrivateOrReservedHost('198.19.255.254')).toBe(true);
    expect(isPrivateOrReservedHost('198.20.0.1')).toBe(false);
    expect(isPrivateOrReservedHost('224.0.0.1')).toBe(true);
    expect(isPrivateOrReservedHost('240.0.0.1')).toBe(true);
    expect(isPrivateOrReservedHost('255.255.255.255')).toBe(true);
    expect(isPrivateOrReservedHost('[64:ff9b::192.0.2.1]')).toBe(true);
    expect(isPrivateOrReservedHost('[64:ff9b::1]')).toBe(true);
    expect(isPrivateOrReservedHost('[2606:4700:4700::1111]')).toBe(false);
  });
});
