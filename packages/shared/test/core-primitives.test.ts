import { describe, expect, it } from 'vitest';
import {
  ApprovalMachine,
  CircuitBreakerMachine,
  CYCLE_MARKER,
  FEATURE_FLAG_KEYS,
  GATEWAY_SERVICE_PRESETS,
  IllegalTransitionError,
  REDACTED_MARKER,
  SHARED_PLURAL_CATALOGS,
  SUPPORTED_LOCALES,
  SessionMachine,
  SyncMachine,
  WorkflowMachine,
  bytesToBase64,
  bytesToBase64Url,
  computeRolloutBucket,
  containsSensitiveData,
  detectApiKeyCandidates,
  evaluateAllFeatureFlags,
  evaluateFeatureFlag,
  parseFeatureFlagOverrides,
  redactHeaders,
  redactJson,
  redactObject,
  redactString,
  resumeWorkflow,
  runWorkflow,
  scrubResponseHeaders,
  scrubSecretFromText,
  tPlural,
  utf8,
  type WorkflowState,
} from '../src/index';

describe('universal PII & secret redaction (#14)', () => {
  it('redacts emails, IPv4/IPv6, JWTs, Bearer tokens, API keys, cookies, passwords, and PEM blocks', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.abcDEF1234567890';
    const pem = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----';
    const sample = [
      `email=alice@example.com`,
      `ip=198.51.100.42`,
      `ipv6=2001:db8:85a3::8a2e:370:7334`,
      `Authorization: Bearer super_secret_bearer_token_999`,
      `jwt=${jwt}`,
      `openai=sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz012345`,
      `gemini=AIzaSyD-1234567890abcdefGHIJKLMNOPQRSTU`,
      `password=hunter2`,
      pem,
    ].join('\n');

    expect(containsSensitiveData(sample)).toBe(true);
    const out = redactString(sample);
    expect(out).not.toContain('alice@example.com');
    expect(out).not.toContain('198.51.100.42');
    expect(out).not.toContain('2001:db8');
    expect(out).not.toContain('super_secret_bearer_token_999');
    expect(out).not.toContain(jwt);
    expect(out).not.toContain('sk-proj-');
    expect(out).not.toContain('AIzaSyD-');
    expect(out).not.toContain('hunter2');
    expect(out).not.toContain('BEGIN PRIVATE KEY');
  });

  it('redacts cyclic objects, Errors, JSON payloads, and HTTP headers safely', () => {
    const cyclic: Record<string, unknown> = {
      user: 'alice@example.com',
      apiKey: 'secret-value',
      nested: { token: 'tok-123', ok: 42 },
    };
    cyclic.self = cyclic;

    const redacted = redactObject(cyclic);
    expect(redacted.user).toBe(REDACTED_MARKER);
    expect(redacted.apiKey).toBe(REDACTED_MARKER);
    expect((redacted.nested as Record<string, unknown>).token).toBe(REDACTED_MARKER);
    expect((redacted.nested as Record<string, unknown>).ok).toBe(42);
    expect(redacted.self).toBe(CYCLE_MARKER);

    const jsonOut = redactJson(JSON.stringify({ secret: 'abc', count: 3, note: 'mail bob@test.io' }));
    expect(JSON.parse(jsonOut)).toEqual({
      secret: REDACTED_MARKER,
      count: 3,
      note: `mail ${REDACTED_MARKER}`,
    });

    const headers = redactHeaders({
      Authorization: 'Bearer abcdefgh123456',
      'X-Goog-Api-Key': 'AIzaSyD-1234567890abcdefGHIJKLMNOPQRSTU',
      'Content-Type': 'application/json',
    });
    expect(headers.Authorization).toBe(REDACTED_MARKER);
    expect(headers['X-Goog-Api-Key']).toBe(REDACTED_MARKER);
    expect(headers['Content-Type']).toBe('application/json');
  });
});

describe('explicit finite state machines (#18)', () => {
  it('enforces valid transitions, guards, and terminal states across all concrete machines', () => {
    // ApprovalMachine
    expect(ApprovalMachine.transition('pending', 'approve', { actorAuthorized: false }).ok).toBe(false);
    expect(ApprovalMachine.transition('pending', 'approve', { actorAuthorized: true, expired: true }).ok).toBe(false);
    const approved = ApprovalMachine.transitionOrThrow('pending', 'approve', { actorAuthorized: true });
    expect(approved.state).toBe('approved');
    expect(() =>
      ApprovalMachine.transitionOrThrow('approved', 'deny', { actorAuthorized: true }),
    ).toThrow(IllegalTransitionError);

    // SessionMachine
    const active = SessionMachine.transitionOrThrow('initializing', 'authenticate', { hasValidProof: true });
    expect(active.state).toBe('active');
    const stepUp = SessionMachine.transitionOrThrow(active.state, 'require_step_up', {});
    expect(SessionMachine.transition(stepUp.state, 'complete_step_up', { hasValidProof: false }).ok).toBe(false);
    expect(SessionMachine.transitionOrThrow(stepUp.state, 'complete_step_up', { hasValidProof: true }).state).toBe('active');

    // WorkflowMachine, CircuitBreakerMachine, SyncMachine
    expect(WorkflowMachine.transitionOrThrow('pending', 'start', undefined).state).toBe('running');
    expect(CircuitBreakerMachine.transition('closed', 'trip', { failureCount: 1, failureThreshold: 3 }).ok).toBe(false);
    expect(CircuitBreakerMachine.transitionOrThrow('closed', 'trip', { failureCount: 3, failureThreshold: 3 }).state).toBe('open');
    expect(SyncMachine.transition('idle', 'start_sync', { online: false }).ok).toBe(false);
    expect(SyncMachine.transitionOrThrow('idle', 'start_sync', { online: true }).state).toBe('syncing');
  });
});

describe('durable workflow & Saga compensation (#20, #28)', () => {
  it('supports checkpointing, idempotent resume, retry, and LIFO compensation on failure', async () => {
    const checkpoints: WorkflowState<{ log: string[] }>[] = [];
    let flakyCalls = 0;

    const steps = [
      {
        name: 'reserve',
        execute: (ctx: { log: string[] }) => {
          ctx.log.push('exec:reserve');
          return 'r-1';
        },
        compensate: (ctx: { log: string[] }, out: unknown) => {
          ctx.log.push(`comp:reserve:${String(out)}`);
        },
      },
      {
        name: 'charge',
        retry: { maxAttempts: 3, baseDelayMs: 1, jitter: 0 },
        execute: (ctx: { log: string[] }) => {
          flakyCalls += 1;
          ctx.log.push(`exec:charge:${flakyCalls}`);
          if (flakyCalls < 2) throw new Error('transient');
          return 'c-1';
        },
        compensate: (ctx: { log: string[] }, out: unknown) => {
          ctx.log.push(`comp:charge:${String(out)}`);
        },
      },
      {
        name: 'ship',
        execute: () => {
          throw new Error('warehouse_down');
        },
      },
    ];

    const failed = await runWorkflow('wf-1', steps, { log: [] }, {
      onCheckpoint: (s) => { checkpoints.push(JSON.parse(JSON.stringify(s))); },
      sleep: async () => {},
      random: () => 0.5,
    });

    expect(failed.ok).toBe(false);
    expect(failed.state.status).toBe('compensated');
    expect(failed.state.failedStep).toBe('ship');
    expect(failed.state.compensatedSteps).toEqual(['charge', 'reserve']);
    expect(failed.state.context.log).toEqual([
      'exec:reserve',
      'exec:charge:1',
      'exec:charge:2',
      'comp:charge:c-1',
      'comp:reserve:r-1',
    ]);
    expect(checkpoints.length).toBeGreaterThan(3);

    // Idempotent resume from a mid-flight checkpoint skips already-completed steps
    const midCheckpoint = checkpoints.find((c) => c.completedSteps.length === 1 && c.status === 'running')!;
    const executedOnResume: string[] = [];
    const resumed = await resumeWorkflow(
      midCheckpoint,
      [
        { name: 'reserve', execute: () => { executedOnResume.push('reserve'); return 'r-new'; } },
        { name: 'finish', execute: () => { executedOnResume.push('finish'); return 'done'; } },
      ],
      { sleep: async () => {} },
    );
    expect(resumed.ok).toBe(true);
    expect(resumed.state.status).toBe('completed');
    expect(executedOnResume).toEqual(['finish']);
  });
});

describe('feature flags (#5), Gemini preset (#6), and pluralization (#21)', () => {
  it('evaluates feature flags deterministically with kill-switch and override precedence', () => {
    expect(FEATURE_FLAG_KEYS.length).toBeGreaterThanOrEqual(8);
    expect(evaluateFeatureFlag('cnsa2_strict').enabled).toBe(true);
    expect(evaluateFeatureFlag('chaos_fault_injection').enabled).toBe(false);

    // Kill switch overrides explicit enabled=true
    const killed = evaluateFeatureFlag('cnsa2_strict', { subjectId: 'u1' }, {
      cnsa2_strict: { enabled: true, killSwitch: true },
    });
    expect(killed.enabled).toBe(false);
    expect(killed.source).toBe('kill_switch');

    // Deterministic percentage rollout
    const b1 = computeRolloutBucket('gemini_neon_theme', 'account-42');
    const b2 = computeRolloutBucket('gemini_neon_theme', 'account-42');
    expect(b1).toBe(b2);
    expect(b1).toBeGreaterThanOrEqual(0);
    expect(b1).toBeLessThan(100);

    const parsed = parseFeatureFlagOverrides('chaos_fault_injection=true,cnsa2_strict=false,unknown=true');
    const all = evaluateAllFeatureFlags({}, parsed);
    expect(all.chaos_fault_injection).toBe(true);
    expect(all.cnsa2_strict).toBe(false);
  });

  it('includes Google Gemini preset and detects Gemini API keys', () => {
    const gemini = GATEWAY_SERVICE_PRESETS.find((p) => p.slug === 'google-gemini');
    expect(gemini).toBeDefined();
    expect(gemini?.name).toBe('Google Gemini');
    expect(gemini?.domains).toContain('generativelanguage.googleapis.com');
    expect(gemini?.envVar).toBe('GEMINI_API_KEY');
    expect(gemini?.headerMode).toBe('header');
    expect(gemini?.headerName).toBe('x-goog-api-key');

    const detected = detectApiKeyCandidates('Use key AIzaSyD-1234567890abcdefGHIJKLMNOPQRSTU here');
    expect(detected.some((d) => d.provider === 'Google Gemini')).toBe(true);
  });

  it('pluralizes proactively across all 5 locales with full key parity', () => {
    const enKeys = Object.keys(SHARED_PLURAL_CATALOGS.en).sort();
    for (const locale of SUPPORTED_LOCALES) {
      expect(Object.keys(SHARED_PLURAL_CATALOGS[locale]).sort()).toEqual(enKeys);
    }

    expect(tPlural('en', 'items', 0)).toBe('No items');
    expect(tPlural('en', 'items', 1)).toBe('1 item');
    expect(tPlural('en', 'items', 5)).toBe('5 items');
    expect(tPlural('es', 'sessions', 1)).toBe('1 sesión activa');
    expect(tPlural('es', 'sessions', 3)).toBe('3 sesiones activas');
    expect(tPlural('zh-CN', 'entries', 4)).toBe('4 条审计记录');
    expect(tPlural('ja', 'approvals', 0)).toBe('承認待ちなし');
    expect(tPlural('ko', 'credentials', 2)).toBe('2개 자격 증명');
  });
});

describe('secret scrubbing and redaction hardening (w5)', () => {
  it('strips sensitive response headers while preserving safe headers and scrubbing Location', () => {
    const dummySecret = 'dummy-secret-value-987654';
    const headers = new Headers({
      'WWW-Authenticate': 'Bearer realm="example"',
      'Proxy-Authenticate': 'Basic realm="proxy"',
      'X-Session-Id': 'sess-abc-123456',
      'X-Signature': 'sig-abcdef-123456',
      'X-Credential': 'cred-abcdef-123456',
      'X-Amz-Credential': 'cred-example/20261207/us-east-1/s3/aws4_request',
      'X-Csrf-Token': 'csrf-token-123456',
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
      ETag: '"v1-etag"',
      'X-Request-Id': 'req-12345',
      Location: `https://example.com/callback?state=${dummySecret}`,
    });

    const result = scrubResponseHeaders(headers, dummySecret);
    expect(result.headers['www-authenticate']).toBeUndefined();
    expect(result.headers['proxy-authenticate']).toBeUndefined();
    expect(result.headers['x-session-id']).toBeUndefined();
    expect(result.headers['x-signature']).toBeUndefined();
    expect(result.headers['x-credential']).toBeUndefined();
    expect(result.headers['x-amz-credential']).toBeUndefined();
    expect(result.headers['x-csrf-token']).toBeUndefined();
    expect(result.headers['content-type']).toBe('application/json');
    expect(result.headers['cache-control']).toBe('no-store');
    expect(result.headers.etag).toBe('"v1-etag"');
    expect(result.headers['x-request-id']).toBe('req-12345');
    expect(result.headers.location).toBe('https://example.com/callback?state=[REDACTED_BY_CLAVIS]');
    expect(result.redactions).toBe(1);
  });

  it('scrubs Base64 and Base64URL encoded variants of both secret and extraSecrets', () => {
    const primarySecret = 'primary/secret+val?==123';
    const extraSecret = 'extra/secret+val?==456';
    const primaryB64 = bytesToBase64(utf8(primarySecret));
    const primaryB64Url = bytesToBase64Url(utf8(primarySecret));
    const extraB64 = bytesToBase64(utf8(extraSecret));
    const extraB64Url = bytesToBase64Url(utf8(extraSecret));

    const payload = [
      `p1=${primaryB64}`,
      `p2=${primaryB64Url}`,
      `e1=${extraB64}`,
      `e2=${extraB64Url}`,
    ].join(' ');

    const { scrubbed, redactions } = scrubSecretFromText(payload, primarySecret, [extraSecret]);
    expect(scrubbed).not.toContain(primaryB64);
    expect(scrubbed).not.toContain(primaryB64Url);
    expect(scrubbed).not.toContain(extraB64);
    expect(scrubbed).not.toContain(extraB64Url);
    expect(redactions).toBeGreaterThanOrEqual(4);
  });

  it('redacts embedded URL credentials and new token prefixes without breaking normal URLs or emails', () => {
    const clvatTok = ['clvat', '0123456789abcdef1234'].join('_');
    const clvsTok = ['clvs', '0123456789abcdef1234'].join('_');
    const glpatTok = ['glpat', 'dummyTokenValue123456'].join('-');
    const npmTok = ['npm', '0123456789abcdefghij1234'].join('_');
    const pypiTok = ['pypi', '0123456789abcdefghij1234'].join('-');

    const httpsUrl = redactString(['https://', 'alice', ':', 'dummyPass99', '@api.example.com/v1/items'].join(''));
    expect(httpsUrl).toBe(`https://${REDACTED_MARKER}@api.example.com/v1/items`);

    const pgUrl = redactString(['postgres://', 'dbuser', ':', 'dummySecret42', '@db.internal:5432/app'].join(''));
    expect(pgUrl).toBe(`postgres://${REDACTED_MARKER}@db.internal:5432/app`);

    const normalUrl = 'https://example.com:8443/users/@alice/profile?tab=overview';
    expect(redactString(normalUrl)).toBe(normalUrl);

    const plainEmail = 'contact@example.com';
    expect(redactString(plainEmail, { redactEmails: false })).toBe(plainEmail);
    expect(redactString(plainEmail, { redactEmails: true })).toBe(REDACTED_MARKER);

    const tokensText = [clvatTok, clvsTok, glpatTok, npmTok, pypiTok].join(' ');
    const redactedTokens = redactString(tokensText);
    expect(redactedTokens).not.toContain(clvatTok);
    expect(redactedTokens).not.toContain(clvsTok);
    expect(redactedTokens).not.toContain(glpatTok);
    expect(redactedTokens).not.toContain(npmTok);
    expect(redactedTokens).not.toContain(pypiTok);
    expect(redactedTokens).toBe(Array(5).fill(REDACTED_MARKER).join(' '));
  });

  it('redacts sensitive keys and string values inside Headers and URLSearchParams instances', () => {
    const headers = new Headers({
      Authorization: ['Bearer', 'dummy_auth_val_12345'].join(' '),
      'X-Custom-Note': 'reach alice@example.com for help',
      'Content-Type': 'application/json',
    });
    const params = new URLSearchParams();
    params.append('api_key', 'dummy-key-value-999');
    params.append('email_note', 'send to bob@example.com');
    params.append('tag', 'alpha');
    params.append('tag', 'beta');

    const redacted = redactObject({ headers, params }) as unknown as {
      headers: Record<string, string>;
      params: Record<string, string | string[]>;
    };

    expect(redacted.headers.authorization).toBe(REDACTED_MARKER);
    expect(redacted.headers['x-custom-note']).toBe(`reach ${REDACTED_MARKER} for help`);
    expect(redacted.headers['content-type']).toBe('application/json');

    expect(redacted.params.api_key).toBe(REDACTED_MARKER);
    expect(redacted.params.email_note).toBe(`send to ${REDACTED_MARKER}`);
    expect(redacted.params.tag).toEqual(['alpha', 'beta']);
  });
});
