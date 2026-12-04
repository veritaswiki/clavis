import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  AUDIT_CHAIN_GENESIS_HASH,
  canonicalAuditCheckpointMessage,
  computeAuditEntryHash,
} from '@clavis/shared/audit-chain';
import {
  generateHybridAuditSigningKeypair,
  signHybridAuditPayload,
} from '@clavis/shared/pq';
import {
  API_PATHS,
  type ActiveSessionDTO,
  type AuditCheckpointPayloadDTO,
  type AuditVerificationDTO,
  type SecurityPostureDTO,
} from '@clavis/shared/types';
import {
  ActiveSessionsCard,
  formatCompactSessionAgent,
  maskSessionIp,
} from '../src/components/active-sessions-card';
import { SecurityPostureCard } from '../src/components/security-posture-card';
import { preloadAllWebLocales } from '../src/i18n';
import { api } from '../src/lib/api';
import {
  truncateMiddle,
  verifyAuditCheckpointClientSide,
  verifyAuditLedgerClient,
} from '../src/lib/audit-verifier';
import { I18nProvider, LOCALE_STORAGE_KEY } from '../src/lib/i18n';
import { ToastProvider } from '../src/lib/toast';

function stubLocale(locale: 'en' | 'zh-CN') {
  const store = new Map<string, string>([[LOCALE_STORAGE_KEY, locale]]);
  const storage = {
    getItem: (key: string) => store.get(key) ?? null,
    setItem: (key: string, value: string) => {
      store.set(key, value);
    },
    removeItem: (key: string) => {
      store.delete(key);
    },
  };
  vi.stubGlobal('window', {
    localStorage: storage,
    matchMedia: () => ({
      matches: false,
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
    }),
  });
  vi.stubGlobal('localStorage', storage);
  vi.stubGlobal('navigator', { languages: [locale], language: locale });
  vi.stubGlobal('document', { documentElement: { lang: locale } });
}

function renderWithProviders(locale: 'en' | 'zh-CN', node: ReturnType<typeof createElement>): string {
  stubLocale(locale);
  return renderToStaticMarkup(
    createElement(I18nProvider, null, createElement(ToastProvider, null, node)),
  );
}

function makeSamplePosture(): SecurityPostureDTO {
  return {
    generatedAt: '2026-12-04T02:00:00.000Z',
    tls: {
      protocol: 'TLSv1.3',
      cipher: 'AEAD-AES256-GCM-SHA384',
      pqEdgeSupported: true,
      https: true,
    },
    crypto: {
      vaultKdf: 'Argon2id',
      symmetricCipher: 'AES-256-GCM',
      kekMode: 'external',
      kekVersion: 'v2-hkdf-sha512',
      kekRotationReady: true,
      vapidEncrypted: true,
      pqKemAlgorithm: 'ECDH-P256+ML-KEM-768',
      pqSigAlgorithm: 'ECDSA-P256+ML-DSA-65',
    },
    auth: {
      hostCookiePrefix: true,
      idleTimeoutSeconds: 7200,
      absoluteTimeoutSeconds: 28800,
      activeSessions: 2,
      passkeyCount: 1,
      backoffLockoutEnabled: true,
      singleUseProofEnabled: true,
    },
    audit: {
      hashAlgorithm: 'SHA-512',
      accountChainedEntries: 42,
      gatewayChainedEntries: 18,
      hybridSigningReady: true,
      signatureKeyId: 'pqsig_AbCdEf1234567890',
    },
    checks: [
      { id: 'pqc', category: 'pqc', status: 'pass', summaryKey: 'pqc.active' },
      { id: 'kek', category: 'crypto', status: 'pass', summaryKey: 'kek.external' },
    ],
  };
}

function makeSampleSessions(): ActiveSessionDTO[] {
  return [
    {
      id: 'sess-current-1',
      current: true,
      createdAt: '2026-12-04T00:00:00.000Z',
      lastUsedAt: '2026-12-04T01:55:00.000Z',
      expiresAt: '2026-12-04T08:00:00.000Z',
      idleExpiresAt: '2026-12-04T03:55:00.000Z',
      ip: '203.0.113.42',
      userAgent:
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36',
      reauthenticatedAt: '2026-12-04T00:00:00.000Z',
    },
    {
      id: 'sess-other-2',
      current: false,
      createdAt: '2026-12-03T22:00:00.000Z',
      lastUsedAt: '2026-12-04T01:10:00.000Z',
      expiresAt: '2026-12-04T06:00:00.000Z',
      idleExpiresAt: '2026-12-04T03:10:00.000Z',
      ip: '2001:db8:85a3::8a2e:370:7334',
      userAgent: 'Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0',
      reauthenticatedAt: null,
    },
  ];
}

async function makeSignedVerificationDto(): Promise<AuditVerificationDTO> {
  const keypair = await generateHybridAuditSigningKeypair();
  const accountHeadHash = await computeAuditEntryHash({
    seq: 1,
    prevHash: AUDIT_CHAIN_GENESIS_HASH,
    id: 'audit-1',
    event: 'auth.login',
    actor: 'owner',
    detailJson: '{}',
    ip: '198.51.100.7',
    createdAt: '2026-12-04T01:00:00.000Z',
  });
  const gatewayHeadHash = await computeAuditEntryHash({
    seq: 1,
    prevHash: AUDIT_CHAIN_GENESIS_HASH,
    id: 'gw-audit-1',
    event: 'tool.executed',
    actor: 'agent-1',
    detailJson: '{"ok":true}',
    ip: null,
    createdAt: '2026-12-04T01:05:00.000Z',
  });

  const checkpoint: AuditCheckpointPayloadDTO = {
    issuedAt: '2026-12-04T01:59:00.000Z',
    accountHeadSeq: 1,
    accountHeadHash,
    accountChainedEntries: 1,
    gatewayHeadSeq: 1,
    gatewayHeadHash,
    gatewayChainedEntries: 1,
  };
  const signature = await signHybridAuditPayload(
    canonicalAuditCheckpointMessage(checkpoint),
    keypair.privateKey,
  );

  return {
    verified: true,
    hashAlgorithm: 'SHA-512',
    signatureAlgorithm: 'ECDSA-P256+ML-DSA-65',
    accountLedger: {
      ledger: 'account',
      ok: true,
      totalEntries: 1,
      chainedEntries: 1,
      legacyUnchainedEntries: 0,
      headSeq: 1,
      headHash: accountHeadHash,
      brokenAtSeq: null,
      reason: null,
    },
    gatewayLedger: {
      ledger: 'gateway',
      ok: true,
      totalEntries: 1,
      chainedEntries: 1,
      legacyUnchainedEntries: 0,
      headSeq: 1,
      headHash: gatewayHeadHash,
      brokenAtSeq: null,
      reason: null,
    },
    checkpoint,
    signature,
    publicKey: keypair.publicKey,
  };
}

function tamperBase64UrlChar(value: string): string {
  const idx = Math.floor(value.length / 2);
  const replacement = value[idx] === 'A' ? 'B' : 'A';
  return `${value.slice(0, idx)}${replacement}${value.slice(idx + 1)}`;
}

beforeAll(async () => {
  await preloadAllWebLocales();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('SecurityPostureCard & ActiveSessionsCard SSR rendering', () => {
  it('renders SecurityPostureCard cleanly in en and zh-CN across loading, loaded, and verified states', async () => {
    const posture = makeSamplePosture();
    const signedDto = await makeSignedVerificationDto();
    const verifiedResult = await verifyAuditCheckpointClientSide(signedDto);

    for (const locale of ['en', 'zh-CN'] as const) {
      const loadingHtml = renderWithProviders(locale, createElement(SecurityPostureCard));
      expect(loadingHtml).toContain('animate-shimmer');
      expect(loadingHtml).toContain(locale === 'en' ? 'Verify audit ledger' : '验证审计账本');

      const loadedHtml = renderWithProviders(
        locale,
        createElement(SecurityPostureCard, {
          initialPosture: posture,
          initialVerification: verifiedResult,
        }),
      );
      expect(loadedHtml).toContain('ECDH-P256 + ML-KEM-768');
      expect(loadedHtml).toContain('ECDSA-P256 + ML-DSA-65');
      expect(loadedHtml).toContain('Argon2id + AES-256-GCM');
      expect(loadedHtml).toContain('__Host-');
      expect(loadedHtml).toContain('TLSv1.3');
      expect(loadedHtml).toContain(
        locale === 'en' ? 'External KEK (HKDF-SHA-512)' : '外部 KEK (HKDF-SHA-512)',
      );
      expect(loadedHtml).toContain(
        locale === 'en'
          ? 'Client ML-DSA-65 + ECDSA-P256 verified'
          : '本地 ML-DSA-65 + ECDSA-P256 验签通过',
      );
      expect(loadedHtml).toContain(truncateMiddle(signedDto.signature.keyId, 14, 6));
    }
  });

  it('renders ActiveSessionsCard cleanly in en and zh-CN with current badge, masked IP, and panic revoke', () => {
    const sessions = makeSampleSessions();

    for (const locale of ['en', 'zh-CN'] as const) {
      const loadingHtml = renderWithProviders(locale, createElement(ActiveSessionsCard));
      expect(loadingHtml).toContain('animate-shimmer');

      const loadedHtml = renderWithProviders(
        locale,
        createElement(ActiveSessionsCard, { initialSessions: sessions }),
      );
      expect(loadedHtml).toContain(locale === 'en' ? 'Current session' : '当前会话');
      expect(loadedHtml).toContain(
        locale === 'en' ? 'Revoke all other sessions' : '注销其他全部会话',
      );
      expect(loadedHtml).toContain('Chrome · macOS');
      expect(loadedHtml).toContain('Firefox · Linux');
      expect(loadedHtml).toContain('203.0.113.***');
      expect(loadedHtml).toContain('2001:db8:****');

      const singleHtml = renderWithProviders(
        locale,
        createElement(ActiveSessionsCard, { initialSessions: [sessions[0]!] }),
      );
      expect(singleHtml).toContain(
        locale === 'en'
          ? 'Only your current browser session is active.'
          : '当前仅此浏览器会话处于活跃状态。',
      );
    }
  });

  it('formats compact user agents and masks IPv4/IPv6 addresses safely', () => {
    expect(formatCompactSessionAgent(null)).toBeNull();
    expect(
      formatCompactSessionAgent(
        'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1',
      ),
    ).toBe('Safari · iOS');
    expect(
      formatCompactSessionAgent(
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0',
      ),
    ).toBe('Edge · Windows');

    expect(maskSessionIp('192.0.2.99')).toBe('192.0.2.***');
    expect(maskSessionIp('2001:db8:abcd::1')).toBe('2001:db8:****');
    expect(maskSessionIp('::1')).toBe('::1');
    expect(maskSessionIp('198.51.100.***')).toBe('198.51.100.***');
    expect(maskSessionIp(null)).toBeNull();
  });
});

describe('client-side dynamic PQC audit ledger verifier', () => {
  it('verifies a real ECDSA-P256 + ML-DSA-65 signed checkpoint via dynamic @clavis/shared/pq', async () => {
    const signedDto = await makeSignedVerificationDto();
    const result = await verifyAuditLedgerClient(async () => signedDto);

    expect(result.signatureVerified).toBe(true);
    expect(result.chainsOk).toBe(true);
    expect(result.checkpointMatchesLedgers).toBe(true);
    expect(result.overallVerified).toBe(true);
  });

  it('rejects tampered ML-DSA-65, tampered ECDSA-P256, and checkpoint-to-ledger mismatches', async () => {
    const validDto = await makeSignedVerificationDto();

    // 1. Tamper ML-DSA-65 signature
    const badMlDsa = await verifyAuditCheckpointClientSide({
      ...validDto,
      signature: {
        ...validDto.signature,
        mlDsaSigB64u: tamperBase64UrlChar(validDto.signature.mlDsaSigB64u),
      },
    });
    expect(badMlDsa.signatureVerified).toBe(false);
    expect(badMlDsa.overallVerified).toBe(false);

    // 2. Tamper ECDSA-P256 signature
    const badEcdsa = await verifyAuditCheckpointClientSide({
      ...validDto,
      signature: {
        ...validDto.signature,
        ecdsaSigB64u: tamperBase64UrlChar(validDto.signature.ecdsaSigB64u),
      },
    });
    expect(badEcdsa.signatureVerified).toBe(false);
    expect(badEcdsa.overallVerified).toBe(false);

    // 3. Valid signature over checkpoint, but reported ledger head does not match checkpoint
    const mismatched = await verifyAuditCheckpointClientSide({
      ...validDto,
      accountLedger: {
        ...validDto.accountLedger,
        headSeq: 99,
      },
    });
    expect(mismatched.signatureVerified).toBe(true);
    expect(mismatched.checkpointMatchesLedgers).toBe(false);
    expect(mismatched.overallVerified).toBe(false);
  });
});

describe('security & session REST API client methods', () => {
  it('routes all 5 security endpoints using API_PATHS without double-prefixing', async () => {
    const calls: Array<{ url: string; method: string; body?: string }> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push({
        url: String(input),
        method: init?.method ?? 'GET',
        body: typeof init?.body === 'string' ? init.body : undefined,
      });
      return new Response(JSON.stringify({ ok: true, items: [], revokedSessions: 1, revokedExtensions: 1 }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    });
    vi.stubGlobal('fetch', fetchMock);

    await api.securityPosture();
    await api.verifyAuditLedger();
    await api.listActiveSessions();
    await api.revokeActiveSession('sess/123');
    await api.revokeOtherSessions(true);

    expect(calls).toEqual([
      { url: API_PATHS.securityPosture, method: 'GET', body: undefined },
      { url: API_PATHS.auditVerify, method: 'GET', body: undefined },
      { url: API_PATHS.authSessions, method: 'GET', body: undefined },
      { url: `${API_PATHS.authSessions}/sess%2F123`, method: 'DELETE', body: undefined },
      {
        url: API_PATHS.authRevokeOtherSessions,
        method: 'POST',
        body: JSON.stringify({ includeExtensions: true }),
      },
    ]);
  });
});
