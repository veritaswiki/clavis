import { createElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ServiceCredentialDTO } from '@clavis/shared';
import { GatewayCredentialModal } from '../src/components/gateway/credential-modal';
import { GatewayServicesTab } from '../src/components/gateway/services-tab';
import { VarlockSchemaModal } from '../src/components/gateway/varlock-schema-modal';
import {
  credentialPolicyStateFromDto,
  parsePathPatterns,
  validateAndBuildCredentialPolicy,
} from '../src/lib/credential-policy';
import { I18nProvider, applyLocaleToDom } from '../src/lib/i18n';
import { ToastProvider } from '../src/lib/toast';
import {
  buildVarlockAgentSnippet,
  renderVarlockSchema,
  selectExportableVarlockCredentials,
} from '../src/lib/varlock-schema';

beforeEach(() => {
  vi.stubGlobal('navigator', { languages: ['en-US'], language: 'en-US' });
  applyLocaleToDom('en');
});

afterEach(() => {
  vi.unstubAllGlobals();
  applyLocaleToDom('en');
});

function makeCredential(overrides: Partial<ServiceCredentialDTO> = {}): ServiceCredentialDTO {
  return {
    id: 'cred-default',
    identityId: null,
    service: 'Stripe',
    groupName: 'payments',
    connectorKind: 'http_api',
    connectorFamily: 'api',
    credentialType: 'api_key',
    ownerMode: 'shared',
    assignedAgentId: null,
    label: 'Stripe Billing',
    allowedDomains: ['api.stripe.com'],
    allowedPaths: [],
    deniedPaths: [],
    allowedMethods: ['GET', 'POST'],
    authInjection: { mode: 'bearer', envVarName: 'STRIPE_SECRET_KEY' },
    probeUrl: 'https://api.stripe.com/v1/account',
    secretFingerprint: 'sk_live_...9910',
    source: 'console',
    status: 'active',
    createdAt: '2026-06-01T00:00:00.000Z',
    updatedAt: '2026-06-01T00:00:00.000Z',
    lastUsedAt: null,
    ...overrides,
  };
}

function renderWithProviders(node: ReactNode): string {
  return renderToStaticMarkup(
    createElement(I18nProvider, null, createElement(ToastProvider, null, node)),
  );
}

describe('credential policy state preservation & serialization', () => {
  it('preserves query, basic, header, hmac-sha256, hmac-sha512, and aws-sigv4 configs with paths & envVarName', () => {
    const queryCred = makeCredential({
      allowedPaths: ['/v1/search/**', '/v1/items/*'],
      deniedPaths: ['/v1/search/admin/**'],
      authInjection: { mode: 'query', queryParam: 'access_token', envVarName: 'SEARCH_KEY' },
    });
    const queryBuilt = validateAndBuildCredentialPolicy(credentialPolicyStateFromDto(queryCred));
    expect(queryBuilt).toEqual({
      ok: true,
      allowedPaths: ['/v1/search/**', '/v1/items/*'],
      deniedPaths: ['/v1/search/admin/**'],
      authInjection: { mode: 'query', queryParam: 'access_token', envVarName: 'SEARCH_KEY' },
    });

    const basicCred = makeCredential({
      authInjection: { mode: 'basic', envVarName: 'JIRA_BASIC_AUTH' },
    });
    const basicBuilt = validateAndBuildCredentialPolicy(credentialPolicyStateFromDto(basicCred));
    expect(basicBuilt).toEqual({
      ok: true,
      allowedPaths: [],
      deniedPaths: [],
      authInjection: { mode: 'basic', envVarName: 'JIRA_BASIC_AUTH' },
    });

    const headerCred = makeCredential({
      authInjection: {
        mode: 'header',
        headerName: 'x-api-key',
        prefix: 'ApiKey',
        envVarName: 'ANTHROPIC_API_KEY',
      },
    });
    const headerBuilt = validateAndBuildCredentialPolicy(credentialPolicyStateFromDto(headerCred));
    expect(headerBuilt).toEqual({
      ok: true,
      allowedPaths: [],
      deniedPaths: [],
      authInjection: {
        mode: 'header',
        headerName: 'x-api-key',
        prefix: 'ApiKey',
        envVarName: 'ANTHROPIC_API_KEY',
      },
    });

    const hmacCred = makeCredential({
      allowedPaths: ['/v2/orders/**'],
      deniedPaths: ['/v2/orders/cancel'],
      authInjection: {
        mode: 'hmac-sha256',
        signatureHeader: 'X-Exchange-Sign',
        timestampHeader: 'X-Exchange-Ts',
        timestampFormat: 'unix-millis',
        encoding: 'base64',
        keyEncoding: 'base64',
        keyId: 'key-prod-01',
        keyHeader: 'X-Exchange-Key',
        stringToSign: '{timestamp}\n{method}\n{path}\n{body}',
        prefix: 'v1=',
        envVarName: 'EXCHANGE_HMAC_SECRET',
      },
    });
    const hmacBuilt = validateAndBuildCredentialPolicy(credentialPolicyStateFromDto(hmacCred));
    expect(hmacBuilt).toEqual({
      ok: true,
      allowedPaths: ['/v2/orders/**'],
      deniedPaths: ['/v2/orders/cancel'],
      authInjection: {
        mode: 'hmac-sha256',
        signatureHeader: 'X-Exchange-Sign',
        timestampHeader: 'X-Exchange-Ts',
        timestampFormat: 'unix-millis',
        encoding: 'base64',
        keyEncoding: 'base64',
        keyId: 'key-prod-01',
        keyHeader: 'X-Exchange-Key',
        stringToSign: '{timestamp}\n{method}\n{path}\n{body}',
        prefix: 'v1=',
        envVarName: 'EXCHANGE_HMAC_SECRET',
      },
    });

    const sigv4Cred = makeCredential({
      allowedPaths: ['/public-bucket/**'],
      deniedPaths: ['/public-bucket/secrets/**'],
      authInjection: {
        mode: 'aws-sigv4',
        accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
        awsRegion: 'us-east-1',
        awsService: 's3',
        envVarName: 'AWS_SECRET_ACCESS_KEY',
      },
    });
    const sigv4Built = validateAndBuildCredentialPolicy(credentialPolicyStateFromDto(sigv4Cred));
    expect(sigv4Built).toEqual({
      ok: true,
      allowedPaths: ['/public-bucket/**'],
      deniedPaths: ['/public-bucket/secrets/**'],
      authInjection: {
        mode: 'aws-sigv4',
        accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
        awsRegion: 'us-east-1',
        awsService: 's3',
        envVarName: 'AWS_SECRET_ACCESS_KEY',
      },
    });
  });

  it('validates required SigV4 fields, path glob patterns, header names, and envVarName cleanly', () => {
    const missingSigv4 = credentialPolicyStateFromDto(
      makeCredential({
        authInjection: { mode: 'aws-sigv4', accessKeyId: 'AKIA123', awsRegion: '', awsService: 's3' },
      }),
    );
    expect(validateAndBuildCredentialPolicy(missingSigv4)).toEqual({
      ok: false,
      error: { key: 'gwCred.errSigV4Required' },
    });

    const badSigv4Chars = credentialPolicyStateFromDto(
      makeCredential({
        authInjection: {
          mode: 'aws-sigv4',
          accessKeyId: 'AKIA123',
          awsRegion: 'us east 1!',
          awsService: 's3',
        },
      }),
    );
    expect(validateAndBuildCredentialPolicy(badSigv4Chars)).toEqual({
      ok: false,
      error: { key: 'gwCred.errSigV4Format' },
    });

    expect(parsePathPatterns('/v1/**, /v2/models/*\n/v1/**')).toEqual({
      valid: ['/v1/**', '/v2/models/*'],
      invalid: [],
    });
    expect(parsePathPatterns('/v1/../admin, no-leading-slash')).toEqual({
      valid: [],
      invalid: ['/v1/../admin', 'no-leading-slash'],
    });

    const badPathState = {
      ...credentialPolicyStateFromDto(makeCredential()),
      deniedPathsText: '/v1/../../etc/passwd',
    };
    expect(validateAndBuildCredentialPolicy(badPathState)).toEqual({
      ok: false,
      error: { key: 'gwCred.errPathInvalid', params: { pattern: '/v1/../../etc/passwd' } },
    });

    const badEnvState = {
      ...credentialPolicyStateFromDto(makeCredential()),
      envVarName: '123-BAD-VAR',
    };
    expect(validateAndBuildCredentialPolicy(badEnvState)).toEqual({
      ok: false,
      error: { key: 'gwCred.errEnvVarInvalid' },
    });
  });

  it('renders GatewayCredentialModal preserving existing mode, envVarName, and path policy for non-bearer credentials', () => {
    const modes: ServiceCredentialDTO[] = [
      makeCredential({
        service: 'SearchAPI',
        allowedPaths: ['/v1/query/**'],
        deniedPaths: ['/v1/query/internal/**'],
        authInjection: { mode: 'query', queryParam: 'api_token', envVarName: 'SEARCH_API_TOKEN' },
      }),
      makeCredential({
        service: 'Jira',
        authInjection: { mode: 'basic', envVarName: 'JIRA_BASIC_KEY' },
      }),
      makeCredential({
        service: 'Anthropic',
        authInjection: {
          mode: 'header',
          headerName: 'x-api-key',
          prefix: 'Key',
          envVarName: 'ANTHROPIC_API_KEY',
        },
      }),
      makeCredential({
        service: 'SignedAPI',
        authInjection: {
          mode: 'hmac-sha256',
          signatureHeader: 'X-Custom-Sig',
          timestampHeader: 'X-Custom-Ts',
          keyId: 'kid-42',
          envVarName: 'SIGNED_HMAC_KEY',
        },
      }),
      makeCredential({
        service: 'Cloudflare R2',
        authInjection: {
          mode: 'aws-sigv4',
          accessKeyId: 'R2ACCESSKEY123',
          awsRegion: 'auto',
          awsService: 's3',
          envVarName: 'R2_SECRET_KEY',
        },
      }),
    ];

    for (const cred of modes) {
      const html = renderWithProviders(
        createElement(GatewayCredentialModal, {
          open: true,
          editingCred: cred,
          agents: [],
          identities: [],
          onClose: () => {},
          onSaved: async () => {},
        }),
      );
      expect(html).toContain(`<option value="${cred.authInjection.mode}" selected="">`);
      expect(html).toContain(`value="${cred.authInjection.envVarName}"`);
    }

    const sigv4Html = renderWithProviders(
      createElement(GatewayCredentialModal, {
        open: true,
        editingCred: modes[4]!,
        agents: [],
        identities: [],
        onClose: () => {},
        onSaved: async () => {},
      }),
    );
    expect(sigv4Html).toContain('value="R2ACCESSKEY123"');
    expect(sigv4Html).toContain('value="auto"');
    expect(sigv4Html).toContain('value="s3"');
    // SigV4 fields sit inside collapsible Disclosure and must use aria-required (never native required)
    expect(sigv4Html).toContain('aria-required="true"');
    expect(sigv4Html).not.toMatch(/value="R2ACCESSKEY123"[^>]*\srequired=/);
  });
});

describe('Varlock .env.schema generator & gateway UI surfaces', () => {
  it('renders multi-path + deny rules verbatim, handles duplicates, honors envVarName, and never writes secrets', () => {
    const creds: ServiceCredentialDTO[] = [
      makeCredential({
        id: 'cred-1',
        service: 'Stripe',
        label: 'Stripe Scoped',
        allowedDomains: ['api.stripe.com'],
        allowedMethods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD'],
        allowedPaths: ['/v1/charges/**'],
        deniedPaths: ['/v1/charges/*/refund'],
        authInjection: { mode: 'bearer', envVarName: 'STRIPE_SECRET_KEY' },
      }),
      makeCredential({
        id: 'cred-2',
        service: 'GitHub',
        label: 'GitHub Multi-Path',
        allowedDomains: ['api.github.com'],
        allowedMethods: ['GET', 'POST'],
        allowedPaths: ['/repos/org/a/**', '/repos/org/b/**'],
        deniedPaths: ['/repos/org/a/settings/**'],
        authInjection: { mode: 'bearer', envVarName: 'GITHUB_TOKEN' },
      }),
      makeCredential({
        id: 'cred-3',
        service: 'OpenAI',
        label: 'OpenAI Production',
        allowedDomains: ['api.openai.com'],
        allowedMethods: ['GET', 'POST'],
        authInjection: { mode: 'bearer' },
      }),
      makeCredential({
        id: 'cred-4',
        service: 'OpenAI',
        label: 'OpenAI Staging',
        allowedDomains: ['api.openai.com'],
        allowedMethods: ['GET', 'POST'],
        authInjection: { mode: 'bearer' },
      }),
      makeCredential({
        id: 'cred-human',
        service: 'Bank',
        ownerMode: 'human',
        allowedDomains: ['api.bank.example'],
      }),
      makeCredential({
        id: 'cred-paused',
        service: 'PausedSvc',
        status: 'paused',
        allowedDomains: ['api.paused.example'],
      }),
    ];

    const { eligible, skippedCount } = selectExportableVarlockCredentials(creds);
    expect(eligible.map((c) => c.id)).toEqual(['cred-1', 'cred-2', 'cred-3', 'cred-4']);
    expect(skippedCount).toBe(2);

    const schema = renderVarlockSchema(eligible, {
      strictProxy: true,
      includeProxy: true,
      ttlSeconds: 300,
      waitForApproval: true,
    });

    expect(schema).toContain('# @plugin(clavis-varlock-plugin)');
    expect(schema).toContain(
      '# @initClavis(url=$CLAVIS_URL, token=$CLAVIS_TOKEN, ttl=300, waitForApproval=true)',
    );
    expect(schema).toContain('# @proxyConfig={egress="strict"}');
    expect(schema).toContain('# @type=clavisUrl @internal');
    expect(schema).toContain('# @type=clavisToken @sensitive @internal');
    expect(schema).toContain(
      '# @proxy(domain="api.stripe.com", path="/v1/charges/**", rules=[{path="/v1/charges/*/refund", block=true}])',
    );
    expect(schema).toContain(
      '# @proxy(domain="api.github.com", path="/repos/org/a/**", method=[GET, POST], rules=[{path="/repos/org/a/settings/**", block=true}])',
    );
    expect(schema).toContain(
      '# @proxy(domain="api.github.com", path="/repos/org/b/**", method=[GET, POST])',
    );
    expect(schema).toContain('STRIPE_SECRET_KEY=clavis("Stripe")');
    expect(schema).toContain('GITHUB_TOKEN=clavis("GitHub")');
    expect(schema).toContain('OPENAI_API_KEY=clavis("OpenAI", credentialId="cred-3")');
    expect(schema).toContain('OPENAI_STAGING_API_KEY=clavis("OpenAI", credentialId="cred-4")');
    expect(schema).not.toContain('Bank');
    expect(schema).not.toContain('PausedSvc');

    const noProxySchema = renderVarlockSchema(eligible, {
      strictProxy: false,
      includeProxy: false,
    });
    expect(noProxySchema).not.toContain('@proxy');
    expect(noProxySchema).toContain('# @sensitive');

    const snippet = buildVarlockAgentSnippet('https://clavis.example.com', 'clv_ag_tok_123');
    expect(snippet).toBe(
      [
        'export CLAVIS_URL=https://clavis.example.com',
        'export CLAVIS_TOKEN=clv_ag_tok_123',
        'clavis varlock-schema --proxy --ttl 300 --wait --out .env.schema',
      ].join('\n'),
    );
  });

  it('renders Path Policy badges, Edge Signing badges, Export button, and VarlockSchemaModal preview', () => {
    const creds: ServiceCredentialDTO[] = [
      makeCredential({
        id: 'c-hmac',
        service: 'WebhookHub',
        allowedPaths: ['/v1/events/**', '/v1/hooks/*'],
        deniedPaths: ['/v1/hooks/delete'],
        authInjection: { mode: 'hmac-sha256' },
      }),
      makeCredential({
        id: 'c-sigv4',
        service: 'Cloudflare R2',
        allowedPaths: ['/assets/**'],
        authInjection: {
          mode: 'aws-sigv4',
          accessKeyId: 'AKIAEXAMPLE',
          awsRegion: 'auto',
          awsService: 's3',
        },
      }),
    ];

    const tabHtml = renderWithProviders(
      createElement(GatewayServicesTab, {
        credentials: creds,
        identities: [],
        onCredentialsChange: () => {},
        onAddCredential: () => {},
        onEditCredential: () => {},
        onRefreshServices: async () => {},
        onCredentialDeleted: async () => {},
        onRefreshActivity: async () => {},
      }),
    );
    expect(tabHtml).toContain('Export .env.schema');
    expect(tabHtml).toContain('2 paths · 1 deny');
    expect(tabHtml).toContain('HMAC-SHA256');
    expect(tabHtml).toContain('1 paths');
    expect(tabHtml).toContain('AWS SigV4');

    const modalHtml = renderWithProviders(
      createElement(VarlockSchemaModal, {
        open: true,
        onClose: () => {},
        credentials: creds,
      }),
    );
    expect(modalHtml).toContain('# @plugin(clavis-varlock-plugin)');
    expect(modalHtml).toContain('# @proxyConfig={egress=&quot;strict&quot;}');
    expect(modalHtml).toContain('Download .env.schema');
  });
});
