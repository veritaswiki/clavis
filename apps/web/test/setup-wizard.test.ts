import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createElement, type ReactElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { I18nProvider } from '../src/lib/i18n';
import * as interactionCraft from '../src/lib/interaction-craft';
import { RouterProvider } from '../src/lib/router';
import { SessionProvider } from '../src/lib/session';
import {
  createInitialSetupValues,
  evaluateSetupMailReadiness,
  formatActionableSetupError,
  isValidSetupDomain,
  resolveSetupEmailAndDomain,
  validateOneStepSetup,
  validateResumeSetup,
} from '../src/lib/setup-validation';
import { ThemeProvider } from '../src/lib/theme';
import { ToastProvider } from '../src/lib/toast';
import { VaultProvider } from '../src/lib/vault';
import { SetupOneStepForm } from '../src/components/setup/setup-one-step-form';
import { SetupResumeForm } from '../src/components/setup/setup-resume-form';
import {
  SetupAlreadyInitializedView,
  SetupCompletedView,
} from '../src/components/setup/setup-status-views';
import { SetupPage } from '../src/pages/setup';

const TEST_DIR = dirname(fileURLToPath(import.meta.url));
const WEB_SRC_DIR = resolve(TEST_DIR, '../src');

function readWebSource(relativePath: string): string {
  return readFileSync(resolve(WEB_SRC_DIR, relativePath), 'utf8');
}

function renderWithProviders(node: ReactElement): string {
  return renderToStaticMarkup(
    createElement(I18nProvider, {
      initialLocale: 'en',
      children: createElement(ThemeProvider, {
        children: createElement(RouterProvider, {
          children: createElement(SessionProvider, {
            children: createElement(VaultProvider, {
              children: createElement(ToastProvider, { children: node }),
            }),
          }),
        }),
      }),
    }),
  );
}

describe('interaction-craft hitstop removal', () => {
  it('does not export runHitstop or useHitstop while preserving other interaction utilities', () => {
    expect('runHitstop' in interactionCraft).toBe(false);
    expect('useHitstop' in interactionCraft).toBe(false);
    expect(typeof interactionCraft.createCoyoteController).toBe('function');
    expect(typeof interactionCraft.useCoyoteTime).toBe('function');
    expect(typeof interactionCraft.useImpactFrame).toBe('function');
    expect(typeof interactionCraft.useDelayedPending).toBe('function');
    expect(typeof interactionCraft.useHoverPrefetch).toBe('function');
  });

  it('contains zero hitstop references across interaction-craft and security/session cards', () => {
    for (const relPath of [
      'lib/interaction-craft.ts',
      'components/active-sessions-card.tsx',
      'components/security-posture-card.tsx',
    ]) {
      const source = readWebSource(relPath);
      expect(source).not.toMatch(/hitstop/i);
    }
  });
});

describe('setup-validation pure logic & mail readiness self-check', () => {
  const validOwnerPass = ['correct', 'horse', 'battery', '42'].join('-');
  const validVaultPass = ['zero', 'knowledge', 'vault', '99'].join('-');

  it('resolves prefix mode, custom email domain suggestion, and explicit domain override', () => {
    const prefixResolved = resolveSetupEmailAndDomain({
      defaultDomain: 'vault.example.com',
      domainInput: 'vault.example.com',
      emailPrefix: 'Admin',
      useCustomEmail: false,
      fullEmail: '',
    });
    expect(prefixResolved.prefixMode).toBe(true);
    expect(prefixResolved.cleanedDomain).toBe('vault.example.com');
    expect(prefixResolved.resolvedEmail).toBe('admin@vault.example.com');

    const customSuggested = resolveSetupEmailAndDomain({
      defaultDomain: '',
      domainInput: '',
      emailPrefix: 'admin',
      useCustomEmail: false,
      fullEmail: 'owner@vault.example.test',
    });
    expect(customSuggested.prefixMode).toBe(false);
    expect(customSuggested.cleanedDomain).toBe('vault.example.test');
    expect(customSuggested.resolvedEmail).toBe('owner@vault.example.test');

    const explicitOverride = resolveSetupEmailAndDomain({
      defaultDomain: '',
      domainInput: 'https://mail.example.com/inbox',
      emailPrefix: 'admin',
      useCustomEmail: true,
      fullEmail: 'owner@other.example.net',
    });
    expect(explicitOverride.prefixMode).toBe(false);
    expect(explicitOverride.cleanedDomain).toBe('mail.example.com');
    expect(explicitOverride.resolvedEmail).toBe('owner@other.example.net');
  });

  it('validates one-step setup inputs and rejects invalid fields with targeted keys', () => {
    expect(isValidSetupDomain('vault.example.com')).toBe(true);
    expect(isValidSetupDomain('localhost')).toBe(false);
    expect(isValidSetupDomain('127.0.0.1')).toBe(false);
    expect(isValidSetupDomain('singlelabel')).toBe(false);

    const ok = validateOneStepSetup({
      defaultDomain: 'vault.example.com',
      domainInput: 'vault.example.com',
      emailPrefix: 'admin',
      useCustomEmail: false,
      fullEmail: '',
      secret: validOwnerPass,
      confirmSecret: validOwnerPass,
      separateVaultPass: false,
      vaultMaster: '',
      confirmVaultMaster: '',
    });
    expect(ok).toEqual({
      ok: true,
      value: {
        email: 'admin@vault.example.com',
        domain: 'vault.example.com',
        secret: validOwnerPass,
        vaultPass: validOwnerPass,
      },
    });

    const badPrefix = validateOneStepSetup({
      defaultDomain: 'vault.example.com',
      domainInput: 'vault.example.com',
      emailPrefix: 'bad prefix!',
      useCustomEmail: false,
      fullEmail: '',
      secret: validOwnerPass,
      confirmSecret: validOwnerPass,
      separateVaultPass: false,
      vaultMaster: '',
      confirmVaultMaster: '',
    });
    expect(badPrefix).toEqual({
      ok: false,
      issue: { field: 'emailPrefix', messageKey: 'setup.errEmailPrefixInvalid' },
    });

    const badEmail = validateOneStepSetup({
      defaultDomain: '',
      domainInput: 'vault.example.com',
      emailPrefix: 'admin',
      useCustomEmail: true,
      fullEmail: 'not-an-email',
      secret: validOwnerPass,
      confirmSecret: validOwnerPass,
      separateVaultPass: false,
      vaultMaster: '',
      confirmVaultMaster: '',
    });
    expect(badEmail).toEqual({
      ok: false,
      issue: { field: 'email', messageKey: 'setup.errEmailInvalid' },
    });

    const badDomain = validateOneStepSetup({
      defaultDomain: '',
      domainInput: 'localhost',
      emailPrefix: 'admin',
      useCustomEmail: true,
      fullEmail: 'owner@example.com',
      secret: validOwnerPass,
      confirmSecret: validOwnerPass,
      separateVaultPass: false,
      vaultMaster: '',
      confirmVaultMaster: '',
    });
    expect(badDomain).toEqual({
      ok: false,
      issue: { field: 'domain', messageKey: 'setup.errDomainInvalid' },
    });

    const shortSecret = validateOneStepSetup({
      defaultDomain: '',
      domainInput: 'vault.example.com',
      emailPrefix: 'admin',
      useCustomEmail: false,
      fullEmail: 'owner@vault.example.com',
      secret: 'too-short',
      confirmSecret: 'too-short',
      separateVaultPass: false,
      vaultMaster: '',
      confirmVaultMaster: '',
    });
    expect(shortSecret).toEqual({
      ok: false,
      issue: { field: 'secret', messageKey: 'setup.errOwnerMin' },
    });

    const mismatchSecret = validateOneStepSetup({
      defaultDomain: '',
      domainInput: 'vault.example.com',
      emailPrefix: 'admin',
      useCustomEmail: false,
      fullEmail: 'owner@vault.example.com',
      secret: validOwnerPass,
      confirmSecret: `${validOwnerPass}-diff`,
      separateVaultPass: false,
      vaultMaster: '',
      confirmVaultMaster: '',
    });
    expect(mismatchSecret).toEqual({
      ok: false,
      issue: { field: 'confirmSecret', messageKey: 'setup.errPassMismatch' },
    });

    const shortMaster = validateOneStepSetup({
      defaultDomain: '',
      domainInput: 'vault.example.com',
      emailPrefix: 'admin',
      useCustomEmail: false,
      fullEmail: 'owner@vault.example.com',
      secret: validOwnerPass,
      confirmSecret: validOwnerPass,
      separateVaultPass: true,
      vaultMaster: 'short',
      confirmVaultMaster: 'short',
    });
    expect(shortMaster).toEqual({
      ok: false,
      issue: { field: 'vaultMaster', messageKey: 'setup.errMasterMin', openAdvanced: true },
    });

    const mismatchMaster = validateOneStepSetup({
      defaultDomain: '',
      domainInput: 'vault.example.com',
      emailPrefix: 'admin',
      useCustomEmail: false,
      fullEmail: 'owner@vault.example.com',
      secret: validOwnerPass,
      confirmSecret: validOwnerPass,
      separateVaultPass: true,
      vaultMaster: validVaultPass,
      confirmVaultMaster: `${validVaultPass}-other`,
    });
    expect(mismatchMaster).toEqual({
      ok: false,
      issue: { field: 'confirmVaultMaster', messageKey: 'setup.errMasterMismatch', openAdvanced: true },
    });
  });

  it('validates resume setup inputs cleanly', () => {
    expect(
      validateResumeSetup({
        needDomain: true,
        domainInput: 'vault.example.com',
        needVault: true,
        vaultMaster: validVaultPass,
        confirmVaultMaster: validVaultPass,
      }),
    ).toEqual({
      ok: true,
      value: { targetDomain: 'vault.example.com', vaultPass: validVaultPass },
    });

    expect(
      validateResumeSetup({
        needDomain: true,
        domainInput: 'invalid',
        needVault: false,
        vaultMaster: '',
        confirmVaultMaster: '',
      }),
    ).toEqual({
      ok: false,
      issue: { field: 'domain', messageKey: 'setup.errDomainInvalid' },
    });
  });

  it('evaluates domain email readiness and maps setup errors to actionable guidance', () => {
    const aligned = evaluateSetupMailReadiness({
      domain: 'vault.example.com',
      email: 'admin@vault.example.com',
    });
    expect(aligned.mailReadiness).toBe('aligned');
    expect(aligned.matchesDomain).toBe(true);
    expect(aligned.advisory).toBeNull();

    const external = evaluateSetupMailReadiness({
      domain: 'vault.example.com',
      email: 'owner@other.example.net',
    });
    expect(external.mailReadiness).toBe('external_owner_email');
    expect(external.matchesDomain).toBe(false);
    expect(external.advisory).toContain('other.example.net');
    expect(external.advisory).toContain('vault.example.com');

    const missing = evaluateSetupMailReadiness({ domain: '', email: 'owner@example.com' });
    expect(missing.mailReadiness).toBe('missing_domain');
    expect(missing.domainValid).toBe(false);

    expect(formatActionableSetupError(new TypeError('Failed to fetch')).kind).toBe('network');
    expect(
      formatActionableSetupError({ status: 409, code: 'already_initialized', message: 'Already initialized' }).kind,
    ).toBe('already_initialized');
    expect(
      formatActionableSetupError({ status: 400, code: 'invalid_domain', message: 'Invalid domain' }).kind,
    ).toBe('invalid_domain');
    expect(
      formatActionableSetupError({ status: 429, code: 'rate_limited', message: 'Too many requests' }).kind,
    ).toBe('rate_limited');
    expect(
      formatActionableSetupError({ status: 503, message: 'Service unavailable' }).kind,
    ).toBe('server');
    expect(formatActionableSetupError(new Error('Unexpected failure')).kind).toBe('unknown');
  });
});

describe('decomposed SetupPage and subcomponents SSR rendering', () => {
  const hadWindow = typeof globalThis.window !== 'undefined';

  beforeAll(() => {
    if (!hadWindow) {
      Object.defineProperty(globalThis, 'window', {
        configurable: true,
        value: {
          location: { pathname: '/setup', search: '' },
          addEventListener: () => undefined,
          removeEventListener: () => undefined,
        },
      });
    }
  });

  afterAll(() => {
    if (!hadWindow) {
      Reflect.deleteProperty(globalThis, 'window');
    }
  });

  it('renders SetupPage one-step default mode without select or Cloudflare token controls', () => {
    const html = renderWithProviders(createElement(SetupPage));
    expect(html).toContain('id="setup-email"');
    expect(html).toContain('id="setup-domain"');
    expect(html).toContain('id="setup-secret"');
    expect(html).toContain('id="setup-secret-confirm"');
    expect(html.toLowerCase()).not.toContain('<select');
    expect(html).not.toContain('CloudflareConnectCard');
    expect(html).not.toContain('discoverCloudflare');
  });

  it('renders SetupAlreadyInitializedView and SetupCompletedView', () => {
    const alreadyHtml = renderWithProviders(createElement(SetupAlreadyInitializedView));
    expect(alreadyHtml).toContain('This Clavis is initialized');
    expect(alreadyHtml).toContain('href="/login"');
    expect(alreadyHtml).toContain('Go to sign in');

    const completedHtml = renderWithProviders(
      createElement(SetupCompletedView, { onOpenOverview: () => undefined }),
    );
    expect(completedHtml).toContain('Open overview');
  });

  it('renders SetupResumeForm and SetupOneStepForm with expected accessibility attributes', () => {
    const resumeHtml = renderWithProviders(
      createElement(SetupResumeForm, {
        needDomain: true,
        needVault: true,
        domainInput: '',
        vaultMaster: '',
        confirmVaultMaster: '',
        fieldErrors: {
          domain: 'Enter the domain you control, such as example.com.',
          vaultMaster: 'Use at least 12 characters for your master passphrase.',
        },
        busy: false,
        onDomainChange: () => undefined,
        onVaultMasterChange: () => undefined,
        onConfirmVaultMasterChange: () => undefined,
        onSubmit: () => undefined,
      }),
    );
    expect(resumeHtml).toContain('id="setup-domain"');
    expect(resumeHtml).toContain('id="setup-master"');
    expect(resumeHtml).toContain('id="setup-master-confirm"');
    expect(resumeHtml).toContain('aria-invalid="true"');
    expect(resumeHtml).toContain('aria-describedby="setup-domain-error"');
    expect(resumeHtml).toContain('aria-describedby="setup-master-error"');
    expect(resumeHtml).toContain('role="alert"');

    const prefixHtml = renderWithProviders(
      createElement(SetupOneStepForm, {
        defaultDomain: 'vault.example.com',
        cleanedDomain: 'vault.example.com',
        prefixMode: true,
        values: createInitialSetupValues('vault.example.com'),
        advancedOpen: true,
        fieldErrors: {},
        mailReadinessAdvisory: null,
        busy: false,
        onFieldChange: () => undefined,
        onToggleAdvanced: () => undefined,
        onSubmit: () => undefined,
      }),
    );
    expect(prefixHtml).toContain('id="setup-email-prefix"');
    expect(prefixHtml).toContain('id="setup-domain-adv"');
    expect(prefixHtml).toContain('@vault.example.com');
  });
});

describe('setup module line-count and guardrail sanity', () => {
  it('keeps setup.tsx <= 220 lines and every extracted setup module <= 300 lines with no banned controls', () => {
    const files = [
      { path: 'pages/setup.tsx', maxLines: 220 },
      { path: 'lib/setup-validation.ts', maxLines: 300 },
      { path: 'components/setup/setup-status-views.tsx', maxLines: 300 },
      { path: 'components/setup/setup-resume-form.tsx', maxLines: 300 },
      { path: 'components/setup/setup-one-step-form.tsx', maxLines: 300 },
    ];
    for (const file of files) {
      const content = readWebSource(file.path);
      const lineCount = content.split(/\r?\n/).length;
      expect(lineCount).toBeLessThanOrEqual(file.maxLines);
      expect(content).not.toMatch(
        /<select\b|<Select\b|CloudflareConnectCard|discoverCloudflare|connectCloudflareDomain|cfConnect\.|transition-all|window\.(alert|confirm|prompt)|dangerouslySetInnerHTML/,
      );
    }
  });
});
