import { expect, test } from '@playwright/test';

const E2E_EMAIL = 'admin@e2e.test';
const E2E_SECRET = 'correct-horse-battery-staple';
const E2E_NEW_SECRET = 'rotated-admin-passphrase-2026!';
const E2E_DOMAIN = 'e2e.test';

function attachZeroErrorGuards(page: import('@playwright/test').Page): {
  assertClean: (contextLabel: string) => void;
} {
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      consoleErrors.push(msg.text());
    }
  });
  page.on('pageerror', (err) => {
    pageErrors.push(err instanceof Error ? err.message : String(err));
  });
  return {
    assertClean(contextLabel: string) {
      expect(pageErrors, `uncaught pageerror(s) during ${contextLabel}`).toEqual([]);
      expect(consoleErrors, `console.error(s) during ${contextLabel}`).toEqual([]);
    },
  };
}

async function assertNoHorizontalOverflow(
  page: import('@playwright/test').Page,
  routeLabel: string,
): Promise<void> {
  const metrics = await page.evaluate(() => {
    const doc = document.documentElement;
    const body = document.body;
    const offenders: Array<{ tag: string; cls: string; right: number }> = [];
    for (const el of Array.from(document.querySelectorAll('*'))) {
      const rect = el.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0 && rect.right > doc.clientWidth + 1) {
        const style = window.getComputedStyle(el);
        if (style.position !== 'fixed' && style.overflowX !== 'hidden') {
          offenders.push({
            tag: el.tagName.toLowerCase(),
            cls: typeof el.className === 'string' ? el.className.slice(0, 80) : '',
            right: Math.round(rect.right),
          });
          if (offenders.length >= 5) break;
        }
      }
    }
    return {
      clientWidth: doc.clientWidth,
      docScrollWidth: doc.scrollWidth,
      bodyScrollWidth: body ? body.scrollWidth : 0,
      offenders,
    };
  });
  expect(
    metrics.docScrollWidth,
    `horizontal overflow on ${routeLabel}: docScrollWidth=${metrics.docScrollWidth} > clientWidth=${metrics.clientWidth}; offenders=${JSON.stringify(metrics.offenders)}`,
  ).toBeLessThanOrEqual(metrics.clientWidth);
}

test.describe('Clavis full-stack console E2E', () => {
  test('completes 1-step setup, password change, login, alias/legacy redirect, mail retention, OIDC IdP consent, PQC security posture/audit verify, gateway drafts, and locale switch', async ({
    page,
  }) => {
    const errorGuard = attachZeroErrorGuards(page);

    // 1. Fresh instance redirects / -> /setup and completes 1-step setup straight to Dashboard
    await page.goto('/');
    await expect(page).toHaveURL(/\/setup$/);
    await expect(page.locator('#setup-token')).toHaveCount(0);

    await page.fill('#setup-email', E2E_EMAIL);
    await page.fill('#setup-domain', E2E_DOMAIN);
    await page.fill('#setup-secret', E2E_SECRET);
    await page.fill('#setup-secret-confirm', E2E_SECRET);
    await page.locator('form button[type="submit"]').click();

    // Lands directly on Dashboard with non-blocking MX reminder banner
    await expect(page).toHaveURL(/\/$/);
    await expect(page.getByText(`Email Routing MX for ${E2E_DOMAIN} is not verified yet`)).toBeVisible();

    // 2. Verify Passkey options endpoint responds cleanly
    const passkeyOpts = await page.request.get('/api/v1/auth/passkey/options');
    expect(passkeyOpts.status()).toBe(200);
    const passkeyData = (await passkeyOpts.json()) as { enabled: boolean };
    expect(passkeyData.enabled).toBe(false);

    // 3. Settings: Change admin login passphrase, logout, and sign back in with NEW passphrase
    await page.goto('/settings');
    await expect(page.getByText('Admin login passphrase')).toBeVisible();
    await page.fill('#change-pass-current', E2E_SECRET);
    await page.fill('#change-pass-new', E2E_NEW_SECRET);
    await page.fill('#change-pass-confirm', E2E_NEW_SECRET);
    await page.getByRole('button', { name: 'Update passphrase' }).click();
    await expect(page.getByText(/Admin login passphrase updated/)).toBeVisible();

    const logoutRes = await page.request.post('/api/v1/auth/logout', {
      headers: { origin: new URL(page.url()).origin },
    });
    expect(logoutRes.status()).toBe(200);
    await page.goto('/');
    await expect(page).toHaveURL(/\/login$/);

    await page.fill('#login-email', E2E_EMAIL);
    await page.fill('#login-secret', E2E_NEW_SECRET);
    await page.locator('form button[type="submit"]').click();
    await expect(page).toHaveURL(/\/$/);

    // 4. Create an alias and verify legacy Web Push deep link /identities/:id -> /mail?identity=:id
    const originHeader = new URL(page.url()).origin;
    const createAliasRes = await page.request.post('/api/v1/identities', {
      headers: { origin: originHeader },
      data: { origin: 'https://github.com', label: 'GitHub E2E' },
    });
    expect(createAliasRes.status()).toBe(201);
    const alias = (await createAliasRes.json()) as { id: string; alias: string };

    await page.goto(`/identities/${alias.id}`);
    await expect(page).toHaveURL(new RegExp(`/mail\\?identity=${alias.id}$`));
    await expect(page.getByRole('combobox', { name: 'Choose alias' })).toHaveValue(alias.id);
    await expect(page.getByRole('tab', { name: 'Archived' })).toBeVisible();

    // 5. Settings: Mail retention policy + Native OIDC IdP client CRUD + live /oauth/authorize -> /oauth/consent
    await page.goto('/settings');
    await expect(page.getByText('Mail & R2 retention policy')).toBeVisible();
    const retentionSelect = page.getByLabel('Mail retention window');
    await retentionSelect.selectOption('30');
    await retentionSelect.locator('xpath=ancestor::form').locator('button[type="submit"]').click();
    await expect(page.getByText('Auto-purge 30d')).toBeVisible();

    await expect(page.getByText('OIDC Identity Provider')).toBeVisible();
    await page.fill('#oidc-client-name', 'E2E OIDC App');
    await page.fill('#oidc-redirect-uris', 'https://app.e2e.test/callback');
    await page.getByRole('button', { name: 'Register client' }).click();
    await expect(page.getByText('E2E OIDC App')).toBeVisible();

    const clientsRes = await page.request.get('/api/v1/oidc/clients');
    expect(clientsRes.status()).toBe(200);
    const { items: clients } = (await clientsRes.json()) as {
      items: Array<{ clientId: string; name: string }>;
    };
    const oidcClient = clients.find((c) => c.name === 'E2E OIDC App');
    expect(oidcClient).toBeTruthy();

    const authorizeQuery = new URLSearchParams({
      client_id: oidcClient!.clientId,
      redirect_uri: 'https://app.e2e.test/callback',
      response_type: 'code',
      scope: 'openid email profile',
      state: 'e2e-oidc-state',
      code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
      code_challenge_method: 'S256',
    });
    await page.goto(`/oauth/authorize?${authorizeQuery.toString()}`);
    await expect(page).toHaveURL(/\/oauth\/consent\?/);
    await expect(page.getByText('Sign in to E2E OIDC App?')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Approve & continue' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Deny' })).toBeVisible();

    await page.goto('/settings');
    await page.getByRole('button', { name: 'Delete E2E OIDC App' }).click();
    await page.getByRole('button', { name: 'Delete client' }).click();
    await expect(page.getByText('No OIDC applications registered yet.')).toBeVisible();

    // 6. Bank-grade security posture API, active sessions API, and browser-side ML-DSA-65 + ECDSA-P256 audit verification
    const postureRes = await page.request.get('/api/v1/security/posture');
    expect(postureRes.status()).toBe(200);
    const posture = (await postureRes.json()) as {
      crypto: {
        pqKemAlgorithm: string;
        pqSigAlgorithm: string;
        kekMode: string;
        kekVersion: string;
        symmetricCipher: string;
      };
      auth: {
        hostCookiePrefix: boolean;
        idleTimeoutSeconds: number;
        absoluteTimeoutSeconds: number;
        activeSessions: number;
        backoffLockoutEnabled: boolean;
        singleUseProofEnabled: boolean;
      };
      audit: {
        hashAlgorithm: string;
        accountChainedEntries: number;
        gatewayChainedEntries: number;
      };
    };
    expect(posture.crypto.pqKemAlgorithm).toContain('ML-KEM-1024');
    expect(posture.crypto.pqSigAlgorithm).toContain('ML-DSA-87');
    expect(posture.crypto.kekVersion).toBe('v2-hkdf-sha512');
    expect(['managed', 'external', 'dev-fallback']).toContain(posture.crypto.kekMode);
    expect(posture.audit.hashAlgorithm).toBe('SHA-512');
    expect(posture.audit.accountChainedEntries).toBeGreaterThanOrEqual(1);
    expect(posture.auth.idleTimeoutSeconds).toBeGreaterThan(0);
    expect(posture.auth.absoluteTimeoutSeconds).toBeGreaterThanOrEqual(posture.auth.idleTimeoutSeconds);
    expect(posture.auth.activeSessions).toBeGreaterThanOrEqual(1);
    expect(posture.auth.backoffLockoutEnabled).toBe(true);
    expect(posture.auth.singleUseProofEnabled).toBe(true);

    const sessionsRes = await page.request.get('/api/v1/auth/sessions');
    expect(sessionsRes.status()).toBe(200);
    const sessionsData = (await sessionsRes.json()) as {
      items: Array<{ id: string; current: boolean; idleExpiresAt: string; expiresAt: string }>;
    };
    expect(sessionsData.items.length).toBeGreaterThanOrEqual(1);
    expect(sessionsData.items.some((s) => s.current === true)).toBe(true);

    await expect(page.getByRole('heading', { name: 'Security & post-quantum posture' })).toBeVisible();
    await expect(page.getByText('Current session')).toBeVisible();
    await page.getByRole('button', { name: 'Verify audit ledger' }).click();
    await expect(page.getByText('Audit ledger cryptographically verified in browser')).toBeVisible();
    await expect(page.getByText('SHA-512 chain verified')).toBeVisible();
    await expect(page.getByText('Client ML-DSA-65 + ECDSA-P256 verified')).toBeVisible();

    // 7. Gateway Drafts tab: open modal and create a mail draft in UI
    await page.goto('/gateway');
    await page.getByRole('tab', { name: 'Drafts' }).click();
    await page.getByRole('button', { name: 'New draft' }).click();
    await page.fill('#draft-to', 'recipient@e2e.test');
    await page.fill('#draft-subject', 'Hello from Playwright E2E');
    await page.fill('#draft-body', 'Draft body created in real Chromium.');
    await page.locator('form button[type="submit"]').click();
    await expect(page.getByText('Hello from Playwright E2E')).toBeVisible();

    // 8. Language switcher (en -> zh-CN)
    await page.getByRole('button', { name: /Language:/ }).click();
    await page.getByRole('menuitemradio', { name: /简体中文/ }).click();
    await expect(page.getByRole('heading', { name: 'AI 托管网关' })).toBeVisible();
    errorGuard.assertClean('full-stack console E2E');
  });

  test('renders [admin]@suggestedDomain prefix mode and collapsible separate vault passphrase option on /setup', async ({
    page,
  }) => {
    await page.route('**/api/v1/auth/session', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          authenticated: false,
          owner: null,
          setup: {
            ownerCreated: false,
            domain: null,
            domainMxOk: false,
            customDomain: 'clavis.example.com',
            suggestedDomain: 'example.com',
            vaultConfigured: false,
            completed: false,
          },
        }),
      });
    });

    await page.goto('/setup');
    await expect(page.locator('#setup-email-prefix')).toHaveValue('admin');
    await expect(page.getByText('@example.com', { exact: true })).toBeVisible();
    await expect(page.locator('#setup-token')).toHaveCount(0);

    await page.getByRole('button', { name: /Advanced options/i }).click();
    await page.getByLabel(/separate master passphrase/i).check();
    await expect(page.locator('#setup-master')).toBeVisible();
  });

  test('persists clavis:theme across full page reload via theme-init.js without reverting', async ({
    page,
  }) => {
    await page.route('**/api/v1/auth/session', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          authenticated: false,
          owner: null,
          setup: {
            ownerCreated: false,
            domain: null,
            domainMxOk: false,
            customDomain: null,
            suggestedDomain: null,
            vaultConfigured: false,
            completed: false,
          },
        }),
      });
    });

    await page.goto('/setup');
    const themeToggle = page.getByRole('button', { name: /^Appearance:/ });
    await expect(themeToggle).toHaveAttribute('aria-label', /Appearance: System\. Switch to Light\./);

    // Switch system -> light
    await themeToggle.click();
    await expect(themeToggle).toHaveAttribute('aria-label', /Appearance: Light\. Switch to Dark\./);
    await expect
      .poll(() =>
        page.evaluate(() => ({
          stored: window.localStorage.getItem('clavis:theme'),
          datasetTheme: document.documentElement.dataset.theme,
          themeColor: document.querySelector('meta[name="theme-color"]')?.getAttribute('content'),
        })),
      )
      .toEqual({
        stored: 'light',
        datasetTheme: 'light',
        themeColor: '#f7f6f2',
      });

    // Reload: theme-init.js applies light synchronously before React hydrates, and React does not revert it
    await page.reload({ waitUntil: 'domcontentloaded' });
    const immediateAfterLightReload = await page.evaluate(() => ({
      stored: window.localStorage.getItem('clavis:theme'),
      datasetTheme: document.documentElement.dataset.theme,
      themeColor: document.querySelector('meta[name="theme-color"]')?.getAttribute('content'),
    }));
    expect(immediateAfterLightReload).toEqual({
      stored: 'light',
      datasetTheme: 'light',
      themeColor: '#f7f6f2',
    });

    await expect(themeToggle).toHaveAttribute('aria-label', /Appearance: Light\. Switch to Dark\./);
    expect(await page.evaluate(() => document.documentElement.dataset.theme)).toBe('light');

    // Switch light -> dark and confirm persistence across reload
    await themeToggle.click();
    await expect(themeToggle).toHaveAttribute('aria-label', /Appearance: Dark\. Switch to Gemini Neon\./);
    await expect
      .poll(() =>
        page.evaluate(() => ({
          stored: window.localStorage.getItem('clavis:theme'),
          datasetTheme: document.documentElement.dataset.theme,
          themeColor: document.querySelector('meta[name="theme-color"]')?.getAttribute('content'),
        })),
      )
      .toEqual({
        stored: 'dark',
        datasetTheme: 'dark',
        themeColor: '#07080b',
      });

    await page.reload({ waitUntil: 'domcontentloaded' });
    const immediateAfterDarkReload = await page.evaluate(() => ({
      stored: window.localStorage.getItem('clavis:theme'),
      datasetTheme: document.documentElement.dataset.theme,
      themeColor: document.querySelector('meta[name="theme-color"]')?.getAttribute('content'),
    }));
    expect(immediateAfterDarkReload).toEqual({
      stored: 'dark',
      datasetTheme: 'dark',
      themeColor: '#07080b',
    });

    await expect(themeToggle).toHaveAttribute('aria-label', /Appearance: Dark\. Switch to Gemini Neon\./);
    expect(await page.evaluate(() => document.documentElement.dataset.theme)).toBe('dark');

    // Switch dark -> gemini-neon and confirm persistence across reload
    await themeToggle.click();
    await expect(themeToggle).toHaveAttribute('aria-label', /Appearance: Gemini Neon\. Switch to System\./);
    await expect
      .poll(() =>
        page.evaluate(() => ({
          stored: window.localStorage.getItem('clavis:theme'),
          datasetTheme: document.documentElement.dataset.theme,
          themeColor: document.querySelector('meta[name="theme-color"]')?.getAttribute('content'),
        })),
      )
      .toEqual({
        stored: 'gemini-neon',
        datasetTheme: 'gemini-neon',
        themeColor: '#04060e',
      });

    await page.reload({ waitUntil: 'domcontentloaded' });
    const immediateAfterNeonReload = await page.evaluate(() => ({
      stored: window.localStorage.getItem('clavis:theme'),
      datasetTheme: document.documentElement.dataset.theme,
      themeColor: document.querySelector('meta[name="theme-color"]')?.getAttribute('content'),
    }));
    expect(immediateAfterNeonReload).toEqual({
      stored: 'gemini-neon',
      datasetTheme: 'gemini-neon',
      themeColor: '#04060e',
    });

    await expect(themeToggle).toHaveAttribute('aria-label', /Appearance: Gemini Neon\. Switch to System\./);
    expect(await page.evaluate(() => document.documentElement.dataset.theme)).toBe('gemini-neon');
  });

  test('renders core routes at 360px mobile viewport without horizontal overflow or console/page errors across CNSA 2.0 and 4-state themes', async ({
    page,
  }) => {
    const errorGuard = attachZeroErrorGuards(page);
    await page.setViewportSize({ width: 360, height: 800 });

    // Authenticated session (owner created in test 1; sign in via /login at 360px)
    await page.goto('/login');
    await expect(page.locator('#login-email')).toBeVisible();
    await assertNoHorizontalOverflow(page, '/login (360px)');

    await page.fill('#login-email', E2E_EMAIL);
    await page.fill('#login-secret', E2E_NEW_SECRET);
    await page.locator('form button[type="submit"]').click();
    await expect(page).toHaveURL(/\/$/);

    const routes: Array<{ path: string; readyText: RegExp }> = [
      { path: '/', readyText: /Dashboard|Inbox|Aliases|Clavis/i },
      { path: '/mail', readyText: /Archived|Choose alias|Mail/i },
      { path: '/vault', readyText: /Vault|Zero-knowledge|Bitwarden/i },
      { path: '/gateway', readyText: /Gateway|Drafts|Credentials|AI/i },
      { path: '/settings', readyText: /Security & post-quantum posture/i },
    ];

    for (const r of routes) {
      await page.goto(r.path);
      await expect(page.locator('main')).toBeVisible();
      await expect(page.locator('main').getByText(r.readyText).first()).toBeVisible();
      await assertNoHorizontalOverflow(page, `${r.path} (360px)`);
    }

    // Verify CNSA 2.0 posture card and 4-state Settings theme selector at 360px without overflow
    const themeRadios: Array<{ label: string; expectedTheme: string }> = [
      { label: 'Light', expectedTheme: 'light' },
      { label: 'Dark', expectedTheme: 'dark' },
      { label: 'Gemini Neon', expectedTheme: 'gemini-neon' },
    ];
    for (const { label, expectedTheme } of themeRadios) {
      await page.getByRole('radio', { name: label }).click();
      await expect
        .poll(() => page.evaluate(() => document.documentElement.dataset.theme))
        .toBe(expectedTheme);
      await assertNoHorizontalOverflow(page, `/settings (360px, theme=${expectedTheme})`);
    }

    // Verify /setup at 360px via mocked pre-setup session
    await page.route('**/api/v1/auth/session', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          authenticated: false,
          owner: null,
          setup: {
            ownerCreated: false,
            domain: null,
            domainMxOk: false,
            customDomain: null,
            suggestedDomain: 'example.com',
            vaultConfigured: false,
            completed: false,
          },
        }),
      });
    });
    await page.goto('/setup');
    await expect(page.locator('#setup-email-prefix')).toBeVisible();
    await assertNoHorizontalOverflow(page, '/setup (360px)');

    errorGuard.assertClean('360px mobile viewport & 4-state theme E2E');
  });
});
