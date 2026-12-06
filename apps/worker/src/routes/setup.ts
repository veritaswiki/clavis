import { Hono } from 'hono';
import { z } from 'zod';
import {
  normalizeMailDomain,
  SESSION_TTL_SECONDS,
  type SessionDTO,
  type SetupStateDTO,
} from '@clavis/shared';
import type { AppEnv } from '../env';
import { getAccountStub, getVaultStub, requestIp } from '../lib/account';
import { getAccountState } from '../lib/setup-state';
import { doRpcJson } from '../lib/do';
import { recordAudit } from '../lib/effects';
import { ApiError, setSessionCookie } from '../lib/http';
import { parseJson } from '../lib/validate';
import {
  VaultBlobSchema,
  VaultKdfSchema,
  assertValidVaultBlob,
  assertValidVaultKdf,
} from '../lib/vault-validation';
import { resolveEnvCustomDomain } from '../lib/domain';
import { checkCloudflareEmailRouting } from '../email/dns';
import { sendWelcomeHandoverEmail, type WelcomeEmailResult } from '../email/welcome';
import { requireAuth, requireWeb } from '../middleware';

const setup = new Hono<AppEnv>();

const VaultSetupSchema = z.object({
  kdf: VaultKdfSchema,
  check: VaultBlobSchema,
});

const SetupSchema = z.object({
  email: z.string().trim().min(3).max(254),
  secret: z.string().min(12).max(200),
  domain: z.string().trim().min(3).max(253).optional(),
  vault: VaultSetupSchema.optional(),
  complete: z.boolean().optional(),
  notifyEmail: z.string().trim().email().max(254).optional(),
  consoleUrl: z.string().trim().url().max(256).optional(),
});

const DomainSchema = z.object({
  domain: z.string().trim().min(3).max(253),
});

setup.get('/status', async (c) => {
  const { setup: setupState } = await getAccountState(c.env, c.req.url);
  return c.json({ setup: setupState satisfies SetupStateDTO });
});

setup.post('/', async (c) => {
  const body = await parseJson(c, SetupSchema);

  // Pre-validate optional bundled domain & vault payloads before creating owner
  let normalizedDomain: string | null = null;
  if (body.domain !== undefined) {
    normalizedDomain = normalizeMailDomain(body.domain);
    if (!normalizedDomain) {
      throw new ApiError(400, 'invalid_domain', 'Enter a valid domain you control');
    }
  }
  if (body.vault !== undefined) {
    assertValidVaultKdf(body.vault.kdf);
    assertValidVaultBlob(body.vault.check, 'invalid_vault_blob');
  }

  const requestOrigin = new URL(c.req.url).origin;
  const allowedConsoleOrigins = new Set<string>([requestOrigin]);
  const envCustomDomain = resolveEnvCustomDomain(c.env);
  if (envCustomDomain) {
    allowedConsoleOrigins.add(`https://${envCustomDomain}`);
  }
  let validatedConsoleUrl = requestOrigin;
  if (body.consoleUrl !== undefined) {
    let parsed: URL;
    try {
      parsed = new URL(body.consoleUrl);
    } catch {
      throw new ApiError(
        400,
        'invalid_console_url',
        'consoleUrl must match the request origin or configured APP_DOMAIN',
      );
    }
    const hasOnlyRootPath =
      !parsed.username &&
      !parsed.password &&
      (parsed.pathname === '' || parsed.pathname === '/') &&
      !parsed.search &&
      !parsed.hash;
    if (!hasOnlyRootPath || !allowedConsoleOrigins.has(parsed.origin)) {
      throw new ApiError(
        400,
        'invalid_console_url',
        'consoleUrl must match the request origin or configured APP_DOMAIN',
      );
    }
    validatedConsoleUrl = parsed.origin;
  }

  const created = await doRpcJson<{
    token: string;
    expiresAt: string;
    email: string;
    ownerId?: string;
  }>('account.setupOwner', () =>
    getAccountStub(c.env).setupOwnerRpc(
      JSON.stringify({
        email: body.email,
        secret: body.secret,
        ip: requestIp(c),
        userAgent: c.req.header('user-agent') ?? null,
      }),
    ),
  );
  setSessionCookie(c, created.token, SESSION_TTL_SECONDS);

  if (normalizedDomain) {
    const accountStub = getAccountStub(c.env);
    const { raw: prevRaw } = await getAccountState(c.env, c.req.url);
    let mxOk = Boolean(prevRaw.domain === normalizedDomain && prevRaw.domainMxOk);
    const envMode = (c.env.ENVIRONMENT ?? 'production').toLowerCase();
    if (!mxOk && envMode !== 'test') {
      const mxPromise = checkCloudflareEmailRouting(normalizedDomain).catch(() => null);
      const bounded = await Promise.race([
        mxPromise,
        new Promise<null>((resolve) => setTimeout(() => resolve(null), 2_000)),
      ]);
      if (bounded?.cloudflare) {
        mxOk = true;
      } else if (bounded === null) {
        const domainToCheck = normalizedDomain;
        try {
          c.executionCtx.waitUntil(
            mxPromise.then((mx) => {
              if (!mx?.cloudflare) return;
              return doRpcJson('account.setDomain', () => accountStub.setDomainRpc(JSON.stringify({ domain: domainToCheck, mxOk: true })));
            }),
          );
        } catch {
          // ExecutionContext unavailable in unit test contexts
        }
      }
    }
    await doRpcJson<SetupStateDTO>('account.setDomain', () =>
      accountStub.setDomainRpc(JSON.stringify({ domain: normalizedDomain, mxOk })),
    );
  }

  if (body.vault) {
    const vaultInput = body.vault;
    const state = await doRpcJson<SetupStateDTO & { ownerId?: string | null }>(
      'account.setVaultKey',
      () =>
        getAccountStub(c.env).setVaultKeyRpc(
          JSON.stringify({ kdf: vaultInput.kdf, check: vaultInput.check }),
        ),
    );
    await doRpcJson('vault.setNativeVaultKey', () =>
      getVaultStub(c.env).setNativeVaultKeyRpc(
        JSON.stringify({
          accountId: state.ownerId ?? created.ownerId ?? undefined,
          kdf: vaultInput.kdf,
          check: vaultInput.check,
          seedIfMissing: true,
        }),
      ),
    );
  }

  const shouldComplete =
    body.complete === true || (Boolean(normalizedDomain && body.vault) && body.complete !== false);
  if (shouldComplete && normalizedDomain && body.vault) {
    await doRpcJson<SetupStateDTO>('account.completeSetup', () => getAccountStub(c.env).completeSetupRpc());
  }

  const { setup: setupState } = await getAccountState(c.env, c.req.url);

  let welcomeEmail: WelcomeEmailResult | undefined;
  if (body.notifyEmail) {
    const fallbackEmailDomain = created.email.includes('@')
      ? created.email.split('@')[1] ?? ''
      : '';
    const fromDomain =
      normalizedDomain ?? setupState.domain ?? setupState.suggestedDomain ?? fallbackEmailDomain;
    if (!fromDomain) {
      welcomeEmail = {
        attempted: true,
        sent: false,
        to: body.notifyEmail,
        from: '',
        error: 'No verified mail domain available for sender address',
      };
    } else {
      welcomeEmail = await sendWelcomeHandoverEmail(c.env, {
        to: body.notifyEmail,
        fromDomain,
        consoleUrl: validatedConsoleUrl,
        adminEmail: created.email,
        initialPassword: body.secret,
        mailDomain: normalizedDomain ?? setupState.domain ?? null,
        vaultInitialized: Boolean(body.vault),
      });
    }
    await recordAudit(c.env, {
      event: welcomeEmail.sent ? 'setup.welcome_email_sent' : 'setup.welcome_email_failed',
      actor: 'owner',
      detail: {
        to: welcomeEmail.to,
        from: welcomeEmail.from,
        sent: welcomeEmail.sent,
        ...(welcomeEmail.error ? { error: welcomeEmail.error.slice(0, 200) } : {}),
      },
      ip: null,
    });
  }

  return c.json(
    {
      session: {
        authenticated: true,
        owner: { id: created.ownerId, email: created.email },
        setup: setupState,
      } satisfies SessionDTO,
      ...(welcomeEmail ? { welcomeEmail } : {}),
    },
    201,
  );
});

setup.post('/domain', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, DomainSchema);
  const domain = normalizeMailDomain(body.domain);
  if (!domain) throw new ApiError(400, 'invalid_domain', 'Enter a valid domain you control');
  const mx = await checkCloudflareEmailRouting(domain);
  await doRpcJson<SetupStateDTO>('account.setDomain', () => getAccountStub(c.env).setDomainRpc(JSON.stringify({ domain, mxOk: mx.cloudflare })));
  const { setup: setupState } = await getAccountState(c.env, c.req.url);
  return c.json({ setup: setupState, mx });
});

setup.post('/verify-domain', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, DomainSchema);
  const domain = normalizeMailDomain(body.domain);
  if (!domain) throw new ApiError(400, 'invalid_domain', 'Enter a valid domain you control');
  return c.json({ mx: await checkCloudflareEmailRouting(domain) });
});

setup.post('/vault', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, VaultSetupSchema);
  assertValidVaultKdf(body.kdf);
  assertValidVaultBlob(body.check, 'invalid_vault_blob');
  const state = await doRpcJson<SetupStateDTO & { ownerId?: string | null }>(
    'account.setVaultKey',
    () =>
      getAccountStub(c.env).setVaultKeyRpc(
        JSON.stringify({ kdf: body.kdf, check: body.check }),
      ),
  );
  await doRpcJson('vault.setNativeVaultKey', () =>
    getVaultStub(c.env).setNativeVaultKeyRpc(
      JSON.stringify({
        accountId: state.ownerId ?? undefined,
        kdf: body.kdf,
        check: body.check,
        seedIfMissing: true,
      }),
    ),
  );
  const { setup: setupState } = await getAccountState(c.env, c.req.url);
  return c.json({ setup: setupState });
});

setup.post('/complete', requireAuth, requireWeb, async (c) => {
  await doRpcJson<SetupStateDTO>('account.completeSetup', () => getAccountStub(c.env).completeSetupRpc());
  const { setup: setupState } = await getAccountState(c.env, c.req.url);
  return c.json({ setup: setupState });
});

export default setup;
