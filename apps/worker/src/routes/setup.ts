import { Hono, type Context } from 'hono';
import { z } from 'zod';
import { normalizeMailDomain, SESSION_TTL_SECONDS, type SessionDTO, type SetupStateDTO } from '@clavis/shared';
import type { AppEnv } from '../env';
import { getAccountStub, getVaultStub, requestIp } from '../lib/account';
import { getAccountState } from '../lib/setup-state';
import { doRpcJson } from '../lib/do';
import { recordAudit } from '../lib/effects';
import { ApiError, setSessionCookie } from '../lib/http';
import { parseJson } from '../lib/validate';
import { VaultBlobSchema, VaultKdfSchema, assertValidVaultBlob, assertValidVaultKdf } from '../lib/vault-validation';
import { resolveEnvCustomDomain } from '../lib/domain';
import { checkCloudflareEmailRouting } from '../email/dns';
import { sendWelcomeHandoverEmail, type WelcomeEmailResult } from '../email/welcome';
import { requireAuth, requireWeb } from '../middleware';

const setup = new Hono<AppEnv>();
const INVALID_CONSOLE_URL_MSG = 'consoleUrl must match the request origin or configured APP_DOMAIN';

const VaultSetupSchema = z.object({ kdf: VaultKdfSchema, check: VaultBlobSchema });
const DomainSchema = z.object({ domain: z.string().trim().min(3).max(253) });

const SetupSchema = z.object({
  email: z.string().trim().min(3).max(254),
  secret: z.string().min(12).max(200),
  domain: z.string().trim().min(3).max(253).optional(),
  vault: VaultSetupSchema.optional(),
  complete: z.boolean().optional(),
  notifyEmail: z.string().trim().email().max(254).optional(),
  consoleUrl: z.string().trim().url().max(256).optional(),
});

type VaultSetupInput = z.infer<typeof VaultSetupSchema>;

type WelcomeParams = {
  to: string;
  adminEmail: string;
  initialPassword: string;
  consoleUrl: string;
  normalizedDomain: string | null;
  setupState: SetupStateDTO;
  vaultInitialized: boolean;
};

function requireValidDomain(raw: string): string {
  const domain = normalizeMailDomain(raw);
  if (!domain) throw new ApiError(400, 'invalid_domain', 'Enter a valid domain you control');
  return domain;
}

function assertValidVaultSetup(vault: VaultSetupInput): void {
  assertValidVaultKdf(vault.kdf);
  assertValidVaultBlob(vault.check, 'invalid_vault_blob');
}

function validateConsoleUrl(requestUrl: string, env: AppEnv['Bindings'], consoleUrl?: string): string {
  const requestOrigin = new URL(requestUrl).origin;
  if (consoleUrl === undefined) return requestOrigin;
  const allowed = new Set<string>([requestOrigin]);
  const envCustomDomain = resolveEnvCustomDomain(env);
  if (envCustomDomain) allowed.add(`https://${envCustomDomain}`);
  let parsed: URL;
  try {
    parsed = new URL(consoleUrl);
  } catch {
    throw new ApiError(400, 'invalid_console_url', INVALID_CONSOLE_URL_MSG);
  }
  const rootOnly =
    !parsed.username && !parsed.password && (parsed.pathname === '' || parsed.pathname === '/') && !parsed.search && !parsed.hash;
  if (!rootOnly || !allowed.has(parsed.origin)) {
    throw new ApiError(400, 'invalid_console_url', INVALID_CONSOLE_URL_MSG);
  }
  return parsed.origin;
}

async function persistVaultKey(env: AppEnv['Bindings'], vault: VaultSetupInput, fallbackOwnerId?: string): Promise<void> {
  const payload = { kdf: vault.kdf, check: vault.check };
  const state = await doRpcJson<SetupStateDTO & { ownerId?: string | null }>('account.setVaultKey', () =>
    getAccountStub(env).setVaultKeyRpc(JSON.stringify(payload)),
  );
  await doRpcJson('vault.setNativeVaultKey', () =>
    getVaultStub(env).setNativeVaultKeyRpc(
      JSON.stringify({ accountId: state.ownerId ?? fallbackOwnerId ?? undefined, ...payload, seedIfMissing: true }),
    ),
  );
}

async function resolveInitialDomainMx(c: Context<AppEnv>, domain: string, accountStub: ReturnType<typeof getAccountStub>): Promise<boolean> {
  const { raw: prevRaw } = await getAccountState(c.env, c.req.url);
  if (prevRaw.domain === domain && prevRaw.domainMxOk) return true;
  if ((c.env.ENVIRONMENT ?? 'production').toLowerCase() === 'test') return false;
  const mxPromise = checkCloudflareEmailRouting(domain).catch(() => null);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const bounded = await Promise.race([
    mxPromise,
    new Promise<null>((resolve) => {
      timer = setTimeout(() => resolve(null), 2_000);
    }),
  ]).finally(() => {
    if (timer !== undefined) clearTimeout(timer);
  });
  if (bounded?.cloudflare) return true;
  if (bounded === null) {
    try {
      c.executionCtx.waitUntil(
        mxPromise.then((mx) =>
          mx?.cloudflare
            ? doRpcJson('account.setDomain', () => accountStub.setDomainRpc(JSON.stringify({ domain, mxOk: true })))
            : undefined,
        ),
      );
    } catch {
      return false;
    }
  }
  return false;
}

async function dispatchWelcomeEmail(env: AppEnv['Bindings'], p: WelcomeParams): Promise<WelcomeEmailResult> {
  const fallbackDomain = p.adminEmail.includes('@') ? p.adminEmail.split('@')[1] ?? '' : '';
  const fromDomain = p.normalizedDomain ?? p.setupState.domain ?? p.setupState.suggestedDomain ?? fallbackDomain;
  const result: WelcomeEmailResult = fromDomain
    ? await sendWelcomeHandoverEmail(env, {
        to: p.to,
        fromDomain,
        consoleUrl: p.consoleUrl,
        adminEmail: p.adminEmail,
        initialPassword: p.initialPassword,
        mailDomain: p.normalizedDomain ?? p.setupState.domain ?? null,
        vaultInitialized: p.vaultInitialized,
      })
    : { attempted: true, sent: false, to: p.to, from: '', error: 'No verified mail domain available for sender address' };
  await recordAudit(env, {
    event: result.sent ? 'setup.welcome_email_sent' : 'setup.welcome_email_failed',
    actor: 'owner',
    detail: {
      to: result.to,
      from: result.from,
      sent: result.sent,
      ...(result.error ? { error: result.error.slice(0, 200) } : {}),
    },
    ip: null,
  });
  return result;
}

setup.get('/status', async (c) => {
  const { setup: setupState } = await getAccountState(c.env, c.req.url);
  return c.json({ setup: setupState satisfies SetupStateDTO });
});

setup.post('/', async (c) => {
  const body = await parseJson(c, SetupSchema);
  const normalizedDomain = body.domain !== undefined ? requireValidDomain(body.domain) : null;
  if (body.vault !== undefined) assertValidVaultSetup(body.vault);
  const validatedConsoleUrl = validateConsoleUrl(c.req.url, c.env, body.consoleUrl);
  const created = await doRpcJson<{ token: string; expiresAt: string; email: string; ownerId?: string }>(
    'account.setupOwner',
    () =>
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
    const mxOk = await resolveInitialDomainMx(c, normalizedDomain, accountStub);
    await doRpcJson<SetupStateDTO>('account.setDomain', () =>
      accountStub.setDomainRpc(JSON.stringify({ domain: normalizedDomain, mxOk })),
    );
  }
  if (body.vault) await persistVaultKey(c.env, body.vault, created.ownerId);
  if (normalizedDomain && body.vault && body.complete !== false) {
    await doRpcJson<SetupStateDTO>('account.completeSetup', () => getAccountStub(c.env).completeSetupRpc());
  }
  const { setup: setupState } = await getAccountState(c.env, c.req.url);
  const welcomeEmail = body.notifyEmail
    ? await dispatchWelcomeEmail(c.env, {
        to: body.notifyEmail,
        adminEmail: created.email,
        initialPassword: body.secret,
        consoleUrl: validatedConsoleUrl,
        normalizedDomain,
        setupState,
        vaultInitialized: Boolean(body.vault),
      })
    : undefined;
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
  const domain = requireValidDomain((await parseJson(c, DomainSchema)).domain);
  const mx = await checkCloudflareEmailRouting(domain);
  await doRpcJson<SetupStateDTO>('account.setDomain', () =>
    getAccountStub(c.env).setDomainRpc(JSON.stringify({ domain, mxOk: mx.cloudflare })),
  );
  const { setup: setupState } = await getAccountState(c.env, c.req.url);
  return c.json({ setup: setupState, mx });
});

setup.post('/verify-domain', requireAuth, requireWeb, async (c) => {
  const domain = requireValidDomain((await parseJson(c, DomainSchema)).domain);
  return c.json({ mx: await checkCloudflareEmailRouting(domain) });
});

setup.post('/vault', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, VaultSetupSchema);
  assertValidVaultSetup(body);
  await persistVaultKey(c.env, body);
  const { setup: setupState } = await getAccountState(c.env, c.req.url);
  return c.json({ setup: setupState });
});

setup.post('/complete', requireAuth, requireWeb, async (c) => {
  await doRpcJson<SetupStateDTO>('account.completeSetup', () => getAccountStub(c.env).completeSetupRpc());
  const { setup: setupState } = await getAccountState(c.env, c.req.url);
  return c.json({ setup: setupState });
});

export default setup;
