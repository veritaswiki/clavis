#!/usr/bin/env node
/**
 * Clavis Turnkey Guided Deployment (`pnpm run deploy`)
 *
 * Interactive + non-interactive deployment flow that:
 * 1. Runs preflight checks (Node/pnpm/wrangler/Cloudflare auth + Account ID discovery)
 * 2. Accepts optional custom app domain (`--domain`) & mail domain (`--mail-domain`)
 * 3. Generates an ephemeral gitignored Wrangler config (never modifies wrangler.jsonc)
 * 4. Provisions missing R2 bucket & missing Worker secrets (NEVER overwrites existing secrets)
 * 5. Builds, deploys, and runs post-deploy `/healthz` + `/api/v1/setup/status` checks
 */
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { stdin as inputStream, stdout as outputStream } from 'node:process';
import { fileURLToPath } from 'node:url';
import { runAutoBootstrapAndHandover } from './deploy/bootstrap.mjs';
import {
  DeployAbortError,
  c,
  fail,
  heading,
  info,
  ok,
  resolveWranglerInvoker,
  runCapture,
  runStreaming,
  warn,
  withEphemeralWranglerConfig,
  writeGitHubStepSummary,
} from './deploy/io.mjs';
import { promptInteractiveConfig } from './deploy/prompts.mjs';
import {
  checkCloudflareZoneAndEmail,
  deployWorker,
  provisionMissingSecrets,
  provisionR2Bucket,
  runDryRunDeploy,
  smokeCheckLiveUrl,
} from './deploy/provision.mjs';
import {
  buildEphemeralWranglerConfig,
  fetchActiveCloudflareZones,
  fetchEmailDestinations,
  formatDeployHelp,
  isWorkersCi,
  parseAccountsFromWhoami,
  parseDeployArgs,
  parseJsonc,
  resolveEffectiveDeployMailDomain,
} from './deploy-lib.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BASE_WRANGLER_PATH = join(ROOT, 'wrangler.jsonc');
const EPHEMERAL_CONFIG_PATH = join(ROOT, '.wrangler.deploy.jsonc');
const DRY_RUN_OUTDIR = join(ROOT, '.wrangler', 'deploy-dry-run');

/**
 * Evaluate `wrangler whoami` output across Wrangler 3.x and 4.x.
 * Wrangler 4.x exits with status 0 even when unauthenticated ("You are not authenticated..."),
 * so authentication MUST be verified from both output text and parsed account IDs.
 */
export function evaluateWranglerWhoami(whoamiRes) {
  const combined = `${whoamiRes?.stdout ?? ''}\n${whoamiRes?.stderr ?? ''}`;
  const accounts = parseAccountsFromWhoami(combined);
  const authenticated =
    whoamiRes?.status === 0 && !/not authenticated/i.test(combined) && accounts.length > 0;
  return { authenticated, accounts };
}

function hasBuiltWebAssets(assetsDir) {
  if (!assetsDir || !existsSync(assetsDir)) return false;
  return existsSync(join(assetsDir, 'index.html'));
}

async function runWorkersCiDeploy(baseConfig, wrangler, opts) {
  ok('Cloudflare Workers Builds detected (WORKERS_CI) — delegating to native wrangler deploy');
  const assetsDir = baseConfig.assets?.directory ? join(ROOT, baseConfig.assets.directory) : null;
  if (assetsDir && !hasBuiltWebAssets(assetsDir)) {
    if (opts.skipBuild) {
      throw new DeployAbortError(
        `Assets directory "${baseConfig.assets.directory}" is missing or empty (no index.html). Omit --skip-build or run "pnpm build:web" first.`,
      );
    }
    heading('2. Building Web Console');
    const buildRes = await runStreaming(ROOT, 'pnpm', ['build:web']);
    if (buildRes.status !== 0 || !hasBuiltWebAssets(assetsDir)) {
      throw new DeployAbortError(
        `Web console build failed or did not produce "${baseConfig.assets.directory}/index.html".`,
      );
    }
    ok('Web console assets built (apps/web/dist)');
  } else if (assetsDir) {
    ok(`Reusing built assets in ${baseConfig.assets.directory}`);
  }

  const deployArgs = [...wrangler.prefix, 'deploy'];
  if (opts.dryRun) {
    deployArgs.push('--dry-run', '--outdir', DRY_RUN_OUTDIR);
  }
  heading(opts.dryRun ? '3. Dry-Run Verification' : '3. Deploying Worker to Cloudflare');
  const deployRes = await runStreaming(ROOT, wrangler.cmd, deployArgs);
  if (deployRes.status !== 0) {
    throw new DeployAbortError(opts.dryRun ? 'Wrangler dry-run failed.' : 'Wrangler deploy failed.');
  }
  ok(opts.dryRun ? 'Workers Builds dry-run succeeded' : 'Worker deployed successfully');
}

async function discoverCloudflareAuth(wrangler, { dryRun, interactive, hasApiToken }) {
  if (dryRun && !hasApiToken) {
    const whoami = runCapture(ROOT, wrangler.cmd, [...wrangler.prefix, 'whoami']);
    const auth = evaluateWranglerWhoami(whoami);
    if (auth.authenticated) {
      ok('Cloudflare authentication detected (wrangler session)');
      return auth.accounts;
    }
    info('No Cloudflare login detected — continuing offline for --dry-run verification');
    return [];
  }

  let whoami = runCapture(ROOT, wrangler.cmd, [...wrangler.prefix, 'whoami']);
  let auth = evaluateWranglerWhoami(whoami);
  if (!auth.authenticated && !hasApiToken) {
    if (!interactive) {
      throw new DeployAbortError(
        'Cloudflare authentication required. Set CLOUDFLARE_API_TOKEN or run "pnpm exec wrangler login".',
      );
    }
    warn('Not logged in to Cloudflare yet. Launching "wrangler login"...');
    const loginRes = await runStreaming(ROOT, wrangler.cmd, [...wrangler.prefix, 'login']);
    if (loginRes.status !== 0) {
      throw new DeployAbortError(
        'Cloudflare login failed. Set CLOUDFLARE_API_TOKEN or run "pnpm exec wrangler login".',
      );
    }
    whoami = runCapture(ROOT, wrangler.cmd, [...wrangler.prefix, 'whoami']);
    auth = evaluateWranglerWhoami(whoami);
    if (!auth.authenticated) {
      throw new DeployAbortError(
        'Cloudflare authentication could not be verified after "wrangler login". Set CLOUDFLARE_API_TOKEN or retry "pnpm exec wrangler login".',
      );
    }
  }
  ok(
    hasApiToken
      ? 'Cloudflare authentication detected (CLOUDFLARE_API_TOKEN)'
      : 'Cloudflare authentication detected (wrangler OAuth)',
  );
  return auth.accounts;
}

function printCompletionSummary({
  customDomain,
  workersDevUrl,
  mailDomain,
  primaryUrl,
  workerName,
  r2Bucket,
  provisionedSecretNames,
  preservedSecretNames,
  smokeResult,
  welcomeEmailResult,
}) {
  heading('Deployment Complete');
  if (customDomain) console.log(`  Custom URL:    ${c.green(`https://${customDomain}`)}`);
  if (workersDevUrl) console.log(`  workers.dev:   ${c.cyan(workersDevUrl)}`);
  if (mailDomain) console.log(`  Mail domain:   ${c.bold(mailDomain)}`);

  const setupPending =
    welcomeEmailResult?.status === 'sent' || welcomeEmailResult?.ownerCreated
      ? false
      : smokeResult?.setup
        ? !smokeResult.setup.completed
        : false;

  if (welcomeEmailResult?.status === 'sent' && primaryUrl) {
    console.log(
      `\n  Next step 1: Check ${c.bold(welcomeEmailResult.to)} for your initial admin credentials and sign in at ${c.bold(`${primaryUrl}/login`)}.`,
    );
  } else if (welcomeEmailResult?.ownerCreated && primaryUrl) {
    console.log(
      `\n  Next step 1: Use the recovery credentials printed above to sign in at ${c.bold(`${primaryUrl}/login`)} and rotate your admin password.`,
    );
  } else if (setupPending && primaryUrl) {
    console.log(`\n  Next step 1: Open ${c.bold(`${primaryUrl}/setup`)} to finish owner & vault onboarding.`);
  }
  if (mailDomain || (smokeResult?.setup && !smokeResult.setup.domainMxOk)) {
    console.log(
      `  Next step 2: In Cloudflare Dashboard → Email → Email Routing → Routing rules → Catch-all → Send to a Worker → ${c.bold(workerName)}.`,
    );
  }
  console.log(
    `  ${c.yellow('Privacy notice:')} If you enable Cloudflare Email Sending (native SEND_EMAIL), disable ${c.bold('Email preview')} in Cloudflare Dashboard → Email → Email Sending → Domain settings (enabled by default with 7-day sent-body retention) for zero-retention privacy.`,
  );
  console.log('');

  writeGitHubStepSummary({
    dryRun: false,
    workerName,
    r2Bucket,
    customDomain: customDomain || null,
    workersDevUrl: workersDevUrl || null,
    mailDomain: mailDomain || null,
    provisionedSecrets: provisionedSecretNames,
    preservedSecrets: preservedSecretNames,
    healthOk: smokeResult ? smokeResult.ok : null,
    healthVersion: smokeResult?.version ?? null,
    setupPending,
    welcomeEmail: welcomeEmailResult,
  });
}

async function main() {
  let opts;
  try {
    opts = parseDeployArgs(process.argv.slice(2));
  } catch (err) {
    throw new DeployAbortError(err instanceof Error ? err.message : String(err));
  }

  if (opts.help) {
    console.log(formatDeployHelp());
    return;
  }

  const workersCi = isWorkersCi(process.env);
  const interactive = Boolean(inputStream.isTTY && outputStream.isTTY && !opts.yes && !workersCi);
  if (!interactive && !opts.yes && !opts.dryRun && !workersCi) {
    throw new DeployAbortError(
      'Non-interactive terminal detected. Pass --yes to confirm a live deploy, or --dry-run to preview safely.',
    );
  }

  console.log(
    c.bold('\nClavis Guided Deploy') +
      (workersCi ? c.cyan('  [WORKERS BUILDS]') : '') +
      (opts.dryRun ? c.yellow('  [DRY RUN]') : ''),
  );

  heading('1. Preflight Checks');
  const nodeMajor = Number(process.versions.node.split('.')[0]);
  if (!Number.isFinite(nodeMajor) || nodeMajor < 22) {
    throw new DeployAbortError(`Node.js >= 22 is required (detected ${process.versions.node})`);
  }
  ok(`Node.js ${process.versions.node}`);

  if (!existsSync(BASE_WRANGLER_PATH)) {
    throw new DeployAbortError(`Base config not found at ${BASE_WRANGLER_PATH}`);
  }
  const baseConfig = parseJsonc(readFileSync(BASE_WRANGLER_PATH, 'utf8'));
  const defaultWorkerName = baseConfig.name || 'clavis';
  const defaultR2Bucket =
    baseConfig.r2_buckets?.find((b) => b?.binding === 'MAIL_BUCKET')?.bucket_name || undefined;

  const wrangler = resolveWranglerInvoker(ROOT);
  const wranglerVer = runCapture(ROOT, wrangler.cmd, [...wrangler.prefix, '--version']);
  if (wranglerVer.status !== 0) {
    throw new DeployAbortError('Wrangler CLI is not available. Run "pnpm install" first.');
  }
  ok(`Wrangler ${wranglerVer.stdout.trim().split('\n')[0]}`);

  if (workersCi) {
    await runWorkersCiDeploy(baseConfig, wrangler, opts);
    return;
  }

  const hasApiToken = Boolean(process.env.CLOUDFLARE_API_TOKEN?.trim());
  const discoveredAccounts = await discoverCloudflareAuth(wrangler, {
    dryRun: opts.dryRun,
    interactive,
    hasApiToken,
  });

  let customDomain = opts.domain;
  let mailDomain = opts.mailDomain;
  let notifyEmail = opts.notifyEmail;
  let accountId = opts.accountId || process.env.CLOUDFLARE_ACCOUNT_ID?.trim() || undefined;

  if (interactive) {
    const resolvedAcct =
      accountId || (discoveredAccounts.length === 1 ? discoveredAccounts[0].id : undefined);
    const [activeZones, destRes] = hasApiToken
      ? await Promise.all([
          fetchActiveCloudflareZones(process.env.CLOUDFLARE_API_TOKEN.trim(), resolvedAcct),
          resolvedAcct
            ? fetchEmailDestinations(process.env.CLOUDFLARE_API_TOKEN.trim(), resolvedAcct)
            : Promise.resolve({ ok: false, items: [] }),
        ])
      : [[], { ok: false, items: [] }];
    const answers = await promptInteractiveConfig(
      opts,
      { workerName: defaultWorkerName, r2Bucket: defaultR2Bucket },
      discoveredAccounts,
      activeZones,
      destRes.items,
    );
    customDomain = answers.domain;
    mailDomain = answers.mailDomain;
    notifyEmail = answers.notifyEmail;
    accountId = answers.accountId || accountId;
  } else if (customDomain && !mailDomain) {
    mailDomain = resolveEffectiveDeployMailDomain(customDomain, mailDomain);
    if (mailDomain) ok(`Auto-derived mail routing domain from custom domain: ${mailDomain}`);
  }

  if (!accountId && discoveredAccounts.length === 1) {
    accountId = discoveredAccounts[0].id;
    ok(`Auto-discovered Cloudflare Account ID (${discoveredAccounts[0].name})`);
  } else if (!accountId && discoveredAccounts.length > 1 && !opts.dryRun) {
    throw new DeployAbortError(
      `Multiple Cloudflare accounts found (${discoveredAccounts.map((a) => `${a.name}:${a.id}`).join(', ')}). Pass --account-id <id> or set CLOUDFLARE_ACCOUNT_ID.`,
    );
  }

  const workerName = opts.workerName || defaultWorkerName;
  const r2Bucket = opts.r2Bucket || defaultR2Bucket;

  if (hasApiToken && !opts.dryRun && (customDomain || mailDomain)) {
    await checkCloudflareZoneAndEmail(
      process.env.CLOUDFLARE_API_TOKEN.trim(),
      customDomain,
      mailDomain,
    );
  }

  if (!opts.skipBuild) {
    heading('2. Building Web Console');
    const buildRes = await runStreaming(ROOT, 'pnpm', ['build:web']);
    if (buildRes.status !== 0) {
      throw new DeployAbortError('Web console build failed.');
    }
    ok('Web console assets built (apps/web/dist)');
  } else {
    const assetsDir = baseConfig.assets?.directory ? join(ROOT, baseConfig.assets.directory) : null;
    if (assetsDir && !hasBuiltWebAssets(assetsDir)) {
      throw new DeployAbortError(
        `Assets directory "${baseConfig.assets.directory}" is missing or empty (no index.html). Omit --skip-build or run "pnpm build:web" first.`,
      );
    }
    info('Skipping build (--skip-build)');
  }

  heading('3. Generating Deploy Configuration');
  const deployConfig = buildEphemeralWranglerConfig(baseConfig, {
    workerName,
    r2Bucket,
    accountId,
    customDomain,
    mailDomain,
  });

  const deployEnv = { ...process.env };
  if (accountId) deployEnv.CLOUDFLARE_ACCOUNT_ID = accountId;
  else delete deployEnv.CLOUDFLARE_ACCOUNT_ID;
  if (!deployEnv.CLOUDFLARE_API_TOKEN?.trim()) delete deployEnv.CLOUDFLARE_API_TOKEN;

  await withEphemeralWranglerConfig(
    EPHEMERAL_CONFIG_PATH,
    deployConfig,
    { keepConfig: opts.keepConfig },
    async () => {
      ok(
        `Generated ephemeral config ${c.dim('.wrangler.deploy.jsonc')} (tracked wrangler.jsonc untouched)`,
      );
      if (customDomain) {
        ok(
          `Custom Domain route configured: ${c.bold(customDomain)} (custom_domain: true, vars.APP_DOMAIN set)`,
        );
      } else {
        info('Deploying to *.workers.dev (pass --domain <host> anytime to bind a custom domain)');
      }
      if (mailDomain) {
        ok(`Default mail routing domain configured: vars.MAIL_DOMAIN=${mailDomain}`);
      }

      if (opts.dryRun) {
        await runDryRunDeploy({
          root: ROOT,
          wrangler,
          ephemeralConfigPath: EPHEMERAL_CONFIG_PATH,
          dryRunOutdir: DRY_RUN_OUTDIR,
          deployEnv,
          workerName,
          r2Bucket,
          customDomain,
          mailDomain,
        });
        return;
      }

      if (r2Bucket && !opts.skipR2) {
        provisionR2Bucket({ root: ROOT, wrangler, deployEnv, r2Bucket, accountId });
      } else if (!r2Bucket) {
        info(
          'R2 archival bucket not configured (optional) — skipping R2 provisioning (pass --r2-bucket <name> to enable)',
        );
      }

      const workersDevUrl = await deployWorker({
        root: ROOT,
        wrangler,
        ephemeralConfigPath: EPHEMERAL_CONFIG_PATH,
        deployEnv,
        accountId,
      });

      let provisionedSecretNames = [];
      let preservedSecretNames = [];
      if (!opts.skipSecrets) {
        const secretRes = provisionMissingSecrets({
          root: ROOT,
          wrangler,
          ephemeralConfigPath: EPHEMERAL_CONFIG_PATH,
          deployEnv,
          customDomain,
          mailDomain,
          vapidSubject: opts.vapidSubject,
        });
        provisionedSecretNames = secretRes.provisionedSecretNames;
        preservedSecretNames = secretRes.preservedSecretNames;
      }

      const primaryUrl = customDomain ? `https://${customDomain}` : workersDevUrl;
      let liveBaseUrl = primaryUrl;
      let smokeResult = null;
      if (!opts.skipVerify && primaryUrl) {
        heading('7. Verifying Live Deployment');
        smokeResult = await smokeCheckLiveUrl(primaryUrl);
        if (smokeResult.ok) {
          ok(`${primaryUrl}/healthz responded OK (Clavis v${smokeResult.version})`);
        } else {
          warn(
            `${primaryUrl}/healthz is not responding yet (Cloudflare Custom Domain TLS can take 30-60 seconds on first bind)`,
          );
          if (customDomain && workersDevUrl) {
            const fallbackSmoke = await smokeCheckLiveUrl(workersDevUrl);
            if (fallbackSmoke.ok) {
              ok(`Fallback ${workersDevUrl}/healthz responded OK (Clavis v${fallbackSmoke.version})`);
              smokeResult = fallbackSmoke;
              liveBaseUrl = workersDevUrl;
            }
          }
        }
      }

      let welcomeEmailResult = null;
      if (notifyEmail && primaryUrl && smokeResult?.ok) {
        welcomeEmailResult = await runAutoBootstrapAndHandover({
          notifyEmail,
          primaryUrl,
          liveBaseUrl,
          smokeResult,
          hasApiToken,
          accountId,
          interactive,
          adminEmailOption: opts.adminEmail,
          mailDomain,
        });
      }

      printCompletionSummary({
        customDomain,
        workersDevUrl,
        mailDomain,
        primaryUrl,
        workerName,
        r2Bucket,
        provisionedSecretNames,
        preservedSecretNames,
        smokeResult,
        welcomeEmailResult,
      });
    },
  );
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    if (error instanceof DeployAbortError) {
      if (error.exitCode === 0) {
        console.log(error.message);
      } else {
        fail(error.message);
      }
      process.exit(error.exitCode);
    }
    fail(error instanceof Error ? error.message : String(error));
    process.exit(1);
  });
}
