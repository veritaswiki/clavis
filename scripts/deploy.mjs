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
import { spawn, spawnSync } from 'node:child_process';
import { appendFileSync, existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { stdin as inputStream, stdout as outputStream } from 'node:process';
import { fileURLToPath } from 'node:url';
import {
  buildEphemeralWranglerConfig,
  buildGitHubMaskLines,
  computeMissingSecrets,
  deriveMailDomainFromCustomDomain,
  fetchActiveCloudflareZones,
  fetchEmailDestinations,
  formatDeployHelp,
  formatGitHubStepSummary,
  formatHandoverFailureRecovery,
  formatR2ActivationGuide,
  generateInitialAdminPassword,
  isGitHubActions,
  isR2NotEnabledError,
  isWorkersCi,
  parseAccountsFromWhoami,
  parseDeployArgs,
  parseJsonc,
  parseR2BucketNames,
  parseWorkersDevUrl,
  registerEmailDestination,
  resolveBootstrapAdminEmail,
  resolveEffectiveDeployMailDomain,
  resolveExistingSecretNames,
  resolveNotifyDestinationPlan,
  validateDeployDomain,
} from './deploy-lib.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BASE_WRANGLER_PATH = join(ROOT, 'wrangler.jsonc');
const EPHEMERAL_CONFIG_PATH = join(ROOT, '.wrangler.deploy.jsonc');
const DRY_RUN_OUTDIR = join(ROOT, '.wrangler', 'deploy-dry-run');

const useColor = outputStream.isTTY && !process.env.NO_COLOR;
const c = {
  bold: (s) => (useColor ? `\x1b[1m${s}\x1b[0m` : s),
  dim: (s) => (useColor ? `\x1b[2m${s}\x1b[0m` : s),
  green: (s) => (useColor ? `\x1b[32m${s}\x1b[0m` : s),
  yellow: (s) => (useColor ? `\x1b[33m${s}\x1b[0m` : s),
  red: (s) => (useColor ? `\x1b[31m${s}\x1b[0m` : s),
  cyan: (s) => (useColor ? `\x1b[36m${s}\x1b[0m` : s),
};

const ok = (msg) => console.log(`${c.green('✓')} ${msg}`);
const info = (msg) => console.log(`${c.cyan('•')} ${msg}`);
const warn = (msg) => console.log(`${c.yellow('!')} ${msg}`);
const fail = (msg) => console.error(`${c.red('✗')} ${msg}`);
const heading = (msg) => console.log(`\n${c.bold(msg)}`);

function writeGitHubStepSummary(payload) {
  const summaryPath = process.env.GITHUB_STEP_SUMMARY?.trim();
  if (!summaryPath) return;
  try {
    appendFileSync(summaryPath, formatGitHubStepSummary(payload), 'utf8');
  } catch (err) {
    warn(`Could not write GITHUB_STEP_SUMMARY: ${err instanceof Error ? err.message : String(err)}`);
  }
}

function runCapture(cmd, args, options = {}) {
  return spawnSync(cmd, args, {
    cwd: ROOT,
    encoding: 'utf8',
    env: options.env ?? process.env,
    input: options.input,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
}

function runStreaming(cmd, args, options = {}) {
  return new Promise((resolvePromise) => {
    const child = spawn(cmd, args, {
      cwd: ROOT,
      env: options.env ?? process.env,
      stdio: options.capture ? ['inherit', 'pipe', 'pipe'] : 'inherit',
    });
    let combined = '';
    if (options.capture) {
      child.stdout?.on('data', (chunk) => {
        const text = chunk.toString();
        combined += text;
        outputStream.write(text);
      });
      child.stderr?.on('data', (chunk) => {
        const text = chunk.toString();
        combined += text;
        process.stderr.write(text);
      });
    }
    child.on('close', (code) => {
      resolvePromise({ status: code ?? 1, output: combined });
    });
    child.on('error', (err) => {
      resolvePromise({ status: 1, output: combined, error: err });
    });
  });
}

function resolveWranglerInvoker() {
  const localBin = join(ROOT, 'node_modules', '.bin', process.platform === 'win32' ? 'wrangler.cmd' : 'wrangler');
  if (existsSync(localBin)) {
    return { cmd: localBin, prefix: [] };
  }
  return { cmd: 'pnpm', prefix: ['exec', 'wrangler'] };
}

async function checkCloudflareZoneAndEmail(token, domain, mailDomain) {
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/json',
  };

  async function findZone(hostname) {
    const check = validateDeployDomain(hostname, 'mail');
    if (!check.ok) return null;
    for (const candidate of check.zoneCandidates) {
      try {
        const res = await fetch(
          `https://api.cloudflare.com/client/v4/zones?name=${encodeURIComponent(candidate)}&status=active`,
          { headers, signal: AbortSignal.timeout(8000) },
        );
        if (!res.ok) return { permissionDenied: res.status === 401 || res.status === 403 };
        const data = await res.json();
        if (data?.success && Array.isArray(data.result) && data.result.length > 0) {
          return { zone: data.result[0] };
        }
      } catch {
        return null;
      }
    }
    return { zone: null };
  }

  if (domain) {
    const found = await findZone(domain);
    if (found?.zone) {
      ok(
        `Cloudflare zone "${found.zone.name}" is active — Custom Domain DNS & TLS for ${domain} will be created automatically`,
      );
    } else if (found?.permissionDenied) {
      info('API token does not have Zone:Read; skipping zone pre-check (Wrangler will validate during deploy)');
    } else if (found) {
      warn(
        `Zone for "${domain}" was not found as active in this Cloudflare account. Ensure the domain is added to Cloudflare DNS before binding.`,
      );
    }
  }

  if (mailDomain) {
    const found = await findZone(mailDomain);
    if (found?.zone?.id) {
      try {
        const res = await fetch(
          `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(found.zone.id)}/email/routing`,
          { headers, signal: AbortSignal.timeout(8000) },
        );
        if (res.ok) {
          const data = await res.json();
          if (data?.result?.enabled) {
            ok(`Cloudflare Email Routing is enabled on ${found.zone.name}`);
          } else {
            warn(
              `Cloudflare Email Routing is not enabled yet on ${found.zone.name}. Enable it and set Catch-all → Send to a Worker.`,
            );
          }
        }
      } catch {
        // Non-fatal diagnostic check
      }
    }
  }
}

async function smokeCheckLiveUrl(baseUrl) {
  const delays = [0, 3000, 6000];
  for (let attempt = 0; attempt < delays.length; attempt += 1) {
    if (delays[attempt] > 0) {
      await new Promise((r) => setTimeout(r, delays[attempt]));
    }
    try {
      const healthRes = await fetch(`${baseUrl}/healthz`, {
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(8000),
      });
      if (!healthRes.ok) continue;
      const health = await healthRes.json();
      if (health?.ok !== true) continue;

      const setupRes = await fetch(`${baseUrl}/api/v1/setup/status`, {
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(8000),
      });
      const setupJson = setupRes.ok ? await setupRes.json() : null;
      return {
        ok: true,
        version: health.version ?? 'unknown',
        setup: setupJson?.setup ?? null,
      };
    } catch {
      // Retry briefly while custom domain DNS / TLS activates
    }
  }
  return { ok: false, version: null, setup: null };
}

async function promptInteractiveConfig(
  opts,
  defaults,
  discoveredAccounts,
  activeZones = [],
  emailDestinations = [],
) {
  const rl = createInterface({ input: inputStream, output: outputStream });
  try {
    let accountId = opts.accountId || process.env.CLOUDFLARE_ACCOUNT_ID || '';
    if (!accountId && discoveredAccounts.length > 1) {
      heading('Select Cloudflare Account');
      discoveredAccounts.forEach((acc, idx) => {
        console.log(`  ${idx + 1}. ${acc.name} ${c.dim(`(${acc.id})`)}`);
      });
      while (!accountId) {
        const answer = (await rl.question(`Account [1-${discoveredAccounts.length}] (default 1): `)).trim();
        const index = answer === '' ? 0 : Number(answer) - 1;
        if (Number.isInteger(index) && index >= 0 && index < discoveredAccounts.length) {
          accountId = discoveredAccounts[index].id;
        } else {
          warn('Enter a valid account number.');
        }
      }
    }

    let domain = opts.domain;
    let selectedZoneName = null;
    if (domain === undefined && !opts.noDomain) {
      heading('Custom Domain (Optional)');
      console.log(
        c.dim(
          '  Bind your own domain (e.g. clavis.example.com) via Cloudflare Workers Custom Domains.\n' +
            '  DNS + TLS are provisioned automatically and *.workers.dev stays active as a fallback.',
        ),
      );
      if (activeZones.length > 0) {
        console.log('\n  Active Cloudflare zones:');
        activeZones.forEach((zone, idx) => {
          console.log(
            `    ${idx + 1}. ${c.bold(zone.name)} ${c.dim(`(app: clavis.${zone.name}, mail: ${zone.name})`)}`,
          );
        });
      }
      while (true) {
        const promptLabel =
          activeZones.length > 0
            ? `Pick zone [1-${activeZones.length}], type a custom domain, or press Enter for *.workers.dev: `
            : 'Custom app domain (press Enter to deploy to *.workers.dev): ';
        const raw = (await rl.question(promptLabel)).trim();
        if (!raw) {
          domain = undefined;
          break;
        }
        if (activeZones.length > 0 && /^\d+$/.test(raw)) {
          const idx = Number(raw) - 1;
          if (idx >= 0 && idx < activeZones.length) {
            selectedZoneName = activeZones[idx].name;
            while (true) {
              const prefixRaw = (
                await rl.question(
                  `Subdomain prefix for ${selectedZoneName} (Enter for "clavis" -> clavis.${selectedZoneName}, "@" for apex): `,
                )
              )
                .trim()
                .toLowerCase();
              const candidate =
                prefixRaw === ''
                  ? `clavis.${selectedZoneName}`
                  : prefixRaw === '@'
                    ? selectedZoneName
                    : prefixRaw === selectedZoneName || prefixRaw.endsWith(`.${selectedZoneName}`)
                      ? prefixRaw
                      : `${prefixRaw}.${selectedZoneName}`;
              const subCheck = validateDeployDomain(candidate, 'app');
              if (subCheck.ok) {
                domain = subCheck.hostname;
                ok(`Selected zone ${selectedZoneName} → app domain ${domain}`);
                break;
              }
              warn(subCheck.error);
            }
            break;
          }
          warn(`Enter a number between 1 and ${activeZones.length}, or type a full hostname.`);
          continue;
        }
        const check = validateDeployDomain(raw, 'app');
        if (check.ok) {
          domain = check.hostname;
          break;
        }
        warn(check.error);
      }
    }

    let mailDomain = opts.mailDomain;
    if (mailDomain === undefined) {
      const suggestedMail =
        selectedZoneName || (domain ? deriveMailDomainFromCustomDomain(domain) : null);
      const hint = suggestedMail
        ? `press Enter to use "${suggestedMail}", type another, or "none" to skip`
        : 'e.g. example.com — press Enter to configure later in /setup';
      while (true) {
        const raw = (await rl.question(`Email alias domain (${hint}): `)).trim();
        if (!raw) {
          mailDomain = suggestedMail ?? undefined;
          break;
        }
        if (raw.toLowerCase() === 'none' || raw === '-') {
          mailDomain = undefined;
          break;
        }
        const check = validateDeployDomain(raw, 'mail');
        if (check.ok) {
          mailDomain = check.hostname;
          break;
        }
        warn(check.error);
      }
    }

    let notifyEmail = opts.notifyEmail;
    if (notifyEmail === undefined && !opts.noNotify) {
      heading('Welcome Handover Email (Optional, $0 Cloudflare Email Routing)');
      const verifiedDestinations = emailDestinations.filter((d) => d.verified);
      if (verifiedDestinations.length > 0) {
        console.log('  Verified Cloudflare destination addresses (instant, no extra verification):');
        verifiedDestinations.forEach((d, idx) => {
          console.log(`    ${idx + 1}. ${c.bold(d.email)}`);
        });
      }
      const promptMsg =
        verifiedDestinations.length > 0
          ? `Handover email [1-${verifiedDestinations.length}], new email, or Enter to set up in /setup: `
          : 'Recipient email for initial admin credentials (Enter to skip and finish in /setup): ';
      while (true) {
        const raw = (await rl.question(promptMsg)).trim();
        if (!raw) {
          notifyEmail = undefined;
          break;
        }
        if (verifiedDestinations.length > 0 && /^\d+$/.test(raw)) {
          const idx = Number(raw) - 1;
          if (idx >= 0 && idx < verifiedDestinations.length) {
            notifyEmail = verifiedDestinations[idx].email;
            ok(`Selected verified handover email: ${notifyEmail}`);
            break;
          }
          warn(`Enter a number between 1 and ${verifiedDestinations.length}, or an email address.`);
          continue;
        }
        if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(raw)) {
          notifyEmail = raw.toLowerCase();
          break;
        }
        warn('Enter a valid email address or press Enter to skip.');
      }
    }

    heading('Deployment Plan');
    console.log(`  Worker name:    ${c.bold(opts.workerName || defaults.workerName)}`);
    console.log(`  R2 mail bucket: ${c.bold(opts.r2Bucket || defaults.r2Bucket)}`);
    console.log(
      `  App domain:     ${domain ? c.green(`https://${domain}`) + c.dim(' (+ *.workers.dev fallback)') : c.dim('*.workers.dev only')}`,
    );
    console.log(`  Mail domain:    ${mailDomain ? c.bold(mailDomain) : c.dim('configure later in /setup')}`);
    if (notifyEmail) console.log(`  Handover email: ${c.cyan(notifyEmail)}`);
    if (accountId) console.log(`  Account ID:     ${c.dim(accountId)}`);

    if (!opts.dryRun) {
      const confirm = (await rl.question('\nProceed with deployment? [Y/n]: ')).trim().toLowerCase();
      if (confirm === 'n' || confirm === 'no') {
        console.log('Deployment cancelled.');
        process.exit(0);
      }
    }

    return { accountId: accountId || undefined, domain, mailDomain, notifyEmail };
  } finally {
    rl.close();
  }
}

async function main() {
  let opts;
  try {
    opts = parseDeployArgs(process.argv.slice(2));
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err));
    process.exit(1);
  }

  if (opts.help) {
    console.log(formatDeployHelp());
    process.exit(0);
  }

  const workersCi = isWorkersCi(process.env);
  const interactive = Boolean(inputStream.isTTY && outputStream.isTTY && !opts.yes && !workersCi);
  if (!interactive && !opts.yes && !opts.dryRun && !workersCi) {
    fail(
      'Non-interactive terminal detected. Pass --yes to confirm a live deploy, or --dry-run to preview safely.',
    );
    process.exit(1);
  }

  console.log(
    c.bold('\nClavis Guided Deploy') +
      (workersCi ? c.cyan('  [WORKERS BUILDS]') : '') +
      (opts.dryRun ? c.yellow('  [DRY RUN]') : ''),
  );

  heading('1. Preflight Checks');
  const nodeMajor = Number(process.versions.node.split('.')[0]);
  if (!Number.isFinite(nodeMajor) || nodeMajor < 22) {
    fail(`Node.js >= 22 is required (detected ${process.versions.node})`);
    process.exit(1);
  }
  ok(`Node.js ${process.versions.node}`);

  if (!existsSync(BASE_WRANGLER_PATH)) {
    fail(`Base config not found at ${BASE_WRANGLER_PATH}`);
    process.exit(1);
  }
  const baseConfig = parseJsonc(readFileSync(BASE_WRANGLER_PATH, 'utf8'));
  const defaultWorkerName = baseConfig.name || 'clavis';
  const defaultR2Bucket =
    baseConfig.r2_buckets?.find((b) => b?.binding === 'MAIL_BUCKET')?.bucket_name || 'clavis-mail';

  const wrangler = resolveWranglerInvoker();
  const wranglerVer = runCapture(wrangler.cmd, [...wrangler.prefix, '--version']);
  if (wranglerVer.status !== 0) {
    fail('Wrangler CLI is not available. Run "pnpm install" first.');
    process.exit(1);
  }
  ok(`Wrangler ${wranglerVer.stdout.trim().split('\n')[0]}`);

  if (workersCi) {
    ok('Cloudflare Workers Builds detected (WORKERS_CI) — delegating to native wrangler deploy');
    const assetsDir = baseConfig.assets?.directory ? join(ROOT, baseConfig.assets.directory) : null;
    if (assetsDir && !existsSync(assetsDir)) {
      if (opts.skipBuild) {
        fail(
          `Assets directory "${baseConfig.assets.directory}" does not exist yet. Omit --skip-build or run "pnpm build:web" first.`,
        );
        process.exit(1);
      }
      heading('2. Building Web Console');
      const buildRes = await runStreaming('pnpm', ['build:web']);
      if (buildRes.status !== 0) {
        fail('Web console build failed.');
        process.exit(1);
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
    const deployRes = await runStreaming(wrangler.cmd, deployArgs);
    if (deployRes.status !== 0) {
      fail(opts.dryRun ? 'Wrangler dry-run failed.' : 'Wrangler deploy failed.');
      process.exit(1);
    }
    ok(opts.dryRun ? 'Workers Builds dry-run succeeded' : 'Worker deployed successfully');
    return;
  }

  const hasApiToken = Boolean(process.env.CLOUDFLARE_API_TOKEN?.trim());
  let discoveredAccounts = [];

  if (opts.dryRun && !hasApiToken) {
    const whoami = runCapture(wrangler.cmd, [...wrangler.prefix, 'whoami']);
    if (whoami.status === 0) {
      discoveredAccounts = parseAccountsFromWhoami(`${whoami.stdout}\n${whoami.stderr}`);
      ok('Cloudflare authentication detected (wrangler session)');
    } else {
      info('No Cloudflare login detected — continuing offline for --dry-run verification');
    }
  } else {
    let whoami = runCapture(wrangler.cmd, [...wrangler.prefix, 'whoami']);
    if (whoami.status !== 0 && !hasApiToken) {
      if (interactive) {
        warn('Not logged in to Cloudflare yet. Launching "wrangler login"...');
        const loginRes = await runStreaming(wrangler.cmd, [...wrangler.prefix, 'login']);
        if (loginRes.status !== 0) {
          fail('Cloudflare login failed. Set CLOUDFLARE_API_TOKEN or run "pnpm exec wrangler login".');
          process.exit(1);
        }
        whoami = runCapture(wrangler.cmd, [...wrangler.prefix, 'whoami']);
      } else {
        fail(
          'Cloudflare authentication required. Set CLOUDFLARE_API_TOKEN or run "pnpm exec wrangler login".',
        );
        process.exit(1);
      }
    }
    discoveredAccounts = parseAccountsFromWhoami(`${whoami.stdout}\n${whoami.stderr}`);
    ok(
      hasApiToken
        ? 'Cloudflare authentication detected (CLOUDFLARE_API_TOKEN)'
        : 'Cloudflare authentication detected (wrangler OAuth)',
    );
  }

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
    if (mailDomain) {
      ok(`Auto-derived mail routing domain from custom domain: ${mailDomain}`);
    }
  }

  if (!accountId && discoveredAccounts.length === 1) {
    accountId = discoveredAccounts[0].id;
    ok(`Auto-discovered Cloudflare Account ID (${discoveredAccounts[0].name})`);
  } else if (!accountId && discoveredAccounts.length > 1 && !opts.dryRun) {
    fail(
      `Multiple Cloudflare accounts found (${discoveredAccounts.map((a) => `${a.name}:${a.id}`).join(', ')}). Pass --account-id <id> or set CLOUDFLARE_ACCOUNT_ID.`,
    );
    process.exit(1);
  }

  const workerName = opts.workerName || defaultWorkerName;
  const r2Bucket = opts.r2Bucket || defaultR2Bucket;

  if (hasApiToken && !opts.dryRun && (customDomain || mailDomain)) {
    await checkCloudflareZoneAndEmail(process.env.CLOUDFLARE_API_TOKEN.trim(), customDomain, mailDomain);
  }

  if (!opts.skipBuild) {
    heading('2. Building Web Console');
    const buildRes = await runStreaming('pnpm', ['build:web']);
    if (buildRes.status !== 0) {
      fail('Web console build failed.');
      process.exit(1);
    }
    ok('Web console assets built (apps/web/dist)');
  } else {
    const assetsDir = baseConfig.assets?.directory ? join(ROOT, baseConfig.assets.directory) : null;
    if (assetsDir && !existsSync(assetsDir)) {
      fail(
        `Assets directory "${baseConfig.assets.directory}" does not exist yet. Omit --skip-build or run "pnpm build:web" first.`,
      );
      process.exit(1);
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
  if (accountId) {
    deployEnv.CLOUDFLARE_ACCOUNT_ID = accountId;
  } else {
    delete deployEnv.CLOUDFLARE_ACCOUNT_ID;
  }
  if (!deployEnv.CLOUDFLARE_API_TOKEN?.trim()) {
    delete deployEnv.CLOUDFLARE_API_TOKEN;
  }

  writeFileSync(EPHEMERAL_CONFIG_PATH, `${JSON.stringify(deployConfig, null, 2)}\n`, 'utf8');
  ok(
    `Generated ephemeral config ${c.dim('.wrangler.deploy.jsonc')} (tracked wrangler.jsonc untouched)`,
  );
  if (customDomain) {
    ok(`Custom Domain route configured: ${c.bold(customDomain)} (custom_domain: true, vars.APP_DOMAIN set)`);
  } else {
    info('Deploying to *.workers.dev (pass --domain <host> anytime to bind a custom domain)');
  }
  if (mailDomain) {
    ok(`Default mail routing domain configured: vars.MAIL_DOMAIN=${mailDomain}`);
  }

  try {
    if (opts.dryRun) {
      heading('4. Dry-Run Verification');
      info(`Would verify/create R2 bucket: ${r2Bucket}`);
      info(
        'Would inspect existing Worker secrets and provision ONLY missing keys (GATEWAY_KEK, VAPID_PUBLIC_KEY, VAPID_PRIVATE_KEY, VAPID_SUBJECT)',
      );
      const dryRunRes = await runStreaming(
        wrangler.cmd,
        [
          ...wrangler.prefix,
          'deploy',
          '--config',
          EPHEMERAL_CONFIG_PATH,
          '--dry-run',
          '--outdir',
          DRY_RUN_OUTDIR,
        ],
        { env: deployEnv },
      );
      if (dryRunRes.status !== 0) {
        fail('Wrangler dry-run failed.');
        process.exit(1);
      }
      heading('Dry-Run Summary');
      ok('Preflight, ephemeral domain config, and Worker bundle dry-run all succeeded.');
      console.log(`  Worker:        ${workerName}`);
      console.log(`  R2 bucket:     ${r2Bucket}`);
      console.log(`  Custom domain: ${customDomain ? `https://${customDomain}` : '(none — *.workers.dev)'}`);
      console.log(`  Mail domain:   ${mailDomain || '(configure in /setup)'}`);
      console.log('  Live changes:  none (--dry-run)');
      writeGitHubStepSummary({
        dryRun: true,
        workerName,
        r2Bucket,
        customDomain: customDomain || null,
        mailDomain: mailDomain || null,
      });
      return;
    }

    if (!opts.skipR2) {
      heading('4. Provisioning R2 Mail Bucket');
      const listRes = runCapture(wrangler.cmd, [...wrangler.prefix, 'r2', 'bucket', 'list'], {
        env: deployEnv,
      });
      const listCombined = `${listRes.stdout}\n${listRes.stderr}`;
      if (listRes.status !== 0 && isR2NotEnabledError(listCombined)) {
        fail(formatR2ActivationGuide(accountId));
        process.exit(1);
      }
      const existingBuckets = listRes.status === 0 ? parseR2BucketNames(listRes.stdout) : [];
      if (existingBuckets.includes(r2Bucket)) {
        ok(`R2 bucket "${r2Bucket}" already exists`);
      } else {
        info(`Creating R2 bucket "${r2Bucket}"...`);
        const createRes = runCapture(
          wrangler.cmd,
          [...wrangler.prefix, 'r2', 'bucket', 'create', r2Bucket],
          { env: deployEnv },
        );
        const combined = `${createRes.stdout}\n${createRes.stderr}`;
        if (createRes.status === 0 || /already exists/i.test(combined)) {
          ok(`R2 bucket "${r2Bucket}" is ready`);
        } else if (isR2NotEnabledError(combined)) {
          fail(formatR2ActivationGuide(accountId));
          process.exit(1);
        } else {
          fail(`Failed to create R2 bucket "${r2Bucket}":\n${combined.trim()}`);
          process.exit(1);
        }
      }
    }

    heading('5. Deploying Worker to Cloudflare');
    const deployRes = await runStreaming(
      wrangler.cmd,
      [...wrangler.prefix, 'deploy', '--config', EPHEMERAL_CONFIG_PATH],
      { env: deployEnv, capture: true },
    );
    if (deployRes.status !== 0) {
      if (isR2NotEnabledError(deployRes.output)) {
        fail(formatR2ActivationGuide(accountId));
      } else {
        fail('Wrangler deploy failed.');
      }
      process.exit(1);
    }
    const workersDevUrl = parseWorkersDevUrl(deployRes.output);
    ok('Worker deployed successfully');

    let provisionedSecretNames = [];
    let preservedSecretNames = [];
    if (!opts.skipSecrets) {
      heading('6. Provisioning Missing Secrets');
      const secretListRes = runCapture(
        wrangler.cmd,
        [...wrangler.prefix, 'secret', 'list', '--config', EPHEMERAL_CONFIG_PATH, '--format', 'json'],
        { env: deployEnv },
      );
      let existingSecretNames;
      try {
        existingSecretNames = resolveExistingSecretNames(secretListRes);
      } catch (err) {
        fail(err instanceof Error ? err.message : String(err));
        if (!opts.keepConfig && existsSync(EPHEMERAL_CONFIG_PATH)) {
          rmSync(EPHEMERAL_CONFIG_PATH, { force: true });
        }
        process.exit(1);
      }
      const plan = computeMissingSecrets(existingSecretNames, {
        customDomain,
        mailDomain,
        vapidSubject: opts.vapidSubject,
      });

      if (isGitHubActions(process.env)) {
        for (const maskLine of buildGitHubMaskLines(plan.toUpload)) {
          console.log(maskLine);
        }
      }

      for (const warning of plan.warnings) warn(warning);
      preservedSecretNames = plan.skipped;
      if (plan.skipped.length > 0) {
        ok(`Preserved existing secret(s): ${plan.skipped.join(', ')}`);
      }

      const missingKeys = Object.keys(plan.toUpload);
      if (missingKeys.length === 0) {
        ok('All required secrets are already configured');
      } else {
        info(`Uploading ${missingKeys.length} missing secret(s): ${missingKeys.join(', ')}`);
        const bulkRes = runCapture(
          wrangler.cmd,
          [...wrangler.prefix, 'secret', 'bulk', '--config', EPHEMERAL_CONFIG_PATH],
          {
            env: deployEnv,
            input: JSON.stringify(plan.toUpload),
          },
        );
        if (bulkRes.status !== 0) {
          fail(`Failed to upload secrets:\n${bulkRes.stderr || bulkRes.stdout}`);
          process.exit(1);
        }
        provisionedSecretNames = missingKeys;
        ok(`Provisioned missing secret(s): ${missingKeys.join(', ')}`);
      }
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
      heading('8. Auto-Bootstrap & Welcome Handover Email');
      if (smokeResult.setup?.ownerCreated) {
        ok('Owner account already initialized — skipping auto-bootstrap & handover email');
        welcomeEmailResult = { status: 'skipped_initialized' };
      } else {
        let verifiedTarget = notifyEmail === 'auto' ? null : notifyEmail;
        let readyToSend = Boolean(verifiedTarget);

        if (hasApiToken && accountId) {
          const apiToken = process.env.CLOUDFLARE_API_TOKEN.trim();
          const destList = await fetchEmailDestinations(apiToken, accountId);
          if (destList.ok) {
            const plan = resolveNotifyDestinationPlan(destList.items, notifyEmail);
            if (plan.action === 'ready') {
              verifiedTarget = plan.email;
              readyToSend = true;
              ok(`Verified Cloudflare destination ready: ${verifiedTarget}`);
            } else if (plan.action === 'none_verified') {
              readyToSend = false;
              warn(
                'No verified Cloudflare Email Routing destination address found for --notify-email=auto. Pass an explicit email address to trigger verification.',
              );
              welcomeEmailResult = {
                status: 'failed',
                error: 'No verified Cloudflare Email Routing destination address found',
              };
            } else if (plan.email) {
              verifiedTarget = plan.email;
              readyToSend = false;
              if (plan.needsRegistration) {
                const reg = await registerEmailDestination(apiToken, accountId, plan.email);
                if (reg.ok) {
                  info(
                    `Triggered Cloudflare Email Routing verification email to ${plan.email}.`,
                  );
                } else {
                  warn(`Could not register destination ${plan.email}: ${reg.error}`);
                }
              } else {
                info(`${plan.email} is pending Cloudflare Email Routing verification.`);
              }

              if (interactive) {
                info('Waiting up to 3 minutes for you to click the verification link in your inbox...');
                const deadline = Date.now() + 180_000;
                while (Date.now() < deadline) {
                  await new Promise((r) => setTimeout(r, 5000));
                  const recheck = await fetchEmailDestinations(apiToken, accountId);
                  if (recheck.ok && resolveNotifyDestinationPlan(recheck.items, plan.email).action === 'ready') {
                    readyToSend = true;
                    ok(`Verified ${plan.email}! Proceeding with handover email...`);
                    break;
                  }
                }
              }

              if (!readyToSend) {
                warn(
                  `Verification pending for ${plan.email}. Click the Cloudflare link in your inbox, then re-run deploy (owner was NOT created yet so re-running will send the handover email cleanly).`,
                );
                welcomeEmailResult = {
                  status: 'pending_verification',
                  to: plan.email,
                };
              }
            }
          } else if (notifyEmail === 'auto') {
            readyToSend = false;
            warn(
              'API token cannot read Email Routing destination addresses; pass an explicit verified email to --notify-email.',
            );
            welcomeEmailResult = {
              status: 'failed',
              error: 'Cannot list Cloudflare Email Routing destination addresses',
            };
          }
        } else if (notifyEmail === 'auto') {
          readyToSend = false;
          warn('--notify-email=auto requires CLOUDFLARE_API_TOKEN; pass an explicit verified email address.');
          welcomeEmailResult = {
            status: 'failed',
            error: '--notify-email=auto requires CLOUDFLARE_API_TOKEN',
          };
        }

        if (readyToSend && verifiedTarget) {
          const initialPassword = generateInitialAdminPassword();
          if (isGitHubActions(process.env)) {
            for (const maskLine of buildGitHubMaskLines([initialPassword])) {
              console.log(maskLine);
            }
          }
          const adminEmail = resolveBootstrapAdminEmail({
            adminEmail: opts.adminEmail,
            mailDomain: mailDomain || smokeResult.setup?.suggestedDomain || undefined,
            notifyEmail: verifiedTarget,
          });
          try {
            const setupBase = liveBaseUrl || primaryUrl;
            const setupRes = await fetch(`${setupBase}/api/v1/setup`, {
              method: 'POST',
              headers: {
                'Content-Type': 'application/json',
                Origin: new URL(setupBase).origin,
              },
              body: JSON.stringify({
                email: adminEmail,
                secret: initialPassword,
                ...(mailDomain ? { domain: mailDomain } : {}),
                notifyEmail: verifiedTarget,
                consoleUrl: primaryUrl,
              }),
              signal: AbortSignal.timeout(15000),
            });
            const setupBody = await setupRes.json().catch(() => null);
            if (setupRes.status === 201 && setupBody?.welcomeEmail?.sent) {
              ok(
                `Initialized admin (${adminEmail}) and sent handover email to ${verifiedTarget} (Vault passphrase will be set locally on first sign-in)`,
              );
              welcomeEmailResult = {
                status: 'sent',
                to: verifiedTarget,
                adminEmail,
              };
            } else if (setupRes.status === 201) {
              const errMsg = setupBody?.welcomeEmail?.error || 'SEND_EMAIL delivery failed';
              warn(`Admin account (${adminEmail}) created, but handover email failed: ${errMsg}`);
              for (const line of formatHandoverFailureRecovery({
                adminEmail,
                initialPassword,
                loginUrl: primaryUrl ? `${primaryUrl}/login` : '',
                error: errMsg,
                inCi: isGitHubActions(process.env),
              })) {
                console.error(line);
              }
              welcomeEmailResult = {
                status: 'failed',
                to: verifiedTarget,
                adminEmail,
                ownerCreated: true,
                error: errMsg,
              };
            } else {
              const errMsg = setupBody?.error?.message || `HTTP ${setupRes.status}`;
              warn(`Auto-bootstrap did not complete: ${errMsg}`);
              welcomeEmailResult = { status: 'failed', to: verifiedTarget, error: errMsg };
            }
          } catch (err) {
            const errMsg = err instanceof Error ? err.message : String(err);
            warn(`Auto-bootstrap request failed: ${errMsg}`);
            let ownerCreatedAfterError = false;
            try {
              const setupBase = liveBaseUrl || primaryUrl;
              const statusRes = await fetch(`${setupBase}/api/v1/setup/status`, {
                signal: AbortSignal.timeout(5000),
              });
              const statusBody = await statusRes.json().catch(() => null);
              ownerCreatedAfterError = Boolean(statusBody?.setup?.ownerCreated);
            } catch {
              // Status recheck failed; leave ownerCreatedAfterError false.
            }
            if (ownerCreatedAfterError) {
              for (const line of formatHandoverFailureRecovery({
                adminEmail,
                initialPassword,
                loginUrl: primaryUrl ? `${primaryUrl}/login` : '',
                error: errMsg,
                inCi: isGitHubActions(process.env),
              })) {
                console.error(line);
              }
            }
            welcomeEmailResult = {
              status: 'failed',
              to: verifiedTarget,
              ...(ownerCreatedAfterError ? { adminEmail, ownerCreated: true } : {}),
              error: errMsg,
            };
          }
        }
      }
    }

    heading('Deployment Complete');
    if (customDomain) {
      console.log(`  Custom URL:    ${c.green(`https://${customDomain}`)}`);
    }
    if (workersDevUrl) {
      console.log(`  workers.dev:   ${c.cyan(workersDevUrl)}`);
    }
    if (mailDomain) {
      console.log(`  Mail domain:   ${c.bold(mailDomain)}`);
    }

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
  } finally {
    if (!opts.keepConfig && existsSync(EPHEMERAL_CONFIG_PATH)) {
      rmSync(EPHEMERAL_CONFIG_PATH, { force: true });
    }
  }
}

main().catch((error) => {
  fail(error instanceof Error ? error.message : String(error));
  process.exit(1);
});
