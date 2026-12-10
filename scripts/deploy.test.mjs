import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { findCycles, parseModuleAst, relPath, walkFiles } from './arch/graph.mjs';
import { resolveBuildSteps } from './build.mjs';
import { evaluateWranglerWhoami } from './deploy.mjs';
import { parseDeployArgs } from './deploy/args.mjs';
import {
  deriveMailDomainFromCustomDomain,
  resolveEffectiveDeployMailDomain,
  suggestSubdomainPrefixForZone,
  validateDeployDomain,
} from './deploy/domain.mjs';
import {
  formatGitHubStepSummary,
  formatHandoverFailureRecovery,
} from './deploy/format.mjs';
import { DeployAbortError, withEphemeralWranglerConfig } from './deploy/io.mjs';
import {
  buildGitHubMaskLines,
  computeMissingSecrets,
  generateInitialAdminPassword,
  generateVapidKeyPair,
  isGitHubActions,
  isWorkersCi,
  parseSecretNames,
  resolveBootstrapAdminEmail,
  resolveExistingSecretNames,
  resolveNotifyDestinationPlan,
} from './deploy/secrets-plan.mjs';
import {
  CLOUDFLARE_R2_DASHBOARD_URL,
  buildEphemeralWranglerConfig,
  formatR2ActivationGuide,
  isR2NotEnabledError,
  parseAccountsFromWhoami,
  parseR2BucketNames,
  parseWorkersDevUrl,
} from './deploy/wrangler-config.mjs';
import {
  cloudflareApiFetch,
  fetchEmailDestinations,
  lookupActiveZoneByName,
  parseActiveZonesResponse,
  parseEmailDestinationsResponse,
  registerEmailDestination,
} from './lib/cloudflare-api.mjs';
import { parseJsonc, stripJsonc } from './lib/jsonc.mjs';
import { verifyReleaseTag } from './verify-release-tag.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

test('validateDeployDomain canonicalizes valid domains and rejects invalid hosts', () => {
  const valid = validateDeployDomain('  Clavis.Example.COM. ', 'app');
  assert.equal(valid.ok, true);
  assert.equal(valid.hostname, 'clavis.example.com');
  assert.equal(valid.registrableDomain, 'example.com');
  assert.deepEqual(valid.zoneCandidates, ['clavis.example.com', 'example.com']);

  const coUk = validateDeployDomain('vault.corp.co.uk', 'app');
  assert.equal(coUk.ok, true);
  assert.equal(coUk.registrableDomain, 'corp.co.uk');
  assert.deepEqual(coUk.zoneCandidates, ['vault.corp.co.uk', 'corp.co.uk']);

  for (const bad of [
    '',
    'https://clavis.example.com',
    'clavis.example.com:443',
    'clavis.example.com/path',
    '*.example.com',
    '127.0.0.1',
    'localhost',
    'clavis.local',
    'co.uk',
    'clavis.demo.workers.dev',
  ]) {
    const res = validateDeployDomain(bad, 'app');
    assert.equal(res.ok, false, `expected "${bad}" to be rejected`);
  }
});

test('parseDeployArgs parses flags cleanly and rejects invalid combinations', () => {
  const parsed = parseDeployArgs([
    '--',
    '--domain',
    'Clavis.Example.com',
    '--mail-domain=Example.com',
    '--worker-name',
    'clavis-prod',
    '--r2-bucket',
    'clavis-mail-prod',
    '--account-id',
    '0123456789abcdef0123456789abcdef',
    '--dry-run',
    '--yes',
    '--skip-build',
  ]);
  assert.equal(parsed.domain, 'clavis.example.com');
  assert.equal(parsed.mailDomain, 'example.com');
  assert.equal(parsed.workerName, 'clavis-prod');
  assert.equal(parsed.r2Bucket, 'clavis-mail-prod');
  assert.equal(parsed.accountId, '0123456789abcdef0123456789abcdef');
  assert.equal(parsed.dryRun, true);
  assert.equal(parsed.yes, true);
  assert.equal(parsed.skipBuild, true);

  assert.throws(() => parseDeployArgs(['--domain', 'clavis.example.com', '--no-domain']));
  assert.throws(() => parseDeployArgs(['--domain', 'https://clavis.example.com']));
  assert.throws(() => parseDeployArgs(['--account-id', 'not-hex']));
  assert.throws(() => parseDeployArgs(['--unknown-flag']));
});

test('buildEphemeralWranglerConfig injects custom_domain route and vars without mutating base or leaking secrets', () => {
  const base = parseJsonc(readFileSync(join(ROOT, 'wrangler.jsonc'), 'utf8'));
  const snapshot = JSON.stringify(base);

  // Default wrangler.jsonc omits r2_buckets so fresh Cloudflare accounts never hit R2 Error 10042.
  assert.equal(base.r2_buckets, undefined, 'default wrangler.jsonc must omit r2_buckets');

  const withoutR2 = buildEphemeralWranglerConfig(base, {
    workerName: 'clavis-no-r2',
  });
  assert.equal(
    withoutR2.r2_buckets,
    undefined,
    'ephemeral config must omit r2_buckets when --r2-bucket is not specified',
  );

  const generated = buildEphemeralWranglerConfig(
    {
      ...base,
      vars: { ...base.vars, GATEWAY_KEK: 'should-be-stripped', CLOUDFLARE_API_TOKEN: 'should-be-stripped' },
    },
    {
      workerName: 'clavis-custom',
      r2Bucket: 'custom-mail-bucket',
      accountId: '0123456789abcdef0123456789abcdef',
      customDomain: 'clavis.example.com',
      mailDomain: 'example.com',
    },
  );

  assert.equal(JSON.stringify(base), snapshot, 'base config must not be mutated');
  assert.equal(generated.name, 'clavis-custom');
  assert.equal(generated.account_id, '0123456789abcdef0123456789abcdef');
  assert.equal(generated.workers_dev, true);
  assert.deepEqual(generated.routes, [{ pattern: 'clavis.example.com', custom_domain: true }]);
  assert.deepEqual(generated.r2_buckets, [
    { binding: 'MAIL_BUCKET', bucket_name: 'custom-mail-bucket' },
  ]);
  assert.equal(generated.vars.APP_DOMAIN, 'clavis.example.com');
  assert.equal(generated.vars.MAIL_DOMAIN, 'example.com');
  assert.equal(generated.vars.CLOUDFLARE_API_TOKEN, undefined);
  assert.equal(generated.vars.GATEWAY_KEK, undefined);
});

test('computeMissingSecrets NEVER overwrites existing secrets and generates valid P-256 VAPID keys', () => {
  // Fresh deploy: all 4 secrets generated (GATEWAY_KEK + 3 VAPID keys)
  const fresh = computeMissingSecrets([], {
    customDomain: 'clavis.example.com',
    mailDomain: 'example.com',
  });
  assert.deepEqual(fresh.skipped, []);
  assert.equal(fresh.warnings.length, 0);
  assert.ok(fresh.toUpload.GATEWAY_KEK.length >= 32);
  assert.equal(fresh.toUpload.SETUP_TOKEN, undefined);
  assert.equal(fresh.toUpload.VAPID_SUBJECT, 'mailto:noreply@example.com');

  const pubBytes = Buffer.from(fresh.toUpload.VAPID_PUBLIC_KEY, 'base64url');
  const privBytes = Buffer.from(fresh.toUpload.VAPID_PRIVATE_KEY, 'base64url');
  assert.equal(pubBytes.length, 65);
  assert.equal(pubBytes[0], 0x04);
  assert.equal(privBytes.length, 32);

  // Existing deployment: preserve GATEWAY_KEK
  const partial = computeMissingSecrets(['GATEWAY_KEK'], {
    customDomain: 'clavis.example.com',
  });
  assert.deepEqual(partial.skipped, ['GATEWAY_KEK']);
  assert.equal(partial.toUpload.GATEWAY_KEK, undefined);
  assert.ok(partial.toUpload.VAPID_PUBLIC_KEY);
  assert.ok(partial.toUpload.VAPID_PRIVATE_KEY);
  assert.equal(partial.toUpload.VAPID_SUBJECT, 'mailto:noreply@clavis.example.com');

  // Partial VAPID state: never overwrite the existing half
  const halfVapid = computeMissingSecrets(['GATEWAY_KEK', 'VAPID_PUBLIC_KEY', 'VAPID_SUBJECT']);
  assert.equal(Object.keys(halfVapid.toUpload).length, 0);
  assert.equal(halfVapid.warnings.length, 1);

  // Direct VAPID keypair sanity
  const pair = generateVapidKeyPair();
  assert.equal(Buffer.from(pair.publicKey, 'base64url').length, 65);
  assert.equal(Buffer.from(pair.privateKey, 'base64url').length, 32);
});

test('wrangler output parsers handle whoami, r2 list, secret list, and deploy URLs', () => {
  const whoamiOut = `
┌────────────────────┬──────────────────────────────────┐
│ Account Name       │ Account ID                       │
├────────────────────┼──────────────────────────────────┤
│ Personal Cloud     │ 0123456789abcdef0123456789abcdef │
│ Staging Team       │ fedcba9876543210fedcba9876543210 │
└────────────────────┴──────────────────────────────────┘`;
  assert.deepEqual(parseAccountsFromWhoami(whoamiOut), [
    { name: 'Personal Cloud', id: '0123456789abcdef0123456789abcdef' },
    { name: 'Staging Team', id: 'fedcba9876543210fedcba9876543210' },
  ]);

  assert.deepEqual(
    parseR2BucketNames('name: clavis-mail\ncreation_date: 2026-01-01\nname: backups\n'),
    ['clavis-mail', 'backups'],
  );

  assert.deepEqual(
    parseSecretNames('[{"name":"GATEWAY_KEK","type":"secret_text"},{"name":"VAPID_PUBLIC_KEY"}]'),
    ['GATEWAY_KEK', 'VAPID_PUBLIC_KEY'],
  );

  assert.equal(
    parseWorkersDevUrl('Published clavis (1.2s)\n  https://clavis.demo.workers.dev\n'),
    'https://clavis.demo.workers.dev',
  );
});

test('scripts/deploy.mjs --help and --dry-run work cleanly and clean up ephemeral config', () => {
  const help = spawnSync(process.execPath, [join(ROOT, 'scripts/deploy.mjs'), '--help'], {
    cwd: ROOT,
    encoding: 'utf8',
  });
  assert.equal(help.status, 0);
  assert.match(help.stdout, /--domain/);
  assert.match(help.stdout, /--dry-run/);

  const dryRunArgs = [
    join(ROOT, 'scripts/deploy.mjs'),
    '--domain',
    'clavis.example.com',
    '--mail-domain',
    'example.com',
    '--dry-run',
    '--yes',
  ];
  if (existsSync(join(ROOT, 'apps/web/dist'))) {
    dryRunArgs.push('--skip-build');
  }
  const dryRun = spawnSync(process.execPath, dryRunArgs, {
    cwd: ROOT,
    encoding: 'utf8',
    env: { ...process.env, CLOUDFLARE_API_TOKEN: '', CLOUDFLARE_ACCOUNT_ID: '' },
  });
  assert.equal(dryRun.status, 0, `dry-run failed:\n${dryRun.stdout}\n${dryRun.stderr}`);
  assert.match(dryRun.stdout, /custom_domain: true/);
  assert.match(dryRun.stdout, /R2 archival bucket: disabled \(optional/);
  assert.match(dryRun.stdout, /Dry-Run Summary/);
  assert.equal(
    existsSync(join(ROOT, '.wrangler.deploy.jsonc')),
    false,
    'ephemeral deploy config must be cleaned up automatically',
  );

  // Explicit --r2-bucket opts into R2 bucket provisioning in dry-run
  const r2DryRunArgs = [...dryRunArgs, '--r2-bucket', 'custom-mail-bucket'];
  const r2DryRun = spawnSync(process.execPath, r2DryRunArgs, {
    cwd: ROOT,
    encoding: 'utf8',
    env: { ...process.env, CLOUDFLARE_API_TOKEN: '', CLOUDFLARE_ACCOUNT_ID: '' },
  });
  assert.equal(r2DryRun.status, 0, `r2 dry-run failed:\n${r2DryRun.stdout}\n${r2DryRun.stderr}`);
  assert.match(r2DryRun.stdout, /Would verify\/create R2 bucket: custom-mail-bucket/);
  assert.match(r2DryRun.stdout, /R2 bucket:\s+custom-mail-bucket/);

  // Non-interactive live invocation without --yes or --dry-run must refuse safely
  const guarded = spawnSync(process.execPath, [join(ROOT, 'scripts/deploy.mjs')], {
    cwd: ROOT,
    encoding: 'utf8',
    env: { ...process.env, CLOUDFLARE_API_TOKEN: '', WORKERS_CI: '' },
  });
  assert.notEqual(guarded.status, 0);
  assert.match(guarded.stderr, /Non-interactive terminal detected/);
});

test('CI environment detection, secret masking, and Job Summary formatting', () => {
  assert.equal(isWorkersCi({ WORKERS_CI: '1' }), true);
  assert.equal(isWorkersCi({ WORKERS_CI: 'true' }), true);
  assert.equal(isWorkersCi({ WORKERS_CI: '0' }), false);
  assert.equal(isWorkersCi({}), false);

  assert.equal(isGitHubActions({ GITHUB_ACTIONS: 'true' }), true);
  assert.equal(isGitHubActions({ GITHUB_ACTIONS: 'TRUE' }), true);
  assert.equal(isGitHubActions({ GITHUB_ACTIONS: 'false' }), false);
  assert.equal(isGitHubActions({}), false);

  const maskLines = buildGitHubMaskLines({
    GATEWAY_KEK: 'super-secret-kek-value-abcdef123456',
    VAPID_PRIVATE_KEY: 'super-secret-vapid-value-1234567890',
    DUP: 'super-secret-kek-value-abcdef123456',
    EMPTY: '   ',
  });
  assert.deepEqual(maskLines, [
    '::add-mask::super-secret-kek-value-abcdef123456',
    '::add-mask::super-secret-vapid-value-1234567890',
  ]);

  const liveSummary = formatGitHubStepSummary({
    dryRun: false,
    workerName: 'clavis-prod',
    r2Bucket: 'clavis-mail-prod',
    customDomain: 'clavis.example.com',
    workersDevUrl: 'https://clavis-prod.example.workers.dev',
    mailDomain: 'example.com',
    provisionedSecrets: ['GATEWAY_KEK', 'VAPID_PRIVATE_KEY'],
    preservedSecrets: ['VAPID_PUBLIC_KEY'],
    healthOk: true,
    healthVersion: '0.1.2',
    setupPending: true,
  });
  assert.match(liveSummary, /https:\/\/clavis\.example\.com/);
  assert.match(liveSummary, /https:\/\/clavis-prod\.example\.workers\.dev/);
  assert.match(liveSummary, /`clavis-prod`/);
  assert.match(liveSummary, /`GATEWAY_KEK`, `VAPID_PRIVATE_KEY`/);
  assert.match(liveSummary, /https:\/\/clavis\.example\.com\/setup/);
  assert.match(liveSummary, /Email preview/);

  const noR2Summary = formatGitHubStepSummary({
    dryRun: true,
    workerName: 'clavis',
    r2Bucket: null,
  });
  assert.match(noR2Summary, /R2 Mail Bucket \| _\(disabled — optional/);
});

test('scripts/deploy.mjs supports WORKERS_CI=1 and writes GITHUB_STEP_SUMMARY on dry-run', () => {
  const workersCiRun = spawnSync(
    process.execPath,
    [join(ROOT, 'scripts/deploy.mjs'), '--dry-run'],
    {
      cwd: ROOT,
      encoding: 'utf8',
      env: { ...process.env, WORKERS_CI: '1', CLOUDFLARE_API_TOKEN: '', CLOUDFLARE_ACCOUNT_ID: '' },
    },
  );
  assert.equal(
    workersCiRun.status,
    0,
    `WORKERS_CI dry-run failed:\n${workersCiRun.stdout}\n${workersCiRun.stderr}`,
  );
  assert.match(workersCiRun.stdout, /WORKERS_CI/);
  assert.match(workersCiRun.stdout, /Workers Builds dry-run succeeded/);
  assert.equal(existsSync(join(ROOT, '.wrangler.deploy.jsonc')), false);

  const tmpDir = mkdtempSync(join(tmpdir(), 'clavis-gh-summary-'));
  const summaryPath = join(tmpDir, 'summary.md');
  try {
    const args = [
      join(ROOT, 'scripts/deploy.mjs'),
      '--domain',
      'clavis.example.com',
      '--mail-domain',
      'example.com',
      '--dry-run',
      '--yes',
    ];
    if (existsSync(join(ROOT, 'apps/web/dist'))) {
      args.push('--skip-build');
    }
    const ghRun = spawnSync(process.execPath, args, {
      cwd: ROOT,
      encoding: 'utf8',
      env: {
        ...process.env,
        WORKERS_CI: '',
        GITHUB_ACTIONS: 'true',
        GITHUB_STEP_SUMMARY: summaryPath,
        CLOUDFLARE_API_TOKEN: '',
        CLOUDFLARE_ACCOUNT_ID: '',
      },
    });
    assert.equal(ghRun.status, 0, `GitHub dry-run failed:\n${ghRun.stdout}\n${ghRun.stderr}`);
    const summaryContent = readFileSync(summaryPath, 'utf8');
    assert.match(summaryContent, /Clavis Deploy — Dry Run/);
    assert.match(summaryContent, /clavis\.example\.com/);
    assert.match(summaryContent, /example\.com/);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('GitHub Actions deploy workflow enforces workflow_dispatch, minimal permissions, and zero raw input shell interpolation', () => {
  const workflowPath = join(ROOT, '.github/workflows/deploy.yml');
  assert.equal(existsSync(workflowPath), true, '.github/workflows/deploy.yml must exist');
  const yaml = readFileSync(workflowPath, 'utf8');

  // Trigger must be workflow_dispatch only
  const onSection = yaml.match(/^on:\n([\s\S]*?)^\S/m)?.[1] ?? '';
  assert.match(onSection, /^\s+workflow_dispatch:/m);
  assert.doesNotMatch(onSection, /^\s+(push|pull_request|schedule):/m);

  // Required inputs
  for (const inputName of [
    'custom_domain',
    'mail_domain',
    'notify_email',
    'admin_email',
    'worker_name',
    'r2_bucket',
    'dry_run',
  ]) {
    assert.match(yaml, new RegExp(`^\\s+${inputName}:`, 'm'), `missing workflow input ${inputName}`);
  }

  // Minimal permissions & concurrency
  assert.match(yaml, /^permissions:\n\s+contents:\s*read/m);
  assert.match(yaml, /^concurrency:\n\s+group:\s*cloudflare-deploy\n\s+cancel-in-progress:\s*false/m);

  // pnpm/action-setup@v4 must inherit packageManager without specifying with.version
  assert.match(yaml, /uses:\s*pnpm\/action-setup@v4/);
  assert.doesNotMatch(yaml, /uses:\s*pnpm\/action-setup@v4\n\s+with:\n[\s\S]*?\bversion:/);

  // Scan every run: block (single-line or folded/literal multiline) for unsafe ${{ inputs.* }} / ${{ secrets.* }} interpolation
  const lines = yaml.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const match = lines[i].match(/^(\s*)run:\s*(.*)$/);
    if (!match) continue;
    const baseIndent = match[1].length;
    const inlineBody = match[2].trim();
    const runLines = [];
    if (inlineBody === '|' || inlineBody === '>' || inlineBody === '|-' || inlineBody === '>-') {
      for (let j = i + 1; j < lines.length; j += 1) {
        const line = lines[j];
        if (line.trim() === '') {
          runLines.push(line);
          continue;
        }
        const indent = line.match(/^(\s*)/)[1].length;
        if (indent <= baseIndent) break;
        runLines.push(line);
      }
    } else {
      runLines.push(inlineBody);
    }
    const runBlock = runLines.join('\n');
    assert.doesNotMatch(
      runBlock,
      /\$\{\{\s*(inputs|github\.event\.inputs|secrets)\./,
      `Unsafe raw expression interpolation inside run: block:\n${runBlock}`,
    );
  }
});

test('Cloudflare Deploy Button metadata (.dev.vars.example, package.json, README.md, build.mjs) is zero-friction and consistent', () => {
  const devVars = readFileSync(join(ROOT, '.dev.vars.example'), 'utf8');
  const activeKeys = new Map();
  for (const rawLine of devVars.split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    assert.notEqual(eq, -1, `Invalid line in .dev.vars.example: ${line}`);
    activeKeys.set(line.slice(0, eq).trim(), line.slice(eq + 1).trim());
  }
  assert.equal(
    activeKeys.size,
    0,
    '.dev.vars.example must not declare mandatory active secret prompts so Deploy to Cloudflare works with zero manual secret inputs',
  );
  assert.match(devVars, /#\s*GATEWAY_KEK=/, '.dev.vars.example should keep GATEWAY_KEK documented as optional hardening');

  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  assert.ok(pkg.cloudflare?.bindings?.MAIL_BUCKET?.description);
  assert.ok(pkg.cloudflare?.bindings?.GATEWAY_KEK?.description);
  assert.equal(pkg.scripts?.build, 'node scripts/build.mjs');
  assert.deepEqual(resolveBuildSteps({ WORKERS_CI: '1' }), ['build:web']);
  assert.deepEqual(resolveBuildSteps({}), [
    'build:web',
    'build:extension',
    'build:cli',
    'build:varlock-plugin',
    'build:worker',
  ]);

  const readme = readFileSync(join(ROOT, 'README.md'), 'utf8');
  assert.match(readme, /docs\/assets\/clavis-arch-light\.svg/);
  assert.match(readme, /docs\/assets\/clavis-arch-dark\.svg/);
  assert.doesNotMatch(readme, /your-org\/clavis/);
});

test('deploy domain auto-derivation and active Cloudflare zone parsing', () => {
  assert.equal(deriveMailDomainFromCustomDomain('clavis.example.com'), 'example.com');
  assert.equal(deriveMailDomainFromCustomDomain('id.example.co.uk'), 'example.co.uk');
  assert.equal(deriveMailDomainFromCustomDomain('example.com'), 'example.com');
  assert.equal(deriveMailDomainFromCustomDomain('clavis.demo.workers.dev'), null);

  assert.equal(resolveEffectiveDeployMailDomain('clavis.example.com', undefined), 'example.com');
  assert.equal(
    resolveEffectiveDeployMailDomain('clavis.example.com', 'mail.example.com'),
    'mail.example.com',
  );
  assert.equal(resolveEffectiveDeployMailDomain(undefined, undefined), undefined);

  const zones = parseActiveZonesResponse({
    success: true,
    result: [
      { id: 'z2', name: 'Example.Com' },
      { id: 'z1', name: 'alpha.dev' },
      { id: 'z2-dup', name: 'example.com' },
    ],
  });
  assert.deepEqual(zones, [
    { id: 'z1', name: 'alpha.dev' },
    { id: 'z2', name: 'example.com' },
  ]);

  // Dry-run with --domain only must auto-derive root mail domain
  const args = [
    join(ROOT, 'scripts/deploy.mjs'),
    '--domain',
    'clavis.example.com',
    '--dry-run',
    '--yes',
  ];
  if (existsSync(join(ROOT, 'apps/web/dist'))) {
    args.push('--skip-build');
  }
  const res = spawnSync(process.execPath, args, {
    cwd: ROOT,
    encoding: 'utf8',
    env: { ...process.env, CLOUDFLARE_API_TOKEN: '', CLOUDFLARE_ACCOUNT_ID: '' },
  });
  assert.equal(res.status, 0, `dry-run failed:\n${res.stdout}\n${res.stderr}`);
  assert.match(res.stdout, /Auto-derived mail routing domain from custom domain: example\.com/);
  assert.match(res.stdout, /Mail domain:\s+example\.com/);
});

test('zero-cost welcome handover email destination planning, args, and summary formatting', () => {
  const parsed = parseDeployArgs([
    '--domain',
    'clavis.example.com',
    '--notify-email',
    'AUTO',
    '--admin-email',
    'Owner@Example.Com',
    '--yes',
  ]);
  assert.equal(parsed.notifyEmail, 'auto');
  assert.equal(parsed.adminEmail, 'owner@example.com');

  assert.throws(() => parseDeployArgs(['--notify-email', 'not-an-email']), /Invalid --notify-email/);
  assert.throws(
    () => parseDeployArgs(['--notify-email', 'a@b.com', '--no-notify']),
    /Cannot combine --notify-email with --no-notify/,
  );

  const destinations = parseEmailDestinationsResponse({
    success: true,
    result: [
      { id: 'u1', email: 'pending@example.com', verified: null },
      { id: 'v2', email: 'second@example.org', verified: '2025-01-01T00:00:00Z' },
      { id: 'v1', email: 'first@example.org', verified: '2024-01-01T00:00:00Z' },
    ],
  });
  assert.deepEqual(
    destinations.map((d) => [d.email, d.verified]),
    [
      ['first@example.org', true],
      ['second@example.org', true],
      ['pending@example.com', false],
    ],
  );

  assert.deepEqual(resolveNotifyDestinationPlan(destinations, 'auto'), {
    action: 'ready',
    email: 'first@example.org',
    needsRegistration: false,
  });
  assert.deepEqual(resolveNotifyDestinationPlan([], 'auto'), {
    action: 'none_verified',
    email: null,
    needsRegistration: false,
  });
  assert.deepEqual(resolveNotifyDestinationPlan(destinations, 'SECOND@example.org'), {
    action: 'ready',
    email: 'second@example.org',
    needsRegistration: false,
  });
  assert.deepEqual(resolveNotifyDestinationPlan(destinations, 'pending@example.com'), {
    action: 'await_verification',
    email: 'pending@example.com',
    needsRegistration: false,
  });
  assert.deepEqual(resolveNotifyDestinationPlan(destinations, 'brandnew@example.com'), {
    action: 'register_and_verify',
    email: 'brandnew@example.com',
    needsRegistration: true,
  });

  const pw1 = generateInitialAdminPassword();
  const pw2 = generateInitialAdminPassword();
  assert.ok(pw1.length >= 16);
  assert.notEqual(pw1, pw2);
  assert.equal(
    resolveBootstrapAdminEmail({ adminEmail: undefined, mailDomain: 'example.com', notifyEmail: 'x@y.com' }),
    'admin@example.com',
  );
  assert.equal(
    resolveBootstrapAdminEmail({ adminEmail: 'me@example.com', mailDomain: 'example.com', notifyEmail: 'x@y.com' }),
    'me@example.com',
  );

  const sentSummary = formatGitHubStepSummary({
    dryRun: false,
    customDomain: 'clavis.example.com',
    mailDomain: 'example.com',
    welcomeEmail: { status: 'sent', to: 'owner@example.org', adminEmail: 'admin@example.com' },
  });
  assert.match(sentSummary, /Sent to `owner@example\.org`/);
  assert.match(sentSummary, /admin@example\.com/);

  const pendingSummary = formatGitHubStepSummary({
    dryRun: false,
    customDomain: 'clavis.example.com',
    mailDomain: 'example.com',
    welcomeEmail: { status: 'pending_verification', to: 'new@example.com' },
  });
  assert.match(pendingSummary, /Verification link sent to `new@example\.com`/);

  // Handover failure after owner creation must surface credentials locally and withhold them in CI
  const localRecovery = formatHandoverFailureRecovery({
    adminEmail: 'admin@example.com',
    initialPassword: 'TempRecovery!Password2026',
    loginUrl: 'https://clavis.example.com/login',
    error: 'SEND_EMAIL destination unverified',
    inCi: false,
  }).join('\n');
  assert.match(localRecovery, /admin@example\.com/);
  assert.match(localRecovery, /TempRecovery!Password2026/);
  assert.match(localRecovery, /https:\/\/clavis\.example\.com\/login/);
  assert.match(localRecovery, /SEND_EMAIL destination unverified/);

  const ciRecovery = formatHandoverFailureRecovery({
    adminEmail: 'admin@example.com',
    initialPassword: 'TempRecovery!Password2026',
    loginUrl: 'https://clavis.example.com/login',
    error: 'SEND_EMAIL destination unverified',
    inCi: true,
  }).join('\n');
  assert.match(ciRecovery, /admin@example\.com/);
  assert.doesNotMatch(ciRecovery, /TempRecovery!Password2026/);
  assert.match(ciRecovery, /withheld from CI logs/);

  const failedAfterCreateSummary = formatGitHubStepSummary({
    dryRun: false,
    customDomain: 'clavis.example.com',
    mailDomain: 'example.com',
    welcomeEmail: {
      status: 'failed',
      to: 'owner@example.org',
      adminEmail: 'admin@example.com',
      ownerCreated: true,
      error: 'SEND_EMAIL failed',
    },
  });
  assert.match(failedAfterCreateSummary, /Admin account `admin@example\.com` created/);
  assert.match(failedAfterCreateSummary, /SEND_EMAIL failed/);

  // computeMissingSecrets without domains uses RFC-compliant non-.local VAPID subject
  const bareSecrets = computeMissingSecrets([], {});
  assert.equal(bareSecrets.toUpload.VAPID_SUBJECT, 'https://clavis.example');
  assert.doesNotMatch(bareSecrets.toUpload.VAPID_SUBJECT, /\.local/);
});

test('resolveExistingSecretNames fails closed on non-zero exit or corrupt output to protect live GATEWAY_KEK', () => {
  assert.deepEqual(
    resolveExistingSecretNames({
      status: 0,
      stdout: '[{"name":"GATEWAY_KEK","type":"secret_text"},{"name":"VAPID_PUBLIC_KEY"}]',
      stderr: '',
    }),
    ['GATEWAY_KEK', 'VAPID_PUBLIC_KEY'],
  );

  // Fresh Worker with zero secrets still returns valid JSON array `[]`
  assert.deepEqual(resolveExistingSecretNames({ status: 0, stdout: '[]\n', stderr: '' }), []);

  // Wrangler preamble before valid JSON array still parses cleanly
  assert.deepEqual(
    resolveExistingSecretNames({
      status: 0,
      stdout: ' ⛅️ wrangler 4.x\n[{"name":"GATEWAY_KEK"}]',
      stderr: '',
    }),
    ['GATEWAY_KEK'],
  );

  // Non-zero exit (transient API/auth failure) MUST throw, NEVER fall back to []
  assert.throws(
    () =>
      resolveExistingSecretNames({
        status: 1,
        stdout: '',
        stderr: 'Authentication error: invalid Cloudflare API token',
      }),
    /wrangler secret list.*GATEWAY_KEK[\s\S]*Authentication error/i,
  );

  // Spawn error or signal termination MUST throw fail-closed
  assert.throws(
    () =>
      resolveExistingSecretNames({
        status: null,
        signal: 'SIGTERM',
        stdout: '',
        stderr: '',
      }),
    /signal SIGTERM[\s\S]*GATEWAY_KEK/i,
  );
  assert.throws(
    () =>
      resolveExistingSecretNames({
        status: null,
        error: new Error('spawn ENOENT'),
        stdout: '',
        stderr: '',
      }),
    /spawn error[\s\S]*spawn ENOENT/i,
  );

  // Status 0 with empty or non-JSON stdout MUST throw fail-closed
  assert.throws(
    () => resolveExistingSecretNames({ status: 0, stdout: '   ', stderr: '' }),
    /empty output[\s\S]*GATEWAY_KEK/i,
  );
  assert.throws(
    () => resolveExistingSecretNames({ status: 0, stdout: 'unexpected error text', stderr: '' }),
    /unparseable output[\s\S]*GATEWAY_KEK/i,
  );

  // Verify deploy secret provisioning uses fail-closed resolveExistingSecretNames and never falls back to []
  const provisionSrc = readFileSync(join(ROOT, 'scripts/deploy/provision.mjs'), 'utf8');
  assert.match(provisionSrc, /resolveExistingSecretNames\(secretListRes\)/);
  assert.doesNotMatch(provisionSrc, /secretListRes\.status === 0\s*\?[\s\S]*:\s*\[\]/);
  const deploySrc = readFileSync(join(ROOT, 'scripts/deploy.mjs'), 'utf8');
  assert.doesNotMatch(deploySrc, /secretListRes\.status === 0\s*\?[\s\S]*:\s*\[\]/);
});

test('CI and release-extension workflows enforce WORKERS_CI build and tag/version parity', () => {
  const ciYaml = readFileSync(join(ROOT, '.github/workflows/ci.yml'), 'utf8');
  assert.match(ciYaml, /run:\s*WORKERS_CI=1 pnpm build/);

  const releaseYaml = readFileSync(join(ROOT, '.github/workflows/release-extension.yml'), 'utf8');
  assert.match(releaseYaml, /Verify release tag matches package\.json version/);
  assert.match(releaseYaml, /if:\s*startsWith\(github\.ref,\s*'refs\/tags\/v'\)/);
  assert.match(releaseYaml, /TAG_NAME:\s*\$\{\{\s*github\.ref_name\s*\}\}/);

  // Ensure release tag check runs before packaging/releasing
  const verifyIdx = releaseYaml.indexOf('Verify release tag matches package.json version');
  const packageIdx = releaseYaml.indexOf('pnpm package:extension');
  assert.ok(verifyIdx > 0 && packageIdx > verifyIdx, 'tag parity gate must run before packaging');

  // Ensure no raw ${{ github.* }} interpolation inside run: shell blocks in release-extension.yml
  const lines = releaseYaml.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const match = lines[i].match(/^(\s*)run:\s*(.*)$/);
    if (!match) continue;
    const baseIndent = match[1].length;
    const inlineBody = match[2].trim();
    const runLines = [];
    if (inlineBody === '|' || inlineBody === '>' || inlineBody === '|-' || inlineBody === '>-') {
      for (let j = i + 1; j < lines.length; j += 1) {
        const line = lines[j];
        if (line.trim() === '') {
          runLines.push(line);
          continue;
        }
        const indent = line.match(/^(\s*)/)[1].length;
        if (indent <= baseIndent) break;
        runLines.push(line);
      }
    } else {
      runLines.push(inlineBody);
    }
    const runBlock = runLines.join('\n');
    assert.doesNotMatch(runBlock, /\$\{\{/, `Unsafe raw expression inside run: block:\n${runBlock}`);
  }
});

test('isR2NotEnabledError and formatR2ActivationGuide handle Cloudflare error 10042 cleanly', () => {
  assert.equal(isR2NotEnabledError('Please enable R2 through the Cloudflare Dashboard. [code: 10042]'), true);
  assert.equal(isR2NotEnabledError('{"errors":[{"code":10042,"message":"NotEntitled"}]}'), true);
  assert.equal(isR2NotEnabledError('Error: R2 is not enabled for this account'), true);
  assert.equal(isR2NotEnabledError('Bucket already exists'), false);
  assert.equal(isR2NotEnabledError(''), false);

  const genericGuide = formatR2ActivationGuide();
  assert.match(genericGuide, /10042/);
  assert.ok(genericGuide.includes(CLOUDFLARE_R2_DASHBOARD_URL));
  assert.match(genericGuide, /Activate R2/);

  const scopedGuide = formatR2ActivationGuide('0123456789abcdef0123456789abcdef');
  assert.ok(scopedGuide.includes('https://dash.cloudflare.com/0123456789abcdef0123456789abcdef/r2/overview'));

  // Malformed accountId falls back to universal deep link
  const fallbackGuide = formatR2ActivationGuide('../evil');
  assert.ok(fallbackGuide.includes(CLOUDFLARE_R2_DASHBOARD_URL));
});

test('stripJsonc and parseJsonc strip comments and trailing commas without mangling strings', () => {
  const raw = `{
    // line comment with "quotes"
    "url": "https://example.com/path/*not-a-comment*/",
    /* multi-line
       block comment */
    "items": [1, 2, 3,],
    "nested": { "escaped": "a\\"//b", },
  }`;
  const stripped = stripJsonc(raw);
  const parsed = JSON.parse(stripped);
  assert.deepEqual(parsed, {
    url: 'https://example.com/path/*not-a-comment*/',
    items: [1, 2, 3],
    nested: { escaped: 'a"//b' },
  });
  assert.deepEqual(parseJsonc(raw), parsed);
});

test('withEphemeralWranglerConfig ALWAYS cleans up ephemeral config when DeployAbortError is thrown', async () => {
  const tmpDir = mkdtempSync(join(tmpdir(), 'clavis-ephemeral-'));
  const cfgPath = join(tmpDir, '.wrangler.deploy.jsonc');
  try {
    await assert.rejects(
      () =>
        withEphemeralWranglerConfig(cfgPath, { name: 'clavis-test' }, { keepConfig: false }, async () => {
          assert.equal(existsSync(cfgPath), true, 'ephemeral config should exist during task');
          throw new DeployAbortError('Simulated wrangler failure');
        }),
      (err) => err instanceof DeployAbortError && err.exitCode === 1 && /Simulated wrangler failure/.test(err.message),
    );
    assert.equal(
      existsSync(cfgPath),
      false,
      'ephemeral config MUST be removed by finally block after DeployAbortError',
    );

    // keepConfig: true preserves the file even on DeployAbortError
    await assert.rejects(
      () =>
        withEphemeralWranglerConfig(cfgPath, { name: 'clavis-keep' }, { keepConfig: true }, async () => {
          throw new DeployAbortError('Simulated abort', 0);
        }),
      (err) => err instanceof DeployAbortError && err.exitCode === 0,
    );
    assert.equal(existsSync(cfgPath), true, 'keepConfig: true should retain ephemeral config');
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('verify-release-tag.mjs validates tag parity and is shared by both release workflows', () => {
  const rootPkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  const expectedTag = `v${rootPkg.version}`;

  const okRes = verifyReleaseTag({ tagName: expectedTag });
  assert.equal(okRes.ok, true);
  assert.equal(okRes.expected, expectedTag);

  const badRes = verifyReleaseTag({ tagName: 'v99.99.99' });
  assert.equal(badRes.ok, false);
  assert.match(badRes.message, /Release tag mismatch/);

  const emptyRes = verifyReleaseTag({ tagName: '' });
  assert.equal(emptyRes.ok, false);

  const cliOk = spawnSync(process.execPath, [join(ROOT, 'scripts/verify-release-tag.mjs')], {
    cwd: ROOT,
    encoding: 'utf8',
    env: { ...process.env, TAG_NAME: expectedTag },
  });
  assert.equal(cliOk.status, 0, cliOk.stderr);
  assert.match(cliOk.stdout, new RegExp(expectedTag.replace(/\./g, '\\.')));

  const cliFail = spawnSync(process.execPath, [join(ROOT, 'scripts/verify-release-tag.mjs')], {
    cwd: ROOT,
    encoding: 'utf8',
    env: { ...process.env, TAG_NAME: 'v0.0.0-mismatch' },
  });
  assert.equal(cliFail.status, 1);
  assert.match(cliFail.stderr, /Release tag mismatch/);

  for (const wf of ['.github/workflows/npm-publish.yml', '.github/workflows/release-extension.yml']) {
    const yaml = readFileSync(join(ROOT, wf), 'utf8');
    assert.match(yaml, /run:\s*node scripts\/verify-release-tag\.mjs/, `${wf} must call verify-release-tag.mjs`);
  }
});

test('cloudflare-api.mjs consolidates Cloudflare API v4 requests cleanly', async () => {
  const calls = [];
  const mockFetch = async (url, init) => {
    calls.push({ url, method: init.method, auth: init.headers.Authorization });
    if (url.includes('/zones?name=example.com')) {
      return new Response(JSON.stringify({ success: true, result: [{ id: 'z1', name: 'example.com' }] }), {
        status: 200,
      });
    }
    if (url.includes('/email/routing/addresses') && init.method === 'POST') {
      return new Response(JSON.stringify({ success: true, result: { verified: false } }), { status: 200 });
    }
    if (url.includes('/email/routing/addresses')) {
      return new Response(JSON.stringify({ success: false, errors: [{ message: 'Forbidden' }] }), {
        status: 403,
      });
    }
    return new Response(JSON.stringify({ success: true }), { status: 200 });
  };

  const zoneRes = await lookupActiveZoneByName('tok-123', 'example.com', { fetchImpl: mockFetch });
  assert.equal(zoneRes.zone?.id, 'z1');

  const destRes = await fetchEmailDestinations('tok-123', 'acct-1', { fetchImpl: mockFetch });
  assert.equal(destRes.ok, false);
  assert.equal(destRes.permissionDenied, true);

  const regRes = await registerEmailDestination('tok-123', 'acct-1', 'owner@example.com', {
    fetchImpl: mockFetch,
  });
  assert.equal(regRes.ok, true);
  assert.equal(regRes.verified, false);

  const missingToken = await cloudflareApiFetch('', '/zones', { fetchImpl: mockFetch });
  assert.equal(missingToken.ok, false);
  assert.equal(calls.length, 3);
  assert.equal(calls[0].auth, 'Bearer tok-123');
});

test('suggestSubdomainPrefixForZone avoids duplicate clavis.clavis.* hostnames', () => {
  assert.equal(suggestSubdomainPrefixForZone('cardo.wiki'), 'clavis');
  assert.equal(suggestSubdomainPrefixForZone('clavis.wiki'), 'app');
  assert.equal(suggestSubdomainPrefixForZone('CLAVIS.example.com.'), 'app');
});

test('apps/web/public/_headers enforces bank-grade security headers on Workers Static Assets', () => {
  const headersPath = join(ROOT, 'apps/web/public/_headers');
  assert.equal(existsSync(headersPath), true);
  const content = readFileSync(headersPath, 'utf8');
  assert.match(content, /^\/\*\s*$/m);
  assert.match(content, /Strict-Transport-Security:\s*max-age=63072000; includeSubDomains; preload/);
  assert.match(content, /Content-Security-Policy:\s*default-src 'self'; script-src 'self'/);
  assert.match(content, /X-Frame-Options:\s*DENY/);
  assert.match(content, /Cross-Origin-Opener-Policy:\s*same-origin/);
  assert.match(content, /Cross-Origin-Resource-Policy:\s*same-origin/);
});

test('evaluateWranglerWhoami detects unauthenticated Wrangler 4.x exit code 0 and verifies parsed accounts', () => {
  // Regression: Wrangler 4.x exits with code 0 when unauthenticated
  const wrangler4Unauth = evaluateWranglerWhoami({
    status: 0,
    stdout:
      'Getting User settings...\nYou are not authenticated. Please run `wrangler login`.\nTo deploy without logging in, run a command like `wrangler deploy --temporary`.\n',
    stderr: '',
  });
  assert.equal(wrangler4Unauth.authenticated, false);
  assert.deepEqual(wrangler4Unauth.accounts, []);

  // Status 0 with no parseable account IDs must also be treated as unauthenticated
  const emptyZero = evaluateWranglerWhoami({ status: 0, stdout: 'Getting User settings...\n', stderr: '' });
  assert.equal(emptyZero.authenticated, false);
  assert.deepEqual(emptyZero.accounts, []);

  // Non-zero exit must be treated as unauthenticated even if stdout contains an account ID
  const nonZero = evaluateWranglerWhoami({
    status: 1,
    stdout: '│ Personal Cloud │ 0123456789abcdef0123456789abcdef │',
    stderr: 'Authentication error',
  });
  assert.equal(nonZero.authenticated, false);

  // Valid authenticated output with status 0 and account table
  const authed = evaluateWranglerWhoami({
    status: 0,
    stdout:
      'You are logged in with an OAuth Token.\n│ Personal Cloud │ 0123456789abcdef0123456789abcdef │\n',
    stderr: '',
  });
  assert.equal(authed.authenticated, true);
  assert.deepEqual(authed.accounts, [
    { name: 'Personal Cloud', id: '0123456789abcdef0123456789abcdef' },
  ]);

  // CLI regression in isolated unauthenticated HOME:
  // 1) --dry-run --yes must report offline mode (NOT "Cloudflare authentication detected")
  // 2) non-interactive live --yes must fail fast with "Cloudflare authentication required"
  const fakeHome = mkdtempSync(join(tmpdir(), 'clavis-unauth-home-'));
  try {
    const unauthEnv = {
      ...process.env,
      HOME: fakeHome,
      XDG_CONFIG_HOME: join(fakeHome, '.config'),
      CLOUDFLARE_API_TOKEN: '',
      CLOUDFLARE_ACCOUNT_ID: '',
      WORKERS_CI: '',
    };
    const dryRunArgs = [join(ROOT, 'scripts/deploy.mjs'), '--dry-run', '--yes'];
    if (existsSync(join(ROOT, 'apps/web/dist/index.html'))) {
      dryRunArgs.push('--skip-build');
    }
    const dryRun = spawnSync(process.execPath, dryRunArgs, {
      cwd: ROOT,
      encoding: 'utf8',
      env: unauthEnv,
    });
    assert.equal(dryRun.status, 0, `unauth dry-run failed:\n${dryRun.stdout}\n${dryRun.stderr}`);
    assert.match(dryRun.stdout, /No Cloudflare login detected — continuing offline/);
    assert.doesNotMatch(dryRun.stdout, /Cloudflare authentication detected/);

    const liveFail = spawnSync(
      process.execPath,
      [join(ROOT, 'scripts/deploy.mjs'), '--yes', '--skip-build'],
      {
        cwd: ROOT,
        encoding: 'utf8',
        env: unauthEnv,
      },
    );
    assert.notEqual(liveFail.status, 0);
    assert.match(liveFail.stderr, /Cloudflare authentication required/);
  } finally {
    rmSync(fakeHome, { recursive: true, force: true });
  }
});

test('package.json deploy:site script and deploy.yml deploy_site input stay aligned', () => {
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.scripts?.['deploy:site'], 'wrangler deploy --config site/wrangler.jsonc');

  const yaml = readFileSync(join(ROOT, '.github/workflows/deploy.yml'), 'utf8');
  assert.match(yaml, /^\s+deploy_site:\n[\s\S]*?\btype:\s*boolean\n[\s\S]*?\bdefault:\s*false/m);
  assert.match(yaml, /if:\s*inputs\.deploy_site == true/);
  assert.match(yaml, /pnpm run deploy:site/);
  assert.match(yaml, /site\/wrangler\.jsonc --dry-run/);
});

test('release-extension workflow and package-cli.mjs enforce CLI tarball + SHA256SUMS packaging', () => {
  const releaseYaml = readFileSync(join(ROOT, '.github/workflows/release-extension.yml'), 'utf8');
  assert.match(releaseYaml, /run:\s*pnpm package:cli/);
  const pkgJson = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkgJson.scripts['package:cli'], 'node scripts/package-cli.mjs');
  const packSrc = readFileSync(join(ROOT, 'scripts/package-cli.mjs'), 'utf8');
  assert.match(packSrc, /clavis-cli-v\$\{version\}\.tar\.gz/);
  assert.match(packSrc, /SHA256SUMS/);
});

test('scripts/deploy* forms a strict acyclic DAG with zero reverse edges into scripts/deploy/', () => {
  assert.equal(
    existsSync(join(ROOT, 'scripts/deploy-lib.mjs')),
    false,
    'legacy cyclic barrel scripts/deploy-lib.mjs must remain deleted',
  );

  const deployFiles = [
    join(ROOT, 'scripts/deploy.mjs'),
    ...walkFiles(join(ROOT, 'scripts/deploy'), (f) => f.endsWith('.mjs') && !f.endsWith('.test.mjs')),
    ...walkFiles(join(ROOT, 'scripts/lib'), (f) => f.endsWith('.mjs') && !f.endsWith('.test.mjs')),
  ].sort();

  assert.ok(deployFiles.length >= 10, 'expected scripts/deploy.mjs, scripts/deploy/*, and scripts/lib/*');

  const adj = new Map();
  for (const absPath of deployFiles) {
    const from = relPath(ROOT, absPath);
    const parsed = parseModuleAst(absPath, ROOT);
    const targets = parsed.edges.filter((edge) => edge.target).map((edge) => edge.target);
    adj.set(from, targets);

    if (from.startsWith('scripts/deploy/')) {
      for (const target of targets) {
        assert.notEqual(
          target,
          'scripts/deploy.mjs',
          `Reverse edge forbidden: ${from} -> ${target}`,
        );
        assert.notEqual(
          target,
          'scripts/deploy-lib.mjs',
          `Legacy barrel edge forbidden: ${from} -> ${target}`,
        );
      }
    }

    if (from.startsWith('scripts/lib/')) {
      for (const target of targets) {
        assert.equal(
          target.startsWith('scripts/deploy'),
          false,
          `Leaf library must not depend on deploy modules: ${from} -> ${target}`,
        );
      }
    }
  }

  assert.deepEqual(findCycles(adj), [], 'scripts/deploy* graph must contain zero cycles');

  const syntheticCycle = new Map([
    ['scripts/deploy.mjs', ['scripts/deploy-lib.mjs']],
    ['scripts/deploy-lib.mjs', ['scripts/deploy/domain.mjs']],
    ['scripts/deploy/domain.mjs', ['scripts/deploy.mjs']],
  ]);
  assert.equal(findCycles(syntheticCycle).length, 1, 'cycle detector must catch synthetic cycles');
});
