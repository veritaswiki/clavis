import {
  fetchZoneEmailRoutingStatus,
  lookupActiveZoneByName,
} from '../lib/cloudflare-api.mjs';
import { validateDeployDomain } from './domain.mjs';
import {
  DeployAbortError,
  heading,
  info,
  ok,
  runCapture,
  runStreaming,
  warn,
  writeGitHubStepSummary,
} from './io.mjs';
import {
  buildGitHubMaskLines,
  computeMissingSecrets,
  isGitHubActions,
  resolveExistingSecretNames,
} from './secrets-plan.mjs';
import {
  formatR2ActivationGuide,
  isR2NotEnabledError,
  parseR2BucketNames,
  parseWorkersDevUrl,
} from './wrangler-config.mjs';

export async function checkCloudflareZoneAndEmail(token, domain, mailDomain) {
  async function findZone(hostname) {
    const check = validateDeployDomain(hostname, 'mail');
    if (!check.ok) return null;
    for (const candidate of check.zoneCandidates) {
      const res = await lookupActiveZoneByName(token, candidate);
      if (res === null) return null;
      if (res.permissionDenied) return { permissionDenied: true };
      if (res.zone) return { zone: res.zone };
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
      info(
        'API token does not have Zone:Read; skipping zone pre-check (Wrangler will validate during deploy)',
      );
    } else if (found) {
      warn(
        `Zone for "${domain}" was not found as active in this Cloudflare account. Ensure the domain is added to Cloudflare DNS before binding.`,
      );
    }
  }

  if (mailDomain) {
    const found = await findZone(mailDomain);
    if (found?.zone?.id) {
      const status = await fetchZoneEmailRoutingStatus(token, found.zone.id);
      if (status) {
        if (status.enabled) {
          ok(`Cloudflare Email Routing is enabled on ${found.zone.name}`);
        } else {
          warn(
            `Cloudflare Email Routing is not enabled yet on ${found.zone.name}. Enable it and set Catch-all → Send to a Worker.`,
          );
        }
      }
    }
  }
}

export async function runDryRunDeploy({
  root,
  wrangler,
  ephemeralConfigPath,
  dryRunOutdir,
  deployEnv,
  workerName,
  r2Bucket,
  customDomain,
  mailDomain,
}) {
  heading('4. Dry-Run Verification');
  if (r2Bucket) {
    info(`Would verify/create R2 bucket: ${r2Bucket}`);
  } else {
    info('R2 archival bucket: disabled (optional — pass --r2-bucket <name> to enable)');
  }
  info(
    'Would inspect existing Worker secrets and provision ONLY missing keys (GATEWAY_KEK, VAPID_PUBLIC_KEY, VAPID_PRIVATE_KEY, VAPID_SUBJECT)',
  );
  const dryRunRes = await runStreaming(
    root,
    wrangler.cmd,
    [
      ...wrangler.prefix,
      'deploy',
      '--config',
      ephemeralConfigPath,
      '--dry-run',
      '--outdir',
      dryRunOutdir,
    ],
    { env: deployEnv },
  );
  if (dryRunRes.status !== 0) {
    throw new DeployAbortError('Wrangler dry-run failed.');
  }
  heading('Dry-Run Summary');
  ok('Preflight, ephemeral domain config, and Worker bundle dry-run all succeeded.');
  console.log(`  Worker:        ${workerName}`);
  console.log(
    `  R2 bucket:     ${r2Bucket || '(disabled — optional, pass --r2-bucket <name> to enable)'}`,
  );
  console.log(`  Custom domain: ${customDomain ? `https://${customDomain}` : '(none — *.workers.dev)'}`);
  console.log(`  Mail domain:   ${mailDomain || '(configure in /setup)'}`);
  console.log('  Live changes:  none (--dry-run)');
  writeGitHubStepSummary({
    dryRun: true,
    workerName,
    r2Bucket: r2Bucket || null,
    customDomain: customDomain || null,
    mailDomain: mailDomain || null,
  });
}

function isR2AuthError(output) {
  return /Authentication error|code:\s*10000|Unauthorized|Missing.*permission/i.test(output || '');
}

export function provisionR2Bucket({ root, wrangler, deployEnv, r2Bucket, accountId }) {
  if (!r2Bucket) {
    info(
      'R2 archival bucket not configured (optional) — skipping R2 provisioning (pass --r2-bucket <name> to enable)',
    );
    return;
  }
  heading('4. Provisioning R2 Mail Bucket');
  const listRes = runCapture(root, wrangler.cmd, [...wrangler.prefix, 'r2', 'bucket', 'list'], {
    env: deployEnv,
  });
  const listCombined = `${listRes.stdout}\n${listRes.stderr}`;
  if (listRes.status !== 0 && isR2NotEnabledError(listCombined)) {
    throw new DeployAbortError(formatR2ActivationGuide(accountId));
  }
  if (listRes.status !== 0 && isR2AuthError(listCombined)) {
    warn(
      `API token lacks R2 Admin permission; skipping R2 bucket auto-creation for "${r2Bucket}" and proceeding to Worker deploy.`,
    );
    return;
  }
  const existingBuckets = listRes.status === 0 ? parseR2BucketNames(listRes.stdout) : [];
  if (existingBuckets.includes(r2Bucket)) {
    ok(`R2 bucket "${r2Bucket}" already exists`);
    return;
  }
  info(`Creating R2 bucket "${r2Bucket}"...`);
  const createRes = runCapture(
    root,
    wrangler.cmd,
    [...wrangler.prefix, 'r2', 'bucket', 'create', r2Bucket],
    { env: deployEnv },
  );
  const combined = `${createRes.stdout}\n${createRes.stderr}`;
  if (createRes.status === 0 || /already exists/i.test(combined)) {
    ok(`R2 bucket "${r2Bucket}" is ready`);
  } else if (isR2NotEnabledError(combined)) {
    throw new DeployAbortError(formatR2ActivationGuide(accountId));
  } else if (isR2AuthError(combined)) {
    warn(
      `API token lacks R2 Admin permission; skipping R2 bucket auto-creation for "${r2Bucket}" and proceeding to Worker deploy.`,
    );
  } else {
    throw new DeployAbortError(`Failed to create R2 bucket "${r2Bucket}":\n${combined.trim()}`);
  }
}

export async function deployWorker({ root, wrangler, ephemeralConfigPath, deployEnv, accountId }) {
  heading('5. Deploying Worker to Cloudflare');
  const deployRes = await runStreaming(
    root,
    wrangler.cmd,
    [...wrangler.prefix, 'deploy', '--config', ephemeralConfigPath],
    { env: deployEnv, capture: true },
  );
  if (deployRes.status !== 0) {
    if (isR2NotEnabledError(deployRes.output)) {
      throw new DeployAbortError(formatR2ActivationGuide(accountId));
    }
    throw new DeployAbortError('Wrangler deploy failed.');
  }
  ok('Worker deployed successfully');
  return parseWorkersDevUrl(deployRes.output);
}

export function provisionMissingSecrets({
  root,
  wrangler,
  ephemeralConfigPath,
  deployEnv,
  customDomain,
  mailDomain,
  vapidSubject,
}) {
  heading('6. Provisioning Missing Secrets');
  const secretListRes = runCapture(
    root,
    wrangler.cmd,
    [...wrangler.prefix, 'secret', 'list', '--config', ephemeralConfigPath, '--format', 'json'],
    { env: deployEnv },
  );
  let existingSecretNames;
  try {
    existingSecretNames = resolveExistingSecretNames(secretListRes);
  } catch (err) {
    throw new DeployAbortError(err instanceof Error ? err.message : String(err));
  }
  const plan = computeMissingSecrets(existingSecretNames, {
    customDomain,
    mailDomain,
    vapidSubject,
  });

  if (isGitHubActions(process.env)) {
    for (const maskLine of buildGitHubMaskLines(plan.toUpload)) {
      console.log(maskLine);
    }
  }

  for (const warning of plan.warnings) warn(warning);
  const preservedSecretNames = plan.skipped;
  if (plan.skipped.length > 0) {
    ok(`Preserved existing secret(s): ${plan.skipped.join(', ')}`);
  }

  const missingKeys = Object.keys(plan.toUpload);
  if (missingKeys.length === 0) {
    ok('All required secrets are already configured');
    return { provisionedSecretNames: [], preservedSecretNames };
  }

  info(`Uploading ${missingKeys.length} missing secret(s): ${missingKeys.join(', ')}`);
  const bulkRes = runCapture(
    root,
    wrangler.cmd,
    [...wrangler.prefix, 'secret', 'bulk', '--config', ephemeralConfigPath],
    {
      env: deployEnv,
      input: JSON.stringify(plan.toUpload),
    },
  );
  if (bulkRes.status !== 0) {
    throw new DeployAbortError(`Failed to upload secrets:\n${bulkRes.stderr || bulkRes.stdout}`);
  }
  ok(`Provisioned missing secret(s): ${missingKeys.join(', ')}`);
  return { provisionedSecretNames: missingKeys, preservedSecretNames };
}

export async function smokeCheckLiveUrl(baseUrl) {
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
