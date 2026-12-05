/**
 * Terminal recovery notices and secret-free GitHub Actions Job Summary formatting.
 */

/**
 * Format a clear terminal recovery notice when `/api/v1/setup` created the owner
 * account but the welcome handover email could not be delivered, preventing lockout.
 */
export function formatHandoverFailureRecovery({
  adminEmail,
  initialPassword,
  loginUrl,
  error,
  inCi = false,
}) {
  const lines = [
    '',
    '======================================================================',
    'ACTION REQUIRED: Admin Account Created — Handover Email Failed',
    '======================================================================',
    `Reason:           ${error || 'SEND_EMAIL delivery failed'}`,
    `Login URL:        ${loginUrl || '(see Worker URL above)'}`,
    `Admin Email:      ${adminEmail}`,
  ];
  if (inCi) {
    lines.push(
      'Initial Password: (withheld from CI logs for security)',
      'Recovery:         The owner account was created, so /api/v1/setup cannot be re-run.',
      '                  Verify your Cloudflare Email Routing destination & SEND_EMAIL binding,',
      '                  or reset the AccountDO and re-run deploy locally to receive credentials.',
    );
  } else {
    lines.push(
      `Initial Password: ${initialPassword}`,
      '',
      'IMPORTANT: Save this password now — /api/v1/setup is locked after owner creation.',
      'Sign in at the Login URL above, create your local Vault passphrase, and rotate',
      'your admin login password in Settings immediately.',
    );
  }
  lines.push('======================================================================', '');
  return lines;
}

/**
 * Render a clean, secret-free Markdown Job Summary for `$GITHUB_STEP_SUMMARY`.
 */
export function formatGitHubStepSummary({
  dryRun = false,
  workerName = 'clavis',
  r2Bucket = null,
  customDomain = null,
  workersDevUrl = null,
  mailDomain = null,
  provisionedSecrets = [],
  preservedSecrets = [],
  healthOk = null,
  healthVersion = null,
  setupPending = false,
  welcomeEmail = null,
}) {
  const primaryUrl = customDomain ? `https://${customDomain}` : workersDevUrl;
  const title = dryRun ? '## Clavis Deploy — Dry Run' : '## Clavis Deployed to Cloudflare';
  const lines = [title, ''];

  lines.push('| Setting | Value |');
  lines.push('| --- | --- |');
  lines.push(`| Mode | ${dryRun ? 'Dry run (no live Cloudflare changes)' : 'Live deploy'} |`);
  lines.push(`| Worker | \`${workerName}\` |`);
  lines.push(
    `| Primary URL | ${primaryUrl ? `[${primaryUrl}](${primaryUrl})` : dryRun ? '_(resolved on live deploy)_' : '_(see Wrangler output)_'} |`,
  );
  if (customDomain) {
    lines.push(`| Custom Domain | \`${customDomain}\` (\`custom_domain: true\`) |`);
  } else {
    lines.push('| Custom Domain | _(none — using `*.workers.dev`)_ |');
  }
  if (workersDevUrl) {
    lines.push(`| \`workers.dev\` URL | [${workersDevUrl}](${workersDevUrl}) |`);
  }
  lines.push(`| Mail Domain | ${mailDomain ? `\`${mailDomain}\`` : '_(configure in `/setup`)_'} |`);
  lines.push(
    `| R2 Mail Bucket | ${r2Bucket ? `\`${r2Bucket}\`` : '_(disabled — optional, pass `--r2-bucket <name>` to enable)_'} |`,
  );

  if (!dryRun) {
    const secretParts = [];
    if (provisionedSecrets.length > 0) {
      secretParts.push(`provisioned ${provisionedSecrets.map((s) => `\`${s}\``).join(', ')}`);
    }
    if (preservedSecrets.length > 0) {
      secretParts.push(`preserved ${preservedSecrets.map((s) => `\`${s}\``).join(', ')}`);
    }
    if (secretParts.length > 0) {
      lines.push(`| Worker Secrets | ${secretParts.join('; ')} |`);
    }
    if (healthOk === true) {
      lines.push(
        `| Health Check | Passed (\`/healthz\` OK${healthVersion ? `, Clavis v${healthVersion}` : ''}) |`,
      );
    } else if (healthOk === false) {
      lines.push(
        '| Health Check | Pending (Cloudflare Custom Domain DNS/TLS can take 30–60s on first bind) |',
      );
    }
    if (welcomeEmail) {
      if (welcomeEmail.status === 'sent') {
        lines.push(
          `| Handover Email | Sent to \`${welcomeEmail.to}\` (admin: \`${welcomeEmail.adminEmail}\`, password never printed in logs) |`,
        );
      } else if (welcomeEmail.status === 'pending_verification') {
        lines.push(
          `| Handover Email | Verification link sent to \`${welcomeEmail.to}\` — click it, then re-run deploy |`,
        );
      } else if (welcomeEmail.status === 'skipped_initialized') {
        lines.push('| Handover Email | Skipped (owner account already exists) |');
      } else if (welcomeEmail.status === 'failed') {
        const detail = welcomeEmail.ownerCreated
          ? `Admin account \`${welcomeEmail.adminEmail}\` created, but delivery failed (${welcomeEmail.error || 'check Email Routing destination'})`
          : `Delivery failed (${welcomeEmail.error || 'check Email Routing destination'})`;
        lines.push(`| Handover Email | ${detail} |`);
      }
    }
  }

  lines.push('', '### Next steps', '');
  if (dryRun) {
    lines.push(
      '- Re-run **Deploy to Cloudflare** with `dry_run` unchecked to publish live to Cloudflare.',
    );
  } else {
    if (welcomeEmail?.status === 'sent' && primaryUrl) {
      lines.push(
        `- Check **${welcomeEmail.to}** for your initial Clavis admin credentials, then sign in at [${primaryUrl}/login](${primaryUrl}/login) to set your zero-knowledge Vault passphrase and rotate the login password.`,
      );
    } else if (welcomeEmail?.status === 'pending_verification') {
      lines.push(
        `- Open **${welcomeEmail.to}** and click the Cloudflare Email Routing verification link, then re-run **Deploy to Cloudflare** to auto-create the admin account and send the handover email (or finish manually at [${primaryUrl}/setup](${primaryUrl}/setup)).`,
      );
    } else if (setupPending && primaryUrl) {
      lines.push(`- Open [${primaryUrl}/setup](${primaryUrl}/setup) to finish owner and vault onboarding.`);
    } else if (primaryUrl) {
      lines.push(`- Open [${primaryUrl}](${primaryUrl}) to access your Clavis console.`);
    }
    lines.push(
      `- Ensure **Cloudflare Dashboard → Email → Email Routing → Routing rules → Catch-all** forwards to Worker \`${workerName}\`.`,
    );
    lines.push(
      '- **Privacy notice (outbound mail):** Cloudflare Email Sending enables **`Email preview`** (7-day sent-body retention in Cloudflare logs) by default on newly onboarded sending domains. Disable **`Email preview`** in **Cloudflare Dashboard → Email → Email Sending → Domain settings** for zero-retention privacy.',
    );
  }
  lines.push('');
  return lines.join('\n');
}
