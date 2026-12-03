import {
  fetchEmailDestinations,
  registerEmailDestination,
} from '../lib/cloudflare-api.mjs';
import { formatHandoverFailureRecovery } from './format.mjs';
import { heading, info, ok, warn } from './io.mjs';
import {
  buildGitHubMaskLines,
  generateInitialAdminPassword,
  isGitHubActions,
  resolveBootstrapAdminEmail,
  resolveNotifyDestinationPlan,
} from './secrets-plan.mjs';

export async function runAutoBootstrapAndHandover({
  notifyEmail,
  primaryUrl,
  liveBaseUrl,
  smokeResult,
  hasApiToken,
  accountId,
  interactive,
  adminEmailOption,
  mailDomain,
}) {
  heading('8. Auto-Bootstrap & Welcome Handover Email');
  if (smokeResult.setup?.ownerCreated) {
    ok('Owner account already initialized — skipping auto-bootstrap & handover email');
    return { status: 'skipped_initialized' };
  }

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
        warn(
          'No verified Cloudflare Email Routing destination address found for --notify-email=auto. Pass an explicit email address to trigger verification.',
        );
        return {
          status: 'failed',
          error: 'No verified Cloudflare Email Routing destination address found',
        };
      } else if (plan.email) {
        verifiedTarget = plan.email;
        readyToSend = false;
        if (plan.needsRegistration) {
          const reg = await registerEmailDestination(apiToken, accountId, plan.email);
          if (reg.ok) {
            info(`Triggered Cloudflare Email Routing verification email to ${plan.email}.`);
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
          return { status: 'pending_verification', to: plan.email };
        }
      }
    } else if (notifyEmail === 'auto') {
      warn(
        'API token cannot read Email Routing destination addresses; pass an explicit verified email to --notify-email.',
      );
      return {
        status: 'failed',
        error: 'Cannot list Cloudflare Email Routing destination addresses',
      };
    }
  } else if (notifyEmail === 'auto') {
    warn('--notify-email=auto requires CLOUDFLARE_API_TOKEN; pass an explicit verified email address.');
    return {
      status: 'failed',
      error: '--notify-email=auto requires CLOUDFLARE_API_TOKEN',
    };
  }

  if (!readyToSend || !verifiedTarget) {
    return null;
  }

  const initialPassword = generateInitialAdminPassword();
  if (isGitHubActions(process.env)) {
    for (const maskLine of buildGitHubMaskLines([initialPassword])) {
      console.log(maskLine);
    }
  }
  const adminEmail = resolveBootstrapAdminEmail({
    adminEmail: adminEmailOption,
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
      return { status: 'sent', to: verifiedTarget, adminEmail };
    }
    if (setupRes.status === 201) {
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
      return {
        status: 'failed',
        to: verifiedTarget,
        adminEmail,
        ownerCreated: true,
        error: errMsg,
      };
    }
    const errMsg = setupBody?.error?.message || `HTTP ${setupRes.status}`;
    warn(`Auto-bootstrap did not complete: ${errMsg}`);
    return { status: 'failed', to: verifiedTarget, error: errMsg };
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
    return {
      status: 'failed',
      to: verifiedTarget,
      ...(ownerCreatedAfterError ? { adminEmail, ownerCreated: true } : {}),
      error: errMsg,
    };
  }
}
