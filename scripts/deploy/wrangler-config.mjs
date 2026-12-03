import { validateDeployDomain } from './domain.mjs';
import { REQUIRED_SECRET_NAMES } from './secrets-plan.mjs';

const FORBIDDEN_VAR_KEYS = new Set([
  ...REQUIRED_SECRET_NAMES,
  'CLOUDFLARE_API_TOKEN',
]);

export const CLOUDFLARE_R2_DASHBOARD_URL = 'https://dash.cloudflare.com/?to=/:account/r2/overview';

const CLOUDFLARE_ACCOUNT_ID_RE = /^[0-9a-f]{32}$/i;

/**
 * Build an ephemeral Wrangler deploy configuration from the tracked `wrangler.jsonc`
 * without mutating the source file or embedding any secrets.
 */
export function buildEphemeralWranglerConfig(baseConfig, options = {}) {
  const config = structuredClone(baseConfig);

  // Always keep workers.dev enabled so the owner never loses fallback access during domain cutover.
  config.workers_dev = true;

  if (options.workerName) {
    config.name = options.workerName;
  }

  if (options.accountId) {
    config.account_id = options.accountId;
  }

  if (options.r2Bucket) {
    const buckets = Array.isArray(config.r2_buckets) ? config.r2_buckets : [];
    const mailBucket = buckets.find((b) => b && b.binding === 'MAIL_BUCKET');
    if (mailBucket) {
      mailBucket.bucket_name = options.r2Bucket;
    } else {
      buckets.push({ binding: 'MAIL_BUCKET', bucket_name: options.r2Bucket });
    }
    config.r2_buckets = buckets;
  }

  const vars = { ...(config.vars ?? {}) };
  for (const forbidden of FORBIDDEN_VAR_KEYS) {
    delete vars[forbidden];
  }

  if (options.customDomain) {
    const check = validateDeployDomain(options.customDomain, 'app');
    if (!check.ok) {
      throw new Error(`Invalid custom domain: ${check.error}`);
    }
    const existingRoutes = Array.isArray(config.routes) ? [...config.routes] : [];
    const alreadyPresent = existingRoutes.some(
      (r) =>
        typeof r === 'object' &&
        r !== null &&
        r.custom_domain === true &&
        String(r.pattern ?? '').toLowerCase() === check.hostname,
    );
    if (!alreadyPresent) {
      existingRoutes.push({ pattern: check.hostname, custom_domain: true });
    }
    config.routes = existingRoutes;
    vars.APP_DOMAIN = check.hostname;
  }

  if (options.mailDomain) {
    const check = validateDeployDomain(options.mailDomain, 'mail');
    if (!check.ok) {
      throw new Error(`Invalid mail domain: ${check.error}`);
    }
    vars.MAIL_DOMAIN = check.hostname;
  }

  config.vars = vars;
  return config;
}

/**
 * Parse account name/id pairs from `wrangler whoami` output.
 */
export function parseAccountsFromWhoami(output) {
  const accounts = [];
  const seen = new Set();
  const text = String(output ?? '');

  // Table rows: │ Account Name │ 32-hex-id │
  const tableRowRe = /[│|]\s*([^│|\n]+?)\s*[│|]\s*([a-f0-9]{32})\s*[│|]/gi;
  for (const match of text.matchAll(tableRowRe)) {
    const name = match[1].trim();
    const id = match[2].toLowerCase();
    if (!seen.has(id)) {
      seen.add(id);
      accounts.push({ name, id });
    }
  }

  // Fallback: "Account ID: <32-hex>"
  if (accounts.length === 0) {
    const idLineRe = /account\s*id\s*[:=]\s*([a-f0-9]{32})/gi;
    for (const match of text.matchAll(idLineRe)) {
      const id = match[1].toLowerCase();
      if (!seen.has(id)) {
        seen.add(id);
        accounts.push({ name: 'Cloudflare Account', id });
      }
    }
  }

  return accounts;
}

/**
 * Parse bucket names from `wrangler r2 bucket list` output.
 */
export function parseR2BucketNames(output) {
  const text = String(output ?? '').trim();
  if (!text) return [];
  try {
    const parsed = JSON.parse(text);
    if (Array.isArray(parsed)) {
      return parsed
        .map((item) => (typeof item === 'string' ? item : item?.name))
        .filter((name) => typeof name === 'string' && name.length > 0);
    }
  } catch {
    // Plain text output from wrangler r2 bucket list
  }
  const names = [];
  for (const match of text.matchAll(/^\s*name:\s*([a-z0-9-]+)\s*$/gim)) {
    names.push(match[1]);
  }
  return names;
}

/**
 * Extract the deployed `*.workers.dev` URL from `wrangler deploy` output if present.
 */
export function parseWorkersDevUrl(output) {
  const match = String(output ?? '').match(/https:\/\/[a-z0-9.-]+\.workers\.dev/i);
  return match ? match[0].toLowerCase() : null;
}

/**
 * Detect Cloudflare API error 10042 ("Please enable R2 through the Cloudflare Dashboard").
 * Cloudflare blocks automated R2 opt-in via API, Wrangler, and the Deploy to Cloudflare button
 * until the account activates R2 once in the Dashboard UI.
 */
export function isR2NotEnabledError(output) {
  const text = String(output || '');
  return (
    /please enable r2 through the cloudflare dashboard/i.test(text) ||
    /r2 is not enabled/i.test(text) ||
    /\[code:\s*10042\]/i.test(text) ||
    /"code"\s*:\s*10042\b/i.test(text) ||
    /\berror\s*(?:code\s*)?10042\b/i.test(text)
  );
}

/**
 * Build a direct Cloudflare Dashboard deep link to activate R2 and step-by-step recovery copy.
 */
export function formatR2ActivationGuide(accountId) {
  const trimmed = typeof accountId === 'string' ? accountId.trim() : '';
  const url = CLOUDFLARE_ACCOUNT_ID_RE.test(trimmed)
    ? `https://dash.cloudflare.com/${trimmed}/r2/overview`
    : CLOUDFLARE_R2_DASHBOARD_URL;
  return [
    'Cloudflare R2 is not activated on this account yet (Cloudflare error 10042).',
    'Cloudflare requires a one-time manual click in the Dashboard before Wrangler or the Deploy button can create buckets (includes 10 GB/month free tier; requires a card or PayPal on file):',
    `  1. Open: ${url}`,
    '  2. Click "Activate R2" (takes ~5 seconds).',
    '  3. Re-run `pnpm run deploy` (or retry the Deploy to Cloudflare button).',
  ].join('\n');
}
