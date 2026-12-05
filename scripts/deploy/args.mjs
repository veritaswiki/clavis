import { validateDeployDomain } from './domain.mjs';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const VALUE_FLAGS = new Map([
  ['--domain', 'domain'],
  ['-d', 'domain'],
  ['--mail-domain', 'mailDomain'],
  ['-m', 'mailDomain'],
  ['--notify-email', 'notifyEmail'],
  ['--admin-email', 'adminEmail'],
  ['--worker-name', 'workerName'],
  ['--r2-bucket', 'r2Bucket'],
  ['--account-id', 'accountId'],
  ['--vapid-subject', 'vapidSubject'],
]);

const BOOL_FLAGS = new Map([
  ['--no-domain', 'noDomain'],
  ['--no-notify', 'noNotify'],
  ['--dry-run', 'dryRun'],
  ['--yes', 'yes'],
  ['-y', 'yes'],
  ['--skip-build', 'skipBuild'],
  ['--skip-secrets', 'skipSecrets'],
  ['--skip-r2', 'skipR2'],
  ['--skip-verify', 'skipVerify'],
  ['--keep-config', 'keepConfig'],
  ['--help', 'help'],
  ['-h', 'help'],
]);

/**
 * Parse CLI arguments for `scripts/deploy.mjs`.
 */
export function parseDeployArgs(argv) {
  const opts = {
    domain: undefined,
    noDomain: false,
    mailDomain: undefined,
    notifyEmail: undefined,
    noNotify: false,
    adminEmail: undefined,
    workerName: undefined,
    r2Bucket: undefined,
    accountId: undefined,
    vapidSubject: undefined,
    dryRun: false,
    yes: false,
    skipBuild: false,
    skipSecrets: false,
    skipR2: false,
    skipVerify: false,
    keepConfig: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--') continue;

    if (BOOL_FLAGS.has(token)) {
      opts[BOOL_FLAGS.get(token)] = true;
      continue;
    }

    const eqIndex = token.indexOf('=');
    const flag = eqIndex !== -1 ? token.slice(0, eqIndex) : token;
    const inlineValue = eqIndex !== -1 ? token.slice(eqIndex + 1) : undefined;

    if (VALUE_FLAGS.has(flag)) {
      let value = inlineValue;
      if (value === undefined) {
        const next = argv[i + 1];
        if (next === undefined || next.startsWith('-')) {
          throw new Error(`Missing value for ${flag}`);
        }
        value = next;
        i += 1;
      }
      opts[VALUE_FLAGS.get(flag)] = value.trim();
      continue;
    }

    throw new Error(`Unknown option: ${token} (run with --help for usage)`);
  }

  if (opts.domain && opts.noDomain) {
    throw new Error('Cannot combine --domain with --no-domain');
  }
  if (opts.notifyEmail && opts.noNotify) {
    throw new Error('Cannot combine --notify-email with --no-notify');
  }

  if (opts.notifyEmail !== undefined) {
    const lower = opts.notifyEmail.toLowerCase();
    if (lower !== 'auto' && !EMAIL_RE.test(lower)) {
      throw new Error('Invalid --notify-email: enter a valid email address or "auto"');
    }
    opts.notifyEmail = lower;
  }
  if (opts.adminEmail !== undefined) {
    const lower = opts.adminEmail.toLowerCase();
    if (!EMAIL_RE.test(lower)) {
      throw new Error('Invalid --admin-email: enter a valid email address');
    }
    opts.adminEmail = lower;
  }

  if (opts.domain !== undefined) {
    const check = validateDeployDomain(opts.domain, 'app');
    if (!check.ok) throw new Error(`Invalid --domain: ${check.error}`);
    opts.domain = check.hostname;
  }

  if (opts.mailDomain !== undefined) {
    const check = validateDeployDomain(opts.mailDomain, 'mail');
    if (!check.ok) throw new Error(`Invalid --mail-domain: ${check.error}`);
    opts.mailDomain = check.hostname;
  }

  if (opts.workerName !== undefined && !/^[a-z0-9][a-z0-9-]{0,62}$/.test(opts.workerName)) {
    throw new Error('Invalid --worker-name: use lowercase letters, digits, and hyphens (max 63 chars)');
  }

  if (opts.r2Bucket !== undefined && !/^[a-z0-9][a-z0-9-]{1,62}$/.test(opts.r2Bucket)) {
    throw new Error('Invalid --r2-bucket: use lowercase letters, digits, and hyphens (2-63 chars)');
  }

  if (opts.accountId !== undefined && !/^[a-f0-9]{32}$/i.test(opts.accountId)) {
    throw new Error('Invalid --account-id: expected a 32-character hexadecimal Cloudflare Account ID');
  }

  return opts;
}

export function formatDeployHelp() {
  return `Clavis Turnkey Guided Deploy

Usage:
  pnpm run deploy [options]
  pnpm run deploy -- --domain clavis.example.com

Options:
  -d, --domain <host>        Bind a Cloudflare Workers Custom Domain (e.g. clavis.example.com).
                             Automatically provisions proxied DNS + TLS and keeps workers.dev working.
      --no-domain            Deploy to *.workers.dev without prompting for a custom domain.
      --notify-email <addr>  Zero-cost Cloudflare handover email recipient on fresh deploy (verified email or "auto").
      --admin-email <addr>   Override auto-bootstrap admin login email (default: admin@<mail-domain>).
      --no-notify            Skip welcome handover email prompt.
  -m, --mail-domain <domain> Set default email routing domain for @domain aliases (e.g. example.com).
      --worker-name <name>   Override Worker name from wrangler.jsonc (default: clavis).
      --r2-bucket <name>     Optionally bind & provision an R2 bucket (MAIL_BUCKET) for raw .eml archival.
      --account-id <id>      Cloudflare Account ID (auto-discovered via wrangler whoami if omitted).
      --vapid-subject <uri>  VAPID subject for Web Push (default: mailto:noreply@<domain>).
      --dry-run              Run preflight, generate ephemeral config, and run wrangler --dry-run
                             without mutating live Cloudflare resources.
  -y, --yes                  Non-interactive mode; accept defaults without prompting.
      --skip-build           Skip rebuilding apps/web before deploying.
      --skip-r2              Skip checking/creating the R2 bucket.
      --skip-secrets         Skip checking/provisioning missing Worker secrets.
      --skip-verify          Skip post-deploy /healthz and /api/v1/setup/status checks.
      --keep-config          Keep the gitignored .wrangler.deploy.jsonc file after exit.
  -h, --help                 Show this help message.

Examples:
  pnpm run deploy
  pnpm run deploy -- --domain clavis.example.com
  pnpm run deploy -- --domain clavis.example.com --mail-domain example.com --yes
  pnpm run deploy -- --domain clavis.example.com --dry-run --yes
`;
}
