import { stdin as inputStream, stdout as outputStream } from 'node:process';
import { createInterface } from 'node:readline/promises';
import {
  deriveMailDomainFromCustomDomain,
  suggestSubdomainPrefixForZone,
  validateDeployDomain,
} from './domain.mjs';
import { DeployAbortError, c, heading, ok, warn } from './io.mjs';

export async function promptInteractiveConfig(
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
        const answer = (
          await rl.question(`Account [1-${discoveredAccounts.length}] (default 1): `)
        ).trim();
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
          const suggestedPrefix = suggestSubdomainPrefixForZone(zone.name);
          console.log(
            `    ${idx + 1}. ${c.bold(zone.name)} ${c.dim(`(app: ${suggestedPrefix}.${zone.name}, mail: ${zone.name})`)}`,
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
            const defaultPrefix = suggestSubdomainPrefixForZone(selectedZoneName);
            while (true) {
              const prefixRaw = (
                await rl.question(
                  `Subdomain prefix for ${selectedZoneName} (Enter for "${defaultPrefix}" -> ${defaultPrefix}.${selectedZoneName}, "@" for apex): `,
                )
              )
                .trim()
                .toLowerCase();
              const candidate =
                prefixRaw === ''
                  ? `${defaultPrefix}.${selectedZoneName}`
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
    const effectiveR2Bucket = opts.r2Bucket || defaults.r2Bucket;
    console.log(
      `  R2 mail bucket: ${effectiveR2Bucket ? c.bold(effectiveR2Bucket) : c.dim('disabled (optional — pass --r2-bucket <name> to enable)')}`,
    );
    console.log(
      `  App domain:     ${domain ? c.green(`https://${domain}`) + c.dim(' (+ *.workers.dev fallback)') : c.dim('*.workers.dev only')}`,
    );
    console.log(
      `  Mail domain:    ${mailDomain ? c.bold(mailDomain) : c.dim('configure later in /setup')}`,
    );
    if (notifyEmail) console.log(`  Handover email: ${c.cyan(notifyEmail)}`);
    if (accountId) console.log(`  Account ID:     ${c.dim(accountId)}`);

    if (!opts.dryRun) {
      const confirm = (await rl.question('\nProceed with deployment? [Y/n]: ')).trim().toLowerCase();
      if (confirm === 'n' || confirm === 'no') {
        throw new DeployAbortError('Deployment cancelled.', 0);
      }
    }

    return { accountId: accountId || undefined, domain, mailDomain, notifyEmail };
  } finally {
    rl.close();
  }
}
