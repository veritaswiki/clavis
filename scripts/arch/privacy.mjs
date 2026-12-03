import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { extname, join } from 'node:path';
import { readJsoncFile } from '../lib/jsonc.mjs';
import { relPath } from './graph.mjs';

const PII_SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  '.wrangler',
  'coverage',
  'playwright-report',
  'test-results',
]);

const PII_SKIP_FILES = new Set(['pnpm-lock.yaml', 'scripts/arch/privacy.mjs']);

const PII_BINARY_EXTS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.ico',
  '.woff',
  '.woff2',
  '.ttf',
  '.eot',
  '.zip',
  '.gz',
  '.tar',
  '.pdf',
  '.mp4',
  '.webm',
]);

const SAFE_EMAIL_DOMAINS = new Set([
  'example.com',
  'example.org',
  'example.net',
  'clavis.wiki',
  'users.noreply.github.com',
]);

const BLOCKED_PERSONAL_EMAIL_DOMAINS = new Set([
  'gmail.com',
  'protonmail.com',
  'proton.me',
  'qq.com',
  '163.com',
  'icloud.com',
  'outlook.com',
  'hotmail.com',
]);

/** Exact synthetic test/UI placeholder emails pinned to their specific files. */
const ALLOWED_SYNTHETIC_EMAILS = new Map([
  ['packages/shared/test/ssot.test.ts', new Set(['alice@gmail.com'])],
  ['apps/worker/test/alias-compat.test.ts', new Set(['ios-autofill@icloud.com'])],
  ['apps/web/src/components/mobile-notifications-card.tsx', new Set(['you@icloud.com'])],
]);

const EMAIL_RE = /\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g;
const ACCOUNT_ID_ASSIGN_RE = /\baccount_id\b\s*[:=]\s*["']([0-9a-f]{32})["']/gi;

function isSafeEmailDomain(domain) {
  return (
    SAFE_EMAIL_DOMAINS.has(domain) ||
    domain.endsWith('.example.com') ||
    domain.endsWith('.example.org') ||
    domain.endsWith('.example.net') ||
    domain.endsWith('.clavis.wiki') ||
    domain.endsWith('.test') ||
    domain.endsWith('.invalid')
  );
}

function isBlockedPersonalEmailDomain(domain) {
  return (
    BLOCKED_PERSONAL_EMAIL_DOMAINS.has(domain) ||
    /\.edu(?:\.[a-z]{2})?$/i.test(domain)
  );
}

function walkPrivacyFiles(root, dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir)) {
    if (PII_SKIP_DIRS.has(entry) || entry.startsWith('dist')) continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      walkPrivacyFiles(root, full, out);
    } else {
      const rel = relPath(root, full);
      if (PII_SKIP_FILES.has(rel)) continue;
      if (PII_BINARY_EXTS.has(extname(entry).toLowerCase())) continue;
      out.push(full);
    }
  }
  return out;
}

export function checkPrivacy(ctx, fail) {
  const { root } = ctx;
  const privacyFiles = walkPrivacyFiles(root, root);

  for (const absPath of privacyFiles) {
    const rel = relPath(root, absPath);
    const text = readFileSync(absPath, 'utf8');
    const allowedInFile = ALLOWED_SYNTHETIC_EMAILS.get(rel);

    for (const match of text.matchAll(EMAIL_RE)) {
      const fullEmail = match[0].toLowerCase();
      const domain = match[2].toLowerCase();
      if (isSafeEmailDomain(domain)) continue;
      if (allowedInFile?.has(fullEmail)) continue;
      if (isBlockedPersonalEmailDomain(domain)) {
        fail(
          'privacy:no-pii',
          `${rel} contains blocked personal email domain "${fullEmail}" (use example.com or clavis.wiki instead)`,
        );
      }
    }

    for (const match of text.matchAll(ACCOUNT_ID_ASSIGN_RE)) {
      fail(
        'privacy:no-pii',
        `${rel} contains a hardcoded 32-hex Cloudflare account_id (${match[1].slice(0, 6)}...)`,
      );
    }
  }

  for (const wranglerRel of ['wrangler.jsonc', 'apps/worker/wrangler.test.jsonc', 'site/wrangler.jsonc']) {
    const wranglerAbs = join(root, wranglerRel);
    if (!existsSync(wranglerAbs)) continue;
    const cfg = readJsoncFile(wranglerAbs);
    if (typeof cfg.account_id === 'string' && cfg.account_id.trim().length > 0) {
      fail(
        'privacy:no-pii',
        `${wranglerRel} must not commit a hardcoded "account_id" (leave unset for portable self-hosted deploys)`,
      );
    }
  }

  return { scannedFiles: privacyFiles.length };
}
