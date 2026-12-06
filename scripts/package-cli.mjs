#!/usr/bin/env node
/**
 * Deterministic Clavis CLI release tarball + SHA-256 packager.
 *
 * Produces `dist-packages/clavis-cli-v<version>.tar.gz`,
 * `dist-packages/clavis-cli-v<version>.tar.gz.sha256`, and
 * `dist-packages/SHA256SUMS` matching `deploy/clavis-cli-update.sh`.
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const rootPkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
const cliDir = join(ROOT, 'apps/cli');
const cliPkg = JSON.parse(readFileSync(join(cliDir, 'package.json'), 'utf8'));

if (!rootPkg.version || cliPkg.version !== rootPkg.version) {
  console.error(
    `CLI version mismatch: apps/cli/package.json (${cliPkg.version}) !== root package.json (${rootPkg.version}).`,
  );
  process.exit(1);
}

const version = rootPkg.version;
const requiredFiles = ['package.json', 'dist/bin.js', 'dist/index.js'];
for (const rel of requiredFiles) {
  if (!existsSync(join(cliDir, rel))) {
    console.error(`Missing required CLI build artifact apps/cli/${rel}. Run \`pnpm build:cli\` first.`);
    process.exit(1);
  }
}

const entries = ['package.json', 'dist'];
if (existsSync(join(cliDir, 'README.md'))) {
  entries.push('README.md');
}

const outDir = join(ROOT, 'dist-packages');
mkdirSync(outDir, { recursive: true });

const archiveName = `clavis-cli-v${version}.tar.gz`;
const archivePath = join(outDir, archiveName);
rmSync(archivePath, { force: true });

execFileSync('tar', ['-czf', archivePath, '-C', cliDir, ...entries], { stdio: 'inherit' });

// Verify tar listing fail-closed (regular files/dirs only, zero symlinks/maps/path traversal)
const verboseListing = execFileSync('tar', ['-tvzf', archivePath], { encoding: 'utf8' })
  .split('\n')
  .map((line) => line.trim())
  .filter(Boolean);

if (verboseListing.length === 0) {
  console.error(`Refusing empty archive: ${archivePath}`);
  process.exit(1);
}
for (const line of verboseListing) {
  const mode = line[0];
  if (mode !== '-' && mode !== 'd') {
    console.error(`Refusing archive ${archivePath}: non-regular entry "${line}"`);
    process.exit(1);
  }
}

const nameListing = execFileSync('tar', ['-tzf', archivePath], { encoding: 'utf8' })
  .split('\n')
  .map((line) => line.trim().replace(/^\.\//, ''))
  .filter(Boolean);

for (const name of nameListing) {
  if (
    name.startsWith('/') ||
    name === '..' ||
    name.startsWith('../') ||
    name.includes('/../') ||
    name.endsWith('.map') ||
    name.endsWith('.DS_Store')
  ) {
    console.error(`Refusing archive ${archivePath}: forbidden entry "${name}"`);
    process.exit(1);
  }
}
if (!nameListing.includes('dist/bin.js')) {
  console.error(`Refusing archive ${archivePath}: missing dist/bin.js`);
  process.exit(1);
}

const sha256 = createHash('sha256').update(readFileSync(archivePath)).digest('hex');
const line = `${sha256}  ${archiveName}\n`;
writeFileSync(join(outDir, `${archiveName}.sha256`), line, 'utf8');

// Write or update dist-packages/SHA256SUMS (used directly by deploy/clavis-cli-update.sh)
const sumsPath = join(outDir, 'SHA256SUMS');
let existing = [];
if (existsSync(sumsPath)) {
  existing = readFileSync(sumsPath, 'utf8')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l && !l.endsWith(` ${archiveName}`) && !l.endsWith(`*${archiveName}`));
}
existing.push(`${sha256}  ${archiveName}`);
writeFileSync(sumsPath, `${existing.join('\n')}\n`, 'utf8');

console.log(`✓ Packaged ${archiveName} (${sha256.slice(0, 12)}…)`);
console.log(`✓ Wrote dist-packages/${archiveName}.sha256 and dist-packages/SHA256SUMS`);
