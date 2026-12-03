#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
const version = pkg.version;

const targets = [
  {
    label: 'chromium',
    dir: join(ROOT, 'apps/extension/dist'),
    zipName: `clavis-chromium-v${version}.zip`,
  },
  {
    label: 'firefox',
    dir: join(ROOT, 'apps/extension/dist-firefox'),
    zipName: `clavis-firefox-v${version}.zip`,
  },
];

for (const target of targets) {
  if (!existsSync(join(target.dir, 'manifest.json'))) {
    console.error(
      `Missing built ${target.label} extension at ${target.dir}. Run \`pnpm build:extension && pnpm build:extension:firefox\` first.`,
    );
    process.exit(1);
  }
  if (existsSync(join(target.dir, 'store'))) {
    console.error(
      `Refusing to package ${target.label}: store/ assets must never be bundled inside ${target.dir}.`,
    );
    process.exit(1);
  }
}

const outDir = join(ROOT, 'dist-packages');
mkdirSync(outDir, { recursive: true });

function createZip(srcDir, outZip) {
  rmSync(outZip, { force: true });
  try {
    execFileSync('zip', ['-r', '-X', '-q', outZip, '.'], { cwd: srcDir, stdio: 'inherit' });
    return;
  } catch {
    // Fallback to Python zipfile for environments without the zip binary
    execFileSync(
      'python3',
      [
        '-c',
        `import os, sys, zipfile
src, dst = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(dst, 'w', zipfile.ZIP_DEFLATED) as zf:
    for root, _, files in os.walk(src):
        for name in sorted(files):
            full = os.path.join(root, name)
            zf.write(full, os.path.relpath(full, src))`,
        srcDir,
        outZip,
      ],
      { stdio: 'inherit' },
    );
  }
}

function verifyZipClean(zipPath, label) {
  const entries = execFileSync(
    'python3',
    [
      '-c',
      `import sys, zipfile
with zipfile.ZipFile(sys.argv[1], 'r') as zf:
    for info in zf.infolist():
        print(info.filename)`,
      zipPath,
    ],
    { encoding: 'utf8' },
  )
    .split('\n')
    .map((line) => line.trim().replace(/^\.\//, ''))
    .filter(Boolean);

  const forbidden = entries.filter(
    (entry) =>
      entry === 'store' ||
      entry.startsWith('store/') ||
      entry.includes('/store/') ||
      entry.endsWith('.DS_Store') ||
      entry.endsWith('.map'),
  );
  if (forbidden.length > 0) {
    console.error(`Refusing ${label} archive ${zipPath}: forbidden entries found: ${forbidden.join(', ')}`);
    process.exit(1);
  }
  if (!entries.includes('manifest.json')) {
    console.error(`Refusing ${label} archive ${zipPath}: missing root manifest.json`);
    process.exit(1);
  }
}

const checksumLines = [];
for (const target of targets) {
  const outZip = join(outDir, target.zipName);
  createZip(target.dir, outZip);
  verifyZipClean(outZip, target.label);
  const hash = createHash('sha256').update(readFileSync(outZip)).digest('hex');
  checksumLines.push(`${hash}  ${target.zipName}`);
  console.log(`✓ Packaged ${target.zipName} (${hash.slice(0, 12)}…)`);
}

writeFileSync(join(outDir, 'SHA256SUMS.txt'), `${checksumLines.join('\n')}\n`, 'utf8');
console.log('✓ Wrote dist-packages/SHA256SUMS.txt');
