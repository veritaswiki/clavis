#!/usr/bin/env node
/**
 * Canonical release-tag parity gate shared by GitHub Actions release workflows.
 * Verifies that `TAG_NAME` (or argv[2]) matches `v${package.json.version}`.
 */
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const DEFAULT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

export function verifyReleaseTag({
  tagName = process.env.TAG_NAME ?? '',
  packageJsonPath = join(DEFAULT_ROOT, 'package.json'),
} = {}) {
  const pkg = JSON.parse(readFileSync(packageJsonPath, 'utf8'));
  const version = typeof pkg?.version === 'string' ? pkg.version.trim() : '';
  if (!version) {
    return {
      ok: false,
      expected: '',
      actual: String(tagName ?? ''),
      message: `Missing "version" field in ${packageJsonPath}`,
    };
  }
  const expected = `v${version}`;
  const actual = String(tagName ?? '').trim();
  if (actual !== expected) {
    return {
      ok: false,
      expected,
      actual,
      message: `Release tag mismatch: git tag "${actual}" !== expected "${expected}" from package.json`,
    };
  }
  return {
    ok: true,
    expected,
    actual,
    message: `✓ Release tag matches root package.json (${expected})`,
  };
}

const isMain =
  Boolean(process.argv[1]) &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const tagName = process.argv[2] ?? process.env.TAG_NAME ?? '';
  const result = verifyReleaseTag({ tagName });
  if (!result.ok) {
    console.error(result.message);
    process.exit(1);
  }
  console.log(result.message);
}
