import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { loadCliConfig, saveCliConfig } from '../src/config';

const dirs: string[] = [];

function tempConfigPath(): string {
  const dir = mkdtempSync(join(tmpdir(), 'clavis-cli-w6-'));
  dirs.push(dir);
  return join(dir, 'config.json');
}

function synthCliToken(): string {
  return ['clv', 'ag', crypto.randomUUID().replace(/-/g, '')].join('_');
}

afterEach(() => {
  while (dirs.length > 0) {
    const dir = dirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe('Wave 6: CLI config mixed-version forward compatibility', () => {
  it('preserves unknown optional non-security fields written by newer CLI versions', () => {
    const configPath = tempConfigPath();
    const initialToken = synthCliToken();
    const rotatedToken = synthCliToken();

    writeFileSync(
      configPath,
      JSON.stringify(
        {
          baseUrl: 'https://vault.example.com',
          token: initialToken,
          schemaVersion: 2,
          profile: 'work',
          x_syncCursor: 42,
        },
        null,
        2,
      ),
    );

    const loaded = loadCliConfig({ configPath, env: {}, stdout: () => {}, stderr: () => {} });
    expect(loaded).toEqual({
      baseUrl: 'https://vault.example.com',
      token: initialToken,
    });

    saveCliConfig({ baseUrl: 'https://vault.example.com', token: rotatedToken }, { configPath, env: {}, stdout: () => {}, stderr: () => {} });

    const persisted = JSON.parse(readFileSync(configPath, 'utf8')) as Record<string, unknown>;
    expect(persisted.baseUrl).toBe('https://vault.example.com');
    expect(persisted.token).toBe(rotatedToken);
    expect(persisted.schemaVersion).toBe(2);
    expect(persisted.profile).toBe('work');
    expect(persisted.x_syncCursor).toBe(42);
  });

  it('fails closed when config.json contains prototype pollution or security-override keys', () => {
    const configPath = tempConfigPath();
    const token = synthCliToken();

    writeFileSync(
      configPath,
      `{"baseUrl":"https://vault.example.com","token":"${token}","__proto__":{"polluted":true}}`,
    );
    expect(loadCliConfig({ configPath, env: {}, stdout: () => {}, stderr: () => {} })).toBeNull();

    writeFileSync(
      configPath,
      JSON.stringify({
        baseUrl: 'https://vault.example.com',
        token,
        allowedTools: ['mail.manage'],
      }),
    );
    expect(loadCliConfig({ configPath, env: {}, stdout: () => {}, stderr: () => {} })).toBeNull();

    writeFileSync(
      configPath,
      JSON.stringify({
        baseUrl: 'https://vault.example.com',
        token,
        cryptoVersion: 'clv2:pq-hybrid',
      }),
    );
    expect(loadCliConfig({ configPath, env: {}, stdout: () => {}, stderr: () => {} })).toBeNull();
  });
});
