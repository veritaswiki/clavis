import { describe, expect, it } from 'vitest';
import {
  AUDIT_CHAIN_GENESIS_HASH,
  computeAuditEntryHash,
  verifyAuditHashChain,
  type AuditChainEntry,
  type AuditChainEntryInput,
} from '../src/audit-chain';
import {
  VaultError,
  generatePassword,
  passwordStrength,
  validateVaultItemPlaintext,
} from '../src/vault-password';

const BASE_ENTRY: AuditChainEntryInput = {
  seq: 1,
  prevHash: AUDIT_CHAIN_GENESIS_HASH,
  id: 'evt-1',
  event: 'vault.read',
  actor: 'usr-1',
  detailJson: '{"scope":"item"}',
  ip: null,
  createdAt: '2026-12-06T00:00:00.000Z',
};

const VALID_ITEM = {
  label: 'Primary Account',
  username: 'alice',
  password: 'secret-value',
};

async function buildSignedChain(count: number, startSeq = 1, startPrevHash = AUDIT_CHAIN_GENESIS_HASH): Promise<AuditChainEntry[]> {
  const entries: AuditChainEntry[] = [];
  let prevHash = startPrevHash;
  for (let i = 0; i < count; i += 1) {
    const seq = startSeq + i;
    const input: AuditChainEntryInput = {
      seq,
      prevHash,
      id: `evt-${seq}`,
      event: 'vault.update',
      actor: `usr-${seq}`,
      detailJson: JSON.stringify({ seq }),
      ip: i % 2 === 0 ? null : `198.51.100.${seq}`,
      createdAt: `2026-12-06T00:00:0${i}.000Z`,
    };
    const entryHash = await computeAuditEntryHash(input);
    entries.push({ ...input, entryHash });
    prevHash = entryHash;
  }
  return entries;
}

function withOwnProperty(target: Record<string, unknown>, key: string, value: unknown): Record<string, unknown> {
  return Object.defineProperty(target, key, {
    value,
    enumerable: true,
    configurable: true,
    writable: true,
  });
}

function buildNestedObject(levels: number, leaf: unknown): unknown {
  let current: unknown = leaf;
  for (let i = 0; i < levels; i += 1) {
    current = { level: current };
  }
  return current;
}

function buildNestedArray(levels: number, leaf: unknown): unknown {
  let current: unknown = leaf;
  for (let i = 0; i < levels; i += 1) {
    current = [current];
  }
  return current;
}

function expectVaultError(fn: () => unknown, expectedCode: string): void {
  try {
    fn();
  } catch (error) {
    expect(error).toBeInstanceOf(VaultError);
    expect((error as VaultError).code).toBe(expectedCode);
    return;
  }
  expect.unreachable(`Expected VaultError(${expectedCode})`);
}

describe('audit-chain boundary and framing invariants', () => {
  it('prevents adjacent field splicing ambiguity via length-prefixed framing', async () => {
    const h1 = await computeAuditEntryHash({ ...BASE_ENTRY, event: 'ab', actor: 'c' });
    const h2 = await computeAuditEntryHash({ ...BASE_ENTRY, event: 'a', actor: 'bc' });
    expect(h1).toMatch(/^[0-9a-f]{128}$/);
    expect(h2).toMatch(/^[0-9a-f]{128}$/);
    expect(h1).not.toBe(h2);

    const h3 = await computeAuditEntryHash({ ...BASE_ENTRY, id: 'x', event: 'yz' });
    const h4 = await computeAuditEntryHash({ ...BASE_ENTRY, id: 'xy', event: 'z' });
    expect(h3).not.toBe(h4);

    const h5 = await computeAuditEntryHash({ ...BASE_ENTRY, actor: 'alice', detailJson: '{}' });
    const h6 = await computeAuditEntryHash({ ...BASE_ENTRY, actor: 'alice{', detailJson: '}' });
    expect(h5).not.toBe(h6);
  });

  it('distinguishes ip null (0x00) from empty string ip (0x01 + len 0)', async () => {
    const nullIpHash = await computeAuditEntryHash({ ...BASE_ENTRY, ip: null });
    const emptyIpHash = await computeAuditEntryHash({ ...BASE_ENTRY, ip: '' });
    expect(nullIpHash).not.toBe(emptyIpHash);
  });

  it('rejects malformed inputs in computeAuditEntryHash', async () => {
    await expect(computeAuditEntryHash({ ...BASE_ENTRY, seq: 0 })).rejects.toThrow();
    await expect(computeAuditEntryHash({ ...BASE_ENTRY, seq: -1 })).rejects.toThrow();
    await expect(computeAuditEntryHash({ ...BASE_ENTRY, seq: 1.5 })).rejects.toThrow();
    await expect(computeAuditEntryHash({ ...BASE_ENTRY, prevHash: 'A'.repeat(128) })).rejects.toThrow();
    await expect(computeAuditEntryHash({ ...BASE_ENTRY, prevHash: '0'.repeat(127) })).rejects.toThrow();
    await expect(
      computeAuditEntryHash({ ...BASE_ENTRY, ip: undefined as unknown as string | null }),
    ).rejects.toThrow();
  });

  it('rejects empty chain by default with empty_chain and allows it only with allowEmpty: true', async () => {
    const denied = await verifyAuditHashChain([]);
    expect(denied).toEqual({
      ok: false,
      checkedCount: 0,
      headSeq: 0,
      headHash: AUDIT_CHAIN_GENESIS_HASH,
      genesisVerified: false,
      brokenAtSeq: null,
      reason: 'empty_chain',
    });

    const allowed = await verifyAuditHashChain([], { allowEmpty: true });
    expect(allowed).toEqual({
      ok: true,
      checkedCount: 0,
      headSeq: 0,
      headHash: AUDIT_CHAIN_GENESIS_HASH,
      genesisVerified: true,
      brokenAtSeq: null,
      reason: null,
    });
  });

  it('verifies non-genesis slices with expectedStartPrevHash and locates tampering via brokenAtSeq', async () => {
    const chain = await buildSignedChain(4);
    const tailSlice = chain.slice(1);

    const validSlice = await verifyAuditHashChain(tailSlice, {
      requireGenesis: false,
      expectedStartPrevHash: chain[0].entryHash,
    });
    expect(validSlice).toEqual({
      ok: true,
      checkedCount: 3,
      headSeq: 4,
      headHash: chain[3].entryHash,
      genesisVerified: false,
      brokenAtSeq: null,
      reason: null,
    });

    const wrongAnchor = await verifyAuditHashChain(tailSlice, {
      requireGenesis: false,
      expectedStartPrevHash: 'f'.repeat(128),
    });
    expect(wrongAnchor.ok).toBe(false);
    expect(wrongAnchor.checkedCount).toBe(0);
    expect(wrongAnchor.brokenAtSeq).toBe(2);

    const malformedAnchor = await verifyAuditHashChain(tailSlice, {
      requireGenesis: false,
      expectedStartPrevHash: 'not-a-sha512',
    });
    expect(malformedAnchor.ok).toBe(false);
    expect(malformedAnchor.brokenAtSeq).toBeNull();

    const tamperedMiddle = [
      chain[0],
      { ...chain[1], detailJson: '{"seq":999}' },
      chain[2],
      chain[3],
    ];
    const tamperedResult = await verifyAuditHashChain(tamperedMiddle);
    expect(tamperedResult.ok).toBe(false);
    expect(tamperedResult.checkedCount).toBe(1);
    expect(tamperedResult.headSeq).toBe(1);
    expect(tamperedResult.headHash).toBe(chain[0].entryHash);
    expect(tamperedResult.brokenAtSeq).toBe(2);

    const nullToEmptyTamper = [
      { ...chain[0], ip: '' },
      chain[1],
    ];
    const nullTamperResult = await verifyAuditHashChain(nullToEmptyTamper);
    expect(nullTamperResult.ok).toBe(false);
    expect(nullTamperResult.brokenAtSeq).toBe(1);
  });

  it('rejects non-contiguous seq, broken prevHash links, and malformed hashes', async () => {
    const chain = await buildSignedChain(3);

    const nonGenesisStart = await verifyAuditHashChain(chain.slice(1));
    expect(nonGenesisStart.ok).toBe(false);
    expect(nonGenesisStart.brokenAtSeq).toBe(2);

    const skippedSeq = [chain[0], chain[2]];
    const gapResult = await verifyAuditHashChain(skippedSeq);
    expect(gapResult.ok).toBe(false);
    expect(gapResult.checkedCount).toBe(1);
    expect(gapResult.brokenAtSeq).toBe(3);

    const duplicateSeq = [chain[0], { ...chain[0] }];
    const dupResult = await verifyAuditHashChain(duplicateSeq);
    expect(dupResult.ok).toBe(false);
    expect(dupResult.brokenAtSeq).toBe(1);

    const forgedLinkInput: AuditChainEntryInput = {
      ...chain[1],
      prevHash: 'a'.repeat(128),
    };
    const forgedLinkEntry: AuditChainEntry = {
      ...forgedLinkInput,
      entryHash: await computeAuditEntryHash(forgedLinkInput),
    };
    const brokenLinkResult = await verifyAuditHashChain([chain[0], forgedLinkEntry]);
    expect(brokenLinkResult.ok).toBe(false);
    expect(brokenLinkResult.checkedCount).toBe(1);
    expect(brokenLinkResult.brokenAtSeq).toBe(2);

    const badPrevHashFormat = await verifyAuditHashChain([
      { ...chain[0], prevHash: '0'.repeat(64) },
    ]);
    expect(badPrevHashFormat.ok).toBe(false);
    expect(badPrevHashFormat.brokenAtSeq).toBe(1);

    const badEntryHashFormat = await verifyAuditHashChain([
      { ...chain[0], entryHash: chain[0].entryHash.toUpperCase() },
    ]);
    expect(badEntryHashFormat.ok).toBe(false);
    expect(badEntryHashFormat.brokenAtSeq).toBe(1);
  });
});

describe('vault plaintext boundary and password invariants', () => {
  it('fails closed on prototype pollution keys at top level, nested objects, and arrays', () => {
    const forbiddenKeys = ['__proto__', 'constructor', 'prototype'] as const;

    for (const key of forbiddenKeys) {
      const topLevel = withOwnProperty({ ...VALID_ITEM }, key, { polluted: true });
      expectVaultError(() => validateVaultItemPlaintext(topLevel), 'invalid_plaintext');

      const nestedObj = withOwnProperty({}, key, { polluted: true });
      expectVaultError(
        () => validateVaultItemPlaintext({ ...VALID_ITEM, meta: nestedObj }),
        'invalid_plaintext',
      );

      const nestedInArray = withOwnProperty({}, key, 'bad');
      expectVaultError(
        () => validateVaultItemPlaintext({ ...VALID_ITEM, items: [{ ok: true }, [nestedInArray]] }),
        'invalid_plaintext',
      );
    }
  });

  it('enforces extension field count limit (32 allowed, 33 rejected)', () => {
    const ext32: Record<string, unknown> = {};
    for (let i = 0; i < 32; i += 1) {
      ext32[`ext_${i}`] = i;
    }
    const validated = validateVaultItemPlaintext({
      ...VALID_ITEM,
      ...ext32,
      ignoredUndefined: undefined,
    });
    expect(validated.ext_0).toBe(0);
    expect(validated.ext_31).toBe(31);
    expect('ignoredUndefined' in validated).toBe(false);

    const ext33 = { ...ext32, ext_32: 32 };
    expectVaultError(() => validateVaultItemPlaintext({ ...VALID_ITEM, ...ext33 }), 'invalid_plaintext');
  });

  it('enforces extension nesting depth limit (depth 6 allowed, depth 7 rejected)', () => {
    const depth6Obj = validateVaultItemPlaintext({
      ...VALID_ITEM,
      nested: buildNestedObject(6, 'leaf'),
    });
    expect(depth6Obj.nested).toBeDefined();

    expectVaultError(
      () => validateVaultItemPlaintext({ ...VALID_ITEM, nested: buildNestedObject(7, 'leaf') }),
      'invalid_plaintext',
    );

    const depth6Arr = validateVaultItemPlaintext({
      ...VALID_ITEM,
      nested: buildNestedArray(6, 42),
    });
    expect(depth6Arr.nested).toBeDefined();

    expectVaultError(
      () => validateVaultItemPlaintext({ ...VALID_ITEM, nested: buildNestedArray(7, 42) }),
      'invalid_plaintext',
    );
  });

  it('enforces 48 KiB serialized UTF-8 byte ceiling on extended plaintext', () => {
    const maxBytes = 48 * 1024;
    const baseWithEmptyExt = validateVaultItemPlaintext({ ...VALID_ITEM, payload: '' });
    const overheadBytes = new TextEncoder().encode(JSON.stringify(baseWithEmptyExt)).byteLength;
    const exactFill = 'a'.repeat(maxBytes - overheadBytes);

    const atLimit = validateVaultItemPlaintext({ ...VALID_ITEM, payload: exactFill });
    expect(new TextEncoder().encode(JSON.stringify(atLimit)).byteLength).toBe(maxBytes);

    expectVaultError(
      () => validateVaultItemPlaintext({ ...VALID_ITEM, payload: `${exactFill}b` }),
      'invalid_plaintext',
    );

    const multiByteOver = `${'a'.repeat(maxBytes - overheadBytes - 2)}\u4e2d`;
    expectVaultError(
      () => validateVaultItemPlaintext({ ...VALID_ITEM, payload: multiByteOver }),
      'invalid_plaintext',
    );
  });

  it('rejects NaN and Infinity in direct and nested extension values', () => {
    for (const badNum of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      expectVaultError(
        () => validateVaultItemPlaintext({ ...VALID_ITEM, metric: badNum }),
        'invalid_plaintext',
      );
      expectVaultError(
        () => validateVaultItemPlaintext({ ...VALID_ITEM, nested: { list: [1, badNum] } }),
        'invalid_plaintext',
      );
    }
  });

  it('validates generatePassword bounds and 4-class character coverage alongside passwordStrength', () => {
    for (const invalidLength of [11, 129, 12.5, 0, -4, Number.NaN, Number.POSITIVE_INFINITY]) {
      expectVaultError(() => generatePassword(invalidLength), 'invalid_length');
    }

    for (const validLength of [12, 128]) {
      for (let sample = 0; sample < 8; sample += 1) {
        const pw = generatePassword(validLength);
        expect(pw).toHaveLength(validLength);
        expect(pw).toMatch(/[a-z]/);
        expect(pw).toMatch(/[A-Z]/);
        expect(pw).toMatch(/[0-9]/);
        expect(pw).toMatch(/[^A-Za-z0-9]/);
      }
    }

    expect(passwordStrength('')).toEqual({ score: 0, label: 'Very weak', entropyBits: 0 });
    expect(passwordStrength('abcdef').score).toBe(0);
    expect(passwordStrength('abcdefgh').score).toBe(1);
    expect(passwordStrength('Abcdef1234').score).toBe(2);

    const minStrength = passwordStrength(generatePassword(12));
    expect(minStrength.score).toBe(3);
    expect(minStrength.label).toBe('Strong');
    expect(minStrength.entropyBits).toBe(79);

    const maxStrength = passwordStrength(generatePassword(128));
    expect(maxStrength.score).toBe(4);
    expect(maxStrength.label).toBe('Excellent');
    expect(maxStrength.entropyBits).toBe(839);
  });
});
