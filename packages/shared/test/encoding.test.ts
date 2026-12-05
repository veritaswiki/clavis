import { describe, expect, it } from 'vitest';
import {
  timingSafeEqual,
  timingSafeEqualAsync,
  timingSafeEqualBytes,
} from '../src/encoding';

describe('timingSafeEqual', () => {
  it('returns true for identical strings including empty', () => {
    expect(timingSafeEqual('', '')).toBe(true);
    expect(timingSafeEqual('secret-token-value', 'secret-token-value')).toBe(true);
  });

  it('returns false when same-length strings differ at first, middle, or last char (single-bit flip)', () => {
    expect(timingSafeEqual('abcdefgh', 'bbcdefgh')).toBe(false);
    expect(timingSafeEqual('abcdefgh', 'abceefgh')).toBe(false);
    expect(timingSafeEqual('abcdefgh', 'abcdefgi')).toBe(false);
  });

  it('returns false for different lengths (prefix, suffix, empty vs non-empty)', () => {
    expect(timingSafeEqual('abc', 'abcd')).toBe(false);
    expect(timingSafeEqual('abcd', 'abc')).toBe(false);
    expect(timingSafeEqual('bcd', 'abcd')).toBe(false);
    expect(timingSafeEqual('', 'a')).toBe(false);
    expect(timingSafeEqual('a', '')).toBe(false);
  });

  it('handles multi-byte Unicode strings accurately', () => {
    expect(timingSafeEqual('clavis-🔐-密钥', 'clavis-🔐-密钥')).toBe(true);
    expect(timingSafeEqual('clavis-🔐-密钥', 'clavis-🔑-密钥')).toBe(false);
    expect(timingSafeEqual('clavis-🔐', 'clavis-🔐-密钥')).toBe(false);
  });
});

describe('timingSafeEqualBytes', () => {
  it('returns true for identical byte arrays including empty', () => {
    expect(timingSafeEqualBytes(new Uint8Array([]), new Uint8Array([]))).toBe(true);
    expect(
      timingSafeEqualBytes(new Uint8Array([0, 1, 127, 255]), new Uint8Array([0, 1, 127, 255])),
    ).toBe(true);
  });

  it('returns false when same-length byte arrays differ by a single bit in first, middle, or last byte', () => {
    const base = new Uint8Array([0x10, 0x20, 0x30, 0x40, 0x50]);
    expect(timingSafeEqualBytes(base, new Uint8Array([0x11, 0x20, 0x30, 0x40, 0x50]))).toBe(false);
    expect(timingSafeEqualBytes(base, new Uint8Array([0x10, 0x20, 0x31, 0x40, 0x50]))).toBe(false);
    expect(timingSafeEqualBytes(base, new Uint8Array([0x10, 0x20, 0x30, 0x40, 0x51]))).toBe(false);
  });

  it('returns false for different lengths (prefix, suffix, empty vs non-empty)', () => {
    expect(timingSafeEqualBytes(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3, 0]))).toBe(
      false,
    );
    expect(timingSafeEqualBytes(new Uint8Array([1, 2, 3, 4]), new Uint8Array([2, 3, 4]))).toBe(
      false,
    );
    expect(timingSafeEqualBytes(new Uint8Array([]), new Uint8Array([0]))).toBe(false);
    expect(timingSafeEqualBytes(new Uint8Array([0]), new Uint8Array([]))).toBe(false);
  });
});

describe('timingSafeEqualAsync', () => {
  it('returns true for identical strings and byte arrays including empty', async () => {
    await expect(timingSafeEqualAsync('', '')).resolves.toBe(true);
    await expect(timingSafeEqualAsync(new Uint8Array([]), new Uint8Array([]))).resolves.toBe(true);
    await expect(timingSafeEqualAsync('same-secret', 'same-secret')).resolves.toBe(true);
    await expect(
      timingSafeEqualAsync(new Uint8Array([10, 20, 30]), new Uint8Array([10, 20, 30])),
    ).resolves.toBe(true);
  });

  it('returns false when same-length inputs differ in first, middle, or last char/byte', async () => {
    await expect(timingSafeEqualAsync('abcdefgh', 'bbcdefgh')).resolves.toBe(false);
    await expect(timingSafeEqualAsync('abcdefgh', 'abceefgh')).resolves.toBe(false);
    await expect(timingSafeEqualAsync('abcdefgh', 'abcdefgi')).resolves.toBe(false);

    const base = new Uint8Array([0x10, 0x20, 0x30, 0x40]);
    await expect(
      timingSafeEqualAsync(base, new Uint8Array([0x11, 0x20, 0x30, 0x40])),
    ).resolves.toBe(false);
    await expect(
      timingSafeEqualAsync(base, new Uint8Array([0x10, 0x21, 0x30, 0x40])),
    ).resolves.toBe(false);
    await expect(
      timingSafeEqualAsync(base, new Uint8Array([0x10, 0x20, 0x30, 0x41])),
    ).resolves.toBe(false);
  });

  it('returns false for different lengths (prefix, suffix, empty vs non-empty)', async () => {
    await expect(timingSafeEqualAsync('abc', 'abcd')).resolves.toBe(false);
    await expect(timingSafeEqualAsync('bcd', 'abcd')).resolves.toBe(false);
    await expect(timingSafeEqualAsync('', 'a')).resolves.toBe(false);
    await expect(timingSafeEqualAsync('a', '')).resolves.toBe(false);
    await expect(
      timingSafeEqualAsync(new Uint8Array([1, 2]), new Uint8Array([1, 2, 0])),
    ).resolves.toBe(false);
  });

  it('handles Unicode strings and mixed string/Uint8Array inputs', async () => {
    const unicode = 'clavis-🔐-密钥';
    const encoded = new TextEncoder().encode(unicode);
    const padded = new Uint8Array([0x00, ...encoded, 0xff]);
    const view = padded.subarray(1, 1 + encoded.byteLength);

    await expect(timingSafeEqualAsync(unicode, unicode)).resolves.toBe(true);
    await expect(timingSafeEqualAsync(unicode, 'clavis-🔑-密钥')).resolves.toBe(false);
    await expect(timingSafeEqualAsync(unicode, encoded)).resolves.toBe(true);
    await expect(timingSafeEqualAsync(view, unicode)).resolves.toBe(true);
    await expect(timingSafeEqualAsync(unicode, new TextEncoder().encode('clavis-🔐'))).resolves.toBe(
      false,
    );
  });
});
