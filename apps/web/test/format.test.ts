import { describe, expect, it } from 'vitest';
import { formatBytes, formatRelative, monogram, statusLabel, truncate } from '../src/lib/format';

describe('web format utilities', () => {
  it('formats byte sizes cleanly across units', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(-5)).toBe('0 B');
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(1536)).toBe('1.5 KB');
    expect(formatBytes(2 * 1024 * 1024)).toBe('2.0 MB');
  });

  it('derives stable two-letter monograms from origins and labels', () => {
    expect(monogram('https://www.github.com')).toBe('GI');
    expect(monogram('stripe.com')).toBe('ST');
    expect(monogram('')).toBe('CL');
  });

  it('truncates long strings with ellipsis while preserving short strings', () => {
    expect(truncate('short', 10)).toBe('short');
    expect(truncate('abcdefghij', 6)).toBe('abcde…');
  });

  it('formats relative past, future, and invalid timestamps safely', () => {
    expect(formatRelative(null)).toBe('never');
    expect(formatRelative('not-a-date')).toBe('never');
    expect(formatRelative(new Date(Date.now() - 10_000).toISOString())).toBe('just now');
    expect(formatRelative(new Date(Date.now() - 5 * 60_000).toISOString())).toBe('5m ago');
    expect(formatRelative(new Date(Date.now() + 10 * 60_000).toISOString())).toBe('in 10m');
  });

  it('maps known status codes to display labels', () => {
    expect(statusLabel('active')).toBe('Active');
    expect(statusLabel('paused')).toBe('Paused');
    expect(statusLabel('revoked')).toBe('Revoked');
    expect(statusLabel('custom')).toBe('custom');
  });
});
