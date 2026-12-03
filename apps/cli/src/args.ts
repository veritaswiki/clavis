import type { ParsedFlags } from './types';

export function parseArgs(argv: string[]): ParsedFlags {
  const positional: string[] = [];
  const flags: Record<string, string[]> = {};
  const booleans = new Set<string>();
  let afterDash: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === '--') {
      afterDash = argv.slice(i + 1);
      break;
    }
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq !== -1) {
        const key = arg.slice(2, eq);
        const val = arg.slice(eq + 1);
        (flags[key] ??= []).push(val);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith('--')) {
          (flags[key] ??= []).push(next);
          i += 1;
        } else {
          booleans.add(key);
        }
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags, booleans, afterDash };
}

export function flagValue(parsed: ParsedFlags, name: string): string | undefined {
  const vals = parsed.flags[name];
  return vals && vals.length > 0 ? vals[vals.length - 1] : undefined;
}

export function hasFlag(parsed: ParsedFlags, name: string): boolean {
  return parsed.booleans.has(name) || Boolean(parsed.flags[name]?.length);
}
