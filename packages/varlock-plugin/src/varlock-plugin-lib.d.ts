declare module 'varlock/plugin-lib' {
  import type { VarlockPluginApi } from './varlock-types';

  export const plugin: VarlockPluginApi;
  export function parseTtl(ttl: string | number): number;
  export function resolveCacheTtl(
    cacheTtlResolver: { resolve(): Promise<unknown> } | undefined,
  ): Promise<string | number | undefined>;
}
