import { findCycles } from './graph.mjs';

const ALLOWED_WORKER_ROUTE_IMPORTS = new Set([]);
const ALLOWED_WEB_LIB_COMPONENT_IMPORTS = new Set([]);
const ALLOWED_TYPE_CYCLES = new Set([]);

const PRIVILEGED_EXT_MODULES = new Set([
  'apps/extension/src/lib/storage.ts',
  'apps/extension/src/lib/vault.ts',
  'apps/extension/src/lib/api.ts',
  'apps/extension/src/background.ts',
  'apps/extension/src/background-realtime.ts',
]);

export function checkBoundaries(ctx, fail) {
  const { modules, graphAll, graphRuntime } = ctx;

  for (const [from, mod] of modules) {
    // Worker DO internal-fetch boundary: route all DO calls through apps/worker/src/lib/do.ts
    if (from.startsWith('apps/worker/src/') && from !== 'apps/worker/src/lib/do.ts') {
      if (mod.stringLiterals.some((lit) => lit.includes('clavis.internal'))) {
        fail(
          'boundary:worker-do-fetch',
          `${from} must use doJson/doPost/doRawFetch/doUpgrade from apps/worker/src/lib/do.ts instead of hardcoding "clavis.internal"`,
        );
      }
      if (mod.doStubFetchCalls.length > 0) {
        fail(
          'boundary:worker-do-fetch',
          `${from} must not call direct DO stub .fetch() (${[...new Set(mod.doStubFetchCalls)].join(', ')}); use apps/worker/src/lib/do.ts helpers`,
        );
      }
    }

    for (const edge of mod.edges) {
      // Rule 1a: packages/shared purity
      if (from.startsWith('packages/shared/src/')) {
        if (
          edge.specifier.startsWith('node:') ||
          edge.specifier.startsWith('cloudflare:') ||
          edge.specifier === 'react' ||
          edge.specifier === 'react-dom' ||
          edge.specifier === 'hono' ||
          edge.specifier.startsWith('hono/') ||
          (edge.target && edge.target.startsWith('apps/'))
        ) {
          fail('boundary:shared-pure', `${from} must not import "${edge.specifier}"`);
        }
      }

      // Rule 1b: No cross-app relative imports
      const fromAppMatch = from.match(/^apps\/([^/]+)\//);
      if (fromAppMatch && edge.target) {
        const targetAppMatch = edge.target.match(/^apps\/([^/]+)\//);
        if (targetAppMatch && targetAppMatch[1] !== fromAppMatch[1]) {
          fail('boundary:cross-app', `${from} must not import across apps (${edge.target})`);
        }
      }

      // Rule 1c: Worker DOs must not depend on HTTP routes or middleware
      if (from.startsWith('apps/worker/src/durable/') && edge.target) {
        if (
          edge.target.startsWith('apps/worker/src/routes/') ||
          edge.target === 'apps/worker/src/middleware.ts'
        ) {
          fail('boundary:worker-do', `${from} must not import HTTP layer (${edge.target})`);
        }
      }

      // Rule 1d: Worker routes must not import other routes
      if (
        from.startsWith('apps/worker/src/routes/') &&
        edge.target &&
        edge.target.startsWith('apps/worker/src/routes/') &&
        edge.target !== from
      ) {
        const key = `${from} -> ${edge.target}`;
        if (!ALLOWED_WORKER_ROUTE_IMPORTS.has(key)) {
          fail(
            'boundary:worker-route-coupling',
            `${key} (extract shared domain logic to src/lib/)`,
          );
        }
      }

      // Rule 1e: Web layering (lib -> components/pages, components -> pages)
      if (
        from.startsWith('apps/web/src/components/') &&
        edge.target?.startsWith('apps/web/src/pages/')
      ) {
        fail('boundary:web-layer', `${from} must not import page module ${edge.target}`);
      }
      if (from.startsWith('apps/web/src/lib/') && edge.target?.startsWith('apps/web/src/pages/')) {
        fail('boundary:web-layer', `${from} must not import page module ${edge.target}`);
      }
      if (
        from.startsWith('apps/web/src/lib/') &&
        edge.target?.startsWith('apps/web/src/components/')
      ) {
        const key = `${from} -> ${edge.target}`;
        if (!ALLOWED_WEB_LIB_COMPONENT_IMPORTS.has(key)) {
          fail('boundary:web-layer', `${key} (lib must not depend on components)`);
        }
      }

      // Rule 1f: Extension Popup/Options/Components UI isolation from privileged background modules
      if (
        (from.startsWith('apps/extension/src/popup/') ||
          from.startsWith('apps/extension/src/options/') ||
          from.startsWith('apps/extension/src/components/')) &&
        edge.target &&
        PRIVILEGED_EXT_MODULES.has(edge.target)
      ) {
        fail(
          'boundary:ext-ui-isolation',
          `${from} must talk to SW via messages-client, not import ${edge.target}`,
        );
      }
    }
  }

  // Rule 1g: Transitive untrusted-page isolation for extension content script
  const contentRoots = [...graphRuntime.keys()].filter(
    (f) =>
      f === 'apps/extension/src/content.ts' ||
      f === 'apps/extension/src/lib/key-capture.ts' ||
      f.startsWith('apps/extension/src/overlay/'),
  );
  for (const rootFile of contentRoots) {
    const seen = new Set();
    const stack = [[rootFile, [rootFile]]];
    while (stack.length > 0) {
      const [cur, path] = stack.pop();
      if (seen.has(cur)) continue;
      seen.add(cur);
      for (const next of graphRuntime.get(cur) ?? []) {
        if (PRIVILEGED_EXT_MODULES.has(next)) {
          fail(
            'boundary:ext-content-security',
            `Content script reaches privileged module: ${[...path, next].join(' -> ')}`,
          );
        }
        stack.push([next, [...path, next]]);
      }
    }
  }

  // Rule 2: Circular dependency detection
  for (const cycle of findCycles(graphRuntime)) {
    fail('cycle:runtime', `Runtime circular import detected: ${cycle}`);
  }
  for (const cycle of findCycles(graphAll)) {
    if (!ALLOWED_TYPE_CYCLES.has(cycle)) {
      fail('cycle:type', `Circular import detected: ${cycle}`);
    }
  }
}
