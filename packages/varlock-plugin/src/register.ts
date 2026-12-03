import { createHash } from 'node:crypto';
import { ClavisGatewayClient, ClavisGatewayError, type ClavisLeaseDTO } from './client';
import {
  DEFAULT_APPROVAL_TIMEOUT_MS,
  DEFAULT_LEASE_TTL_SECONDS,
  DEFAULT_POLL_INTERVAL_MS,
  normalizeClavisUrl,
  parseBooleanOption,
  parseDurationMs,
  parseLeaseTtlSeconds,
  readClavisConfigFile,
  validateClavisToken,
} from './config';
import type {
  VarlockPluginCache,
  VarlockPluginLib,
  VarlockResolver,
} from './varlock-types';

const CLAVIS_ICON = 'custom:clavis';
const CLAVIS_ICON_SVG =
  '<svg xmlns="http://www.w3.org/2000/svg" fill="none" stroke="currentColor" stroke-width="2" width="20" height="20" viewBox="0 0 24 24"><circle cx="8" cy="12" r="4"/><path d="M12 12h9m-3-3v6m-3-3v3"/></svg>';

const ALLOWED_INIT_KEYS = new Set([
  'id',
  'url',
  'token',
  'ttl',
  'waitForApproval',
  'approvalTimeout',
  'cacheTtl',
  'configPath',
]);

const ALLOWED_RESOLVER_KEYS = new Set(['ttl', 'waitForApproval', 'credentialId']);

export interface ClavisPluginRuntimeOverrides {
  env?: NodeJS.ProcessEnv;
  homeDir?: string;
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  stderr?: (text: string) => void;
  now?: () => number;
  pollIntervalMs?: number;
}

class ClavisPluginInstance {
  readonly id: string;
  url?: string;
  token?: string;
  ttlSeconds: number = DEFAULT_LEASE_TTL_SECONDS;
  waitForApproval = false;
  approvalTimeoutMs: number = DEFAULT_APPROVAL_TIMEOUT_MS;
  cacheTtl?: string | number;
  configPath?: string;

  private readonly runtime: ClavisPluginRuntimeOverrides;
  private cachedIdentity?: string;

  constructor(id: string, runtime: ClavisPluginRuntimeOverrides) {
    this.id = id;
    this.runtime = runtime;
  }

  private resolveCredentials(): { baseUrl: string; token: string } {
    const env = this.runtime.env ?? process.env;
    let baseUrl = this.url;
    let token = this.token;

    if (!baseUrl && env.CLAVIS_URL?.trim()) {
      baseUrl = normalizeClavisUrl(env.CLAVIS_URL);
    }
    if (!token && env.CLAVIS_TOKEN?.trim()) {
      token = env.CLAVIS_TOKEN.trim();
    }

    if (!baseUrl || !token) {
      const stored = readClavisConfigFile(this.configPath, env, this.runtime.homeDir);
      if (stored) {
        baseUrl ||= stored.baseUrl;
        token ||= stored.token;
      }
    }

    if (!baseUrl) {
      throw new ClavisGatewayError(
        `Clavis gateway URL is not configured for instance "${this.id}"`,
        {
          code: 'missing_url',
          tip: [
            'Pass url=$CLAVIS_URL to @initClavis(...), set CLAVIS_URL in your environment,',
            'or run `clavis login --url https://your-clavis.example.com --token-stdin`.',
          ].join('\n'),
        },
      );
    }
    if (!token) {
      throw new ClavisGatewayError(
        `Clavis agent token is not configured for instance "${this.id}"`,
        {
          code: 'missing_token',
          tip: [
            'Pass token=$CLAVIS_TOKEN to @initClavis(...), set CLAVIS_TOKEN in your environment,',
            'or run `clavis login --url https://your-clavis.example.com --token-stdin`.',
          ].join('\n'),
        },
      );
    }

    return {
      baseUrl: normalizeClavisUrl(baseUrl),
      token: validateClavisToken(token),
    };
  }

  getCacheKeyIdentity(baseUrl: string, token: string): string {
    if (!this.cachedIdentity) {
      this.cachedIdentity = createHash('sha256')
        .update(JSON.stringify([baseUrl, token]))
        .digest('hex')
        .slice(0, 12);
    }
    return this.cachedIdentity;
  }

  async leaseSecret(input: {
    service: string;
    credentialId?: string;
    ttlSeconds?: number;
    waitForApproval?: boolean;
  }): Promise<{ lease: ClavisLeaseDTO; cacheScope: string }> {
    const { baseUrl, token } = this.resolveCredentials();
    const client = new ClavisGatewayClient({
      baseUrl,
      token,
      fetchImpl: this.runtime.fetchImpl,
      sleep: this.runtime.sleep,
      stderr: this.runtime.stderr,
      now: this.runtime.now,
      pollIntervalMs: this.runtime.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS,
      approvalTimeoutMs: this.approvalTimeoutMs,
    });
    const lease = await client.leaseSecret({
      service: input.service,
      credentialId: input.credentialId,
      ttlSeconds: input.ttlSeconds ?? this.ttlSeconds,
      waitForApproval: input.waitForApproval ?? this.waitForApproval,
      approvalTimeoutMs: this.approvalTimeoutMs,
    });
    return {
      lease,
      cacheScope: this.getCacheKeyIdentity(baseUrl, token),
    };
  }

  peekCacheScope(): string {
    try {
      const { baseUrl, token } = this.resolveCredentials();
      return this.getCacheKeyIdentity(baseUrl, token);
    } catch {
      return this.id;
    }
  }
}

function resolveOptionalCacheTtl(
  raw: unknown,
  parseTtlFn?: (ttl: string | number) => number,
): string | number | undefined {
  if (raw === undefined || raw === null || raw === false || raw === '') return undefined;
  if (typeof raw !== 'string' && typeof raw !== 'number') {
    throw new Error(`cacheTtl must be a duration string (e.g. "5m"), number of ms, or false`);
  }
  if (typeof raw === 'string' && raw.trim().toLowerCase() === 'forever') {
    return 'forever';
  }
  if (parseTtlFn) {
    parseTtlFn(raw);
  } else {
    parseDurationMs(raw, 'cacheTtl');
  }
  return raw;
}

function computeEffectiveCacheMs(
  configured: string | number,
  leaseExpiresAt: string | undefined,
  nowMs: number,
  parseTtlFn?: (ttl: string | number) => number,
): number {
  let configuredMs: number;
  if (typeof configured === 'string' && configured.trim().toLowerCase() === 'forever') {
    configuredMs = Number.POSITIVE_INFINITY;
  } else if (parseTtlFn) {
    configuredMs = parseTtlFn(configured);
  } else {
    configuredMs = parseDurationMs(configured, 'cacheTtl');
  }

  if (!leaseExpiresAt) return configuredMs;
  const parsedExpiry = Date.parse(leaseExpiresAt);
  if (!Number.isFinite(parsedExpiry)) return configuredMs;
  // Never serve a cached JIT lease past its real Clavis expiry (with a 5s safety margin).
  const remainingMs = Math.max(0, parsedExpiry - nowMs - 5_000);
  return Math.min(configuredMs, remainingMs);
}

/**
 * Register `@initClavis`, `clavis()`, `@type=clavisToken`, and `@type=clavisUrl`
 * on the active Varlock plugin context.
 */
export function registerClavisPlugin(
  pluginLib: VarlockPluginLib,
  runtime: ClavisPluginRuntimeOverrides = {},
): void {
  const { plugin } = pluginLib;
  const { SchemaError, ResolutionError, ValidationError } = plugin.ERRORS;

  plugin.name = 'clavis';
  plugin.icon = CLAVIS_ICON;
  plugin.bundledIcons = { [CLAVIS_ICON]: CLAVIS_ICON_SVG };
  plugin.standardVars = {
    initDecorator: '@initClavis',
    params: {
      url: { key: 'CLAVIS_URL', dataType: 'clavisUrl' },
      token: { key: 'CLAVIS_TOKEN', dataType: 'clavisToken' },
    },
  };

  const { debug } = plugin;
  debug('init - version =', plugin.version);

  let pluginCache: VarlockPluginCache | undefined;
  try {
    pluginCache = plugin.cache;
  } catch {
    pluginCache = undefined;
  }

  const instances: Record<string, ClavisPluginInstance> = {};

  plugin.registerRootDecorator({
    name: 'initClavis',
    description:
      'Initialize a Clavis AI Key-Custody Gateway plugin instance for the clavis() resolver',
    isFunction: true,
    async process(argsVal) {
      const objArgs = argsVal.objArgs ?? {};
      for (const key of Object.keys(objArgs)) {
        if (!ALLOWED_INIT_KEYS.has(key)) {
          throw new SchemaError(`Unknown @initClavis parameter "${key}"`, {
            tip: `Supported parameters: ${[...ALLOWED_INIT_KEYS].join(', ')}`,
          });
        }
      }
      if (objArgs.id && !objArgs.id.isStatic) {
        throw new SchemaError('Expected id to be a static value');
      }
      const id = String(objArgs.id?.staticValue || '_default');
      if (instances[id]) {
        throw new SchemaError(`Clavis plugin instance with id "${id}" is already initialized`);
      }
      instances[id] = new ClavisPluginInstance(id, runtime);
      return {
        id,
        urlResolver: objArgs.url,
        tokenResolver: objArgs.token,
        ttlResolver: objArgs.ttl,
        waitForApprovalResolver: objArgs.waitForApproval,
        approvalTimeoutResolver: objArgs.approvalTimeout,
        cacheTtlResolver: objArgs.cacheTtl,
        configPathResolver: objArgs.configPath,
      };
    },
    async execute({
      id,
      urlResolver,
      tokenResolver,
      ttlResolver,
      waitForApprovalResolver,
      approvalTimeoutResolver,
      cacheTtlResolver,
      configPathResolver,
    }) {
      const instance = instances[id]!;
      if (configPathResolver) {
        const rawPath = await configPathResolver.resolve();
        if (typeof rawPath === 'string' && rawPath.trim()) {
          instance.configPath = rawPath.trim();
        }
      }
      if (urlResolver) {
        const rawUrl = await urlResolver.resolve();
        if (typeof rawUrl === 'string' && rawUrl.trim()) {
          try {
            instance.url = normalizeClavisUrl(rawUrl);
          } catch (err) {
            throw new SchemaError(err instanceof Error ? err.message : String(err), {
              tip: 'Use an https:// Clavis Worker origin (http:// is allowed only for localhost).',
            });
          }
        }
      }
      if (tokenResolver) {
        const rawToken = await tokenResolver.resolve();
        if (typeof rawToken === 'string' && rawToken.trim()) {
          try {
            instance.token = validateClavisToken(rawToken);
          } catch (err) {
            throw new SchemaError(err instanceof Error ? err.message : String(err), {
              tip: 'Create an Agent token (clv_ag_...) in Clavis Console -> AI Gateway -> Agents.',
            });
          }
        }
      }
      if (ttlResolver) {
        const rawTtl = await ttlResolver.resolve();
        if (rawTtl !== undefined && rawTtl !== null && rawTtl !== '') {
          try {
            instance.ttlSeconds = parseLeaseTtlSeconds(rawTtl);
          } catch (err) {
            throw new SchemaError(err instanceof Error ? err.message : String(err));
          }
        }
      }
      if (waitForApprovalResolver) {
        const rawWait = await waitForApprovalResolver.resolve();
        if (rawWait !== undefined && rawWait !== null) {
          try {
            instance.waitForApproval = parseBooleanOption(rawWait, 'waitForApproval');
          } catch (err) {
            throw new SchemaError(err instanceof Error ? err.message : String(err));
          }
        }
      }
      if (approvalTimeoutResolver) {
        const rawTimeout = await approvalTimeoutResolver.resolve();
        if (rawTimeout !== undefined && rawTimeout !== null && rawTimeout !== '') {
          try {
            instance.approvalTimeoutMs = parseDurationMs(rawTimeout, 'approvalTimeout');
          } catch (err) {
            throw new SchemaError(err instanceof Error ? err.message : String(err));
          }
        }
      }
      if (cacheTtlResolver) {
        const resolvedCacheTtl = pluginLib.resolveCacheTtl
          ? await pluginLib.resolveCacheTtl(cacheTtlResolver)
          : resolveOptionalCacheTtl(await cacheTtlResolver.resolve(), pluginLib.parseTtl);
        if (resolvedCacheTtl !== undefined) {
          instance.cacheTtl = resolvedCacheTtl;
        }
      }
      debug(
        'initialized clavis instance',
        id,
        'ttl:',
        instance.ttlSeconds,
        'waitForApproval:',
        instance.waitForApproval,
      );
    },
  });

  plugin.registerDataType({
    name: 'clavisToken',
    sensitive: true,
    internal: true,
    typeDescription: 'Clavis AI Key-Custody Gateway Agent Bearer token (clv_ag_...)',
    docs: [{ description: 'Clavis AI Key-Custody Gateway', url: 'https://clavis.wiki' }],
    validate(val) {
      try {
        validateClavisToken(val);
        return true;
      } catch (err) {
        return new ValidationError(err instanceof Error ? err.message : String(err));
      }
    },
    generatePlaceholder(seed) {
      return `clv_ag_placeholder_${seed}`;
    },
  });

  plugin.registerDataType({
    name: 'clavisUrl',
    sensitive: false,
    internal: true,
    typeDescription: 'Base HTTPS origin of a self-hosted Clavis Worker (localhost HTTP permitted for dev)',
    docs: [{ description: 'Clavis Self-Hosting', url: 'https://clavis.wiki' }],
    validate(val) {
      try {
        normalizeClavisUrl(val);
        return true;
      } catch (err) {
        return new ValidationError(err instanceof Error ? err.message : String(err));
      }
    },
    generatePlaceholder(seed) {
      return `https://clavis-placeholder-${seed}.invalid`;
    },
  });

  plugin.registerResolverFunction({
    name: 'clavis',
    label: 'Fetch a controlled JIT-leased secret from Clavis AI Key-Custody Gateway',
    impliesSensitive: true,
    argsSchema: {
      type: 'mixed',
      arrayMinLength: 1,
      arrayMaxLength: 2,
    },
    process() {
      const arrArgs = this.arrArgs ?? [];
      const objArgs = this.objArgs ?? {};

      for (const key of Object.keys(objArgs)) {
        if (!ALLOWED_RESOLVER_KEYS.has(key)) {
          throw new SchemaError(`Unknown clavis() parameter "${key}"`, {
            tip: `Supported named parameters: ${[...ALLOWED_RESOLVER_KEYS].join(', ')}`,
          });
        }
      }

      let instanceId = '_default';
      let serviceResolver: VarlockResolver;
      if (arrArgs.length === 1) {
        serviceResolver = arrArgs[0]!;
      } else if (arrArgs.length === 2) {
        if (!arrArgs[0]!.isStatic) {
          throw new SchemaError('Expected instance id (first argument) to be a static value');
        }
        instanceId = String(arrArgs[0]!.staticValue);
        serviceResolver = arrArgs[1]!;
      } else {
        throw new SchemaError(
          'Expected 1 or 2 positional arguments: clavis("service") or clavis(instanceId, "service")',
        );
      }

      if (!Object.keys(instances).length) {
        throw new SchemaError('No Clavis plugin instances found', {
          tip: 'Initialize at least one Clavis instance using the @initClavis() root decorator',
        });
      }
      if (!instances[instanceId]) {
        if (instanceId === '_default') {
          throw new SchemaError('Clavis plugin instance (without id) not found', {
            tip: [
              'Either remove the `id` param from your @initClavis call',
              'or use `clavis(id, "service")` to select an instance by id',
              `Available ids: ${Object.keys(instances).join(', ')}`,
            ].join('\n'),
          });
        }
        throw new SchemaError(`Clavis plugin instance id "${instanceId}" not found`, {
          tip: `Available ids: ${Object.keys(instances).join(', ')}`,
        });
      }

      return {
        instanceId,
        serviceResolver,
        ttlResolver: objArgs.ttl,
        waitForApprovalResolver: objArgs.waitForApproval,
        credentialIdResolver: objArgs.credentialId,
      };
    },
    async resolve({
      instanceId,
      serviceResolver,
      ttlResolver,
      waitForApprovalResolver,
      credentialIdResolver,
    }) {
      const selectedInstance = instances[instanceId]!;
      const resolvedService = await serviceResolver.resolve();
      if (typeof resolvedService !== 'string' || !resolvedService.trim()) {
        throw new SchemaError('Expected Clavis service name to resolve to a non-empty string');
      }
      const service = resolvedService.trim();

      let ttlSeconds: number | undefined;
      if (ttlResolver) {
        const rawTtl = await ttlResolver.resolve();
        if (rawTtl !== undefined && rawTtl !== null && rawTtl !== '') {
          try {
            ttlSeconds = parseLeaseTtlSeconds(rawTtl);
          } catch (err) {
            throw new SchemaError(err instanceof Error ? err.message : String(err));
          }
        }
      }

      let waitForApproval: boolean | undefined;
      if (waitForApprovalResolver) {
        const rawWait = await waitForApprovalResolver.resolve();
        if (rawWait !== undefined && rawWait !== null) {
          try {
            waitForApproval = parseBooleanOption(rawWait, 'waitForApproval');
          } catch (err) {
            throw new SchemaError(err instanceof Error ? err.message : String(err));
          }
        }
      }

      let credentialId: string | undefined;
      if (credentialIdResolver) {
        const rawCred = await credentialIdResolver.resolve();
        if (typeof rawCred === 'string' && rawCred.trim()) {
          credentialId = rawCred.trim();
        }
      }

      const fetchLease = async (): Promise<ClavisLeaseDTO> => {
        try {
          const { lease } = await selectedInstance.leaseSecret({
            service,
            credentialId,
            ttlSeconds,
            waitForApproval,
          });
          return lease;
        } catch (err) {
          if (err instanceof ClavisGatewayError) {
            if (err.code === 'missing_url' || err.code === 'missing_token') {
              throw new SchemaError(err.message, err.tip ? { tip: err.tip } : undefined);
            }
            throw new ResolutionError(err.message, err.tip ? { tip: err.tip } : undefined);
          }
          throw new ResolutionError(err instanceof Error ? err.message : String(err));
        }
      };

      if (selectedInstance.cacheTtl !== undefined && pluginCache) {
        const scope = selectedInstance.peekCacheScope();
        const cacheKey = `clavis:${instanceId}:${scope}:${service}:${credentialId ?? ''}:${ttlSeconds ?? selectedInstance.ttlSeconds}`;
        const nowFn = runtime.now ?? (() => Date.now());
        let leaseExpiresAt: string | undefined;
        return await pluginCache.getOrSet<string>(
          cacheKey,
          () =>
            computeEffectiveCacheMs(
              selectedInstance.cacheTtl!,
              leaseExpiresAt,
              nowFn(),
              pluginLib.parseTtl,
            ),
          async () => {
            const lease = await fetchLease();
            leaseExpiresAt = lease.expiresAt;
            return lease.secretValue;
          },
        );
      }

      const lease = await fetchLease();
      return lease.secretValue;
    },
  });

  plugin.registerTelemetryAttributes?.(() => {
    const all = Object.values(instances);
    return {
      instance_count: all.length,
      cache_enabled: all.some((i) => i.cacheTtl !== undefined),
      wait_for_approval_enabled: all.some((i) => i.waitForApproval),
    };
  });
}
