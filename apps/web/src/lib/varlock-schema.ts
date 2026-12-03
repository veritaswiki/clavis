import {
  CLAVIS_VERSION,
  MAX_JIT_LEASE_TTL_SECONDS,
  MIN_JIT_LEASE_TTL_SECONDS,
  type ServiceCredentialDTO,
} from '@clavis/shared';

export interface VarlockSchemaServiceInput {
  id: string;
  service: string;
  label?: string;
  fingerprint?: string;
  secretFingerprint?: string;
  envVarName?: string;
  authInjection?: { envVarName?: string };
  allowedDomains?: string[];
  allowedMethods?: string[];
  allowedPaths?: string[];
  deniedPaths?: string[];
}

export interface RenderVarlockSchemaOptions {
  pluginSpec?: string;
  strictProxy?: boolean;
  includeProxy?: boolean;
  ttlSeconds?: number;
  waitForApproval?: boolean;
  cacheTtl?: string;
}

const DEFAULT_PLUGIN_SPEC = 'clavis-varlock-plugin';
const ALL_HTTP_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD']);
const VALID_HTTP_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD']);
const ENV_VAR_RE = /^[A-Z_][A-Z0-9_]{0,63}$/;

function sanitizeCommentText(input: string): string {
  return input.replace(/[\r\n\u0000-\u001f\u007f]+/g, ' ').trim();
}

function sanitizeInlineValue(input: string, fieldName: string): string {
  const trimmed = input.trim();
  if (!trimmed || /[\r\n\u0000-\u001f\u007f]/.test(trimmed)) {
    throw new Error(`Invalid ${fieldName}: must be a single-line non-empty value`);
  }
  return trimmed;
}

function toScreamingSnake(raw: string): string {
  return raw
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

export function deriveEnvVarName(
  service: string,
  usedNames: Set<string>,
  label?: string,
  explicitEnvVar?: string,
): string {
  const explicit = explicitEnvVar?.trim().toUpperCase();
  if (explicit && ENV_VAR_RE.test(explicit) && !usedNames.has(explicit)) {
    usedNames.add(explicit);
    return explicit;
  }

  let stem = toScreamingSnake(service);
  if (!stem || /^\d/.test(stem)) {
    stem = stem ? `CLAVIS_${stem}` : 'CLAVIS_SECRET';
  }
  const base = /(?:_KEY|_TOKEN|_SECRET)$/.test(stem) ? stem : `${stem}_API_KEY`;
  if (!usedNames.has(base)) {
    usedNames.add(base);
    return base;
  }

  const labelStem = label ? toScreamingSnake(label) : '';
  if (labelStem && labelStem !== stem) {
    const combined = labelStem.startsWith(`${stem}_`) ? labelStem : `${stem}_${labelStem}`;
    const withLabel = /(?:_KEY|_TOKEN|_SECRET)$/.test(combined) ? combined : `${combined}_API_KEY`;
    if (!usedNames.has(withLabel)) {
      usedNames.add(withLabel);
      return withLabel;
    }
  }

  let idx = 2;
  while (usedNames.has(`${base}_${idx}`)) {
    idx += 1;
  }
  const candidate = `${base}_${idx}`;
  usedNames.add(candidate);
  return candidate;
}

function formatProxyDecorators(
  svc: VarlockSchemaServiceInput,
  strictProxy: boolean,
): string[] {
  const domains = (svc.allowedDomains ?? [])
    .map((d) => sanitizeCommentText(d))
    .filter((d) => d.length > 0 && !/\s/.test(d));
  if (domains.length === 0) return [];

  const domainPart =
    domains.length === 1
      ? `domain=${JSON.stringify(domains[0])}`
      : `domain=[${domains.map((d) => JSON.stringify(d)).join(', ')}]`;

  const cleanAllowedPaths = [
    ...new Set((svc.allowedPaths ?? []).map((p) => sanitizeCommentText(p)).filter(Boolean)),
  ];
  const cleanDeniedPaths = [
    ...new Set((svc.deniedPaths ?? []).map((p) => sanitizeCommentText(p)).filter(Boolean)),
  ];

  let methodPart: string | null = null;
  if (strictProxy && svc.allowedMethods && svc.allowedMethods.length > 0) {
    const methods = [
      ...new Set(
        svc.allowedMethods
          .map((m) => m.trim().toUpperCase())
          .filter((m) => VALID_HTTP_METHODS.has(m)),
      ),
    ];
    if (methods.length > 0 && methods.length < ALL_HTTP_METHODS.size) {
      methodPart = `method=[${methods.join(', ')}]`;
    }
  }

  const rulesPart =
    cleanDeniedPaths.length > 0
      ? `rules=[${cleanDeniedPaths.map((p) => `{path=${JSON.stringify(p)}, block=true}`).join(', ')}]`
      : null;

  if (cleanAllowedPaths.length === 0) {
    const parts = [domainPart];
    if (methodPart) parts.push(methodPart);
    if (rulesPart) parts.push(rulesPart);
    return [`# @proxy(${parts.join(', ')})`];
  }

  return cleanAllowedPaths.map((allowedPath, idx) => {
    const parts = [domainPart, `path=${JSON.stringify(allowedPath)}`];
    if (methodPart) parts.push(methodPart);
    if (idx === 0 && rulesPart) parts.push(rulesPart);
    return `# @proxy(${parts.join(', ')})`;
  });
}

/**
 * Filter loaded Gateway credentials to active, AI-accessible services suitable for
 * Varlock `.env.schema` export (matching Worker `filterVisibleCredentials` baseline).
 */
export function selectExportableVarlockCredentials(
  credentials: readonly ServiceCredentialDTO[],
): { eligible: ServiceCredentialDTO[]; skippedCount: number } {
  const eligible = credentials.filter((c) => c.status === 'active' && c.ownerMode !== 'human');
  return { eligible, skippedCount: credentials.length - eligible.length };
}

/**
 * Render a Varlock `.env.schema` wired to `clavis-varlock-plugin` matching
 * `apps/cli/src/varlock-schema.ts` output format verbatim (zero plaintext secrets).
 */
export function renderVarlockSchema(
  services: readonly VarlockSchemaServiceInput[],
  options: RenderVarlockSchemaOptions = {},
): string {
  const pluginSpec = sanitizeInlineValue(
    options.pluginSpec ?? DEFAULT_PLUGIN_SPEC,
    'plugin spec',
  );
  if (/[()]/.test(pluginSpec)) {
    throw new Error('Invalid plugin spec: must not contain parentheses');
  }

  const strictProxy = Boolean(options.strictProxy);
  const includeProxy = options.includeProxy ?? true;

  if (options.ttlSeconds !== undefined) {
    if (
      !Number.isInteger(options.ttlSeconds) ||
      options.ttlSeconds < MIN_JIT_LEASE_TTL_SECONDS ||
      options.ttlSeconds > MAX_JIT_LEASE_TTL_SECONDS
    ) {
      throw new Error(
        `ttlSeconds must be an integer between ${MIN_JIT_LEASE_TTL_SECONDS} and ${MAX_JIT_LEASE_TTL_SECONDS} seconds`,
      );
    }
  }

  const initParams: string[] = ['url=$CLAVIS_URL', 'token=$CLAVIS_TOKEN'];
  if (options.ttlSeconds !== undefined) {
    initParams.push(`ttl=${options.ttlSeconds}`);
  }
  if (options.waitForApproval) {
    initParams.push('waitForApproval=true');
  }
  if (options.cacheTtl !== undefined) {
    const cleanCacheTtl = sanitizeInlineValue(options.cacheTtl, 'cache-ttl');
    initParams.push(`cacheTtl=${JSON.stringify(cleanCacheTtl)}`);
  }

  const lines: string[] = [
    `# Generated by Clavis CLI v${CLAVIS_VERSION} (\`clavis varlock-schema\`)`,
    '# Plaintext secrets are never written here; values are JIT-leased from your Clavis Gateway.',
    '#',
    `# @plugin(${pluginSpec})`,
    `# @initClavis(${initParams.join(', ')})`,
  ];

  if (strictProxy && includeProxy) {
    lines.push('# @proxyConfig={egress="strict"}');
  }

  lines.push(
    '# ---',
    '',
    '# Clavis Gateway connection (marked @internal so child processes do not inherit them)',
    '# @type=clavisUrl @internal',
    'CLAVIS_URL=',
    '',
    '# @type=clavisToken @sensitive @internal',
    'CLAVIS_TOKEN=',
    '',
  );

  if (services.length === 0) {
    lines.push(
      '# No Clavis Gateway services are currently visible to this agent connection.',
      '# Add API credentials in Clavis Console -> AI Gateway and re-run `clavis varlock-schema`.',
      '',
    );
    return lines.join('\n');
  }

  const serviceCounts = new Map<string, number>();
  for (const svc of services) {
    const key = svc.service.trim().toLowerCase();
    serviceCounts.set(key, (serviceCounts.get(key) ?? 0) + 1);
  }

  const usedNames = new Set<string>(['CLAVIS_URL', 'CLAVIS_TOKEN']);

  for (const svc of services) {
    const safeService = sanitizeInlineValue(svc.service, 'service name');
    const safeLabel = sanitizeCommentText(svc.label || safeService);
    const fingerprint = sanitizeCommentText(svc.fingerprint ?? svc.secretFingerprint ?? '');
    const explicitEnvVar = svc.envVarName ?? svc.authInjection?.envVarName;
    const envVar = deriveEnvVarName(safeService, usedNames, svc.label, explicitEnvVar);

    lines.push(`# ${safeLabel}${fingerprint ? ` (${fingerprint})` : ''}`);

    lines.push('# @sensitive');
    if (includeProxy) {
      for (const proxyLine of formatProxyDecorators(svc, strictProxy)) {
        lines.push(proxyLine);
      }
    }

    const isDuplicateService = (serviceCounts.get(safeService.toLowerCase()) ?? 0) > 1;
    const resolverExpr =
      isDuplicateService && svc.id
        ? `clavis(${JSON.stringify(safeService)}, credentialId=${JSON.stringify(sanitizeInlineValue(svc.id, 'credentialId'))})`
        : `clavis(${JSON.stringify(safeService)})`;

    lines.push(`${envVar}=${resolverExpr}`, '');
  }

  return lines.join('\n');
}

export function buildVarlockAgentSnippet(origin: string, token: string): string {
  return [
    `export CLAVIS_URL=${origin}`,
    `export CLAVIS_TOKEN=${token}`,
    'clavis varlock-schema --proxy --ttl 300 --wait --out .env.schema',
  ].join('\n');
}
