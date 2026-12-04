import {
  parseCustomDomain,
  parseMailDomain,
  type CloudflareConnectResponseDTO,
  type CloudflareConnectStepDTO,
  type CloudflareDiscoverResponseDTO,
  type CloudflareWorkerOptionDTO,
  type CloudflareZoneOptionDTO,
} from '@clavis/shared';
import { fetchWithTimeout, type FetchLike } from './fetch';
import { ApiError } from './http';

export type { FetchLike };

const CF_API_BASE = 'https://api.cloudflare.com/client/v4';
const CF_ID_RE = /^[0-9a-f]{32}$/i;
const WORKER_NAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/i;
const MAX_ZONES_FOR_ROUTING_PROBE = 12;
const MAX_ACCOUNTS_FOR_WORKER_LIST = 3;

interface CfApiEnvelope<T> {
  success?: boolean;
  result?: T;
  errors?: Array<{ code?: number; message?: string }>;
  messages?: Array<{ code?: number; message?: string }>;
}

interface CfFetchResult<T> {
  ok: boolean;
  status: number;
  result: T | null;
  errorText: string;
  errorCodes: number[];
}

function scrubToken(text: string, token: string): string {
  if (!token) return text;
  return text.split(token).join('[REDACTED]');
}

export function assertValidCloudflareToken(raw: string): string {
  const token = raw.trim();
  if (token.length < 20 || token.length > 512 || /\s/.test(token)) {
    throw new ApiError(
      400,
      'invalid_cloudflare_token',
      'Paste a valid Cloudflare API Token (no spaces or line breaks)',
    );
  }
  return token;
}

export function inferWorkerNameFromHost(requestHost: string): string {
  const host = requestHost.trim().toLowerCase().split(':')[0] ?? '';
  if (host.endsWith('.workers.dev')) {
    const first = host.split('.')[0] ?? '';
    if (WORKER_NAME_RE.test(first)) {
      return first;
    }
  }
  return 'clavis';
}

async function cfRequest<T>(
  cfToken: string,
  path: string,
  init: { method?: string; body?: unknown } = {},
  fetchImpl: FetchLike = fetch,
): Promise<CfFetchResult<T>> {
  if (!path.startsWith('/')) {
    throw new Error('Cloudflare API path must start with /');
  }
  const headers: Record<string, string> = {
    Authorization: `Bearer ${cfToken}`,
    Accept: 'application/json',
  };
  let body: string | undefined;
  if (init.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(init.body);
  }

  let res: Response;
  try {
    res = await fetchWithTimeout(`${CF_API_BASE}${path}`, {
      method: init.method ?? 'GET',
      headers,
      body,
      timeoutMs: 12_000,
      fetchImpl,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Network error reaching Cloudflare API';
    return {
      ok: false,
      status: 0,
      result: null,
      errorText: scrubToken(msg, cfToken),
      errorCodes: [],
    };
  }

  let payload: CfApiEnvelope<T> | null = null;
  try {
    payload = (await res.json()) as CfApiEnvelope<T>;
  } catch {
    payload = null;
  }

  const errors = Array.isArray(payload?.errors) ? payload.errors : [];
  const errorCodes = errors
    .map((e) => (typeof e?.code === 'number' ? e.code : null))
    .filter((code): code is number => code !== null);
  const errorText = scrubToken(
    errors
      .map((e) => (e?.code ? `[${e.code}] ${e.message ?? ''}`.trim() : (e?.message ?? '')))
      .filter(Boolean)
      .join('; ') || `HTTP ${res.status}`,
    cfToken,
  );

  const ok = res.ok && payload?.success === true;
  return {
    ok,
    status: res.status,
    result: ok ? (payload?.result ?? null) : null,
    errorText: ok ? '' : errorText,
    errorCodes,
  };
}

interface CfZoneRaw {
  id?: string;
  name?: string;
  status?: string;
  account?: { id?: string; name?: string };
}

interface CfWorkerRaw {
  id?: string;
}

interface CfWorkerDomainRaw {
  hostname?: string;
  service?: string;
}

interface CfEmailRoutingRaw {
  enabled?: boolean;
}

interface CfSendingSubdomainRaw {
  id?: string;
  name?: string;
  enabled?: boolean;
  preview_enabled?: boolean;
}

export async function discoverCloudflareResources(
  rawToken: string,
  requestHost: string,
  fetchImpl: FetchLike = fetch,
): Promise<CloudflareDiscoverResponseDTO> {
  const cfToken = assertValidCloudflareToken(rawToken);
  const zonesRes = await cfRequest<CfZoneRaw[]>(
    cfToken,
    '/zones?status=active&per_page=50',
    { method: 'GET' },
    fetchImpl,
  );
  if (!zonesRes.ok) {
    if (zonesRes.status === 401 || zonesRes.status === 403) {
      throw new ApiError(
        400,
        'cloudflare_auth_failed',
        `Cloudflare rejected the token (${zonesRes.errorText}). Ensure it includes Zone:Read permission.`,
      );
    }
    throw new ApiError(
      502,
      'cloudflare_api_error',
      `Failed to list Cloudflare zones (${zonesRes.errorText}).`,
    );
  }

  const rawZones = (zonesRes.result ?? []).filter(
    (z): z is Required<Pick<CfZoneRaw, 'id' | 'name'>> & CfZoneRaw =>
      Boolean(
        z?.id &&
          CF_ID_RE.test(z.id) &&
          z?.name &&
          z?.account?.id &&
          CF_ID_RE.test(z.account.id),
      ),
  );

  const accountIds = Array.from(
    new Set(rawZones.map((z) => z.account!.id!)),
  ).slice(0, MAX_ACCOUNTS_FOR_WORKER_LIST);

  const cleanRequestHost = requestHost.trim().toLowerCase().split(':')[0] ?? '';
  const probeCustomDomains = Boolean(
    cleanRequestHost && !cleanRequestHost.endsWith('.workers.dev'),
  );

  const [workerLists, domainLists, routingStates] = await Promise.all([
    Promise.all(
      accountIds.map(async (accountId) => {
        const res = await cfRequest<CfWorkerRaw[]>(
          cfToken,
          `/accounts/${accountId}/workers/scripts`,
          { method: 'GET' },
          fetchImpl,
        );
        if (!res.ok || !Array.isArray(res.result)) return [] as CloudflareWorkerOptionDTO[];
        return res.result
          .filter((w) => typeof w?.id === 'string' && WORKER_NAME_RE.test(w.id))
          .map((w) => ({ id: w.id!, accountId }));
      }),
    ),
    probeCustomDomains
      ? Promise.all(
          accountIds.map(async (accountId) => {
            const res = await cfRequest<CfWorkerDomainRaw[]>(
              cfToken,
              `/accounts/${accountId}/workers/domains`,
              { method: 'GET' },
              fetchImpl,
            );
            return res.ok && Array.isArray(res.result) ? res.result : [];
          }),
        )
      : Promise.resolve([] as CfWorkerDomainRaw[][]),
    Promise.all(
      rawZones.slice(0, MAX_ZONES_FOR_ROUTING_PROBE).map(async (z) => {
        const res = await cfRequest<CfEmailRoutingRaw>(
          cfToken,
          `/zones/${z.id}/email/routing`,
          { method: 'GET' },
          fetchImpl,
        );
        return [z.id, Boolean(res.ok && res.result?.enabled)] as const;
      }),
    ),
  ]);

  const routingMap = new Map<string, boolean>(routingStates);
  const zones: CloudflareZoneOptionDTO[] = rawZones
    .map((z) => ({
      id: z.id,
      name: z.name.toLowerCase(),
      accountId: z.account!.id!,
      accountName: z.account?.name || 'Cloudflare Account',
      emailRoutingEnabled: routingMap.get(z.id) ?? false,
    }))
    .sort((a, b) => a.name.localeCompare(b.name));

  const workers = workerLists.flat();
  const hostGuess = inferWorkerNameFromHost(requestHost);
  const workerIds = new Set(workers.map((w) => w.id));
  const matchedDomainService = domainLists
    .flat()
    .find(
      (d) =>
        typeof d.hostname === 'string' &&
        d.hostname.toLowerCase() === cleanRequestHost &&
        typeof d.service === 'string' &&
        WORKER_NAME_RE.test(d.service),
    )?.service;
  const suggestedWorkerName =
    matchedDomainService && workerIds.has(matchedDomainService)
      ? matchedDomainService
      : workerIds.has(hostGuess)
        ? hostGuess
        : workerIds.has('clavis')
          ? 'clavis'
          : (workers.find((w) => /clavis/i.test(w.id))?.id ?? hostGuess);

  return { zones, workers, suggestedWorkerName };
}

export interface CloudflareConnectInput {
  cfToken: string;
  accountId: string;
  zoneId: string;
  zoneName: string;
  hostname: string;
  workerName: string;
  configureEmailRouting: boolean;
  configureEmailSending: boolean;
}

export async function applyCloudflareDomainConnect(
  input: CloudflareConnectInput,
  fetchImpl: FetchLike = fetch,
): Promise<Omit<CloudflareConnectResponseDTO, 'steps'> & { steps: CloudflareConnectStepDTO[] }> {
  const cfToken = assertValidCloudflareToken(input.cfToken);
  if (!CF_ID_RE.test(input.accountId)) {
    throw new ApiError(400, 'invalid_account_id', 'Invalid Cloudflare account ID');
  }
  if (!CF_ID_RE.test(input.zoneId)) {
    throw new ApiError(400, 'invalid_zone_id', 'Invalid Cloudflare zone ID');
  }
  const zoneRes = parseMailDomain(input.zoneName);
  if (!zoneRes.ok) {
    throw new ApiError(400, 'invalid_zone_name', zoneRes.error);
  }
  const zoneName = zoneRes.value.hostname;

  const hostRes = parseCustomDomain(input.hostname);
  if (!hostRes.ok) {
    throw new ApiError(400, 'invalid_custom_domain', hostRes.error);
  }
  const hostname = hostRes.value.hostname;
  if (hostname !== zoneName && !hostname.endsWith(`.${zoneName}`)) {
    throw new ApiError(
      400,
      'domain_zone_mismatch',
      `Custom domain "${hostname}" must belong to zone "${zoneName}"`,
    );
  }

  const workerName = input.workerName.trim();
  if (!WORKER_NAME_RE.test(workerName)) {
    throw new ApiError(400, 'invalid_worker_name', 'Enter a valid Cloudflare Worker name');
  }

  const steps: CloudflareConnectStepDTO[] = [];

  // 1. Attach Worker Custom Domain (auto-creates proxied DNS + TLS certificate)
  const attachRes = await cfRequest<unknown>(
    cfToken,
    `/accounts/${input.accountId}/workers/domains`,
    {
      method: 'PUT',
      body: {
        hostname,
        service: workerName,
        zone_id: input.zoneId,
        environment: 'production',
      },
    },
    fetchImpl,
  );
  if (!attachRes.ok) {
    steps.push({
      step: 'custom_domain',
      status: 'error',
      detail: `Failed to attach ${hostname} to Worker "${workerName}": ${attachRes.errorText}`,
    });
    return {
      ok: false,
      customDomain: hostname,
      customOrigin: `https://${hostname}`,
      mailDomain: zoneName,
      workerName,
      steps,
    };
  }
  steps.push({
    step: 'custom_domain',
    status: 'ok',
    detail: `Attached https://${hostname} to Worker "${workerName}" (DNS + TLS provisioned)`,
  });

  // 2. Enable Email Routing & MX/SPF/DKIM records + Catch-all -> Worker
  if (input.configureEmailRouting) {
    const existingRouting = await cfRequest<CfEmailRoutingRaw & { status?: string; synced?: boolean }>(
      cfToken,
      `/zones/${input.zoneId}/email/routing`,
      { method: 'GET' },
      fetchImpl,
    );
    const alreadyReady = Boolean(
      existingRouting.ok &&
        existingRouting.result?.enabled &&
        existingRouting.result?.synced !== false &&
        (!existingRouting.result?.status || existingRouting.result.status === 'ready'),
    );

    if (alreadyReady) {
      steps.push({
        step: 'email_routing',
        status: 'ok',
        detail: `Email Routing is already enabled on ${zoneName}`,
      });
    } else {
      const dnsEnable = await cfRequest<CfEmailRoutingRaw>(
        cfToken,
        `/zones/${input.zoneId}/email/routing/dns`,
        { method: 'POST' },
        fetchImpl,
      );
      const routingEnable = await cfRequest<CfEmailRoutingRaw>(
        cfToken,
        `/zones/${input.zoneId}/email/routing/enable`,
        { method: 'POST' },
        fetchImpl,
      );

      let routingReady = Boolean(dnsEnable.ok || routingEnable.ok);
      if (!routingReady) {
        const check = await cfRequest<CfEmailRoutingRaw>(
          cfToken,
          `/zones/${input.zoneId}/email/routing`,
          { method: 'GET' },
          fetchImpl,
        );
        routingReady = Boolean(check.ok && check.result?.enabled);
      }

      steps.push({
        step: 'email_routing',
        status: routingReady ? 'ok' : 'warning',
        detail: routingReady
          ? `Enabled Email Routing & MX/SPF/DKIM records on ${zoneName}`
          : `Could not auto-enable Email Routing on ${zoneName} (${dnsEnable.errorText || routingEnable.errorText})`,
      });
    }

    const catchAllRes = await cfRequest<unknown>(
      cfToken,
      `/zones/${input.zoneId}/email/routing/rules/catch_all`,
      {
        method: 'PUT',
        body: {
          enabled: true,
          name: 'Clavis catch-all',
          matchers: [{ type: 'all' }],
          actions: [{ type: 'worker', value: [workerName] }],
        },
      },
      fetchImpl,
    );
    steps.push({
      step: 'email_catch_all',
      status: catchAllRes.ok ? 'ok' : 'warning',
      detail: catchAllRes.ok
        ? `Routed *@${zoneName} catch-all to Worker "${workerName}" (existing custom rules preserved)`
        : `Could not update catch-all rule (${catchAllRes.errorText}); set Catch-all → Worker "${workerName}" in Cloudflare Dashboard`,
    });
  } else {
    steps.push({
      step: 'email_routing',
      status: 'skipped',
      detail: 'Skipped Email Routing setup by request',
    });
    steps.push({
      step: 'email_catch_all',
      status: 'skipped',
      detail: 'Skipped Catch-all rule update by request',
    });
  }

  // 3. Enable outbound Email Sending (SEND_EMAIL) and immediately disable 7-day Email preview retention
  if (input.configureEmailSending) {
    const createSub = await cfRequest<CfSendingSubdomainRaw>(
      cfToken,
      `/zones/${input.zoneId}/email/sending/subdomains`,
      { method: 'POST', body: { name: zoneName } },
      fetchImpl,
    );
    let subId = createSub.result?.id ?? null;
    if (!subId) {
      const listSub = await cfRequest<CfSendingSubdomainRaw[]>(
        cfToken,
        `/zones/${input.zoneId}/email/sending/subdomains`,
        { method: 'GET' },
        fetchImpl,
      );
      const found = (listSub.result ?? []).find(
        (item) => item?.name?.toLowerCase() === zoneName && item?.id && CF_ID_RE.test(item.id),
      );
      subId = found?.id ?? null;
    }

    if (subId && CF_ID_RE.test(subId)) {
      const patchRes = await cfRequest<CfSendingSubdomainRaw>(
        cfToken,
        `/zones/${input.zoneId}/email/sending/subdomains/${subId}`,
        { method: 'PATCH', body: { enabled: true, preview_enabled: false } },
        fetchImpl,
      );
      steps.push({
        step: 'email_sending',
        status: patchRes.ok ? 'ok' : 'warning',
        detail: patchRes.ok
          ? `Enabled native Email Sending on ${zoneName} and disabled 7-day Email preview retention`
          : `Enabled Email Sending on ${zoneName}, but could not disable Email preview (${patchRes.errorText}) — disable it in Cloudflare Dashboard`,
      });
    } else {
      steps.push({
        step: 'email_sending',
        status: 'warning',
        detail: `Outbound Email Sending not auto-enabled (${createSub.errorText || 'requires Email Sending token scope'}); enable in Cloudflare Dashboard if needed`,
      });
    }
  } else {
    steps.push({
      step: 'email_sending',
      status: 'skipped',
      detail: 'Skipped Email Sending setup by request',
    });
  }

  return {
    ok: true,
    customDomain: hostname,
    customOrigin: `https://${hostname}`,
    mailDomain: zoneName,
    workerName,
    steps,
  };
}
