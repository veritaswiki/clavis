/**
 * Canonical Cloudflare API v4 client helpers for Clavis deployment scripts.
 * Centralizes origin, bearer headers, timeouts, and JSON error parsing.
 */
export const CLOUDFLARE_API_ORIGIN = 'https://api.cloudflare.com/client/v4';

/**
 * Perform a JSON request against Cloudflare API v4.
 * Never throws on network/HTTP failures; returns a normalized result object.
 */
export async function cloudflareApiFetch(apiToken, path, options = {}) {
  const token = String(apiToken ?? '').trim();
  if (!token) {
    return {
      ok: false,
      status: 0,
      permissionDenied: false,
      networkError: false,
      data: null,
      error: 'Missing Cloudflare API token',
    };
  }

  const { method = 'GET', body, timeoutMs = 8000, fetchImpl = fetch } = options;
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/json',
  };
  const init = {
    method,
    headers,
    signal: AbortSignal.timeout(timeoutMs),
  };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }

  try {
    const res = await fetchImpl(`${CLOUDFLARE_API_ORIGIN}${path}`, init);
    const data = await res.json().catch(() => null);
    if (!res.ok) {
      const msg =
        data?.errors?.map((e) => e.message).join('; ') ||
        `Cloudflare API returned HTTP ${res.status}`;
      return {
        ok: false,
        status: res.status,
        permissionDenied: res.status === 401 || res.status === 403,
        networkError: false,
        data,
        error: msg,
      };
    }
    return {
      ok: true,
      status: res.status,
      permissionDenied: false,
      networkError: false,
      data,
      error: null,
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      permissionDenied: false,
      networkError: true,
      data: null,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Parse active Cloudflare zones from a `/client/v4/zones?status=active` response payload.
 */
export function parseActiveZonesResponse(payload) {
  if (!payload?.success || !Array.isArray(payload.result)) return [];
  const seen = new Set();
  const zones = [];
  for (const item of payload.result) {
    const id = typeof item?.id === 'string' ? item.id.trim() : '';
    const name = typeof item?.name === 'string' ? item.name.trim().toLowerCase() : '';
    if (!id || !name || seen.has(name)) continue;
    seen.add(name);
    zones.push({ id, name });
  }
  return zones.sort((a, b) => a.name.localeCompare(b.name));
}

/**
 * Parse Cloudflare Email Routing destination addresses from `/accounts/{id}/email/routing/addresses`.
 */
export function parseEmailDestinationsResponse(payload) {
  if (!payload?.success || !Array.isArray(payload.result)) return [];
  const seen = new Set();
  const items = [];
  for (const item of payload.result) {
    const email = typeof item?.email === 'string' ? item.email.trim().toLowerCase() : '';
    if (!email || seen.has(email)) continue;
    seen.add(email);
    items.push({
      id: typeof item?.id === 'string' ? item.id : '',
      email,
      verified: Boolean(item?.verified),
    });
  }
  return items.sort((a, b) => {
    if (a.verified !== b.verified) return a.verified ? -1 : 1;
    return a.email.localeCompare(b.email);
  });
}

/** Fetch active zones from Cloudflare API when an API token is available (best-effort). */
export async function fetchActiveCloudflareZones(apiToken, accountId, options = {}) {
  const token = String(apiToken ?? '').trim();
  if (!token) return [];
  const params = new URLSearchParams({ status: 'active', per_page: '50' });
  if (accountId) params.set('account.id', accountId);
  const res = await cloudflareApiFetch(token, `/zones?${params.toString()}`, {
    timeoutMs: 8000,
    ...options,
  });
  return res.ok ? parseActiveZonesResponse(res.data) : [];
}

/** Look up an active Cloudflare zone by exact name. */
export async function lookupActiveZoneByName(apiToken, zoneName, options = {}) {
  const res = await cloudflareApiFetch(
    apiToken,
    `/zones?name=${encodeURIComponent(zoneName)}&status=active`,
    { timeoutMs: 8000, ...options },
  );
  if (res.networkError) return null;
  if (!res.ok) return { permissionDenied: res.permissionDenied, zone: null };
  if (res.data?.success && Array.isArray(res.data.result) && res.data.result.length > 0) {
    return { permissionDenied: false, zone: res.data.result[0] };
  }
  return { permissionDenied: false, zone: null };
}

/** Check whether Cloudflare Email Routing is enabled on a zone (best-effort). */
export async function fetchZoneEmailRoutingStatus(apiToken, zoneId, options = {}) {
  if (!zoneId) return null;
  const res = await cloudflareApiFetch(
    apiToken,
    `/zones/${encodeURIComponent(zoneId)}/email/routing`,
    { timeoutMs: 8000, ...options },
  );
  if (!res.ok) return null;
  return { enabled: Boolean(res.data?.result?.enabled) };
}

/** Fetch Cloudflare Email Routing destination addresses for an account (best-effort). */
export async function fetchEmailDestinations(apiToken, accountId, options = {}) {
  const token = String(apiToken ?? '').trim();
  if (!token || !accountId) return { ok: false, permissionDenied: false, items: [] };
  const res = await cloudflareApiFetch(
    token,
    `/accounts/${encodeURIComponent(accountId)}/email/routing/addresses?per_page=50`,
    { timeoutMs: 8000, ...options },
  );
  if (!res.ok) {
    return { ok: false, permissionDenied: res.permissionDenied, items: [] };
  }
  return { ok: true, permissionDenied: false, items: parseEmailDestinationsResponse(res.data) };
}

/** Register a new Cloudflare Email Routing destination address (triggers official verification email). */
export async function registerEmailDestination(apiToken, accountId, email, options = {}) {
  const token = String(apiToken ?? '').trim();
  if (!token || !accountId || !email) {
    return { ok: false, verified: false, error: 'Missing Cloudflare API token or account ID' };
  }
  const res = await cloudflareApiFetch(
    token,
    `/accounts/${encodeURIComponent(accountId)}/email/routing/addresses`,
    {
      method: 'POST',
      body: { email },
      timeoutMs: 10000,
      ...options,
    },
  );
  if (res.ok && res.data?.success) {
    return { ok: true, verified: Boolean(res.data.result?.verified), email };
  }
  const msg =
    res.data?.errors?.map((e) => e.message).join('; ') ||
    res.error ||
    `Cloudflare API returned HTTP ${res.status}`;
  return { ok: false, verified: false, error: msg };
}
