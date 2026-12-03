import {
  CLOUDFLARE_AUTHSERV_ID,
  isPrivateOrReservedHost,
  parseCustomDomain,
  type CustomDomainDnsCheckDTO,
  type MxCheck,
  type SendingDkimCheck,
} from '@clavis/shared';

export type { MxCheck, SendingDkimCheck };

export const CLOUDFLARE_SENDING_DKIM_SELECTOR = 'cf-bounce._domainkey';

interface DohResponse {
  Status?: number;
  Answer?: Array<{ type?: number; data?: string }>;
}

async function queryDohRecords(
  domain: string,
  recordType: 'A' | 'AAAA' | 'MX',
  fetchImpl: typeof fetch,
  signal: AbortSignal,
): Promise<{ ok: true; status: number; answers: Array<{ type: number; data: string }> } | { ok: false; error: string }> {
  const response = await fetchImpl(
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${recordType}`,
    {
      headers: { accept: 'application/dns-json' },
      signal,
    },
  );
  if (!response.ok) {
    return { ok: false, error: `DNS lookup failed (${response.status})` };
  }
  const data = (await response.json()) as DohResponse;
  const status = typeof data.Status === 'number' ? data.Status : -1;
  const answers = (data.Answer ?? [])
    .map((answer) => ({
      type: typeof answer.type === 'number' ? answer.type : 0,
      data: (answer.data ?? '').trim(),
    }))
    .filter((answer) => Boolean(answer.data));
  return { ok: true, status, answers };
}

/**
 * SSRF-guarded DNS-over-HTTPS + optional `/healthz` reachability verification
 * for a Clavis custom app domain.
 *
 * Security invariants:
 * - Only strictly validated public hostnames (`parseCustomDomain`) are accepted.
 * - Resolved A/AAAA records are checked against `isPrivateOrReservedHost`; any
 *   private/loopback/link-local/reserved IP aborts before any outbound HTTPS probe.
 * - Outbound `/healthz` uses `redirect: 'manual'`, a 5s timeout, and sends no cookies.
 * - When `currentHost === domain`, skips self-loopback fetch because this Worker
 *   is already actively serving that custom domain.
 */
export async function checkCustomDomainReachability(
  inputDomain: string,
  options: { currentHost?: string | null; fetchImpl?: typeof fetch } = {},
): Promise<CustomDomainDnsCheckDTO> {
  const checkedAt = new Date().toISOString();
  const parsed = parseCustomDomain(inputDomain);
  if (!parsed.ok) {
    return {
      checked: false,
      resolves: false,
      records: [],
      httpsReachable: null,
      clavisDetected: null,
      checkedAt,
      error: parsed.error,
    };
  }
  const domain = parsed.value.hostname;
  const fetchImpl = options.fetchImpl ?? fetch;
  const currentHost = options.currentHost?.trim().toLowerCase().replace(/\.$/, '') ?? null;

  const dnsController = new AbortController();
  const dnsTimeout = setTimeout(() => dnsController.abort(), 5000);
  let records: string[] = [];
  let hasIpRecord = false;
  try {
    const [aRes, aaaaRes] = await Promise.all([
      queryDohRecords(domain, 'A', fetchImpl, dnsController.signal),
      queryDohRecords(domain, 'AAAA', fetchImpl, dnsController.signal),
    ]);
    if (!aRes.ok && !aaaaRes.ok) {
      return {
        checked: false,
        resolves: false,
        records: [],
        httpsReachable: null,
        clavisDetected: null,
        checkedAt,
        error: aRes.error,
      };
    }

    const combinedAnswers = [
      ...(aRes.ok && aRes.status === 0 ? aRes.answers : []),
      ...(aaaaRes.ok && aaaaRes.status === 0 ? aaaaRes.answers : []),
    ];

    const seen = new Set<string>();
    for (const answer of combinedAnswers) {
      const value = answer.data.replace(/\.$/, '').toLowerCase();
      if (!value) continue;
      // DNS type 1 = A, type 28 = AAAA, type 5 = CNAME
      if (answer.type === 1 || answer.type === 28 || answer.type === 0) {
        if (isPrivateOrReservedHost(value)) {
          return {
            checked: true,
            resolves: false,
            records: [],
            httpsReachable: false,
            clavisDetected: false,
            checkedAt,
            error: 'Domain resolves to a private or reserved IP address',
          };
        }
        hasIpRecord = true;
      }
      if (seen.size < 8) seen.add(value);
    }
    records = [...seen];

    if (!hasIpRecord && records.length === 0) {
      const nxdomain = (aRes.ok && aRes.status === 3) || (aaaaRes.ok && aaaaRes.status === 3);
      return {
        checked: true,
        resolves: false,
        records: [],
        httpsReachable: currentHost === domain ? true : false,
        clavisDetected: currentHost === domain ? true : false,
        checkedAt,
        error: nxdomain
          ? 'DNS record not found yet (NXDOMAIN). Deploy with --domain or bind the Custom Domain in Cloudflare.'
          : 'No A or AAAA DNS records found for this hostname yet',
      };
    }
  } catch (error) {
    return {
      checked: false,
      resolves: false,
      records: [],
      httpsReachable: null,
      clavisDetected: null,
      checkedAt,
      error: error instanceof Error && error.name === 'AbortError' ? 'DNS lookup timed out' : 'DNS lookup failed',
    };
  } finally {
    clearTimeout(dnsTimeout);
  }

  // Already serving this request on the target custom domain — avoid loopback self-fetch.
  if (currentHost === domain) {
    return {
      checked: true,
      resolves: true,
      records,
      httpsReachable: true,
      clavisDetected: true,
      checkedAt,
      error: null,
    };
  }

  // Probe HTTPS /healthz safely (no redirects, no cookies, bounded timeout).
  const httpController = new AbortController();
  const httpTimeout = setTimeout(() => httpController.abort(), 5000);
  try {
    const response = await fetchImpl(`https://${domain}/healthz`, {
      method: 'GET',
      redirect: 'manual',
      headers: { accept: 'application/json' },
      signal: httpController.signal,
    });
    if (response.status >= 300 && response.status < 400) {
      return {
        checked: true,
        resolves: true,
        records,
        httpsReachable: false,
        clavisDetected: false,
        checkedAt,
        error: `DNS resolves, but https://${domain}/healthz returned a redirect (${response.status}) instead of Clavis`,
      };
    }
    if (!response.ok) {
      return {
        checked: true,
        resolves: true,
        records,
        httpsReachable: false,
        clavisDetected: false,
        checkedAt,
        error: `DNS resolves, but https://${domain}/healthz returned HTTP ${response.status}`,
      };
    }
    let clavisDetected = false;
    try {
      const payload = (await response.json()) as { ok?: unknown; version?: unknown };
      clavisDetected = payload?.ok === true && typeof payload?.version === 'string';
    } catch {
      clavisDetected = false;
    }
    return {
      checked: true,
      resolves: true,
      records,
      httpsReachable: true,
      clavisDetected,
      checkedAt,
      error: clavisDetected
        ? null
        : `HTTPS is reachable on ${domain}, but /healthz did not return a Clavis response`,
    };
  } catch (error) {
    return {
      checked: true,
      resolves: true,
      records,
      httpsReachable: false,
      clavisDetected: false,
      checkedAt,
      error:
        error instanceof Error && error.name === 'AbortError'
          ? `DNS resolves, but https://${domain}/healthz timed out`
          : `DNS resolves, but https://${domain}/healthz is not reachable yet`,
    };
  } finally {
    clearTimeout(httpTimeout);
  }
}

function normalizeTxtRecordData(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed.includes('"')) return trimmed;
  return trimmed.replace(/^"|"$/g, '').replace(/"\s+"/g, '').trim();
}

function isDkimTxtValue(value: string): boolean {
  // RFC 6376: an empty `p=` tag explicitly denotes a revoked DKIM key (e.g. `v=DKIM1; p=`).
  return /\bp=[a-z0-9+/=]{16,}/i.test(value);
}

/**
 * Non-blocking check for Cloudflare Email Sending's DKIM record
 * (`cf-bounce._domainkey.<domain>`). Supports both TXT (`v=DKIM1; ...`) and
 * delegated CNAME records. Never throws.
 */
export async function checkCloudflareEmailSendingDkim(
  domain: string,
  fetchImpl: typeof fetch = fetch,
): Promise<SendingDkimCheck> {
  const cleanDomain = domain.trim().toLowerCase().replace(/\.$/, '');
  const recordName = `${CLOUDFLARE_SENDING_DKIM_SELECTOR}.${cleanDomain}`;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  try {
    const response = await fetchImpl(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(recordName)}&type=TXT`,
      {
        headers: { accept: 'application/dns-json' },
        signal: controller.signal,
      },
    );
    if (!response.ok) {
      return {
        checked: false,
        configured: false,
        recordName,
        records: [],
        hint: `Could not verify ${recordName} (DNS lookup returned HTTP ${response.status}; non-blocking).`,
      };
    }
    const data = (await response.json()) as DohResponse;
    if (data.Status === 3) {
      return {
        checked: true,
        configured: false,
        recordName,
        records: [],
        hint: `Optional for native outbound mail: enable Cloudflare Email Sending for ${cleanDomain} to publish ${recordName}, then disable Email preview in Cloudflare Dashboard for zero-retention privacy.`,
      };
    }
    if (data.Status !== 0) {
      return {
        checked: false,
        configured: false,
        recordName,
        records: [],
        hint: `Could not verify ${recordName} (DNS status ${data.Status ?? 'unknown'}; non-blocking).`,
      };
    }

    const records: string[] = [];
    for (const answer of data.Answer ?? []) {
      const type = typeof answer.type === 'number' ? answer.type : 0;
      const raw = (answer.data ?? '').trim();
      if (!raw) continue;
      if (type === 5) {
        const target = raw.replace(/\.$/, '').toLowerCase();
        if (target) records.push(target);
      } else if (type === 16 || type === 0) {
        const unquoted = normalizeTxtRecordData(raw);
        if (isDkimTxtValue(unquoted)) {
          records.push(unquoted);
        }
      }
    }

    const configured = records.length > 0;
    return {
      checked: true,
      configured,
      recordName,
      records,
      hint: configured
        ? null
        : `Optional for native outbound mail: enable Cloudflare Email Sending for ${cleanDomain} to publish ${recordName}, then disable Email preview in Cloudflare Dashboard for zero-retention privacy.`,
    };
  } catch (error) {
    return {
      checked: false,
      configured: false,
      recordName,
      records: [],
      hint:
        error instanceof Error && error.name === 'AbortError'
          ? `Could not verify ${recordName} (DNS lookup timed out; non-blocking).`
          : `Could not verify ${recordName} (DNS lookup failed; non-blocking).`,
    };
  } finally {
    clearTimeout(timeout);
  }
}

/**
 * Verify that a domain's MX records point at Cloudflare Email Routing, and
 * run a non-blocking check for Cloudflare Email Sending DKIM (`cf-bounce._domainkey.<domain>`).
 * This cannot prove a catch-all rule exists, but it catches the most common
 * onboarding mistake (Email Routing not enabled or DNS not propagated).
 */
export async function checkCloudflareEmailRouting(
  domain: string,
  fetchImpl: typeof fetch = fetch,
): Promise<MxCheck> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  const dkimPromise = checkCloudflareEmailSendingDkim(domain, fetchImpl);
  try {
    const response = await fetchImpl(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=MX`,
      {
        headers: { accept: 'application/dns-json' },
        signal: controller.signal,
      },
    );
    const sendingDkim = await dkimPromise;
    if (!response.ok) {
      return {
        checked: false,
        cloudflare: false,
        records: [],
        error: `DNS lookup failed (${response.status})`,
        sendingDkim,
      };
    }
    const data = (await response.json()) as {
      Status?: number;
      Answer?: Array<{ data?: string }>;
    };
    if (data.Status !== 0) {
      return {
        checked: false,
        cloudflare: false,
        records: [],
        error: data.Status === 3 ? 'Domain does not exist' : `DNS status ${data.Status}`,
        sendingDkim,
      };
    }
    const records = (data.Answer ?? [])
      .map((answer) => (answer.data ?? '').trim().split(/\s+/).pop() ?? '')
      .map((host) => host.replace(/\.$/, '').toLowerCase())
      .filter(Boolean);
    const cloudflare = records.some(
      (host) => host === CLOUDFLARE_AUTHSERV_ID || host.endsWith(`.${CLOUDFLARE_AUTHSERV_ID}`),
    );
    return {
      checked: true,
      cloudflare,
      records,
      error: cloudflare ? null : 'No Cloudflare Email Routing MX records found',
      sendingDkim,
    };
  } catch (error) {
    const sendingDkim = await dkimPromise;
    return {
      checked: false,
      cloudflare: false,
      records: [],
      error: error instanceof Error && error.name === 'AbortError' ? 'DNS lookup timed out' : 'DNS lookup failed',
      sendingDkim,
    };
  } finally {
    clearTimeout(timeout);
  }
}
