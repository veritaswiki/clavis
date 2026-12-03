/** Custom domain DNS verification, MX/DKIM checks, and Cloudflare One-Click Connect contracts. */

export interface SendingDkimCheck {
  /** Whether the DNS query completed cleanly. */
  checked: boolean;
  /** True when a Cloudflare Email Sending DKIM record exists at `cf-bounce._domainkey.<domain>`. */
  configured: boolean;
  /** Queried DKIM hostname (`cf-bounce._domainkey.<domain>`). */
  recordName: string;
  /** Matching TXT/CNAME record values found (if any). */
  records: string[];
  /** Non-blocking guidance when not yet configured or lookup failed. */
  hint: string | null;
}

export interface MxCheck {
  checked: boolean;
  cloudflare: boolean;
  records: string[];
  error: string | null;
  /** Non-blocking check for Cloudflare Email Sending DKIM (`cf-bounce._domainkey.<domain>`). */
  sendingDkim?: SendingDkimCheck;
}

export type CustomDomainSource = 'settings' | 'env';

export type CustomDomainStatusKind = 'unconfigured' | 'active' | 'pending';

export interface CustomDomainDnsCheckDTO {
  checked: boolean;
  resolves: boolean;
  records: string[];
  httpsReachable: boolean | null;
  clavisDetected: boolean | null;
  checkedAt: string;
  error: string | null;
}

export interface CustomDomainSettingsDTO {
  /** Effective bound custom app domain (e.g. `clavis.example.com`), or null. */
  customDomain: string | null;
  /** Full HTTPS origin of the bound custom domain, or null. */
  customOrigin: string | null;
  /** Where the effective custom domain was configured (`settings` vs deploy-time `env`). */
  source: CustomDomainSource | null;
  /** Deploy-time `APP_DOMAIN` / `CUSTOM_DOMAIN` Worker var if set, or null. */
  envDomain: string | null;
  /** Hostname serving the current request. */
  currentHost: string;
  /** Full origin serving the current request. */
  currentOrigin: string;
  /** True when the current request is arriving over `*.workers.dev`. */
  onWorkersDev: boolean;
  /** True when `customDomain` is configured and matches `currentHost`. */
  activeOnCurrentHost: boolean;
  /** High-level domain binding status (`unconfigured`, `active`, or `pending`). */
  status: CustomDomainStatusKind;
  /** Configured mail routing domain for `@domain` aliases (distinct from app custom domain). */
  mailDomain: string | null;
  /** Whether mail domain MX records point to Cloudflare Email Routing. */
  mailDomainMxOk: boolean;
  /** Copy-ready single-command deploy/bind command. */
  deployCommand: string;
  /** Latest DNS / HTTPS reachability verification snapshot, if run. */
  verification: CustomDomainDnsCheckDTO | null;
}

export interface CloudflareZoneOptionDTO {
  id: string;
  name: string;
  accountId: string;
  accountName: string;
  emailRoutingEnabled: boolean;
}

export interface CloudflareWorkerOptionDTO {
  id: string;
  accountId: string;
}

export interface CloudflareDiscoverResponseDTO {
  zones: CloudflareZoneOptionDTO[];
  workers: CloudflareWorkerOptionDTO[];
  suggestedWorkerName: string;
}

export type CloudflareConnectStepName =
  | 'custom_domain'
  | 'email_routing'
  | 'email_catch_all'
  | 'email_sending'
  | 'clavis_settings';

export type CloudflareConnectStepStatus = 'ok' | 'skipped' | 'warning' | 'error';

export interface CloudflareConnectStepDTO {
  step: CloudflareConnectStepName;
  status: CloudflareConnectStepStatus;
  detail: string;
}

export interface CloudflareConnectResponseDTO {
  ok: boolean;
  customDomain: string;
  customOrigin: string;
  mailDomain: string;
  workerName: string;
  steps: CloudflareConnectStepDTO[];
}
