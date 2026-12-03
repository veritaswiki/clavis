import {
  CAPABILITY_API_TOOLS,
  DEFAULT_JIT_LEASE_TTL_SECONDS,
  MAX_JIT_LEASE_TTL_SECONDS,
  MIN_JIT_LEASE_TTL_SECONDS,
  fingerprintSecret,
  normalizePathPattern,
  type AgentClientType,
  type AgentConnectionCreatedDTO,
  type AgentConnectionStatus,
  type ApiPermissionTier,
  type AuthInjectionConfig,
  type CapabilityTokenCreatedDTO,
  type ConnectorFamily,
  type ConnectorKind,
  type CredentialOwnerMode,
  type GatewayStatsDTO,
  type PermissionTargetKind,
  type SemanticPermissionTier,
  type ServiceCredentialSource,
  type ServiceCredentialStatus,
  type ServiceCredentialType,
} from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import type { DoSql } from '../../lib/do-sql';
import { clampInt, futureIso, nowIso, randomToken, sha256Hex } from '../../lib/ids';
import { expireStaleApprovals } from './approvals';
import type { SecretBox } from './secret-box';
import {
  computeAgentStatus,
  toAgentDto,
  toCapabilityDto,
  toCredentialDto,
  toRuleDto,
  todayUtc,
  type AgentPrincipal,
  type AgentRow,
  type CapabilityRow,
  type CredentialRow,
  type RuleRow,
} from './types';

/**
 * GatewayDO inventory & control-plane store:
 * service credentials, AI/device connections (+ kill switch & token auth),
 * semantic permission rules, scoped capability tokens, summary KPIs, and mail drafts.
 */
export class GatewayInventory {
  constructor(
    private readonly sql: DoSql,
    private readonly secrets: SecretBox,
  ) {}

  // ---------------------------------------------------------------- credentials

  listCredentials(): Response {
    const rows = this.sql.all<CredentialRow>(
      'SELECT * FROM service_credentials ORDER BY updated_at DESC',
    );
    return internalJson({ items: rows.map(toCredentialDto) });
  }

  getCredential(id: string): Response {
    const row = this.sql.one<CredentialRow>('SELECT * FROM service_credentials WHERE id = ?', id);
    if (!row) return internalError(404, 'credential_not_found', 'Service credential not found');
    return internalJson(toCredentialDto(row));
  }

  async createCredential(body: unknown): Promise<Response> {
    const input = body as {
      identityId?: string | null;
      service: string;
      groupName?: string;
      connectorKind?: ConnectorKind;
      connectorFamily?: ConnectorFamily;
      credentialType?: ServiceCredentialType;
      ownerMode?: CredentialOwnerMode;
      assignedAgentId?: string | null;
      label: string;
      allowedDomains: string[];
      allowedPaths?: string[];
      deniedPaths?: string[];
      allowedMethods?: string[];
      authInjection?: AuthInjectionConfig;
      probeUrl?: string | null;
      secretValue: string;
      source?: ServiceCredentialSource;
    };
    const allowedPaths = this.normalizePathList(input.allowedPaths);
    if (!allowedPaths) {
      return internalError(400, 'invalid_path_pattern', 'One or more allowedPaths patterns are malformed');
    }
    const deniedPaths = this.normalizePathList(input.deniedPaths);
    if (!deniedPaths) {
      return internalError(400, 'invalid_path_pattern', 'One or more deniedPaths patterns are malformed');
    }
    const id = crypto.randomUUID();
    const now = nowIso();
    const service = input.service.trim();
    const { ciphertext, iv } = await this.secrets.encryptSecret(id, service, input.secretValue);
    const fingerprint = fingerprintSecret(input.secretValue);
    const authInjection: AuthInjectionConfig = input.authInjection ?? { mode: 'bearer' };
    const allowedMethods = (input.allowedMethods ?? ['GET', 'POST']).map((m) => m.toUpperCase());

    this.sql.exec(
      `INSERT INTO service_credentials (
        id, identity_id, service, group_name, connector_kind, connector_family,
        credential_type, owner_mode, assigned_agent_id, label,
        allowed_domains_json, allowed_paths_json, denied_paths_json,
        allowed_methods_json, auth_injection_json, probe_url,
        secret_ciphertext, secret_iv, secret_fingerprint, source, status,
        created_at, updated_at, last_used_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, NULL)`,
      id,
      input.identityId ?? null,
      service,
      (input.groupName ?? 'default').trim().toLowerCase() || 'default',
      input.connectorKind ?? 'http_api',
      input.connectorFamily ?? 'api',
      input.credentialType ?? 'api_key',
      input.ownerMode ?? 'shared',
      input.assignedAgentId ?? null,
      input.label.trim(),
      JSON.stringify(input.allowedDomains),
      JSON.stringify(allowedPaths),
      JSON.stringify(deniedPaths),
      JSON.stringify(allowedMethods),
      JSON.stringify(authInjection),
      input.probeUrl ?? null,
      ciphertext,
      iv,
      fingerprint,
      input.source ?? 'console',
      now,
      now,
    );
    const row = this.sql.one<CredentialRow>('SELECT * FROM service_credentials WHERE id = ?', id)!;
    return internalJson(toCredentialDto(row), 201);
  }

  async updateCredential(id: string, body: unknown): Promise<Response> {
    const existing = this.sql.one<CredentialRow>('SELECT * FROM service_credentials WHERE id = ?', id);
    if (!existing) return internalError(404, 'credential_not_found', 'Service credential not found');
    const input = body as Partial<{
      identityId: string | null;
      groupName: string;
      ownerMode: CredentialOwnerMode;
      assignedAgentId: string | null;
      label: string;
      allowedDomains: string[];
      allowedPaths: string[];
      deniedPaths: string[];
      allowedMethods: string[];
      authInjection: AuthInjectionConfig;
      probeUrl: string | null;
      secretValue: string;
      status: ServiceCredentialStatus;
    }>;

    const nextAllowedPaths =
      input.allowedPaths !== undefined ? this.normalizePathList(input.allowedPaths) : undefined;
    if (input.allowedPaths !== undefined && !nextAllowedPaths) {
      return internalError(400, 'invalid_path_pattern', 'One or more allowedPaths patterns are malformed');
    }
    const nextDeniedPaths =
      input.deniedPaths !== undefined ? this.normalizePathList(input.deniedPaths) : undefined;
    if (input.deniedPaths !== undefined && !nextDeniedPaths) {
      return internalError(400, 'invalid_path_pattern', 'One or more deniedPaths patterns are malformed');
    }

    let ciphertext = existing.secret_ciphertext;
    let iv = existing.secret_iv;
    let fingerprint = existing.secret_fingerprint;
    if (typeof input.secretValue === 'string' && input.secretValue.length > 0) {
      const enc = await this.secrets.encryptSecret(existing.id, existing.service, input.secretValue);
      ciphertext = enc.ciphertext;
      iv = enc.iv;
      fingerprint = fingerprintSecret(input.secretValue);
    }

    const updatedAt = nowIso();
    this.sql.exec(
      `UPDATE service_credentials SET
        identity_id = ?,
        group_name = ?,
        owner_mode = ?,
        assigned_agent_id = ?,
        label = ?,
        allowed_domains_json = ?,
        allowed_paths_json = ?,
        denied_paths_json = ?,
        allowed_methods_json = ?,
        auth_injection_json = ?,
        probe_url = ?,
        secret_ciphertext = ?,
        secret_iv = ?,
        secret_fingerprint = ?,
        status = ?,
        updated_at = ?
      WHERE id = ?`,
      input.identityId !== undefined ? input.identityId : existing.identity_id,
      input.groupName !== undefined ? input.groupName.trim().toLowerCase() : existing.group_name,
      input.ownerMode ?? existing.owner_mode,
      input.assignedAgentId !== undefined ? input.assignedAgentId : existing.assigned_agent_id,
      input.label !== undefined ? input.label.trim() : existing.label,
      input.allowedDomains !== undefined
        ? JSON.stringify(input.allowedDomains)
        : existing.allowed_domains_json,
      nextAllowedPaths !== undefined
        ? JSON.stringify(nextAllowedPaths)
        : (existing.allowed_paths_json ?? '[]'),
      nextDeniedPaths !== undefined
        ? JSON.stringify(nextDeniedPaths)
        : (existing.denied_paths_json ?? '[]'),
      input.allowedMethods !== undefined
        ? JSON.stringify(input.allowedMethods.map((m) => m.toUpperCase()))
        : existing.allowed_methods_json,
      input.authInjection !== undefined
        ? JSON.stringify(input.authInjection)
        : existing.auth_injection_json,
      input.probeUrl !== undefined ? input.probeUrl : existing.probe_url,
      ciphertext,
      iv,
      fingerprint,
      input.status ?? existing.status,
      updatedAt,
      id,
    );
    const updated = this.sql.one<CredentialRow>('SELECT * FROM service_credentials WHERE id = ?', id)!;
    return internalJson(toCredentialDto(updated));
  }

  private normalizePathList(patterns: readonly string[] | undefined): string[] | null {
    if (!patterns || patterns.length === 0) return [];
    const out: string[] = [];
    for (const raw of patterns) {
      const normalized = normalizePathPattern(raw);
      if (!normalized) return null;
      out.push(normalized);
    }
    return out;
  }

  deleteCredential(id: string): Response {
    this.sql.exec(
      "DELETE FROM permission_rules WHERE target_kind = 'credential' AND target_pattern = ?",
      id,
    );
    this.sql.exec('DELETE FROM tool_quotas WHERE credential_id = ?', id);
    this.sql.exec('DELETE FROM tool_usage WHERE credential_id = ?', id);
    this.sql.exec('DELETE FROM trust_windows WHERE credential_id = ?', id);
    this.sql.exec('DELETE FROM approval_requests WHERE credential_id = ?', id);
    this.sql.exec('DELETE FROM service_credentials WHERE id = ?', id);
    return internalJson({ ok: true });
  }

  // ---------------------------------------------------------------- agents

  listAgents(): Response {
    const rows = this.sql.all<AgentRow>('SELECT * FROM agent_connections ORDER BY created_at DESC');
    return internalJson({ items: rows.map(toAgentDto) });
  }

  async createAgent(body: unknown): Promise<Response> {
    const input = body as {
      name: string;
      clientType?: AgentClientType;
      expiresInDays?: number;
      defaultTier?: ApiPermissionTier;
    };
    const id = crypto.randomUUID();
    const rawToken = `clv_ag_${randomToken(30)}`;
    const tokenHash = await sha256Hex(rawToken);
    const tokenPrefix = rawToken.slice(0, 14);
    const now = nowIso();
    const ttlDays = clampInt(input.expiresInDays, 1, 365, 30);
    const expiresAt = futureIso(ttlDays * 24 * 60 * 60);

    this.sql.exec(
      `INSERT INTO agent_connections (
        id, name, client_type, token_hash, token_prefix, expires_at,
        killed_at, last_active_at, default_tier, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?)`,
      id,
      input.name.trim(),
      input.clientType ?? 'mcp',
      tokenHash,
      tokenPrefix,
      expiresAt,
      input.defaultTier ?? 'off',
      now,
      now,
    );
    const row = this.sql.one<AgentRow>('SELECT * FROM agent_connections WHERE id = ?', id)!;
    const dto: AgentConnectionCreatedDTO = {
      ...toAgentDto(row),
      token: rawToken,
    };
    return internalJson(dto, 201);
  }

  updateAgent(id: string, body: unknown): Response {
    const existing = this.sql.one<AgentRow>('SELECT * FROM agent_connections WHERE id = ?', id);
    if (!existing) return internalError(404, 'agent_not_found', 'Agent connection not found');
    const input = body as Partial<{
      name: string;
      expiresAt: string;
      defaultTier: ApiPermissionTier;
    }>;
    const updatedAt = nowIso();
    this.sql.exec(
      'UPDATE agent_connections SET name = ?, expires_at = ?, default_tier = ?, updated_at = ? WHERE id = ?',
      input.name !== undefined ? input.name.trim() : existing.name,
      input.expiresAt ?? existing.expires_at,
      input.defaultTier ?? existing.default_tier,
      updatedAt,
      id,
    );
    const updated = this.sql.one<AgentRow>('SELECT * FROM agent_connections WHERE id = ?', id)!;
    return internalJson(toAgentDto(updated));
  }

  deleteAgent(id: string): Response {
    this.sql.exec('DELETE FROM permission_rules WHERE agent_id = ?', id);
    this.sql.exec('DELETE FROM trust_windows WHERE agent_id = ?', id);
    this.sql.exec('DELETE FROM approval_requests WHERE agent_id = ?', id);
    this.sql.exec('DELETE FROM agent_connections WHERE id = ?', id);
    return internalJson({ ok: true });
  }

  toggleAgentKill(id: string, body: unknown): Response {
    const existing = this.sql.one<AgentRow>('SELECT * FROM agent_connections WHERE id = ?', id);
    if (!existing) return internalError(404, 'agent_not_found', 'Agent connection not found');
    const input = (body ?? {}) as { killed?: boolean };
    const killed = input.killed ?? existing.killed_at === null;
    const now = nowIso();
    this.sql.exec(
      'UPDATE agent_connections SET killed_at = ?, updated_at = ? WHERE id = ?',
      killed ? now : null,
      now,
      id,
    );
    let revokedApprovalIds: string[] = [];
    if (killed) {
      // H7: Immediately revoke active trust windows and close open pending approvals for killed agent
      this.sql.exec('DELETE FROM trust_windows WHERE agent_id = ?', id);
      const openPending = this.sql.all<{ id: string }>(
        "SELECT id FROM approval_requests WHERE agent_id = ? AND status = 'pending'",
        id,
      );
      revokedApprovalIds = openPending.map((r) => r.id);
      if (revokedApprovalIds.length > 0) {
        this.sql.exec(
          "UPDATE approval_requests SET status = 'refused', resolved_at = ? WHERE agent_id = ? AND status = 'pending'",
          now,
          id,
        );
      }
    }
    const updated = this.sql.one<AgentRow>('SELECT * FROM agent_connections WHERE id = ?', id)!;
    return internalJson({ ...toAgentDto(updated), revokedApprovalIds });
  }

  async authenticateToken(body: unknown): Promise<Response> {
    const input = body as { token?: string };
    if (!input?.token) return internalJson({ valid: false });
    const hash = await sha256Hex(input.token);
    const now = nowIso();

    const agent = this.sql.one<AgentRow>('SELECT * FROM agent_connections WHERE token_hash = ?', hash);
    if (agent) {
      const status = computeAgentStatus(agent);
      if (status !== 'killed' && status !== 'expired') {
        this.sql.exec('UPDATE agent_connections SET last_active_at = ? WHERE id = ?', now, agent.id);
      }
      const principal: AgentPrincipal = {
        kind: 'agent',
        id: agent.id,
        name: agent.name,
        status,
        defaultTier: agent.default_tier,
        expiresAt: agent.expires_at,
        killedAt: agent.killed_at,
      };
      return internalJson({ valid: true, principal });
    }

    const cap = this.sql.one<CapabilityRow>('SELECT * FROM capability_tokens WHERE token_hash = ?', hash);
    if (cap) {
      const today = todayUtc();
      const callsToday = cap.usage_date_utc === today ? cap.calls_today : 0;
      const status: AgentConnectionStatus = cap.revoked_at
        ? 'killed'
        : cap.expires_at <= now
          ? 'expired'
          : 'connected';
      if (status === 'connected') {
        this.sql.exec('UPDATE capability_tokens SET last_used_at = ? WHERE id = ?', now, cap.id);
      }
      const principal: AgentPrincipal = {
        kind: 'capability',
        id: cap.id,
        name: `Capability: ${cap.label}`,
        status,
        defaultTier: cap.tier,
        expiresAt: cap.expires_at,
        killedAt: cap.revoked_at,
        credentialIds: JSON.parse(cap.credential_ids_json) as string[],
        allowedTools: JSON.parse(cap.allowed_tools_json) as string[],
        dailyCallLimit: cap.daily_call_limit,
        callsToday,
      };
      return internalJson({ valid: true, principal });
    }

    return internalJson({ valid: false });
  }

  // ---------------------------------------------------------------- rules

  listRules(agentId: string | null): Response {
    const rows = agentId
      ? this.sql.all<RuleRow>('SELECT * FROM permission_rules WHERE agent_id = ?', agentId)
      : this.sql.all<RuleRow>('SELECT * FROM permission_rules ORDER BY updated_at DESC');
    return internalJson({ items: rows.map(toRuleDto) });
  }

  upsertRule(body: unknown): Response {
    const input = body as {
      agentId: string;
      targetKind: PermissionTargetKind;
      targetPattern: string;
      connectorFamily: ConnectorFamily;
      tier: SemanticPermissionTier;
      allowJitLease?: boolean;
      maxLeaseTtlSeconds?: number;
    };
    const now = nowIso();
    const existing = this.sql.one<RuleRow>(
      `SELECT * FROM permission_rules
       WHERE agent_id = ? AND target_kind = ? AND target_pattern = ? AND connector_family = ?`,
      input.agentId,
      input.targetKind,
      input.targetPattern,
      input.connectorFamily,
    );
    const id = existing?.id ?? crypto.randomUUID();
    const maxTtl = clampInt(
      input.maxLeaseTtlSeconds,
      MIN_JIT_LEASE_TTL_SECONDS,
      MAX_JIT_LEASE_TTL_SECONDS,
      DEFAULT_JIT_LEASE_TTL_SECONDS,
    );
    this.sql.exec(
      `INSERT INTO permission_rules (
        id, agent_id, target_kind, target_pattern, connector_family, tier,
        allow_jit_lease, max_lease_ttl_seconds, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(agent_id, target_kind, target_pattern, connector_family) DO UPDATE SET
        tier = excluded.tier,
        allow_jit_lease = excluded.allow_jit_lease,
        max_lease_ttl_seconds = excluded.max_lease_ttl_seconds,
        updated_at = excluded.updated_at`,
      id,
      input.agentId,
      input.targetKind,
      input.targetPattern,
      input.connectorFamily,
      input.tier,
      input.allowJitLease ? 1 : 0,
      maxTtl,
      now,
    );
    const row = this.sql.one<RuleRow>('SELECT * FROM permission_rules WHERE id = ?', id)!;
    return internalJson(toRuleDto(row));
  }

  deleteRule(id: string): Response {
    this.sql.exec('DELETE FROM permission_rules WHERE id = ?', id);
    return internalJson({ ok: true });
  }

  // ---------------------------------------------------------------- capability tokens

  listCapabilities(): Response {
    const rows = this.sql.all<CapabilityRow>(
      'SELECT * FROM capability_tokens ORDER BY created_at DESC',
    );
    return internalJson({ items: rows.map(toCapabilityDto) });
  }

  async createCapability(body: unknown): Promise<Response> {
    const input = body as {
      label: string;
      credentialIds: string[];
      allowedTools: string[];
      tier?: ApiPermissionTier;
      dailyCallLimit?: number;
      expiresInDays?: number;
    };
    // B2 + M7: Validate explicit API-only allowedTools and reject Human-Only or non-active credentials
    const allowedApiTools = new Set<string>(CAPABILITY_API_TOOLS);
    if (
      !Array.isArray(input.allowedTools) ||
      input.allowedTools.length === 0 ||
      input.allowedTools.some((t) => !allowedApiTools.has(t))
    ) {
      return internalError(
        400,
        'invalid_capability_tools',
        `Capability tokens only allow explicit API tools: ${CAPABILITY_API_TOOLS.join(', ')}`,
      );
    }
    if (!Array.isArray(input.credentialIds) || input.credentialIds.length === 0) {
      return internalError(400, 'invalid_capability_credentials', 'Select at least one active credential');
    }
    for (const credId of input.credentialIds) {
      const cred = this.sql.one<CredentialRow>('SELECT * FROM service_credentials WHERE id = ?', credId);
      if (!cred) {
        return internalError(400, 'credential_not_found', `Credential ${credId} not found`);
      }
      if (cred.owner_mode === 'human') {
        return internalError(
          400,
          'human_only_credential',
          `Credential "${cred.label}" is Human Only and cannot be delegated to an external agent`,
        );
      }
      if (cred.owner_mode === 'agent') {
        return internalError(
          400,
          'agent_exclusive_credential',
          `Credential "${cred.label}" is assigned exclusively to an AI agent and cannot be delegated via a capability token`,
        );
      }
      if (cred.status !== 'active') {
        return internalError(
          400,
          'inactive_credential',
          `Credential "${cred.label}" is ${cred.status} and cannot be delegated`,
        );
      }
    }

    const id = crypto.randomUUID();
    const rawToken = `clv_cap_${randomToken(30)}`;
    const tokenHash = await sha256Hex(rawToken);
    const tokenPrefix = rawToken.slice(0, 15);
    const now = nowIso();
    const ttlDays = clampInt(input.expiresInDays, 1, 90, 7);
    const expiresAt = futureIso(ttlDays * 24 * 60 * 60);
    const dailyCallLimit = clampInt(input.dailyCallLimit, 1, 10_000, 100);

    this.sql.exec(
      `INSERT INTO capability_tokens (
        id, label, token_hash, token_prefix, credential_ids_json, allowed_tools_json,
        tier, daily_call_limit, usage_date_utc, calls_today, expires_at, revoked_at, last_used_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, NULL, NULL, ?)`,
      id,
      input.label.trim(),
      tokenHash,
      tokenPrefix,
      JSON.stringify(input.credentialIds),
      JSON.stringify(input.allowedTools),
      input.tier ?? 'read',
      dailyCallLimit,
      expiresAt,
      now,
    );
    const row = this.sql.one<CapabilityRow>('SELECT * FROM capability_tokens WHERE id = ?', id)!;
    const dto: CapabilityTokenCreatedDTO = {
      ...toCapabilityDto(row),
      token: rawToken,
    };
    return internalJson(dto, 201);
  }

  revokeCapability(id: string): Response {
    const now = nowIso();
    this.sql.exec('UPDATE capability_tokens SET revoked_at = ? WHERE id = ?', now, id);
    this.sql.exec('DELETE FROM trust_windows WHERE agent_id = ?', id);
    const openPending = this.sql.all<{ id: string }>(
      "SELECT id FROM approval_requests WHERE agent_id = ? AND status = 'pending'",
      id,
    );
    const revokedApprovalIds = openPending.map((r) => r.id);
    if (revokedApprovalIds.length > 0) {
      this.sql.exec(
        "UPDATE approval_requests SET status = 'refused', resolved_at = ? WHERE agent_id = ? AND status = 'pending'",
        now,
        id,
      );
    }
    return internalJson({ ok: true, revokedApprovalIds });
  }

  // ---------------------------------------------------------------- summary & mail drafts

  summary(): Response {
    expireStaleApprovals(this.sql);
    const today = todayUtc();
    const credRow = this.sql.one<{ c: number }>(
      "SELECT COUNT(*) AS c FROM service_credentials WHERE status != 'revoked'",
    );
    const agents = this.sql.all<AgentRow>('SELECT * FROM agent_connections');
    const activeAgentCount = agents.filter((a) => {
      const st = computeAgentStatus(a);
      return st === 'connected' || st === 'not_connected';
    }).length;
    const pendingRow = this.sql.one<{ c: number }>(
      "SELECT COUNT(*) AS c FROM approval_requests WHERE status = 'pending'",
    );
    const usageRow = this.sql.one<{ calls: number | null; cost: number | null; stopped: number }>(
      'SELECT COALESCE(SUM(calls_used), 0) AS calls, COALESCE(SUM(cost_used_usd), 0) AS cost, SUM(CASE WHEN stopped_at IS NOT NULL THEN 1 ELSE 0 END) AS stopped FROM tool_usage WHERE date_utc = ?',
      today,
    );
    const passkeyRow = this.sql.one<{ c: number }>('SELECT COUNT(*) AS c FROM webauthn_credentials');
    const stats: GatewayStatsDTO = {
      credentialCount: credRow?.c ?? 0,
      activeAgentCount,
      pendingApprovalCount: pendingRow?.c ?? 0,
      stoppedToolsToday: Number(usageRow?.stopped ?? 0),
      callsToday: Number(usageRow?.calls ?? 0),
      costTodayUsd: Number(usageRow?.cost ?? 0),
      passkeyCount: passkeyRow?.c ?? 0,
    };
    return internalJson(stats);
  }
}
