import {
  fingerprintSecret,
  normalizePathPattern,
  type AuthInjectionConfig,
  type ConnectorFamily,
  type ConnectorKind,
  type CredentialOwnerMode,
  type ServiceCredentialDTO,
  type ServiceCredentialSource,
  type ServiceCredentialStatus,
  type ServiceCredentialType,
} from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import type { DoSql } from '../../lib/do-sql';
import { nowIso } from '../../lib/ids';
import type { TransactionStorage } from '../../lib/kek-wrap';
import type { SecretBox } from './secret-box';
import { toCredentialDto, type CredentialRow } from './types';

export class GatewayCredentialStore {
  constructor(
    private readonly sql: DoSql,
    private readonly secrets: SecretBox,
    private readonly storage?: TransactionStorage,
  ) {}

  private runSyncTx<T>(fn: () => T): T {
    return this.storage ? this.storage.transactionSync(fn) : fn();
  }

  listCredentialsResult(): { items: ServiceCredentialDTO[] } {
    const rows = this.sql.all<CredentialRow>(
      'SELECT * FROM service_credentials ORDER BY updated_at DESC',
    );
    return { items: rows.map(toCredentialDto) };
  }

  listCredentials(): Response {
    return internalJson(this.listCredentialsResult());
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
      input.groupName !== undefined ? input.groupName.trim().toLowerCase() || 'default' : existing.group_name,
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
    this.runSyncTx(() => {
      this.sql.exec(
        "DELETE FROM permission_rules WHERE target_kind = 'credential' AND target_pattern = ?",
        id,
      );
      this.sql.exec('DELETE FROM tool_quotas WHERE credential_id = ?', id);
      this.sql.exec('DELETE FROM tool_usage WHERE credential_id = ?', id);
      this.sql.exec('DELETE FROM trust_windows WHERE credential_id = ?', id);
      this.sql.exec('DELETE FROM approval_requests WHERE credential_id = ?', id);
      this.sql.exec('DELETE FROM service_credentials WHERE id = ?', id);
    });
    return internalJson({ ok: true });
  }
}
