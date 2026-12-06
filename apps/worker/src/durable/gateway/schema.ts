import type { DoSql } from '../../lib/do-sql';

export function initGatewaySchema(sql: DoSql): void {
    sql.exec(`
      CREATE TABLE IF NOT EXISTS gateway_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS service_credentials (
        id TEXT PRIMARY KEY,
        identity_id TEXT,
        service TEXT NOT NULL,
        group_name TEXT NOT NULL DEFAULT 'default',
        connector_kind TEXT NOT NULL,
        connector_family TEXT NOT NULL,
        credential_type TEXT NOT NULL,
        owner_mode TEXT NOT NULL,
        assigned_agent_id TEXT,
        label TEXT NOT NULL,
        allowed_domains_json TEXT NOT NULL,
        allowed_paths_json TEXT NOT NULL DEFAULT '[]',
        denied_paths_json TEXT NOT NULL DEFAULT '[]',
        allowed_methods_json TEXT NOT NULL,
        auth_injection_json TEXT NOT NULL,
        probe_url TEXT,
        secret_ciphertext TEXT NOT NULL,
        secret_iv TEXT NOT NULL,
        secret_fingerprint TEXT NOT NULL,
        source TEXT NOT NULL DEFAULT 'console',
        status TEXT NOT NULL DEFAULT 'active',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        last_used_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_gw_creds_service ON service_credentials(service);
      CREATE INDEX IF NOT EXISTS idx_gw_creds_group ON service_credentials(group_name);
      CREATE INDEX IF NOT EXISTS idx_gw_creds_identity ON service_credentials(identity_id);
      CREATE INDEX IF NOT EXISTS idx_gw_creds_status_updated ON service_credentials(status, updated_at DESC);

      CREATE TABLE IF NOT EXISTS agent_connections (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        client_type TEXT NOT NULL DEFAULT 'mcp',
        token_hash TEXT NOT NULL UNIQUE,
        token_prefix TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        killed_at TEXT,
        last_active_at TEXT,
        default_tier TEXT NOT NULL DEFAULT 'off',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_gw_agents_created ON agent_connections(created_at DESC);

      CREATE TABLE IF NOT EXISTS permission_rules (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        target_kind TEXT NOT NULL,
        target_pattern TEXT NOT NULL,
        connector_family TEXT NOT NULL,
        tier TEXT NOT NULL,
        allow_jit_lease INTEGER NOT NULL DEFAULT 0,
        max_lease_ttl_seconds INTEGER NOT NULL DEFAULT 900,
        updated_at TEXT NOT NULL,
        UNIQUE(agent_id, target_kind, target_pattern, connector_family)
      );
      CREATE INDEX IF NOT EXISTS idx_gw_rules_agent ON permission_rules(agent_id);
      CREATE INDEX IF NOT EXISTS idx_gw_rules_target ON permission_rules(target_kind, target_pattern);

      CREATE TABLE IF NOT EXISTS tool_quotas (
        id TEXT PRIMARY KEY,
        credential_id TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        daily_call_limit INTEGER NOT NULL,
        daily_cost_limit_usd REAL,
        updated_at TEXT NOT NULL,
        UNIQUE(credential_id, tool_name)
      );

      CREATE TABLE IF NOT EXISTS tool_usage (
        date_utc TEXT NOT NULL,
        credential_id TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        calls_used INTEGER NOT NULL DEFAULT 0,
        cost_used_usd REAL NOT NULL DEFAULT 0,
        stopped_at TEXT,
        PRIMARY KEY (date_utc, credential_id, tool_name)
      );
      CREATE INDEX IF NOT EXISTS idx_gw_tool_usage_cred ON tool_usage(credential_id, date_utc);

      CREATE TABLE IF NOT EXISTS custody_audit (
        id TEXT PRIMARY KEY,
        outcome TEXT NOT NULL,
        refusal_reason TEXT,
        agent_id TEXT,
        agent_name TEXT NOT NULL,
        credential_id TEXT,
        service TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        action_summary TEXT NOT NULL,
        target_host TEXT,
        http_method TEXT,
        http_status INTEGER,
        cost_estimate_usd REAL NOT NULL DEFAULT 0,
        latency_ms INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        seq INTEGER,
        prev_hash TEXT,
        entry_hash TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_gw_audit_created ON custody_audit(created_at DESC);

      CREATE TABLE IF NOT EXISTS consumed_auth_proofs (
        jti_hash TEXT PRIMARY KEY,
        expires_at TEXT NOT NULL,
        consumed_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_gw_consumed_proofs_expires ON consumed_auth_proofs(expires_at);

      CREATE TABLE IF NOT EXISTS approval_requests (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        agent_name TEXT NOT NULL,
        credential_id TEXT,
        service TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        scope_summary TEXT NOT NULL,
        scope_digest TEXT,
        challenge TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        trust_window_minutes INTEGER,
        verified_with_biometric INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        resolved_at TEXT,
        consumed_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_gw_approvals_status ON approval_requests(status, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_gw_approvals_status_expires ON approval_requests(status, expires_at);
      CREATE INDEX IF NOT EXISTS idx_gw_approvals_agent_status ON approval_requests(agent_id, status, expires_at);
      CREATE INDEX IF NOT EXISTS idx_gw_approvals_cred ON approval_requests(credential_id);

      CREATE TABLE IF NOT EXISTS webauthn_challenges (
        id TEXT PRIMARY KEY,
        purpose TEXT NOT NULL,
        challenge TEXT NOT NULL,
        target_id TEXT,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_gw_wa_challenges_expires ON webauthn_challenges(expires_at);
      CREATE INDEX IF NOT EXISTS idx_gw_wa_challenges_purpose_created ON webauthn_challenges(purpose, created_at DESC);

      CREATE TABLE IF NOT EXISTS trust_windows (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        credential_id TEXT NOT NULL,
        scope TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_gw_trust_agent ON trust_windows(agent_id, credential_id);
      CREATE INDEX IF NOT EXISTS idx_gw_trust_agent_expires ON trust_windows(agent_id, credential_id, expires_at);
      CREATE INDEX IF NOT EXISTS idx_gw_trust_expires ON trust_windows(expires_at DESC);
      CREATE INDEX IF NOT EXISTS idx_gw_trust_cred ON trust_windows(credential_id);

      CREATE TABLE IF NOT EXISTS webauthn_credentials (
        id TEXT PRIMARY KEY,
        credential_id TEXT NOT NULL UNIQUE,
        label TEXT NOT NULL,
        public_key_spki TEXT NOT NULL,
        algorithm TEXT NOT NULL DEFAULT 'ES256',
        transports_json TEXT NOT NULL DEFAULT '["internal"]',
        sign_count INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        last_used_at TEXT
      );

      CREATE TABLE IF NOT EXISTS secret_shares (
        id TEXT PRIMARY KEY,
        label TEXT NOT NULL,
        crypto_version TEXT NOT NULL,
        envelope TEXT NOT NULL,
        sender_public_key_jwk TEXT,
        burn_after_reading INTEGER NOT NULL DEFAULT 1,
        max_views INTEGER NOT NULL DEFAULT 1,
        views_used INTEGER NOT NULL DEFAULT 0,
        expires_at TEXT NOT NULL,
        revoked_at TEXT,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_gw_shares_created ON secret_shares(created_at DESC);

      CREATE TABLE IF NOT EXISTS capability_tokens (
        id TEXT PRIMARY KEY,
        label TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        token_prefix TEXT NOT NULL,
        credential_ids_json TEXT NOT NULL,
        allowed_tools_json TEXT NOT NULL,
        tier TEXT NOT NULL,
        daily_call_limit INTEGER NOT NULL DEFAULT 100,
        usage_date_utc TEXT,
        calls_today INTEGER NOT NULL DEFAULT 0,
        expires_at TEXT NOT NULL,
        revoked_at TEXT,
        last_used_at TEXT,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_gw_caps_created ON capability_tokens(created_at DESC);

      CREATE TABLE IF NOT EXISTS mail_drafts (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        identity_id TEXT NOT NULL,
        to_address TEXT NOT NULL,
        subject TEXT NOT NULL,
        body TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'draft',
        sent_via TEXT,
        sent_at TEXT,
        send_error TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT
      );
    `);
    // Safe migrations for existing local/dev SQLite databases
    for (const stmt of [
      'ALTER TABLE approval_requests ADD COLUMN scope_digest TEXT',
      "ALTER TABLE mail_drafts ADD COLUMN status TEXT NOT NULL DEFAULT 'draft'",
      'ALTER TABLE mail_drafts ADD COLUMN sent_via TEXT',
      'ALTER TABLE mail_drafts ADD COLUMN sent_at TEXT',
      'ALTER TABLE mail_drafts ADD COLUMN send_error TEXT',
      'ALTER TABLE mail_drafts ADD COLUMN updated_at TEXT',
      "ALTER TABLE service_credentials ADD COLUMN allowed_paths_json TEXT NOT NULL DEFAULT '[]'",
      "ALTER TABLE service_credentials ADD COLUMN denied_paths_json TEXT NOT NULL DEFAULT '[]'",
      'ALTER TABLE custody_audit ADD COLUMN seq INTEGER',
      'ALTER TABLE custody_audit ADD COLUMN prev_hash TEXT',
      'ALTER TABLE custody_audit ADD COLUMN entry_hash TEXT',
    ]) {
      try {
        sql.exec(stmt);
      } catch {
        // Column already exists
      }
    }
    sql.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_gw_audit_seq ON custody_audit(seq)');
    sql.exec(
      'CREATE INDEX IF NOT EXISTS idx_gw_drafts_status_updated ON mail_drafts(status, updated_at DESC, created_at DESC)',
    );
    sql.exec(
      'CREATE INDEX IF NOT EXISTS idx_gw_drafts_status_created ON mail_drafts(status, created_at DESC)',
    );
}
