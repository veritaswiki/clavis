import type { DoSql } from '../../lib/do-sql';

export function migrateAccountSchema(db: DoSql): void {
  db.exec(`CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`);
  db.exec(
    `CREATE TABLE IF NOT EXISTS owner (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      created_at TEXT NOT NULL,
      webauthn_user_id TEXT,
      singleton INTEGER NOT NULL DEFAULT 1 CHECK (singleton = 1)
    )`,
  );
  try {
    db.exec('ALTER TABLE owner ADD COLUMN singleton INTEGER NOT NULL DEFAULT 1 CHECK (singleton = 1)');
  } catch {
    // Column already exists on newer databases.
  }
  db.exec('CREATE UNIQUE INDEX IF NOT EXISTS owner_singleton ON owner(singleton)');
  db.exec(
    `CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      id TEXT,
      scope TEXT NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      last_used_at TEXT,
      ip TEXT,
      user_agent TEXT,
      reauthenticated_at TEXT
    )`,
  );
  for (const col of ['id TEXT', 'ip TEXT', 'user_agent TEXT', 'reauthenticated_at TEXT']) {
    try {
      db.exec(`ALTER TABLE sessions ADD COLUMN ${col}`);
    } catch {
      // Column already exists.
    }
  }
  const sessionsMissingId = db.all<{ token_hash: string }>(
    'SELECT token_hash FROM sessions WHERE id IS NULL',
  );
  for (const row of sessionsMissingId) {
    db.exec(
      'UPDATE sessions SET id = ? WHERE token_hash = ? AND id IS NULL',
      crypto.randomUUID(),
      row.token_hash,
    );
  }
  db.exec(`CREATE INDEX IF NOT EXISTS sessions_expires ON sessions(expires_at)`);
  db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS sessions_id ON sessions(id)`);
  db.exec(
    `CREATE TABLE IF NOT EXISTS extension_tokens (
      id TEXT PRIMARY KEY,
      token_hash TEXT NOT NULL UNIQUE,
      label TEXT NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      last_used_at TEXT,
      revoked_at TEXT
    )`,
  );
  db.exec(`CREATE INDEX IF NOT EXISTS extension_tokens_expires ON extension_tokens(expires_at)`);
  db.exec(
    `CREATE INDEX IF NOT EXISTS extension_tokens_active ON extension_tokens(revoked_at, created_at DESC)`,
  );
  db.exec(
    `CREATE TABLE IF NOT EXISTS pairing_codes (
      code_hash TEXT PRIMARY KEY,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      used_at TEXT,
      attempts INTEGER NOT NULL DEFAULT 0
    )`,
  );
  db.exec(`CREATE INDEX IF NOT EXISTS pairing_codes_expires ON pairing_codes(expires_at)`);
  db.exec(
    `CREATE TABLE IF NOT EXISTS identities (
      id TEXT PRIMARY KEY,
      label TEXT NOT NULL,
      site TEXT NOT NULL,
      origin TEXT NOT NULL,
      registrable_domain TEXT NOT NULL,
      alias TEXT NOT NULL UNIQUE,
      alias_local_part TEXT NOT NULL UNIQUE,
      status TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      message_count INTEGER NOT NULL DEFAULT 0,
      last_received_at TEXT,
      vault_item_count INTEGER NOT NULL DEFAULT 0
    )`,
  );
  db.exec(`CREATE INDEX IF NOT EXISTS identities_origin ON identities(origin)`);
  db.exec(`CREATE INDEX IF NOT EXISTS identities_registrable ON identities(registrable_domain)`);
  db.exec(
    `CREATE TABLE IF NOT EXISTS audit_log (
      id TEXT PRIMARY KEY,
      event TEXT NOT NULL,
      actor TEXT NOT NULL,
      detail_json TEXT NOT NULL,
      ip TEXT,
      created_at TEXT NOT NULL,
      seq INTEGER,
      prev_hash TEXT,
      entry_hash TEXT
    )`,
  );
  for (const col of ['seq INTEGER', 'prev_hash TEXT', 'entry_hash TEXT']) {
    try {
      db.exec(`ALTER TABLE audit_log ADD COLUMN ${col}`);
    } catch {
      // Column already exists.
    }
  }
  db.exec(`CREATE INDEX IF NOT EXISTS audit_created ON audit_log(created_at DESC)`);
  db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS audit_log_seq ON audit_log(seq)`);
  db.exec(
    `CREATE TABLE IF NOT EXISTS rate_limits (
      key TEXT PRIMARY KEY,
      count INTEGER NOT NULL,
      window_start TEXT NOT NULL,
      locked_until TEXT,
      strikes INTEGER NOT NULL DEFAULT 0
    )`,
  );
  try {
    db.exec('ALTER TABLE rate_limits ADD COLUMN strikes INTEGER NOT NULL DEFAULT 0');
  } catch {
    // Column already exists.
  }
  db.exec(`CREATE INDEX IF NOT EXISTS rate_limits_window ON rate_limits(window_start)`);
  db.exec(
    `CREATE TABLE IF NOT EXISTS realtime_tickets (
      ticket_hash TEXT PRIMARY KEY,
      expires_at TEXT NOT NULL,
      used_at TEXT
    )`,
  );
  db.exec(`CREATE INDEX IF NOT EXISTS realtime_tickets_expires ON realtime_tickets(expires_at)`);
  db.exec(
    `CREATE TABLE IF NOT EXISTS vault_key (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      kdf_json TEXT NOT NULL,
      check_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    )`,
  );
  db.exec(
    `CREATE TABLE IF NOT EXISTS alias_keys (
      id TEXT PRIMARY KEY,
      token_hash TEXT NOT NULL UNIQUE,
      label TEXT NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT,
      last_used_at TEXT,
      revoked_at TEXT
    )`,
  );
  db.exec(`CREATE INDEX IF NOT EXISTS alias_keys_active ON alias_keys(revoked_at, created_at DESC)`);
  db.exec(
    `CREATE TABLE IF NOT EXISTS push_subscriptions (
      id TEXT PRIMARY KEY,
      endpoint TEXT NOT NULL UNIQUE,
      endpoint_host TEXT NOT NULL,
      p256dh TEXT NOT NULL,
      auth TEXT NOT NULL,
      user_agent TEXT,
      created_at TEXT NOT NULL,
      last_attempt_at TEXT,
      last_success_at TEXT,
      last_error TEXT
    )`,
  );
  for (const col of ['last_attempt_at TEXT', 'last_success_at TEXT', 'last_error TEXT']) {
    try {
      db.exec(`ALTER TABLE push_subscriptions ADD COLUMN ${col}`);
    } catch {
      // Column already exists.
    }
  }
  db.exec(
    `CREATE INDEX IF NOT EXISTS push_subscriptions_created ON push_subscriptions(created_at DESC)`,
  );
  db.exec(`CREATE INDEX IF NOT EXISTS identities_updated ON identities(updated_at DESC)`);
  db.exec(
    `CREATE INDEX IF NOT EXISTS identities_status_updated ON identities(status, updated_at DESC)`,
  );
  db.exec(
    `CREATE TABLE IF NOT EXISTS oidc_keys (
      kid TEXT PRIMARY KEY,
      public_jwk_json TEXT NOT NULL,
      private_jwk_ct TEXT NOT NULL,
      private_jwk_iv TEXT NOT NULL,
      created_at TEXT NOT NULL
    )`,
  );
  db.exec(`CREATE INDEX IF NOT EXISTS oidc_keys_created ON oidc_keys(created_at DESC)`);
  db.exec(
    `CREATE TABLE IF NOT EXISTS oauth_clients (
      client_id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      client_secret_hash TEXT,
      redirect_uris_json TEXT NOT NULL,
      allowed_scopes_json TEXT NOT NULL,
      identity_id TEXT,
      federated_claims_json TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`,
  );
  db.exec(
    `CREATE TABLE IF NOT EXISTS oauth_codes (
      code_hash TEXT PRIMARY KEY,
      client_id TEXT NOT NULL,
      redirect_uri TEXT NOT NULL,
      scope TEXT NOT NULL,
      nonce TEXT,
      code_challenge TEXT NOT NULL,
      code_challenge_method TEXT NOT NULL,
      sub TEXT NOT NULL,
      email TEXT NOT NULL,
      auth_time INTEGER NOT NULL,
      federated_claims_json TEXT,
      expires_at TEXT NOT NULL,
      used_at TEXT,
      created_at TEXT NOT NULL
    )`,
  );
  db.exec(`CREATE INDEX IF NOT EXISTS oauth_codes_expires ON oauth_codes(expires_at)`);
  db.exec(
    `CREATE TABLE IF NOT EXISTS oauth_access_tokens (
      token_hash TEXT PRIMARY KEY,
      client_id TEXT NOT NULL,
      scope TEXT NOT NULL,
      sub TEXT NOT NULL,
      email TEXT NOT NULL,
      federated_claims_json TEXT,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    )`,
  );
  for (const tbl of ['oauth_clients', 'oauth_codes', 'oauth_access_tokens']) {
    try {
      db.exec(`ALTER TABLE ${tbl} ADD COLUMN federated_claims_json TEXT`);
    } catch {
      // Column already exists.
    }
  }
  db.exec(
    `CREATE INDEX IF NOT EXISTS oauth_access_tokens_expires ON oauth_access_tokens(expires_at)`,
  );
  db.exec(
    `CREATE INDEX IF NOT EXISTS oauth_access_tokens_client_sub ON oauth_access_tokens(client_id, sub)`,
  );
  db.exec(
    `CREATE TABLE IF NOT EXISTS owner_auth_proofs (
      sig_hash TEXT PRIMARY KEY,
      credential_id TEXT NOT NULL,
      expires_at TEXT NOT NULL
    )`,
  );
  db.exec(`CREATE INDEX IF NOT EXISTS owner_auth_proofs_expires ON owner_auth_proofs(expires_at)`);

  db.runSchemaMigrations([
    {
      version: 1,
      name: 'feature_flags_and_idempotency',
      checksum: 'sha256:account-v1-flags-idempotency',
      up: (tx) => {
        tx.batch([
          {
            query: `CREATE TABLE IF NOT EXISTS feature_flags (
              key TEXT PRIMARY KEY,
              value_json TEXT NOT NULL,
              updated_at TEXT NOT NULL
            )`,
          },
          {
            query: `CREATE TABLE IF NOT EXISTS idempotency_keys (
              key TEXT PRIMARY KEY,
              fingerprint TEXT NOT NULL,
              status TEXT NOT NULL,
              response_status INTEGER,
              response_body TEXT,
              response_content_type TEXT,
              created_at TEXT NOT NULL,
              expires_at TEXT NOT NULL
            )`,
          },
          {
            query: 'CREATE INDEX IF NOT EXISTS idempotency_keys_expires ON idempotency_keys(expires_at)',
          },
        ]);
      },
    },
    {
      version: 2,
      name: 'event_sourcing_and_workflows',
      checksum: 'sha256:account-v2-events-workflows',
      up: (tx) => {
        tx.batch([
          {
            query: `CREATE TABLE IF NOT EXISTS domain_events (
              seq INTEGER PRIMARY KEY AUTOINCREMENT,
              id TEXT NOT NULL UNIQUE,
              aggregate_id TEXT NOT NULL,
              aggregate_type TEXT NOT NULL,
              aggregate_seq INTEGER NOT NULL,
              event_type TEXT NOT NULL,
              schema_version INTEGER NOT NULL,
              payload_json TEXT NOT NULL,
              metadata_json TEXT,
              timestamp TEXT NOT NULL,
              UNIQUE(aggregate_id, aggregate_seq)
            )`,
          },
          {
            query:
              'CREATE INDEX IF NOT EXISTS domain_events_agg ON domain_events(aggregate_id, aggregate_seq ASC)',
          },
          {
            query: `CREATE TABLE IF NOT EXISTS event_snapshots (
              aggregate_id TEXT NOT NULL,
              projection_name TEXT NOT NULL,
              schema_version INTEGER NOT NULL,
              last_seq INTEGER NOT NULL,
              state_json TEXT NOT NULL,
              created_at TEXT NOT NULL,
              PRIMARY KEY(aggregate_id, projection_name)
            )`,
          },
          {
            query: `CREATE TABLE IF NOT EXISTS workflow_runs (
              id TEXT PRIMARY KEY,
              workflow_type TEXT NOT NULL,
              status TEXT NOT NULL,
              state_json TEXT NOT NULL,
              next_retry_at TEXT,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL
            )`,
          },
          {
            query: 'CREATE INDEX IF NOT EXISTS workflow_runs_status ON workflow_runs(status, updated_at)',
          },
        ]);
      },
    },
    {
      version: 3,
      name: 'anomaly_signals',
      checksum: 'sha256:account-v3-anomaly-signals',
      up: (tx) => {
        tx.batch([
          {
            query: `CREATE TABLE IF NOT EXISTS anomaly_signals (
              id TEXT PRIMARY KEY,
              actor_id TEXT NOT NULL,
              event_type TEXT NOT NULL,
              outcome TEXT NOT NULL,
              ip TEXT,
              user_agent TEXT,
              token_id TEXT,
              timestamp_ms INTEGER NOT NULL
            )`,
          },
          {
            query:
              'CREATE INDEX IF NOT EXISTS anomaly_signals_ts ON anomaly_signals(timestamp_ms DESC)',
          },
        ]);
      },
    },
  ]);
}
