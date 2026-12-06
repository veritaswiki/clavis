import type { DoSql } from '../../lib/do-sql';

export function migrateVaultSchema(sql: DoSql): void {
    sql.exec(`
      CREATE TABLE IF NOT EXISTS bw_account (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        user_id TEXT NOT NULL,
        email TEXT NOT NULL,
        name TEXT,
        master_hash_salt TEXT NOT NULL,
        master_hash_verifier TEXT NOT NULL,
        kdf INTEGER NOT NULL,
        kdf_iterations INTEGER NOT NULL,
        kdf_memory INTEGER,
        kdf_parallelism INTEGER,
        enc_key TEXT NOT NULL,
        enc_private_key TEXT,
        public_key TEXT,
        security_stamp TEXT NOT NULL,
        jwt_secret TEXT NOT NULL,
        revision INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      )
    `);
    sql.exec(`
      CREATE TABLE IF NOT EXISTS bw_refresh_tokens (
        token_hash TEXT PRIMARY KEY,
        device_id TEXT NOT NULL,
        device_name TEXT,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        revoked_at TEXT
      )
    `);
    sql.exec(`
      CREATE TABLE IF NOT EXISTS bw_folders (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        revision INTEGER NOT NULL DEFAULT 1,
        revision_date TEXT NOT NULL,
        created_at TEXT NOT NULL
      )
    `);
    sql.exec(`
      CREATE TABLE IF NOT EXISTS bw_ciphers (
        id TEXT PRIMARY KEY,
        folder_id TEXT,
        type INTEGER NOT NULL,
        name TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        revision INTEGER NOT NULL DEFAULT 1,
        revision_date TEXT NOT NULL,
        creation_date TEXT NOT NULL,
        deleted_date TEXT
      )
    `);
    sql.exec('CREATE INDEX IF NOT EXISTS bw_ciphers_updated ON bw_ciphers(revision_date DESC)');
    sql.exec(`
      CREATE TABLE IF NOT EXISTS bw_attachments (
        id TEXT PRIMARY KEY,
        cipher_id TEXT NOT NULL,
        file_name TEXT NOT NULL,
        key TEXT,
        size INTEGER NOT NULL,
        r2_key TEXT NOT NULL,
        created_at TEXT NOT NULL
      )
    `);
    sql.exec('CREATE INDEX IF NOT EXISTS bw_attachments_cipher ON bw_attachments(cipher_id)');
    sql.exec(`
      CREATE TABLE IF NOT EXISTS bw_rate_limits (
        key TEXT PRIMARY KEY,
        count INTEGER NOT NULL,
        window_start TEXT NOT NULL,
        locked_until TEXT,
        strikes INTEGER NOT NULL DEFAULT 0
      )
    `);
    try {
      sql.exec('ALTER TABLE bw_rate_limits ADD COLUMN strikes INTEGER NOT NULL DEFAULT 0');
    } catch {
      // Column already exists.
    }
    sql.exec(`
      CREATE TABLE IF NOT EXISTS bw_tombstones (
        id TEXT PRIMARY KEY,
        revision INTEGER NOT NULL,
        deleted_at TEXT NOT NULL
      )
    `);
    sql.exec(`
      CREATE TABLE IF NOT EXISTS vault_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      )
    `);
    sql.exec(`
      CREATE TABLE IF NOT EXISTS native_vault_items (
        id TEXT PRIMARY KEY,
        identity_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        blob_json TEXT NOT NULL,
        revision INTEGER NOT NULL,
        native_stale INTEGER NOT NULL DEFAULT 0,
        deleted_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      )
    `);
    const nativeCols = sql.all<{ name: string }>('PRAGMA table_info(native_vault_items)');
    if (!nativeCols.some((c) => c.name === 'native_stale')) {
      sql.exec('ALTER TABLE native_vault_items ADD COLUMN native_stale INTEGER NOT NULL DEFAULT 0');
    }
    if (!nativeCols.some((c) => c.name === 'deleted_at')) {
      sql.exec('ALTER TABLE native_vault_items ADD COLUMN deleted_at TEXT');
    }
    sql.exec('CREATE INDEX IF NOT EXISTS native_vault_identity ON native_vault_items(identity_id)');
    sql.exec('CREATE INDEX IF NOT EXISTS native_vault_revision ON native_vault_items(revision)');
    sql.exec(`
      CREATE TABLE IF NOT EXISTS native_vault_tombstones (
        id TEXT PRIMARY KEY,
        identity_id TEXT NOT NULL,
        revision INTEGER NOT NULL,
        deleted_at TEXT NOT NULL
      )
    `);
    sql.exec('CREATE INDEX IF NOT EXISTS native_tomb_rev ON native_vault_tombstones(revision)');
    sql.exec(`
      CREATE TABLE IF NOT EXISTS legacy_imports (
        identity_id TEXT PRIMARY KEY,
        imported_at TEXT NOT NULL
      )
    `);
}
