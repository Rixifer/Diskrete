//! Versioned SQLite WAL schema and forward migrations (`bt-state`).

use rusqlite::{Connection, TransactionBehavior};

use crate::StateError;

/// Current SQLite persistence schema version.
pub const CURRENT_SCHEMA_VERSION: u32 = 2;

const MIGRATION_V1_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS torrents (
    torrent_id INTEGER PRIMARY KEY,
    hash_kind INTEGER NOT NULL CHECK (hash_kind IN (1, 2, 3)),
    info_hash_v1 BLOB,
    info_hash_v2 BLOB,
    save_path TEXT NOT NULL,
    piece_count INTEGER NOT NULL CHECK (piece_count >= 0),
    have_bitfield BLOB NOT NULL,
    merkle_state INTEGER NOT NULL CHECK (merkle_state BETWEEN 0 AND 4),
    merkle_blob BLOB NOT NULL,
    verified_checkpoint_piece INTEGER,
    paused INTEGER NOT NULL CHECK (paused IN (0, 1)),
    is_private INTEGER NOT NULL CHECK (is_private IN (0, 1)),
    category TEXT,
    uploaded_delta INTEGER NOT NULL DEFAULT 0 CHECK (uploaded_delta >= 0),
    downloaded_delta INTEGER NOT NULL DEFAULT 0 CHECK (downloaded_delta >= 0),
    left_bytes INTEGER NOT NULL DEFAULT 0 CHECK (left_bytes >= 0),
    updated_at_ms INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_torrents_v1 ON torrents (info_hash_v1);
CREATE INDEX IF NOT EXISTS idx_torrents_v2 ON torrents (info_hash_v2);

CREATE TABLE IF NOT EXISTS torrent_tags (
    torrent_id INTEGER NOT NULL REFERENCES torrents(torrent_id) ON DELETE CASCADE,
    ord INTEGER NOT NULL,
    tag TEXT NOT NULL,
    PRIMARY KEY (torrent_id, tag)
);

CREATE INDEX IF NOT EXISTS idx_torrent_tags_tag ON torrent_tags (tag);

CREATE TABLE IF NOT EXISTS torrent_file_remaps (
    torrent_id INTEGER NOT NULL REFERENCES torrents(torrent_id) ON DELETE CASCADE,
    file_index INTEGER NOT NULL CHECK (file_index >= 0),
    rel_path TEXT NOT NULL,
    PRIMARY KEY (torrent_id, file_index)
);

CREATE TABLE IF NOT EXISTS vault_secrets (
    secret_key TEXT PRIMARY KEY,
    key_version INTEGER NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    updated_at_ms INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS quarantined_torrents (
    torrent_id INTEGER PRIMARY KEY,
    reason TEXT NOT NULL,
    raw_save_path TEXT NOT NULL,
    quarantined_at_ms INTEGER NOT NULL DEFAULT 0
);
"#;

/// Configures WAL journal mode, `NORMAL` durability baseline, foreign key enforcement,
/// and short busy timeout (retries are explicitly handled with `Clock` backoff).
pub(crate) fn apply_wal_pragmas(conn: &Connection) -> Result<String, StateError> {
    let journal_mode: String = conn
        .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))
        .map_err(|err| StateError::DbError(format!("failed to enable WAL mode: {err}")))?;

    conn.execute_batch(
        "PRAGMA synchronous = NORMAL;\n\
         PRAGMA foreign_keys = ON;\n\
         PRAGMA busy_timeout = 50;\n\
         PRAGMA temp_store = MEMORY;",
    )
    .map_err(|err| StateError::DbError(format!("failed to configure SQLite PRAGMAs: {err}")))?;

    if !journal_mode.eq_ignore_ascii_case("wal") {
        return Err(StateError::DbError(format!(
            "SQLite failed to enter WAL mode (got '{journal_mode}')"
        )));
    }
    Ok(journal_mode)
}

/// Executes pending versioned schema migrations inside an immediate transaction.
pub(crate) fn run_migrations(conn: &mut Connection, now_ms: u64) -> Result<u32, StateError> {
    let now_i64 = i64::try_from(now_ms).unwrap_or(i64::MAX);

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|err| StateError::DbError(format!("failed to begin migration tx: {err}")))?;

    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (\n\
            version INTEGER PRIMARY KEY,\n\
            applied_at_ms INTEGER NOT NULL,\n\
            description TEXT NOT NULL\n\
         );",
    )
    .map_err(|err| StateError::DbError(format!("failed to create schema_migrations: {err}")))?;

    let current_ver: i64 = tx
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations;",
            [],
            |row| row.get(0),
        )
        .map_err(|err| StateError::DbError(format!("failed to query schema version: {err}")))?;

    let current_u32 = u32::try_from(current_ver).map_err(|_| {
        StateError::DbError(format!("invalid negative schema version: {current_ver}"))
    })?;

    if current_u32 > CURRENT_SCHEMA_VERSION {
        return Err(StateError::DbError(format!(
            "database schema version {current_u32} is newer than supported v{CURRENT_SCHEMA_VERSION}"
        )));
    }

    if current_u32 < 1 {
        tx.execute_batch(MIGRATION_V1_SQL).map_err(|err| {
            StateError::DbError(format!("failed to apply schema migration v1: {err}"))
        })?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at_ms, description) VALUES (?1, ?2, ?3);",
            rusqlite::params![1_i64, now_i64, "initial WAL torrents, tags, remaps, vault, and quarantine tables"],
        )
        .map_err(|err| StateError::DbError(format!("failed to record migration v1: {err}")))?;
    }

    if current_u32 < 2 {
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS app_meta (\n\
                meta_key TEXT PRIMARY KEY,\n\
                value BLOB NOT NULL,\n\
                updated_at_ms INTEGER NOT NULL DEFAULT 0\n\
             );",
        )
        .map_err(|err| {
            StateError::DbError(format!("failed to apply schema migration v2: {err}"))
        })?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at_ms, description) VALUES (?1, ?2, ?3);",
            rusqlite::params![2_i64, now_i64, "add app_meta key-value metadata table"],
        )
        .map_err(|err| StateError::DbError(format!("failed to record migration v2: {err}")))?;
    }

    tx.commit()
        .map_err(|err| StateError::CommitFailed(format!("migration commit failed: {err}")))?;

    Ok(CURRENT_SCHEMA_VERSION)
}
