use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;

use crate::types::{AuditEntry, FoldChunk, FoldedPayload};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinStatus {
    FirstSeen,
    Matched,
    RugPull { previous_hash: String },
}

#[derive(Debug, Clone)]
pub struct NewAuditEntry {
    pub server: String,
    pub tool: String,
    pub decision: String,
    pub reason: String,
    pub duration_ms: i64,
    pub raw_response_bytes: i64,
    pub returned_bytes: i64,
    pub fold_id: Option<String>,
    pub alerts_json: String,
}

pub struct Storage {
    conn: Mutex<Connection>,
}

impl Storage {
    pub fn open(path: &Path) -> Result<Self> {
        let is_memory = path == Path::new(":memory:");
        if !is_memory
            && let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("failed to create storage directory {}", parent.display())
            })?;
        }

        let conn = if is_memory {
            Connection::open_in_memory().context("failed to open in-memory SQLite database")?
        } else {
            Connection::open(path)
                .with_context(|| format!("failed to open SQLite database at {}", path.display()))?
        };

        conn.busy_timeout(Duration::from_millis(5000))
            .context("failed to set SQLite busy_timeout")?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;",
        )
        .context("failed to configure SQLite pragmas")?;

        Self::init_schema(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn init_schema(conn: &Connection) -> Result<()> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_pins (
                server TEXT NOT NULL,
                tool TEXT NOT NULL,
                schema_hash TEXT NOT NULL,
                schema_json TEXT NOT NULL,
                first_seen_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (server, tool)
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                server TEXT NOT NULL,
                tool TEXT NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                raw_response_bytes INTEGER NOT NULL,
                returned_bytes INTEGER NOT NULL,
                fold_id TEXT,
                alerts_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_audit_log_id_desc ON audit_log(id DESC);

            CREATE TABLE IF NOT EXISTS folded_payloads (
                fold_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                server TEXT NOT NULL,
                tool TEXT NOT NULL,
                raw_bytes INTEGER NOT NULL,
                preview_bytes INTEGER NOT NULL,
                stripped_blobs INTEGER NOT NULL,
                preview_text TEXT NOT NULL,
                chunk_count INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_folded_payloads_created ON folded_payloads(created_at DESC);

            CREATE TABLE IF NOT EXISTS folded_chunks (
                fold_id TEXT NOT NULL,
                chunk_index INTEGER NOT NULL,
                content TEXT NOT NULL,
                byte_offset INTEGER NOT NULL,
                PRIMARY KEY (fold_id, chunk_index),
                FOREIGN KEY (fold_id) REFERENCES folded_payloads(fold_id) ON DELETE CASCADE
            );

            CREATE VIRTUAL TABLE IF NOT EXISTS folded_chunks_fts USING fts5(
                fold_id UNINDEXED,
                chunk_index UNINDEXED,
                content
            );",
        )
        .context("failed to initialize SQLite tables and FTS5 index")?;
        Ok(())
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| anyhow!("storage database mutex poisoned"))
    }

    pub fn check_and_pin_schema(
        &self,
        server: &str,
        tool: &str,
        hash: &str,
        schema_json: &str,
    ) -> Result<PinStatus> {
        let conn = self.lock_conn()?;
        let existing: Option<String> = conn
            .query_row(
                "SELECT schema_hash FROM schema_pins WHERE server = ?1 AND tool = ?2",
                params![server, tool],
                |row| row.get(0),
            )
            .optional()
            .context("failed to query schema_pins")?;

        match existing {
            None => {
                let now = Utc::now().to_rfc3339();
                conn.execute(
                    "INSERT INTO schema_pins (server, tool, schema_hash, schema_json, first_seen_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
                    params![server, tool, hash, schema_json, now],
                )
                .context("failed to insert initial schema pin")?;
                Ok(PinStatus::FirstSeen)
            }
            Some(prev) if prev == hash => Ok(PinStatus::Matched),
            Some(prev) => Ok(PinStatus::RugPull {
                previous_hash: prev,
            }),
        }
    }

    pub fn approve_schema_pin(
        &self,
        server: &str,
        tool: &str,
        new_hash: &str,
        schema_json: &str,
    ) -> Result<()> {
        let conn = self.lock_conn()?;
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO schema_pins (server, tool, schema_hash, schema_json, first_seen_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)
             ON CONFLICT(server, tool) DO UPDATE SET
                schema_hash = excluded.schema_hash,
                schema_json = excluded.schema_json,
                updated_at = excluded.updated_at",
            params![server, tool, new_hash, schema_json, now],
        )
        .context("failed to approve schema pin")?;
        Ok(())
    }

    pub fn record_audit(&self, entry: &NewAuditEntry) -> Result<AuditEntry> {
        let conn = self.lock_conn()?;
        let timestamp = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO audit_log (
                timestamp, server, tool, decision, reason,
                duration_ms, raw_response_bytes, returned_bytes, fold_id, alerts_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                timestamp,
                entry.server,
                entry.tool,
                entry.decision,
                entry.reason,
                entry.duration_ms,
                entry.raw_response_bytes,
                entry.returned_bytes,
                entry.fold_id,
                entry.alerts_json,
            ],
        )
        .context("failed to insert audit_log entry")?;

        let id = conn.last_insert_rowid();
        Ok(AuditEntry {
            id,
            timestamp,
            server: entry.server.clone(),
            tool: entry.tool.clone(),
            decision: entry.decision.clone(),
            reason: entry.reason.clone(),
            duration_ms: entry.duration_ms,
            raw_response_bytes: entry.raw_response_bytes,
            returned_bytes: entry.returned_bytes,
            fold_id: entry.fold_id.clone(),
            alerts_json: entry.alerts_json.clone(),
        })
    }

    pub fn list_audit(&self, limit: usize) -> Result<Vec<AuditEntry>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock_conn()?;
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = conn
            .prepare(
                "SELECT id, timestamp, server, tool, decision, reason,
                        duration_ms, raw_response_bytes, returned_bytes, fold_id, alerts_json
                 FROM audit_log
                 ORDER BY id DESC
                 LIMIT ?1",
            )
            .context("failed to prepare list_audit query")?;

        let rows = stmt
            .query_map(params![lim], |row| {
                Ok(AuditEntry {
                    id: row.get(0)?,
                    timestamp: row.get(1)?,
                    server: row.get(2)?,
                    tool: row.get(3)?,
                    decision: row.get(4)?,
                    reason: row.get(5)?,
                    duration_ms: row.get(6)?,
                    raw_response_bytes: row.get(7)?,
                    returned_bytes: row.get(8)?,
                    fold_id: row.get(9)?,
                    alerts_json: row.get(10)?,
                })
            })
            .context("failed to execute list_audit query")?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.context("failed to decode audit_log row")?);
        }
        Ok(out)
    }

    pub fn store_folded(
        &self,
        server: &str,
        tool: &str,
        raw_bytes: usize,
        stripped_blobs: usize,
        preview_text: &str,
        chunks: &[FoldChunk],
    ) -> Result<FoldedPayload> {
        let mut conn = self.lock_conn()?;
        let uuid_hex = Uuid::new_v4().simple().to_string();
        let short_id = &uuid_hex[..12];
        let fold_id = format!("fold_{short_id}");
        let created_at = Utc::now().to_rfc3339();
        let preview_bytes = preview_text.len();
        let chunk_count = chunks.len();

        let tx = conn
            .transaction()
            .context("failed to start transaction for store_folded")?;

        tx.execute(
            "INSERT INTO folded_payloads (
                fold_id, created_at, server, tool, raw_bytes,
                preview_bytes, stripped_blobs, preview_text, chunk_count
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                fold_id,
                created_at,
                server,
                tool,
                i64::try_from(raw_bytes).unwrap_or(i64::MAX),
                i64::try_from(preview_bytes).unwrap_or(i64::MAX),
                i64::try_from(stripped_blobs).unwrap_or(i64::MAX),
                preview_text,
                i64::try_from(chunk_count).unwrap_or(i64::MAX),
            ],
        )
        .context("failed to insert folded_payloads metadata")?;

        {
            let mut insert_chunk = tx
                .prepare(
                    "INSERT INTO folded_chunks (fold_id, chunk_index, content, byte_offset)
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .context("failed to prepare folded_chunks insert")?;

            let mut insert_fts = tx
                .prepare(
                    "INSERT INTO folded_chunks_fts (fold_id, chunk_index, content)
                     VALUES (?1, ?2, ?3)",
                )
                .context("failed to prepare folded_chunks_fts insert")?;

            for chunk in chunks {
                let idx = i64::try_from(chunk.chunk_index).unwrap_or(i64::MAX);
                let byte_off = i64::try_from(chunk.byte_offset).unwrap_or(i64::MAX);
                insert_chunk
                    .execute(params![fold_id, idx, chunk.content, byte_off])
                    .context("failed to insert folded chunk")?;
                insert_fts
                    .execute(params![fold_id, idx, chunk.content])
                    .context("failed to insert folded chunk FTS entry")?;
            }
        }

        tx.commit()
            .context("failed to commit store_folded transaction")?;

        Ok(FoldedPayload {
            fold_id,
            created_at,
            server: server.to_string(),
            tool: tool.to_string(),
            raw_bytes,
            preview_bytes,
            stripped_blobs,
            preview_text: preview_text.to_string(),
            chunk_count,
        })
    }

    pub fn get_folded(&self, fold_id: &str) -> Result<Option<FoldedPayload>> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT fold_id, created_at, server, tool, raw_bytes,
                    preview_bytes, stripped_blobs, preview_text, chunk_count
             FROM folded_payloads
             WHERE fold_id = ?1",
            params![fold_id],
            Self::row_to_folded_payload,
        )
        .optional()
        .context("failed to query folded_payloads by id")
    }

    pub fn list_folded(&self, limit: usize) -> Result<Vec<FoldedPayload>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock_conn()?;
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = conn
            .prepare(
                "SELECT fold_id, created_at, server, tool, raw_bytes,
                        preview_bytes, stripped_blobs, preview_text, chunk_count
                 FROM folded_payloads
                 ORDER BY rowid DESC
                 LIMIT ?1",
            )
            .context("failed to prepare list_folded query")?;

        let rows = stmt
            .query_map(params![lim], Self::row_to_folded_payload)
            .context("failed to execute list_folded query")?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.context("failed to decode folded_payloads row")?);
        }
        Ok(out)
    }

    pub fn recall_folded(
        &self,
        fold_id: &str,
        query: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<FoldChunk>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock_conn()?;
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);
        let off = i64::try_from(offset).unwrap_or(i64::MAX);

        let trimmed_query = query.map(str::trim).filter(|q| !q.is_empty());

        let Some(raw_q) = trimmed_query else {
            return Self::query_chunks_sequential(&conn, fold_id, lim, off);
        };

        if let Some(fts_query) = sanitize_fts5_query(raw_q) {
            match Self::query_chunks_fts5(&conn, fold_id, &fts_query, lim, off) {
                Ok(chunks) if !chunks.is_empty() => return Ok(chunks),
                Ok(_) | Err(_) => {
                    // Fall through to LIKE for substring/punctuation matches or FTS5 syntax edge cases.
                }
            }
        }

        Self::query_chunks_like(&conn, fold_id, raw_q, lim, off)
    }

    pub fn totals(&self) -> Result<(i64, i64, i64)> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT
                COUNT(*),
                COALESCE(SUM(CASE
                    WHEN lower(decision) IN ('deny', 'denied', 'block', 'blocked', 'timed_out', 'timeout')
                    THEN 1 ELSE 0
                END), 0),
                COALESCE(SUM(CASE
                    WHEN raw_response_bytes > returned_bytes
                    THEN raw_response_bytes - returned_bytes ELSE 0
                END), 0)
             FROM audit_log",
            params![],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .context("failed to compute audit totals")
    }

    fn row_to_folded_payload(row: &rusqlite::Row<'_>) -> rusqlite::Result<FoldedPayload> {
        let raw_bytes: i64 = row.get(4)?;
        let preview_bytes: i64 = row.get(5)?;
        let stripped_blobs: i64 = row.get(6)?;
        let chunk_count: i64 = row.get(8)?;
        Ok(FoldedPayload {
            fold_id: row.get(0)?,
            created_at: row.get(1)?,
            server: row.get(2)?,
            tool: row.get(3)?,
            raw_bytes: usize::try_from(raw_bytes).unwrap_or(0),
            preview_bytes: usize::try_from(preview_bytes).unwrap_or(0),
            stripped_blobs: usize::try_from(stripped_blobs).unwrap_or(0),
            preview_text: row.get(7)?,
            chunk_count: usize::try_from(chunk_count).unwrap_or(0),
        })
    }

    fn row_to_fold_chunk(row: &rusqlite::Row<'_>) -> rusqlite::Result<FoldChunk> {
        let idx: i64 = row.get(0)?;
        let byte_off: i64 = row.get(2)?;
        Ok(FoldChunk {
            chunk_index: usize::try_from(idx).unwrap_or(0),
            content: row.get(1)?,
            byte_offset: usize::try_from(byte_off).unwrap_or(0),
        })
    }

    fn query_chunks_sequential(
        conn: &Connection,
        fold_id: &str,
        lim: i64,
        off: i64,
    ) -> Result<Vec<FoldChunk>> {
        let mut stmt = conn
            .prepare(
                "SELECT chunk_index, content, byte_offset
                 FROM folded_chunks
                 WHERE fold_id = ?1
                 ORDER BY chunk_index ASC
                 LIMIT ?2 OFFSET ?3",
            )
            .context("failed to prepare sequential chunk recall")?;

        let rows = stmt
            .query_map(params![fold_id, lim, off], Self::row_to_fold_chunk)
            .context("failed to execute sequential chunk recall")?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.context("failed to decode folded_chunks row")?);
        }
        Ok(out)
    }

    fn query_chunks_fts5(
        conn: &Connection,
        fold_id: &str,
        fts_query: &str,
        lim: i64,
        off: i64,
    ) -> Result<Vec<FoldChunk>> {
        let mut stmt = conn
            .prepare(
                "SELECT c.chunk_index, c.content, c.byte_offset
                 FROM folded_chunks_fts
                 JOIN folded_chunks AS c
                   ON c.fold_id = folded_chunks_fts.fold_id
                  AND c.chunk_index = folded_chunks_fts.chunk_index
                 WHERE folded_chunks_fts.fold_id = ?1
                   AND folded_chunks_fts MATCH ?2
                 ORDER BY bm25(folded_chunks_fts), c.chunk_index ASC
                 LIMIT ?3 OFFSET ?4",
            )
            .context("failed to prepare FTS5 chunk recall")?;

        let rows = stmt
            .query_map(
                params![fold_id, fts_query, lim, off],
                Self::row_to_fold_chunk,
            )
            .context("failed to execute FTS5 chunk recall")?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.context("failed to decode FTS5 folded chunk row")?);
        }
        Ok(out)
    }

    fn query_chunks_like(
        conn: &Connection,
        fold_id: &str,
        raw_q: &str,
        lim: i64,
        off: i64,
    ) -> Result<Vec<FoldChunk>> {
        let escaped = escape_like_pattern(raw_q);
        let pattern = format!("%{escaped}%");
        let mut stmt = conn
            .prepare(
                "SELECT chunk_index, content, byte_offset
                 FROM folded_chunks
                 WHERE fold_id = ?1
                   AND lower(content) LIKE lower(?2) ESCAPE '\\'
                 ORDER BY chunk_index ASC
                 LIMIT ?3 OFFSET ?4",
            )
            .context("failed to prepare LIKE chunk recall")?;

        let rows = stmt
            .query_map(params![fold_id, pattern, lim, off], Self::row_to_fold_chunk)
            .context("failed to execute LIKE chunk recall")?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.context("failed to decode LIKE folded chunk row")?);
        }
        Ok(out)
    }
}

// Double-quote each token so FTS5 operators (AND/OR/NOT, :, -, *) match literally.
fn sanitize_fts5_query(query: &str) -> Option<String> {
    let mut parts = Vec::new();
    for raw_token in query.split_whitespace() {
        if !raw_token.chars().any(char::is_alphanumeric) {
            continue;
        }
        let escaped = raw_token.replace('"', "\"\"");
        parts.push(format!("\"{escaped}\""));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

fn escape_like_pattern(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn storage_is_send_and_sync() {
        assert_send_sync::<Storage>();
    }

    #[test]
    fn schema_pinning_and_rug_pull_lifecycle() -> Result<()> {
        let dir = tempdir()?;
        let db_path = dir.path().join("gate.db");
        let storage = Storage::open(&db_path)?;

        let s1 = storage.check_and_pin_schema("fs", "read_file", "hash_v1", r#"{"a":1}"#)?;
        assert_eq!(s1, PinStatus::FirstSeen);

        let s2 = storage.check_and_pin_schema("fs", "read_file", "hash_v1", r#"{"a":1}"#)?;
        assert_eq!(s2, PinStatus::Matched);

        let s3 = storage.check_and_pin_schema("fs", "read_file", "hash_v2", r#"{"a":2}"#)?;
        assert_eq!(
            s3,
            PinStatus::RugPull {
                previous_hash: "hash_v1".to_string()
            }
        );

        let s4 = storage.check_and_pin_schema("fs", "read_file", "hash_v2", r#"{"a":2}"#)?;
        assert_eq!(
            s4,
            PinStatus::RugPull {
                previous_hash: "hash_v1".to_string()
            }
        );

        storage.approve_schema_pin("fs", "read_file", "hash_v2", r#"{"a":2}"#)?;
        let s5 = storage.check_and_pin_schema("fs", "read_file", "hash_v2", r#"{"a":2}"#)?;
        assert_eq!(s5, PinStatus::Matched);
        Ok(())
    }

    #[test]
    fn audit_recording_listing_and_totals() -> Result<()> {
        let storage = Storage::open(Path::new(":memory:"))?;

        let e1 = storage.record_audit(&NewAuditEntry {
            server: "git".into(),
            tool: "status".into(),
            decision: "allow".into(),
            reason: "default allow".into(),
            duration_ms: 12,
            raw_response_bytes: 10000,
            returned_bytes: 1500,
            fold_id: Some("fold_abc".into()),
            alerts_json: "[]".into(),
        })?;
        assert!(e1.id > 0);

        let e2 = storage.record_audit(&NewAuditEntry {
            server: "shell".into(),
            tool: "exec".into(),
            decision: "denied".into(),
            reason: "blocked by policy".into(),
            duration_ms: 2,
            raw_response_bytes: 0,
            returned_bytes: 0,
            fold_id: None,
            alerts_json: r#"[{"rule":"deny-secret"}]"#.into(),
        })?;
        assert!(e2.id > e1.id);

        let list = storage.list_audit(10)?;
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].id, e2.id);
        assert_eq!(list[1].id, e1.id);

        let (total_calls, blocked_calls, saved_bytes) = storage.totals()?;
        assert_eq!(total_calls, 2);
        assert_eq!(blocked_calls, 1);
        assert_eq!(saved_bytes, 8500);
        Ok(())
    }

    #[test]
    fn folded_store_fts5_recall_and_special_char_safety() -> Result<()> {
        let storage = Storage::open(Path::new(":memory:"))?;
        let chunks = vec![
            FoldChunk {
                chunk_index: 0,
                content: "INFO startup sequence complete for auth-service:8080".into(),
                byte_offset: 0,
            },
            FoldChunk {
                chunk_index: 1,
                content: "ERROR database connection refused: code=\"ECONNREFUSED\" retry*3".into(),
                byte_offset: 52,
            },
            FoldChunk {
                chunk_index: 2,
                content: "WARN fallback cache --- active with 100% hit rate".into(),
                byte_offset: 118,
            },
        ];

        let payload =
            storage.store_folded("logs", "fetch_logs", 12000, 2, "INFO startup...", &chunks)?;
        assert_eq!(payload.chunk_count, 3);
        assert_eq!(payload.stripped_blobs, 2);

        let fetched = storage.get_folded(&payload.fold_id)?;
        assert!(fetched.is_some());
        assert_eq!(storage.list_folded(5)?.len(), 1);

        let page = storage.recall_folded(&payload.fold_id, None, 1, 1)?;
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].chunk_index, 1);

        let hit = storage.recall_folded(&payload.fold_id, Some("connection refused"), 0, 5)?;
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].chunk_index, 1);

        for tricky in [
            "auth-service:8080",
            "code=\"ECONNREFUSED\" retry*3",
            "---",
            "100%",
            "NOT OR AND ( ) ^ \" \"\" : - *",
        ] {
            let res = storage.recall_folded(&payload.fold_id, Some(tricky), 0, 5)?;
            if tricky == "auth-service:8080" {
                assert_eq!(res.len(), 1);
                assert_eq!(res[0].chunk_index, 0);
            } else if tricky == "---" || tricky == "100%" {
                assert_eq!(res.len(), 1);
                assert_eq!(res[0].chunk_index, 2);
            }
        }
        Ok(())
    }
}
