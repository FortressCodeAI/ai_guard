pub mod telemetry;
pub mod traps;

use parking_lot::Mutex;
use rusqlite::{params, Connection};
use std::sync::Arc;

#[derive(Clone)]
pub struct ShieldStore {
    conn: Arc<Mutex<Connection>>,
}

#[derive(Debug, Clone)]
pub struct QuarantineRecord {
    pub ip: String,
    pub reason: String,
    pub expires_at: u64,
    pub hits: u64,
}

impl ShieldStore {
    pub fn open(path: &str) -> Result<Self, rusqlite::Error> {
        let conn = Connection::open(path)?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, rusqlite::Error> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS quarantine (
                 ip TEXT PRIMARY KEY,
                 reason TEXT NOT NULL,
                 expires_at INTEGER NOT NULL,
                 hits INTEGER NOT NULL DEFAULT 1
             );
             CREATE TABLE IF NOT EXISTS burst_window (
                 ip TEXT NOT NULL,
                 window_bucket INTEGER NOT NULL,
                 req_count INTEGER NOT NULL DEFAULT 1,
                 PRIMARY KEY (ip, window_bucket)
             );
             CREATE TABLE IF NOT EXISTS state_kv (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );",
        )?;
        Ok(())
    }

    pub fn is_global_lockdown(&self) -> bool {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT value FROM state_kv WHERE key = 'lockdown'",
            [],
            |row| row.get::<_, String>(0),
        )
        .map(|v| v == "1")
        .unwrap_or(false)
    }

    pub fn set_global_lockdown(&self, enabled: bool) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock();
        if enabled {
            conn.execute(
                "INSERT INTO state_kv (key, value) VALUES ('lockdown', '1')
                 ON CONFLICT(key) DO UPDATE SET value = '1'",
                [],
            )?;
        } else {
            conn.execute("DELETE FROM state_kv WHERE key = 'lockdown'", [])?;
        }
        Ok(())
    }

    pub fn get_quarantine(&self, ip: &str, now: u64) -> Option<QuarantineRecord> {
        let conn = self.conn.lock();
        let rec = conn
            .query_row(
                "SELECT ip, reason, expires_at, hits FROM quarantine WHERE ip = ?1",
                params![ip],
                |row| {
                    Ok(QuarantineRecord {
                        ip: row.get(0)?,
                        reason: row.get(1)?,
                        expires_at: row.get(2)?,
                        hits: row.get(3)?,
                    })
                },
            )
            .ok()?;

        if rec.expires_at > now {
            Some(rec)
        } else {
            let _ = conn.execute("DELETE FROM quarantine WHERE ip = ?1", params![ip]);
            None
        }
    }

    pub fn quarantine_ip(
        &self,
        ip: &str,
        reason: &str,
        expires_at: u64,
    ) -> Result<QuarantineRecord, rusqlite::Error> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO quarantine (ip, reason, expires_at, hits)
             VALUES (?1, ?2, ?3, 1)
             ON CONFLICT(ip) DO UPDATE SET
                 reason = excluded.reason,
                 expires_at = MAX(quarantine.expires_at, excluded.expires_at),
                 hits = quarantine.hits + 1",
            params![ip, reason, expires_at],
        )?;

        conn.query_row(
            "SELECT ip, reason, expires_at, hits FROM quarantine WHERE ip = ?1",
            params![ip],
            |row| {
                Ok(QuarantineRecord {
                    ip: row.get(0)?,
                    reason: row.get(1)?,
                    expires_at: row.get(2)?,
                    hits: row.get(3)?,
                })
            },
        )
    }

    /// Increments the fixed-window request counter for `ip` and returns whether
    /// `burst_limit` was exceeded in the current `window_secs` bucket.
    pub fn record_and_check_burst(
        &self,
        ip: &str,
        now: u64,
        window_secs: u64,
        burst_limit: u64,
    ) -> Result<(u64, bool), rusqlite::Error> {
        let bucket = now / window_secs.max(1);
        let cutoff = bucket.saturating_sub(2);
        let conn = self.conn.lock();

        conn.execute(
            "DELETE FROM burst_window WHERE window_bucket < ?1",
            params![cutoff],
        )?;
        conn.execute(
            "INSERT INTO burst_window (ip, window_bucket, req_count)
             VALUES (?1, ?2, 1)
             ON CONFLICT(ip, window_bucket) DO UPDATE SET
                 req_count = burst_window.req_count + 1",
            params![ip, bucket],
        )?;

        let count: u64 = conn.query_row(
            "SELECT req_count FROM burst_window WHERE ip = ?1 AND window_bucket = ?2",
            params![ip, bucket],
            |row| row.get(0),
        )?;

        Ok((count, count > burst_limit))
    }

    pub fn active_quarantine_count(&self, now: u64) -> usize {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT COUNT(*) FROM quarantine WHERE expires_at > ?1",
            params![now],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_or(0)
        .max(0) as usize
    }
}