use crate::procfs::ProcessSample;
use anyhow::Result;
use rusqlite::{params, Connection};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS samples (
    ts REAL NOT NULL,
    pid INTEGER NOT NULL,
    comm TEXT NOT NULL,
    cmdline TEXT NOT NULL,
    rss_kb INTEGER NOT NULL,
    pss_kb INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_samples_ts ON samples(ts);
CREATE INDEX IF NOT EXISTS idx_samples_pid ON samples(pid, ts);
CREATE INDEX IF NOT EXISTS idx_samples_comm ON samples(comm);
";

pub fn now_ts() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs_f64()
}

pub fn default_path() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("memdar")
        .join("history.db")
}

pub fn connect(path: &Path) -> Result<Connection> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let conn = Connection::open(path)?;
    conn.execute_batch(SCHEMA)?;
    Ok(conn)
}

pub fn insert_samples(conn: &mut Connection, samples: &[ProcessSample]) -> Result<()> {
    let ts = now_ts();
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO samples (ts, pid, comm, cmdline, rss_kb, pss_kb) VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
        )?;
        for s in samples {
            stmt.execute(params![ts, s.pid, s.comm, s.cmdline, s.rss_kb, s.pss_kb])?;
        }
    }
    tx.commit()?;
    Ok(())
}

pub fn prune(conn: &Connection, keep: Duration) -> Result<usize> {
    let cutoff = now_ts() - keep.as_secs_f64();
    let count = conn.execute("DELETE FROM samples WHERE ts < ?1", params![cutoff])?;
    Ok(count)
}