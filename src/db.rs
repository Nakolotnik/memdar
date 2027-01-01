use crate::analysis::Series;
use crate::procfs::ProcessSample;
use anyhow::Result;
use rusqlite::{Connection, params};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS snapshots (
    ts REAL PRIMARY KEY, available_kb INTEGER, psi_some REAL, boot_id TEXT
);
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
    let tx = conn.unchecked_transaction()?;
    let migrated: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('samples') WHERE name='start_ticks')",
        [],
        |r| r.get(0),
    )?;
    if !migrated {
        tx.execute_batch(
            "ALTER TABLE samples ADD COLUMN start_ticks INTEGER;
                          ALTER TABLE samples ADD COLUMN measured_pss INTEGER;
                          ALTER TABLE samples ADD COLUMN cgroup_tag TEXT;",
        )?;
    }
    tx.commit()?;
    Ok(conn)
}

pub fn insert_samples(conn: &mut Connection, samples: &[ProcessSample]) -> Result<()> {
    let available = fs::read_to_string("/proc/meminfo").ok().and_then(|s| {
        s.lines()
            .find_map(|l| l.strip_prefix("MemAvailable:"))?
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()
    });
    let psi = fs::read_to_string("/proc/pressure/memory")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("some "))?
                .split_whitespace()
                .find_map(|v| v.strip_prefix("avg10="))?
                .parse::<f64>()
                .ok()
        });
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok();
    let ts = now_ts();
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO snapshots VALUES (?1,?2,?3,?4)",
        params![ts, available, psi, boot.as_deref().map(str::trim)],
    )?;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO samples (ts, pid, comm, cmdline, rss_kb, pss_kb,start_ticks,measured_pss,cgroup_tag) VALUES (?1, ?2, ?3, ?4, ?5, ?6,?7,?8,?9)"
        )?;
        for s in samples {
            stmt.execute(params![
                ts,
                s.pid,
                s.comm,
                s.cmdline,
                s.rss_kb,
                s.pss_kb,
                s.start_ticks,
                s.measured_pss,
                s.cgroup_tag
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

pub fn prune(conn: &Connection, keep: Duration) -> Result<usize> {
    let cutoff = now_ts() - keep.as_secs_f64();
    let tx = conn.unchecked_transaction()?;
    tx.execute("DELETE FROM snapshots WHERE ts < ?1", [cutoff])?;
    let count = tx.execute("DELETE FROM samples WHERE ts < ?1", params![cutoff])?;
    tx.commit()?;
    Ok(count)
}

pub fn load_series(conn: &Connection, since_ts: f64) -> Result<Vec<(u32, Series)>> {
    let mut stmt = conn.prepare("SELECT pid, comm, s.ts, pss_kb, start_ticks, boot_id FROM samples s JOIN snapshots h ON h.ts=s.ts WHERE s.ts >= ?1 AND measured_pss=1 AND start_ticks IS NOT NULL AND boot_id IS NOT NULL ORDER BY s.ts")?;
    let mut rows = stmt.query([since_ts])?;
    let mut by_pid = HashMap::new();
    while let Some(row) = rows.next()? {
        let pid: u32 = row.get(0)?;
        let comm: String = row.get(1)?;
        let ts: f64 = row.get(2)?;
        let pss: f64 = row.get(3)?;
        let key = (pid, row.get::<_, u64>(4)?, row.get::<_, String>(5)?);
        let entry = by_pid.entry(key).or_insert_with(|| Series {
            comm: String::new(),
            points: Vec::new(),
        });
        entry.comm = comm;
        entry.points.push((ts, pss));
    }
    Ok(by_pid
        .into_iter()
        .map(|((pid, _, _), series)| (pid, series))
        .collect())
}

pub fn pss_history(conn: &Connection, pid: u32, comm: &str, since_ts: f64) -> Result<Vec<u64>> {
    let mut stmt = conn.prepare_cached(
        "SELECT pss_kb FROM samples WHERE pid = ?1 AND comm = ?2 AND ts >= ?3 ORDER BY ts",
    )?;
    let rows = stmt.query_map(params![pid, comm, since_ts], |r| r.get(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

pub fn last_sample_ts(conn: &Connection) -> Result<Option<f64>> {
    Ok(conn.query_row("SELECT MAX(ts) FROM samples", [], |r| r.get(0))?)
}
