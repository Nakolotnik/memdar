use crate::db;
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use std::fmt::Write;

pub fn report(conn: &Connection, window: f64, at: Option<&str>) -> Result<String> {
    let now = db::now_ts();
    let target = if let Some(time) = at {
        let bytes = time.as_bytes();
        ensure!(
            bytes.len() == 5
                && bytes[2] == b':'
                && bytes[..2].iter().chain(&bytes[3..]).all(u8::is_ascii_digit)
                && &time[..2] < "24"
                && &time[3..] < "60",
            "Expected local time HH:MM"
        );
        conn.query_row("SELECT CAST(strftime('%s',date(?1,'unixepoch','localtime') || ' ' || ?2,'utc') AS REAL)", params![now,time], |r| r.get(0))?
    } else {
        now
    };
    let start = target - window;
    let snapshot: Option<f64> = if at.is_some() {
        conn.query_row(
            "SELECT max(ts) FROM samples WHERE ts BETWEEN ?1 AND ?2",
            [start, target],
            |r| r.get(0),
        )?
    } else {
        conn.query_row("SELECT ts FROM snapshots WHERE ts BETWEEN ?1 AND ?2 AND available_kb IS NOT NULL ORDER BY available_kb,ts DESC LIMIT 1", [start,target], |r| r.get(0)).optional()?
    };
    let snapshot = match snapshot {
        Some(ts) => ts,
        None => match conn.query_row(
            "SELECT max(ts) FROM samples WHERE ts BETWEEN ?1 AND ?2",
            [start, target],
            |r| r.get::<_, Option<f64>>(0),
        )? {
            Some(ts) => ts,
            None => {
                return Ok(
                    "No recorded snapshots in this window. Start recording with: memdar run".into(),
                );
            }
        },
    };
    let (stamp,available,psi):(String,Option<u64>,Option<f64>) = conn.query_row(
        "SELECT datetime(?1,'unixepoch','localtime'), available_kb, psi_some FROM (SELECT 1) LEFT JOIN snapshots ON ts=?1",
        [snapshot], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    let selection = if at.is_some() {
        "Last sample at or before requested time"
    } else if available.is_some() {
        "Lowest available memory in window"
    } else {
        "Latest sample (host metrics unavailable)"
    };
    let mut out = format!(
        "{selection}\n{stamp} local ({:.0}s before target)\n",
        target - snapshot
    );
    let available = available.map_or("unknown".into(), |v| format!("{:.1} MiB", v as f64 / 1024.));
    let psi = psi.map_or("unknown".into(), |v| format!("{v:.2}%"));
    writeln!(
        out,
        "Available: {available}   Memory stalls (PSI some, 10s): {psi}"
    )?;
    let baseline: Option<f64> = conn.query_row(
        "SELECT min(ts) FROM samples WHERE ts >= ?1 AND ts < ?2",
        [start, snapshot],
        |r| r.get(0),
    )?;
    if let Some(base) = baseline {
        writeln!(
            out,
            "Group RSS change since first sample ({:.1} min earlier)",
            (snapshot - base) / 60.
        )?;
        let mut stmt = conn.prepare("SELECT comm, sum(CASE WHEN ts=?1 THEN rss_kb ELSE -rss_kb END) AS delta FROM samples WHERE ts IN (?1,?2) GROUP BY comm HAVING delta != 0 ORDER BY abs(delta) DESC, comm LIMIT 5")?;
        for row in stmt.query_map(params![snapshot, base], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })? {
            let (name, delta) = row?;
            writeln!(out, "{:+9.1} MiB  {name}", delta as f64 / 1024.)?;
        }
    }
    writeln!(
        out,
        "\nLargest processes at sample (MiB)\n     PID       RSS       PSS  Process / group"
    )?;
    let mut stmt = conn.prepare("SELECT pid,comm,rss_kb,CASE WHEN measured_pss THEN pss_kb END,cgroup_tag FROM samples WHERE ts=?1 ORDER BY rss_kb DESC,pid LIMIT 10")?;
    for row in stmt.query_map([snapshot], |r| {
        Ok((
            r.get::<_, u32>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, u64>(2)?,
            r.get::<_, Option<u64>>(3)?,
            r.get::<_, Option<String>>(4)?,
        ))
    })? {
        let (pid, name, rss, pss, group) = row?;
        let pss = pss.map_or("-".into(), |v| format!("{:.1}", v as f64 / 1024.));
        writeln!(
            out,
            "{pid:8} {:9.1} {pss:>9}  {name}  {}",
            rss as f64 / 1024.,
            group.as_deref().unwrap_or("")
        )?;
    }
    Ok(out)
}
