use crate::analysis::{LeakParams, detect_leaks};
use crate::cli::*;
use crate::db;
use crate::procfs;
use crate::text::clip;
use anyhow::Result;
use rusqlite::params;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub fn run(args: RunArgs, db_path: &Path) -> Result<()> {
    let retain = parse_duration(&args.retain)?;
    let interval = Duration::try_from_secs_f64(args.interval)?;
    anyhow::ensure!(!interval.is_zero(), "Interval must be positive");
    let mut conn = db::connect(db_path)?;
    if args.once {
        let samples = procfs::collect_samples(args.include_cmdline);
        anyhow::ensure!(!samples.is_empty(), "No readable processes in /proc");
        db::insert_samples(&mut conn, &samples)?;
        println!("Recorded {} processes", samples.len());
        return Ok(());
    }

    let running = Arc::new(AtomicBool::new(true));
    let r = running.clone();
    let sampler = std::thread::current();
    ctrlc::set_handler(move || {
        r.store(false, Ordering::SeqCst);
        sampler.unpark();
    })?;

    println!(
        "memdar: sampling every {:.1}s -> {:?}",
        args.interval, db_path
    );
    let mut last_prune = Instant::now();

    while running.load(Ordering::SeqCst) {
        let start = Instant::now();
        let samples = procfs::collect_samples(args.include_cmdline);
        if let Err(e) = db::insert_samples(&mut conn, &samples) {
            eprintln!("memdar: db error: {e}");
        }

        if last_prune.elapsed() > Duration::from_secs(3600) {
            if let Ok(removed) = db::prune(&conn, retain)
                && removed > 0
            {
                println!("memdar: pruned {removed} old rows");
            }
            last_prune = Instant::now();
        }

        let elapsed = start.elapsed();
        if elapsed < interval {
            std::thread::park_timeout(interval - elapsed);
        }
    }
    println!("\nmemdar: daemon stopped cleanly");
    Ok(())
}

pub fn report(args: ReportArgs, db_path: &Path) -> Result<()> {
    let conn = db::connect(db_path)?;
    let since_ts = db::now_ts() - parse_duration(&args.since)?.as_secs_f64();
    let col = match args.by {
        GroupBy::Comm => "comm",
        GroupBy::Cmdline => "cmdline",
    };

    let key = match args.by {
        GroupBy::Comm => "comm",
        GroupBy::Cmdline => "COALESCE(NULLIF(cmdline, ''), comm)",
    };
    let query = format!("SELECT ts, {key}, pss_kb FROM samples WHERE ts >= ?1");
    let mut stmt = conn.prepare(&query)?;
    let mut rows = stmt.query(params![since_ts])?;

    let mut by_ts: HashMap<u64, Vec<(String, u64)>> = HashMap::new();
    while let Some(row) = rows.next()? {
        let ts: f64 = row.get(0)?;
        let key: String = row.get(1)?;
        let pss: u64 = row.get(2)?;
        by_ts.entry(ts.to_bits()).or_default().push((key, pss));
    }

    if by_ts.is_empty() {
        println!("no data in the selected window yet");
        return Ok(());
    }

    let mut hit_counts: HashMap<String, usize> = HashMap::new();
    let mut sum_pss: HashMap<String, u64> = HashMap::new();
    let mut cnt_pss: HashMap<String, usize> = HashMap::new();
    let mut max_pss: HashMap<String, u64> = HashMap::new();

    for list in by_ts.values_mut() {
        list.sort_by_key(|a| std::cmp::Reverse(a.1));
        for (key, _) in list.iter().take(args.top_n_per_snapshot) {
            *hit_counts.entry(key.clone()).or_default() += 1;
        }
        for (key, pss) in list.iter() {
            *sum_pss.entry(key.clone()).or_default() += pss;
            *cnt_pss.entry(key.clone()).or_default() += 1;
            let m = max_pss.entry(key.clone()).or_default();
            if *pss > *m {
                *m = *pss;
            }
        }
    }

    let n_snapshots = by_ts.len() as f64;
    let mut ranked: Vec<String> = hit_counts.keys().cloned().collect();
    ranked.sort_by(|a, b| {
        let hits_b = hit_counts[b];
        let hits_a = hit_counts[a];
        hits_b.cmp(&hits_a).then_with(|| {
            let avg_b = sum_pss[b] / cnt_pss[b] as u64;
            let avg_a = sum_pss[a] / cnt_pss[a] as u64;
            avg_b.cmp(&avg_a)
        })
    });

    println!(
        "{} snapshots over {}, grouped by {}\n",
        n_snapshots, args.since, col
    );
    let header = format!(
        "{:>6} {:>9} {:>9} {:>9}  {}",
        "hits", "per-snap", "avg", "max", col
    );
    println!("{header}");
    println!("{}", "-".repeat(header.len()));

    for key in ranked.iter().take(args.top) {
        let hits = hit_counts[key];
        let per_snap = hits as f64 / n_snapshots;
        let avg_mb = (sum_pss[key] / cnt_pss[key] as u64) as f64 / 1024.0;
        let max_mb = max_pss[key] as f64 / 1024.0;
        let label = clip(key, 60);
        println!("{hits:>6} {per_snap:>8.2}x {avg_mb:>7.1}MB {max_mb:>7.1}MB  {label}");
    }
    Ok(())
}

pub fn leaks(args: LeaksArgs, db_path: &Path) -> Result<()> {
    let conn = db::connect(db_path)?;
    let since_ts = db::now_ts() - parse_duration(&args.since)?.as_secs_f64();
    let params = LeakParams {
        min_points: args.min_points,
        min_minutes: args.min_minutes,
        min_growth_mb: args.min_growth_mb,
        min_r: args.min_r,
    };
    let results = detect_leaks(db::load_series(&conn, since_ts)?, &params);

    if results.is_empty() {
        println!("no steadily growing processes found in the selected window");
        return Ok(());
    }

    let header = format!(
        "{:>20} {:>7} {:>8} {:>8} {:>9} {:>8} {:>5}",
        "comm", "pid", "start", "end", "growth", "over", "r"
    );
    println!("{header}");
    println!("{}", "-".repeat(header.len()));

    for res in results.iter().take(args.top) {
        let over = if res.duration_min < 180.0 {
            format!("{:.0}m", res.duration_min)
        } else {
            format!("{:.1}h", res.duration_min / 60.0)
        };
        let comm_label = clip(&res.comm, 20);
        println!(
            "{:>20} {:>7} {:>6.0}MB {:>6.0}MB {:>+7.1}MB {:>8} {:>5.2}",
            comm_label, res.pid, res.start_mb, res.end_mb, res.growth_mb, over, res.r
        );
    }
    Ok(())
}

pub fn top(args: TopArgs, db_path: &Path) -> Result<()> {
    let conn = db::connect(db_path)?;
    let since_ts = db::now_ts() - parse_duration(&args.since)?.as_secs_f64();

    let mut stmt = conn.prepare("SELECT comm FROM samples WHERE ts >= ?1")?;
    let mut rows = stmt.query(params![since_ts])?;
    let mut hist_hits: HashMap<String, usize> = HashMap::new();
    while let Some(row) = rows.next()? {
        let comm: String = row.get(0)?;
        *hist_hits.entry(comm).or_default() += 1;
    }

    let n_snapshots: usize = conn
        .query_row(
            "SELECT COUNT(DISTINCT ts) FROM samples WHERE ts >= ?1",
            params![since_ts],
            |r| r.get(0),
        )
        .unwrap_or(1);
    let n_snapshots = if n_snapshots == 0 { 1 } else { n_snapshots } as f64;

    let mut now_samples = procfs::collect_samples(false);
    now_samples.sort_by_key(|a| std::cmp::Reverse(a.pss_kb));

    let header = format!(
        "{:>7}  {:>8}  {:>18}  comm",
        "pid",
        "now",
        format!("seen/snap({})", args.since)
    );
    println!("{header}");
    println!("{}", "-".repeat(header.len()));

    for s in now_samples.iter().take(args.top) {
        let freq = *hist_hits.get(&s.comm).unwrap_or(&0) as f64 / n_snapshots;
        println!(
            "{:>7}  {:>6.1}MB  {:>17.2}x  {}",
            s.pid,
            s.pss_kb as f64 / 1024.0,
            freq,
            s.comm
        );
    }
    Ok(())
}

pub fn prune(args: PruneArgs, db_path: &Path) -> Result<()> {
    let conn = db::connect(db_path)?;
    let removed = db::prune(&conn, parse_duration(&args.keep)?)?;
    println!("removed {} rows older than {}", removed, args.keep);
    Ok(())
}
