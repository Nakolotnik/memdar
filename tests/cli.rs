use rusqlite::{Connection, params};
use std::process::Command;

fn test_path() -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "memdar-{}-{}.db",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

#[test]
fn report_preserves_fractional_snapshots_and_unicode() {
    let path = test_path();
    let report = || {
        Command::new(env!("CARGO_BIN_EXE_memdar"))
            .arg("--db")
            .arg(&path)
            .args(["report", "--by", "cmdline"])
            .output()
            .unwrap()
    };
    assert!(report().status.success());
    let db = Connection::open(&path).unwrap();
    let name = "ёж".repeat(40);
    let base: i64 = db
        .query_row("SELECT unixepoch()", [], |r| r.get(0))
        .unwrap();
    for fraction in [0.1, 0.2] {
        db.execute(
            "INSERT INTO samples(ts,pid,comm,cmdline,rss_kb,pss_kb) VALUES (?1, 1, ?2, '', 1024, 1024)",
            params![base as f64 + fraction, name],
        )
        .unwrap();
    }
    drop(db);
    let output = report();
    std::fs::remove_file(path).unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("2 snapshots"));
    assert!(text.contains(&"ёж".repeat(30)));
}

#[cfg(target_os = "linux")]
#[test]
fn invalid_intervals_fail_without_panicking() {
    for value in ["0", "NaN", "inf", "-1"] {
        let output = Command::new(env!("CARGO_BIN_EXE_memdar"))
            .args([
                "--db",
                ":memory:",
                "run",
                "--once",
                &format!("--interval={value}"),
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn snapshot_is_private_by_default_and_rewindable() {
    let path = test_path();
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_memdar"))
            .arg("--db")
            .arg(&path)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    run(&["run", "--once"]);
    let db = Connection::open(&path).unwrap();
    let counts = || {
        db.query_row(
            "SELECT count(*), count(nullif(cmdline,'')) FROM samples WHERE rss_kb > 0",
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )
        .unwrap()
    };
    let (rows, recorded) = counts();
    assert!(rows > 0);
    assert_eq!(recorded, 0);
    assert!(run(&["rewind"]).contains("Available:"));
    run(&["run", "--once", "--include-cmdline"]);
    assert!(counts().1 > 0);
    drop(db);
    std::fs::remove_file(path).unwrap();
}
