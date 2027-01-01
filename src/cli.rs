use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "memdar",
    about = "Memory Radar for Linux. Tracks PSS trends and hunts rogue processes.",
    version
)]
pub struct Cli {
    #[arg(long, global = true)]
    pub db: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand)]
pub enum Commands {
    #[command(about = "Record process memory in SQLite")]
    Run(RunArgs),
    /// Inspect the lowest available memory in a recent window or a specific local time.
    Rewind {
        #[arg(long, default_value = "1h")]
        since: String,
        /// Local time today (HH:MM).
        #[arg(long)]
        at: Option<String>,
    },
    #[command(about = "Rank frequent memory consumers")]
    Report(ReportArgs),
    #[command(about = "Find sustained memory growth")]
    Leaks(LeaksArgs),
    #[command(about = "Compare live memory with history")]
    Top(TopArgs),
    #[command(about = "Delete old samples")]
    Prune(PruneArgs),
}

#[derive(Args)]
pub struct RunArgs {
    #[arg(long, help = "Record one snapshot and exit")]
    pub once: bool,
    #[arg(long, help = "Store process arguments in SQLite (may include secrets)")]
    pub include_cmdline: bool,
    #[arg(long, default_value = "15.0")]
    pub interval: f64,
    #[arg(long, default_value = "14d")]
    pub retain: String,
}

#[derive(ValueEnum, Clone, Copy)]
pub enum GroupBy {
    Comm,
    Cmdline,
}

#[derive(Args)]
pub struct ReportArgs {
    #[arg(long, default_value = "24h")]
    pub since: String,
    #[arg(long, default_value_t = 20)]
    pub top: usize,
    #[arg(long, default_value_t = 10)]
    pub top_n_per_snapshot: usize,
    #[arg(long, value_enum, default_value_t = GroupBy::Comm)]
    pub by: GroupBy,
}

#[derive(Args)]
pub struct LeaksArgs {
    #[arg(long, default_value = "24h")]
    pub since: String,
    #[arg(long, default_value_t = 20)]
    pub top: usize,
    #[arg(long, default_value_t = 6)]
    pub min_points: usize,
    #[arg(long, default_value_t = 10.0)]
    pub min_minutes: f64,
    #[arg(long, default_value_t = 20.0)]
    pub min_growth_mb: f64,
    #[arg(long, default_value_t = 0.6)]
    pub min_r: f64,
}

#[derive(Args, Default)]
pub struct TopArgs {
    #[arg(long, default_value = "7d")]
    pub since: String,
    #[arg(long, default_value_t = 20)]
    pub top: usize,
}

#[derive(Args)]
pub struct PruneArgs {
    #[arg(long, default_value = "14d")]
    pub keep: String,
}

pub fn parse_duration(s: &str) -> Result<Duration> {
    let s = s.trim().to_lowercase();
    if s.is_empty() {
        bail!("Empty duration string");
    }
    let unit_start = s.char_indices().last().map_or(0, |(i, _)| i);
    let (num_part, unit) = s.split_at(unit_start);
    let n: u64 = num_part.parse().context("Invalid duration number")?;
    let scale = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        "w" => 604800,
        _ => bail!("Unknown duration unit: '{unit}'. Use s, m, h, d, w"),
    };
    anyhow::ensure!(n > 0, "Duration must be positive");
    Ok(Duration::from_secs(
        n.checked_mul(scale).context("Duration too large")?,
    ))
}

#[cfg(test)]
mod tests {
    use super::parse_duration;
    use std::time::Duration;

    #[test]
    fn parses_units() {
        assert_eq!(parse_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration("15m").unwrap(), Duration::from_secs(900));
        assert_eq!(parse_duration("24H").unwrap(), Duration::from_secs(86400));
        assert_eq!(
            parse_duration(" 14d ").unwrap(),
            Duration::from_secs(14 * 86400)
        );
        assert_eq!(parse_duration("1w").unwrap(), Duration::from_secs(604800));
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_duration("").is_err());
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("18446744073709551615w").is_err());
        assert!(parse_duration("10").is_err());
        assert!(parse_duration("xh").is_err());
        assert!(parse_duration("5y").is_err());
        assert!(parse_duration("д").is_err());
    }
}
