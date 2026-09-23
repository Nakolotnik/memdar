use anyhow::{bail, Context, Result};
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
    Run(RunArgs),
    Report(ReportArgs),
    Leaks(LeaksArgs),
    Top(TopArgs),
    Prune(PruneArgs),
}

#[derive(Args)]
pub struct RunArgs {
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
    let (num_part, unit) = s.split_at(s.len() - 1);
    let n: u64 = num_part.parse().context("Invalid duration number")?;
    let secs = match unit {
        "s" => n,
        "m" => n * 60,
        "h" => n * 3600,
        "d" => n * 86400,
        "w" => n * 604800,
        _ => bail!("Unknown duration unit: '{}'. Use s, m, h, d, w", unit),
    };
    Ok(Duration::from_secs(secs))
}