mod analysis;
mod cli;
mod commands;
mod db;
mod procfs;
mod rewind;
mod text;
mod ui;

use anyhow::Result;
use clap::Parser;
use cli::{Cli, Commands};

fn main() -> Result<()> {
    let cli = Cli::parse();
    if matches!(
        &cli.command,
        None | Some(Commands::Run(_) | Commands::Top(_))
    ) {
        anyhow::ensure!(
            std::path::Path::new("/proc/self/status").is_file(),
            "Live monitoring requires Linux procfs"
        );
    }
    let db_path = cli.db.unwrap_or_else(db::default_path);

    match cli.command {
        Some(Commands::Rewind { since, at }) => {
            let conn = db::connect(&db_path)?;
            println!(
                "{}",
                rewind::report(
                    &conn,
                    cli::parse_duration(&since)?.as_secs_f64(),
                    at.as_deref()
                )?
            );
        }
        None => ui::start(&db_path)?,
        Some(Commands::Run(args)) => commands::run(args, &db_path)?,
        Some(Commands::Report(args)) => commands::report(args, &db_path)?,
        Some(Commands::Leaks(args)) => commands::leaks(args, &db_path)?,
        Some(Commands::Top(args)) => commands::top(args, &db_path)?,
        Some(Commands::Prune(args)) => commands::prune(args, &db_path)?,
    }

    Ok(())
}
