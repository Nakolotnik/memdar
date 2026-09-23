mod analysis;
mod cli;
mod commands;
mod db;
mod procfs;
mod ui;

use anyhow::Result;
use clap::Parser;
use cli::{Cli, Commands};

fn main() -> Result<()> {
    let cli = Cli::parse();
    let db_path = cli.db.unwrap_or_else(db::default_path);

    match cli.command {
        None => ui::start(&db_path)?,
        Some(Commands::Run(args)) => commands::run(args, &db_path)?,
        Some(Commands::Report(args)) => commands::report(args, &db_path)?,
        Some(Commands::Leaks(args)) => commands::leaks(args, &db_path)?,
        Some(Commands::Top(args)) => commands::top(args, &db_path)?,
        Some(Commands::Prune(args)) => commands::prune(args, &db_path)?,
    }

    Ok(())
}