//! `ferroseal-cli`: Command-line entry point.

#![forbid(unsafe_code)]

mod batch;
mod cli;
mod commands;

use clap::Parser;
use cli::{Cli, Commands};
use colored::Colorize;

fn main() {
    let cli = Cli::parse();

    if cli.verbose {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("debug")),
            )
            .init();
    }

    let json_mode = cli.json;
    let quiet_mode = cli.quiet;

    let result = match cli.command {
        Commands::Encrypt(args) => commands::encrypt::execute(args, json_mode, quiet_mode),
        Commands::Decrypt(args) => commands::decrypt::execute(args, json_mode, quiet_mode),
        Commands::Rotate(args) => commands::rotate::execute(args, json_mode, quiet_mode),
        Commands::Inspect(args) => commands::inspect::execute(args, json_mode),
        Commands::Verify(args) => commands::verify::execute(args, json_mode, quiet_mode),
        Commands::Keygen(args) => commands::keygen::execute(args, json_mode),
        Commands::Pack(args) => commands::pack::execute(args, json_mode, quiet_mode),
        Commands::PackModule(args) => commands::pack_module::execute(args, json_mode, quiet_mode),
        Commands::Quorum(cmd) => commands::quorum::run_quorum(cmd, json_mode, quiet_mode),
        Commands::Info => {
            commands::info::execute(json_mode);
            Ok(())
        }
    };

    if let Err(err) = result {
        if json_mode {
            let err_json = serde_json::json!({
                "status": "error",
                "error": format!("{err:#}"),
            });
            eprintln!("{err_json}");
        } else {
            eprintln!("{} {:#}", "✖ Error:".red().bold(), err);
        }
        std::process::exit(1);
    }
}
