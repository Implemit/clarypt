//! `clarypt`: check servers for weak and quantum-vulnerable cryptography.

mod args;
mod commands;
mod format;
mod offline_key;
mod sarif;

use std::process::ExitCode;

use clap::Parser;

use args::{Cli, Command};

fn main() -> ExitCode {
    let cli = Cli::parse();
    let cbom_1_7 = cli.cbom_spec == "1.7";
    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Could not start: {e}");
            return ExitCode::from(2);
        }
    };
    match cli.command {
        Command::Scan(args) => rt.block_on(commands::scan(args, cbom_1_7)),
        Command::Discover(args) => rt.block_on(commands::discover(args)),
        Command::Mail(args) => rt.block_on(commands::mail(args)),
        Command::Dnssec(args) => rt.block_on(commands::dnssec(args, cbom_1_7)),
        Command::Oidc(args) => rt.block_on(commands::oidc(args, cbom_1_7)),
        Command::Saml(args) => rt.block_on(commands::saml(args, cbom_1_7)),
        Command::Ike(args) => rt.block_on(commands::ike(args, cbom_1_7)),
        Command::Code(args) => commands::code(&args, cbom_1_7),
        Command::Binary(args) => commands::binary(&args, cbom_1_7),
        Command::Capabilities(args) => commands::capabilities(&args),
        Command::OfflineKey(args) => offline_key::run(&args),
    }
}
