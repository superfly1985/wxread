#![allow(dead_code)]

mod account;
mod cli;
mod crypto;
mod db;
mod doctor;
mod key;
mod mcp;
mod output;
mod read;
mod version;
mod watch;

use clap::Parser;

use crate::cli::{Cli, Cmd, KeyCmd};

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(&cli) {
        eprintln!("错误: {e:#}");
        std::process::exit(1);
    }
}

fn run(cli: &Cli) -> anyhow::Result<()> {
    match &cli.cmd {
        Cmd::Accounts => account::cmd_accounts(cli),
        Cmd::Doctor => doctor::cmd_doctor(cli),
        Cmd::Sessions { json } => read::cmd_sessions(cli, *json),
        Cmd::Key { cmd } => match cmd {
            KeyCmd::Status => key::cmd_status(cli),
            KeyCmd::Sync { timeout_secs } => key::cmd_sync(cli, *timeout_secs),
        },
        Cmd::Db { cmd } => db::cmd_db(cli, cmd),
        Cmd::Export {
            chats,
            since,
            until,
            out,
        } => read::cmd_export(cli, chats, since.as_deref(), until.as_deref(), out),
        Cmd::Watch {
            chats,
            out,
            interval_ms,
        } => watch::cmd_watch(cli, chats, out, *interval_ms),
        Cmd::Mcp => mcp::serve(cli),
    }
}
