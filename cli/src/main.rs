mod amount;
mod approval;
mod cli;
mod cluster;
mod commands;
mod config;
mod errors;
mod ix;
mod key;
mod rpc;
mod token;
mod tx;
mod vault;

use std::process::ExitCode;

fn main() -> ExitCode {
    match cli::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}
