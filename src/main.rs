//! Secure local AWS credential broker for Docker development.
//!
//! The broker is a single Rust binary. It obtains short-lived credentials from
//! IAM Identity Center and serves them to an application through the AWS
//! container credential provider protocol.

use clap::Parser;
use credentials_refresh::cli::{self, Cli};

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let code = match cli::run(cli).await {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("error: {err}");
            1
        }
    };
    std::process::exit(code);
}
