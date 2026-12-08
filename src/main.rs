#![forbid(unsafe_code)]

use clap::Parser;
use owl::{Cli, Config};

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    env_logger::init();
    let config = match Config::from_cli(cli) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };
    if let Err(error) = owl::run(config).await {
        eprintln!("owl: {error}");
        std::process::exit(1);
    }
}
