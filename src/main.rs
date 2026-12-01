#![forbid(unsafe_code)]

use owl::Config;

#[tokio::main]
async fn main() {
    env_logger::init();
    let config = match Config::parse_args(std::env::args()) {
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
