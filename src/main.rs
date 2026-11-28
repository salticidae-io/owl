#![forbid(unsafe_code)]

mod config;
mod events;
mod fs;
mod mysql;
mod procs;
mod shell;
mod ssh;

use config::Config;
use events::EventLogger;
use russh::keys::{Algorithm, PrivateKey, decode_secret_key};
use russh::server::Server as _;
use std::borrow::Cow;
use std::error::Error;
use std::fs as std_fs;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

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
    if let Err(error) = run(config).await {
        eprintln!("owl: {error}");
        std::process::exit(1);
    }
}

async fn run(config: Config) -> Result<(), Box<dyn Error>> {
    let events = EventLogger::new(
        config.log_file.as_deref(),
        config.log_format,
        config.hostname.clone(),
        config.vector_addr.clone(),
    )?;
    let host_key = load_or_create_host_key(&config.host_key)?;
    let ssh_config = russh::server::Config {
        server_id: russh::SshId::Standard(Cow::Borrowed(
            "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
        )),
        auth_rejection_time: Duration::from_millis(100),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![host_key],
        ..Default::default()
    };
    let ssh_config = Arc::new(ssh_config);
    let listener = TcpListener::bind(config.listen).await?;
    log::info!("SSH honeypot listening on {}", config.listen);
    let mut ssh_server = ssh::SshServer::new(events.clone(), config.hostname.clone());
    if config.no_mysql {
        ssh_server.run_on_socket(ssh_config, &listener).await?;
    } else {
        let ssh_future = async {
            ssh_server.run_on_socket(ssh_config, &listener).await?;
            Ok::<(), Box<dyn Error>>(())
        };
        let mysql_future = async {
            mysql::serve(config.mysql_listen, events, config.hostname).await?;
            Ok::<(), Box<dyn Error>>(())
        };
        tokio::try_join!(ssh_future, mysql_future)?;
    }
    Ok(())
}

fn load_or_create_host_key(path: &std::path::Path) -> Result<PrivateKey, Box<dyn Error>> {
    if path.exists() {
        let contents = std_fs::read_to_string(path)?;
        return Ok(decode_secret_key(&contents, None)?);
    }
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)?;
    std_fs::write(
        path,
        key.to_openssh(russh::keys::ssh_key::LineEnding::LF)?
            .as_bytes(),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std_fs::set_permissions(path, std_fs::Permissions::from_mode(0o600))?;
    }
    log::info!("generated SSH host key at {}", path.display());
    Ok(key)
}
