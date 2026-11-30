#![forbid(unsafe_code)]

mod config;
mod events;
mod fs;
mod imap;
mod mail;
mod mysql;
mod privs;
mod procs;
mod shell;
mod smtp;
mod ssh;
mod tls;
mod web;

use config::{Config, TlsMode};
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
    tls::log_acme_preflight(&config);
    if config.tls_mode == TlsMode::Acme {
        let (uid, gid) = privs::target_ids(&config)?;
        tls::prepare_acme_cache(&config, uid, gid)?;
    }
    let ssh_listener = TcpListener::bind(config.ssh_listen).await?;
    let mysql_listener = if config.no_mysql {
        None
    } else {
        Some(TcpListener::bind(config.mysql_listen).await?)
    };
    let http_listener = if config.no_http {
        None
    } else {
        Some(TcpListener::bind(config.http_listen).await?)
    };
    let https_listener = if config.no_https {
        None
    } else {
        Some(TcpListener::bind(config.https_listen).await?)
    };
    let bind_optional = async |disabled: bool, address| {
        if disabled {
            Ok::<_, std::io::Error>(None)
        } else {
            Ok(Some(TcpListener::bind(address).await?))
        }
    };
    let imap_listener = bind_optional(config.no_imap, config.imap_listen).await?;
    let imaps_listener = bind_optional(config.no_imaps, config.imaps_listen).await?;
    let smtp_listener = bind_optional(config.no_smtp, config.smtp_listen).await?;
    let smtps_listener = bind_optional(config.no_smtps, config.smtps_listen).await?;
    let submission_listener = bind_optional(config.no_submission, config.submission_listen).await?;

    let events = EventLogger::new(
        config.log_file.as_deref(),
        config.log_format,
        config.hostname.clone(),
        config.vector_addr.clone(),
        config.vector_http.clone(),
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
    let ssh_listen = config.ssh_listen;
    let mut ssh_server =
        ssh::SshServer::new(events.clone(), config.hostname.clone(), config.web_server);
    let ssh_future = async move {
        log::info!("SSH honeypot listening on {ssh_listen}");
        ssh_server.run_on_socket(ssh_config, &ssh_listener).await?;
        Ok::<(), Box<dyn Error>>(())
    };

    let mysql_events = events.clone();
    let mysql_hostname = config.hostname.clone();
    let mysql_future = async move {
        if let Some(listener) = mysql_listener {
            mysql::serve(listener, mysql_events, mysql_hostname).await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };

    let tls_setup = if config.needs_tls() {
        Some(tls::configure(&config).await?)
    } else {
        None
    };
    let challenges = tls_setup.as_ref().map_or_else(
        || Arc::new(std::sync::RwLock::new(std::collections::HashMap::new())),
        |(_, challenges, _, _)| challenges.clone(),
    );
    let web_settings = web::WebSettings {
        persona: config.web_server,
        events: events.clone(),
        hostname: config.hostname.clone(),
        challenges,
    };
    let http_settings = web_settings.clone();
    let http_future = async move {
        if let Some(listener) = http_listener {
            web::serve_http(listener, http_settings).await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };

    let https_settings = web_settings;
    let (tls_config, acme_task) = match tls_setup {
        Some((tls_config, _, _, acme_task)) => (Some(tls_config), acme_task),
        None => (None, None),
    };
    let https_tls_config = tls_config.clone();
    let https_future = async move {
        if let (Some(listener), Some(tls_config)) = (https_listener, https_tls_config) {
            web::serve_https(listener, https_settings, tls_config).await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };

    // IMAP and IMAPS share one password-attempt table; the three SMTP flavours
    // (one emulated Postfix) share another.
    let imap_settings = mail::MailSettings::new(events.clone(), config.hostname.clone());
    let imaps_settings = imap_settings.clone();
    let smtp_settings = mail::MailSettings::new(events.clone(), config.hostname.clone());
    let imap_tls_config = tls_config.clone();
    let imap_future = async move {
        if let Some(listener) = imap_listener {
            imap::serve_imap(listener, imap_settings, imap_tls_config).await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };
    let imaps_tls_config = tls_config.clone();
    let imaps_future = async move {
        if let (Some(listener), Some(tls_config)) = (imaps_listener, imaps_tls_config) {
            imap::serve_imaps(listener, imaps_settings, tls_config).await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };
    let smtp_futures = [
        (smtp_listener, smtp::Mode::Smtp),
        (submission_listener, smtp::Mode::Submission),
        (smtps_listener, smtp::Mode::Smtps),
    ]
    .map(|(listener, mode)| {
        let settings = smtp_settings.clone();
        let tls_config = tls_config.clone();
        async move {
            if let Some(listener) = listener {
                smtp::serve(listener, settings, tls_config, mode).await?;
            } else {
                std::future::pending::<()>().await;
            }
            Ok::<(), Box<dyn Error>>(())
        }
    });
    let [smtp_future, submission_future, smtps_future] = smtp_futures;

    privs::drop_privileges(&config)?;
    if let Some(acme_task) = acme_task {
        acme_task.start();
    }
    tokio::try_join!(
        ssh_future,
        mysql_future,
        http_future,
        https_future,
        imap_future,
        imaps_future,
        smtp_future,
        submission_future,
        smtps_future
    )?;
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
