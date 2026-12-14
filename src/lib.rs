#![forbid(unsafe_code)]
//! owl's services as a library, so the binary and the fuzz harnesses
//! (`fuzz/`, behind the `fuzzing` feature) share one copy of the code.

mod agent;
mod bait;
mod beacon;
mod capture;
mod central;
mod config;
mod decoys;
mod desk;
mod docker;
mod download;
mod events;
mod fs;
mod games;
mod gpu;
mod health;
mod imap;
mod injection;
mod intel;
mod jupyter;
mod loot;
mod mail;
mod maze;
mod mysql;
mod netbios;
mod persona;
mod pivot;
mod ports;
mod privs;
mod procs;
mod rdp;
mod recording;
mod redis;
mod scp;
mod sftp;
mod shell;
mod smtp;
mod sqli;
mod ssh;
mod telnet;
mod tls;
mod trail;
mod web;

#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;

pub use config::{Cli, Config};

use config::TlsMode;
use events::EventLogger;
use persona::Persona;
use russh::keys::{Algorithm, PrivateKey, PublicKeyBase64, decode_secret_key};
use std::borrow::Cow;
use std::error::Error;
use std::fs as std_fs;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::net::UdpSocket;

/// Binds every enabled listener, drops privileges and serves until a listener fails.
pub async fn run(config: Config) -> Result<(), Box<dyn Error>> {
    if config.capture_downloads {
        capture::install(capture::CaptureSettings {
            directory: config.capture_dir.clone(),
            max_bytes: config.capture_max_bytes,
        });
        log::warn!(
            "SSH download capture enabled; payloads are stored in {} (max {} bytes)",
            config.capture_dir.display(),
            config.capture_max_bytes
        );
    }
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
    let netbios_listener = bind_optional(config.no_netbios, config.netbios_listen).await?;
    let netbios_ns_socket = if config.no_netbios_ns {
        None
    } else {
        Some(UdpSocket::bind(config.netbios_ns_listen).await?)
    };
    let rdp_listener = bind_optional(config.no_rdp, config.rdp_listen).await?;
    let docker_listener = bind_optional(config.no_docker, config.docker_listen).await?;
    let redis_listener = bind_optional(config.no_redis, config.redis_listen).await?;
    let jupyter_listener = bind_optional(config.no_jupyter, config.jupyter_listen).await?;
    let ray_listener = bind_optional(config.no_ray, config.ray_listen).await?;
    let telnet_listener = bind_optional(config.no_telnet, config.telnet_listen).await?;
    let health_listener = match config.health_listen {
        Some(address) => Some(TcpListener::bind(address).await?),
        None => None,
    };

    let host_key = load_or_create_host_key(&config.host_key)?;
    let persona = if config.persona_randomize {
        if let Some(seed) = &config.persona_seed {
            Persona::from_seed(seed.as_bytes())
        } else {
            Persona::from_seed(&host_key.public_key_bytes())
        }
    } else {
        Persona::default()
    };
    if !persona::install(persona) {
        return Err(
            std::io::Error::other("persona was already initialized before owl startup").into(),
        );
    }
    let persona = persona::get();
    log::info!(
        "service persona: {} {}, kernel={}, SSH={}, MariaDB={}, NetBIOS={}, workgroup={}, RDP={} {}",
        persona.os_name,
        persona.os_version_id,
        persona.kernel,
        persona.ssh_banner,
        persona.mariadb_version,
        persona.netbios_name,
        persona.workgroup,
        persona.rdp_product,
        persona.rdp_version
    );
    let gpu_seed = config.persona_seed.as_ref().map_or_else(
        || host_key.public_key_bytes(),
        |seed| seed.as_bytes().to_vec(),
    );
    let fake_gpu = if config.fake_gpu {
        Some(
            gpu::FakeGpu::from_seed(config.gpu_model.as_deref(), config.gpu_count, &gpu_seed)
                .map_err(std::io::Error::other)?,
        )
    } else {
        None
    };
    if !gpu::install(fake_gpu) {
        return Err(std::io::Error::other(
            "GPU profile was already initialized before owl startup",
        )
        .into());
    }
    if let Some(gpu) = gpu::get() {
        log::info!(
            "fake GPU enabled: {} x{} ({} MiB each, driver {}, CUDA {})",
            gpu.profile.name,
            gpu.count,
            gpu.profile.memory_mib,
            gpu.profile.driver_version,
            gpu.profile.cuda_version
        );
    }
    let mut random_port_seed = b"random-ports".to_vec();
    if let Some(seed) = &config.persona_seed {
        random_port_seed.extend_from_slice(seed.as_bytes());
    } else {
        random_port_seed.extend_from_slice(&host_key.public_key_bytes());
    }
    let random_port_seed = ring::digest::digest(&ring::digest::SHA256, &random_port_seed);
    let random_port_listeners = ports::bind_random(&config, random_port_seed.as_ref()).await?;
    let policy = config
        .central
        .as_ref()
        .map(|_| central::Policy::new(&config.hostname));
    let injector = config.http_injection.as_ref().map(|injection| {
        let mut seed = b"http-injection".to_vec();
        if let Some(persona_seed) = &config.persona_seed {
            seed.extend_from_slice(persona_seed.as_bytes());
        } else {
            seed.extend_from_slice(&host_key.public_key_bytes());
        }
        let seed = ring::digest::digest(&ring::digest::SHA256, &seed);
        let injector = injection::Injector::new(injection, seed.as_ref());
        Arc::new(match &policy {
            Some(policy) => injector.with_policy(policy.clone()),
            None => injector,
        })
    });
    if let Some(injector) = &injector {
        log::info!(
            "prompt injection enabled; callback path {}, shell command {}",
            injector.callback_path(),
            injector.shell_command()
        );
        // Opened here, before privileges are dropped, and kept open.
        if let Some(path) = config
            .http_injection
            .as_ref()
            .and_then(|injection| injection.tokens_file.as_deref())
        {
            let loaded = injector.store().persist(path).map_err(|error| {
                format!(
                    "cannot open injection tokens file {}: {error}",
                    path.display()
                )
            })?;
            log::info!(
                "injection tokens kept in {}; {loaded} loaded",
                path.display()
            );
        }
    }
    let mut events = EventLogger::new(
        config.log_file.as_deref(),
        config.log_format,
        config.hostname.clone(),
        config.vector_addr.clone(),
        config.vector_http.clone(),
    )?;
    if let Some(injector) = &injector {
        events = events.with_token_scanner(injector.store());
    }
    if let Some(policy) = &policy {
        events = events.with_policy(policy.clone());
    }
    // The keys owl hands out are minted and recognised by the games' code,
    // whether or not the games themselves are served.
    let keys = (config.games
        || config.traps
        || config.change_desk
        || config.http_webshell
        || config.decoys)
        .then(|| {
            Arc::new(
                games::Games::new(&config.hostname, games::MAX_HOLD)
                    .with_proof_of_work(config.games_pow),
            )
        });
    if let Some(keys) = &keys {
        events = events.with_games(keys.clone());
    }
    let decoys = config.decoys.then(|| {
        Arc::new(decoys::Decoys::new(
            &config.hostname,
            &config.decoy_names,
            config.decoy_count,
            decoys::TOKEN_PACE,
            keys.clone(),
        ))
    });
    if let Some(decoys) = &decoys {
        log::info!("decoys on this sensor: {}", decoys.chosen().join(", "));
    }
    // A decoy's own listener comes up only where that decoy runs.
    let runs = |name: &str| decoys.as_ref().is_some_and(|decoys| decoys.has(name));
    let ollama_listener = if config.no_ollama || !runs("llm") {
        None
    } else {
        Some(TcpListener::bind(config.ollama_listen).await?)
    };
    let kube_listener = if config.no_kube || !runs("kube") {
        None
    } else {
        Some(TcpListener::bind(config.kube_listen).await?)
    };
    let games = keys.clone().filter(|_| config.games);
    let network = config
        .ssh_pivot
        .then(|| Arc::new(pivot::Network::new(&config.hostname)));
    let trail = keys
        .clone()
        .filter(|_| config.traps)
        .map(|keys| Arc::new(trail::Trail::new(&config.hostname, keys)));
    let desk = config
        .change_desk
        .then(|| Arc::new(desk::Desk::new(&config.hostname, desk::PACE)));
    let loot = config
        .loot
        .then(|| Arc::new(loot::Loot::new(&config.hostname, loot::RATE)));
    let mysql_extras = Arc::new(
        trail
            .as_ref()
            .map_or_else(mysql::DbExtras::default, |trail| mysql::DbExtras {
                passwords: trail.db_password_candidates(&config.hostname),
                handover: trail.handover(&config.hostname, network.as_deref()),
                seed_name: None,
            }),
    );
    let shell_extras = shell::ShellExtras {
        network,
        games: games.clone(),
        trail: trail.clone(),
        desk: desk.clone(),
        loot: loot.clone(),
        agents: Some(events.agents_handle()),
        decoys: decoys.clone(),
    };
    let webshell_extras = shell_extras.clone();
    let decoy_shell_extras = shell_extras.clone();
    let ssh_config = russh::server::Config {
        server_id: russh::SshId::Standard(Cow::Owned(persona.ssh_banner.clone())),
        auth_rejection_time: Duration::from_millis(100),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![host_key],
        ..Default::default()
    };
    let ssh_config = Arc::new(ssh_config);
    let ssh_listen = config.ssh_listen;
    let mut ssh_server = ssh::SshServer::new(
        events.clone(),
        config.hostname.clone(),
        config.web_server,
        injector.clone(),
        config.record_sessions.clone(),
    )
    .with_shell_extras(shell_extras.clone());
    let ssh_future = async move {
        log::info!("SSH honeypot listening on {ssh_listen}");
        ssh::serve(&mut ssh_server, ssh_config, ssh_listener).await?;
        Ok::<(), Box<dyn Error>>(())
    };

    let mysql_events = events.clone();
    let mysql_hostname = config.hostname.clone();
    let mysql_future = async move {
        if let Some(listener) = mysql_listener {
            mysql::serve(listener, mysql_events, mysql_hostname, mysql_extras).await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };

    let docker_events = events.clone();
    let docker_future = async move {
        if let Some(listener) = docker_listener {
            docker::serve(listener, docker_events).await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };
    let redis_events = events.clone();
    let redis_future = async move {
        if let Some(listener) = redis_listener {
            redis::serve(listener, redis_events).await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };
    let jupyter_events = events.clone();
    let jupyter_future = async move {
        if let Some(listener) = jupyter_listener {
            jupyter::serve_jupyter(listener, jupyter_events).await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };
    let ray_events = events.clone();
    let ray_future = async move {
        if let Some(listener) = ray_listener {
            jupyter::serve_ray(listener, ray_events).await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };
    let telnet_events = events.clone();
    let telnet_hostname = config.hostname.clone();
    let telnet_web_server = config.web_server;
    let telnet_future = async move {
        if let Some(listener) = telnet_listener {
            telnet::serve(
                listener,
                telnet_events,
                telnet_hostname,
                telnet_web_server,
                shell_extras,
            )
            .await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };

    let netbios_events = events.clone();
    let netbios_future = async move {
        if let Some(listener) = netbios_listener {
            netbios::serve_session(listener, netbios_events).await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };
    let netbios_ns_events = events.clone();
    let netbios_ns_future = async move {
        if let Some(socket) = netbios_ns_socket {
            netbios::serve_ns(socket, netbios_ns_events).await?;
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
        injection: injector,
        oob_bait: config.http_oob_bait,
        browser_beacon: config.http_browser_beacon,
        sqli: config
            .http_sqli_bait
            .then(|| Arc::new(sqli::Bait::new(&config.hostname, sqli::MAX_DELAY))),
        games,
        keys,
        webshell: config
            .http_webshell
            .then(|| Arc::new(web::Webshell::new(&config.hostname, webshell_extras))),
        desk,
        trail: trail.clone(),
        loot,
        limiter: config.traps.then(Arc::default),
        decoys: decoys.clone(),
        mode: web::Mode::Site,
        shell_extras: decoy_shell_extras.clone(),
    };
    let decoy_settings = |mode: web::Mode| {
        decoys.clone().map(|decoys| {
            web::WebSettings::for_decoy(
                events.clone(),
                config.hostname.clone(),
                config.web_server,
                decoys,
                mode,
                decoy_shell_extras.clone(),
            )
        })
    };
    let ollama_settings = decoy_settings(web::Mode::Ollama);
    let ollama_future = async move {
        if let (Some(listener), Some(settings)) = (ollama_listener, ollama_settings) {
            web::serve_http(listener, settings).await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };
    let kube_settings = decoy_settings(web::Mode::Kube);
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
    let kube_tls_config = tls_config.clone();
    let kube_future = async move {
        if let (Some(listener), Some(settings), Some(tls_config)) =
            (kube_listener, kube_settings, kube_tls_config)
        {
            web::serve_https(listener, settings, tls_config).await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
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

    let rdp_events = events.clone();
    let rdp_tls_config = tls_config.clone();
    let rdp_future = async move {
        if let (Some(listener), Some(tls_config)) = (rdp_listener, rdp_tls_config) {
            rdp::serve(listener, rdp_events, tls_config).await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };

    let health_future = async move {
        if let Some(listener) = health_listener {
            log::info!("health-check listener on {}", listener.local_addr()?);
            health::serve(listener).await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };

    let random_ports_events = events.clone();
    let random_ports_future = async move {
        ports::serve_all(random_port_listeners, random_ports_events).await?;
        Ok::<(), Box<dyn Error>>(())
    };

    // IMAP and IMAPS share one password-attempt table; the three SMTP flavours
    // (one emulated Postfix) share another.
    let imap_settings = mail::MailSettings::new(events.clone(), config.hostname.clone())
        .with_decoys(decoys.clone());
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
    if let (Some(policy), Some(central)) = (&policy, &config.central) {
        central::start(policy, central);
    }
    if let Some(acme_task) = acme_task {
        acme_task.start();
    }
    tokio::try_join!(
        ssh_future,
        mysql_future,
        docker_future,
        redis_future,
        jupyter_future,
        ray_future,
        ollama_future,
        kube_future,
        telnet_future,
        http_future,
        https_future,
        imap_future,
        imaps_future,
        smtp_future,
        submission_future,
        smtps_future,
        netbios_future,
        netbios_ns_future,
        rdp_future,
        health_future,
        random_ports_future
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

/// The `owl-policy` operator tool: key generation, signing, verification.
#[doc(hidden)]
pub fn policy_tool(args: &[String]) -> Result<(), String> {
    central::tool(args)
}
