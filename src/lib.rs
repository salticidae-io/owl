#![forbid(unsafe_code)]
//! owl's services as a library, so the binary and the fuzz harnesses
//! (`fuzz/`, behind the `fuzzing` feature) share one copy of the code.

mod analysis;
mod capture;
mod central;
mod config;
mod events;
mod health;
mod hooks;
mod lures;
mod persona;
mod privs;
mod rotation;
mod services;
mod shell;
mod tls;

#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;

pub use config::{Cli, Config};

use config::TlsMode;
use events::EventLogger;
use lures::{decoys, desk, games, injection, loot, pivot, sqli, trail};
use persona::Persona;
use russh::keys::{Algorithm, PrivateKey, PublicKeyBase64, decode_secret_key};
use services::mail::{imap, smtp};
use services::{dns, docker, jupyter, mail, mysql, netbios, ports, rdp, redis, ssh, telnet, web};
use shell::gpu;
use std::borrow::Cow;
use std::error::Error;
use std::fs as std_fs;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::net::UdpSocket;

/// Binds every enabled listener, drops privileges and serves until a listener fails.
pub async fn run(config: Config) -> Result<(), Box<dyn Error>> {
    let rotation = config
        .rotation
        .clone()
        .map(|config| Arc::new(rotation::Rotation::new(config)));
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
    let (dns_udp_socket, dns_tcp_listener) = if config.no_dns {
        (None, None)
    } else {
        let (udp, tcp) = dns::bind(config.dns_listen).await?;
        (Some(udp), Some(tcp))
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

    let host_key = load_or_create_host_key(&config.host_key, Algorithm::Ed25519)?;
    let ecdsa_host_key = load_or_create_host_key(
        &host_key_with_suffix(&config.host_key, "_ecdsa"),
        Algorithm::Ecdsa {
            curve: russh::keys::EcdsaCurve::NistP256,
        },
    )?;
    let rsa_host_key = load_or_create_host_key(
        &host_key_with_suffix(&config.host_key, "_rsa"),
        Algorithm::Rsa { hash: None },
    )?;
    let persona_seed = config.persona_seed.as_ref().map_or_else(
        || host_key.public_key_bytes(),
        |seed| seed.as_bytes().to_vec(),
    );
    let persona = match (config.persona_kind, config.persona_randomize) {
        (crate::persona::PersonaKind::Default, false) => Persona::default(),
        (kind, true) => Persona::for_kind(kind, &persona_seed),
        (kind, false) => Persona::for_kind(kind, b"owl-fixed-persona"),
    };
    if !persona::install(persona) {
        return Err(
            std::io::Error::other("persona was already initialized before owl startup").into(),
        );
    }
    let persona = persona::get();
    log::info!(
        "service persona: kind={}, {} {}, kernel={}, SSH={}, MariaDB={}, NetBIOS={}, workgroup={}, RDP={} {}",
        config.persona_kind.as_str(),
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
    let ssh_algorithm_family = ssh::algorithm_family_name(&persona);
    log::info!("SSH algorithm family: {ssh_algorithm_family}");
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
    // The fake `/.env` of the injection canary carries a database password
    // of the same kind, so its keys exist whenever that file is served.
    let bait_keys = keys.clone().or_else(|| {
        config
            .http_injection
            .as_ref()
            .filter(|canary| canary.placements.contains(&injection::Placement::Env))
            .map(|_| Arc::new(games::Games::new(&config.hostname, games::MAX_HOLD)))
    });
    let injector = config.http_injection.as_ref().map(|injection| {
        let mut seed = b"http-injection".to_vec();
        if let Some(persona_seed) = &config.persona_seed {
            seed.extend_from_slice(persona_seed.as_bytes());
        } else {
            seed.extend_from_slice(&host_key.public_key_bytes());
        }
        let seed = ring::digest::digest(&ring::digest::SHA256, &seed);
        let injector = injection::Injector::new(injection, seed.as_ref());
        let injector = match &bait_keys {
            Some(keys) => injector.with_keys(keys.clone()),
            None => injector,
        };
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
    let hooks = config
        .hooks
        .as_ref()
        .map(hooks::Hooks::new)
        .transpose()
        .map_err(std::io::Error::other)?
        .map(Arc::new);
    if let (Some(settings), Some(_)) = (&config.hooks, &hooks) {
        log::info!(
            "{} connection hook scripts enabled with {} workers",
            settings.scripts.len(),
            settings.workers
        );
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
    if let Some(hooks) = hooks {
        events = events.with_hooks(hooks);
    }
    if let Some(policy) = &policy {
        events = events.with_policy(policy.clone());
    }
    if let Some(keys) = &bait_keys {
        events = events.with_games(keys.clone());
    }
    let public_host = config
        .acme_domains
        .first()
        .or_else(|| config.acme_ips.first())
        .map_or(config.hostname.as_str(), String::as_str);
    let decoys = config.decoys.then(|| {
        Arc::new(
            decoys::Decoys::new(
                &config.hostname,
                &config.decoy_names,
                config.decoy_count,
                decoys::TOKEN_PACE,
                keys.clone(),
            )
            .with_public_host(public_host)
            .with_callback_host(config.decoy_callback_host.as_deref().unwrap_or(public_host)),
        )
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
    let rotation_listeners = [
        ("mysql", mysql_listener.as_ref()),
        ("http", http_listener.as_ref()),
        ("https", https_listener.as_ref()),
        ("imap", imap_listener.as_ref()),
        ("imaps", imaps_listener.as_ref()),
        ("smtp", smtp_listener.as_ref()),
        ("submission", submission_listener.as_ref()),
        ("smtps", smtps_listener.as_ref()),
        ("netbios", netbios_listener.as_ref()),
        ("rdp", rdp_listener.as_ref()),
        ("docker", docker_listener.as_ref()),
        ("redis", redis_listener.as_ref()),
        ("jupyter", jupyter_listener.as_ref()),
        ("ray", ray_listener.as_ref()),
        ("telnet", telnet_listener.as_ref()),
        ("ollama", ollama_listener.as_ref()),
        ("kube", kube_listener.as_ref()),
    ]
    .map(|(name, listener)| {
        Ok::<_, std::io::Error>((
            name,
            listener.map(|listener| listener.local_addr()).transpose()?,
        ))
    })
    .into_iter()
    .collect::<Result<Vec<_>, _>>()?;
    rotation::ensure_rebindable(
        rotation.as_deref(),
        privs::will_drop_privileges(&config),
        &rotation_listeners,
    )?;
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
    let mysql_passwords = trail.as_ref().map_or_else(Vec::new, |trail| {
        trail.db_password_candidates(&config.hostname)
    });
    let mysql_extras = Arc::new(mysql::DbExtras {
        passwords: mysql_passwords,
        live_passwords: decoys.as_ref().map(|decoys| decoys.live_passwords()),
        leak_keys: bait_keys.clone().map(mysql::LeakKeys),
        handover: trail.as_ref().map_or_else(Vec::new, |trail| {
            trail.handover(&config.hostname, network.as_deref())
        }),
        seed_name: None,
    });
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
    let mut ssh_config = russh::server::Config {
        server_id: russh::SshId::Standard(Cow::Owned(persona.ssh_banner.clone())),
        auth_rejection_time: Duration::ZERO,
        auth_rejection_time_initial: Some(Duration::ZERO),
        max_auth_attempts: 6,
        keys: vec![rsa_host_key, ecdsa_host_key, host_key],
        preferred: ssh::preferred_for(&persona),
        ..Default::default()
    };
    ssh::configure_openssh_auth_methods(&mut ssh_config);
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
    let mysql_rotation = rotation.clone();
    let mysql_future = async move {
        if let Some(listener) = mysql_listener {
            rotation::serve("mysql", listener, mysql_rotation, |listener| {
                mysql::serve(
                    listener,
                    mysql_events.clone(),
                    mysql_hostname.clone(),
                    mysql_extras.clone(),
                )
            })
            .await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };

    let docker_events = events.clone();
    let docker_hostname = config.hostname.clone();
    let docker_has_gpu = gpu::get().is_some();
    let docker_rotation = rotation.clone();
    let docker_future = async move {
        if let Some(listener) = docker_listener {
            rotation::serve("docker", listener, docker_rotation, |listener| {
                docker::serve(
                    listener,
                    docker_events.clone(),
                    docker::DockerHost::new(
                        docker_hostname.clone(),
                        docker_has_gpu,
                        (*persona::get()).clone(),
                    ),
                )
            })
            .await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };
    let redis_events = events.clone();
    let redis_rotation = rotation.clone();
    let redis_future = async move {
        if let Some(listener) = redis_listener {
            rotation::serve("redis", listener, redis_rotation, |listener| {
                redis::serve(listener, redis_events.clone())
            })
            .await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };
    let jupyter_events = events.clone();
    let jupyter_rotation = rotation.clone();
    let jupyter_future = async move {
        if let Some(listener) = jupyter_listener {
            rotation::serve("jupyter", listener, jupyter_rotation, |listener| {
                jupyter::serve_jupyter(listener, jupyter_events.clone())
            })
            .await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };
    let ray_events = events.clone();
    let ray_rotation = rotation.clone();
    let ray_future = async move {
        if let Some(listener) = ray_listener {
            rotation::serve("ray", listener, ray_rotation, |listener| {
                jupyter::serve_ray(listener, ray_events.clone())
            })
            .await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };
    let telnet_events = events.clone();
    let telnet_hostname = config.hostname.clone();
    let telnet_web_server = config.web_server;
    let telnet_rotation = rotation.clone();
    let telnet_future = async move {
        if let Some(listener) = telnet_listener {
            rotation::serve("telnet", listener, telnet_rotation, |listener| {
                telnet::serve(
                    listener,
                    telnet_events.clone(),
                    telnet_hostname.clone(),
                    telnet_web_server,
                    shell_extras.clone(),
                )
            })
            .await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };

    let netbios_events = events.clone();
    let netbios_rotation = rotation.clone();
    let netbios_future = async move {
        if let Some(listener) = netbios_listener {
            rotation::serve("netbios", listener, netbios_rotation, |listener| {
                netbios::serve_session(listener, netbios_events.clone())
            })
            .await?;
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
    let dns_events = events.clone();
    let dns_zone_name = config.dns_zone.clone().unwrap_or_else(|| {
        if config.hostname.contains('.') {
            config.hostname.clone()
        } else {
            format!("{}.localdomain", config.hostname)
        }
    });
    let dns_zone = dns::Zone::new(
        &dns_zone_name,
        config.dns_listen.ip(),
        &persona.os_id,
        &persona.os_name,
        &persona.os_version_id,
    );
    let dns_settings = dns::Settings::new(dns_zone, dns_events);
    let dns_future = async move {
        if let (Some(udp), Some(tcp)) = (dns_udp_socket, dns_tcp_listener) {
            dns::serve(udp, tcp, dns_settings).await?;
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
    let ollama_rotation = rotation.clone();
    let ollama_future = async move {
        if let (Some(listener), Some(settings)) = (ollama_listener, ollama_settings) {
            rotation::serve("ollama", listener, ollama_rotation, |listener| {
                web::serve_http(listener, settings.clone())
            })
            .await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };
    let kube_settings = decoy_settings(web::Mode::Kube);
    let http_settings = web_settings.clone();
    let http_rotation = rotation.clone();
    let http_future = async move {
        if let Some(listener) = http_listener {
            rotation::serve("http", listener, http_rotation, |listener| {
                web::serve_http(listener, http_settings.clone())
            })
            .await?;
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
    let http_tls_config = tls_config.as_ref().map(tls::http_server_config);
    let kube_tls_config = http_tls_config.clone();
    let kube_rotation = rotation.clone();
    let kube_future = async move {
        if let (Some(listener), Some(settings), Some(tls_config)) =
            (kube_listener, kube_settings, kube_tls_config)
        {
            rotation::serve("kube", listener, kube_rotation, |listener| {
                web::serve_https(listener, settings.clone(), tls_config.clone())
            })
            .await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };
    let https_tls_config = http_tls_config.clone();
    let https_rotation = rotation.clone();
    let https_future = async move {
        if let (Some(listener), Some(tls_config)) = (https_listener, https_tls_config) {
            rotation::serve("https", listener, https_rotation, |listener| {
                web::serve_https(listener, https_settings.clone(), tls_config.clone())
            })
            .await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };

    let rdp_events = events.clone();
    let rdp_tls_config = tls_config.clone();
    let rdp_rotation = rotation.clone();
    let rdp_future = async move {
        if let (Some(listener), Some(tls_config)) = (rdp_listener, rdp_tls_config) {
            rotation::serve("rdp", listener, rdp_rotation, |listener| {
                rdp::serve(listener, rdp_events.clone(), tls_config.clone())
            })
            .await?;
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
    let imap_rotation = rotation.clone();
    let imap_future = async move {
        if let Some(listener) = imap_listener {
            rotation::serve("imap", listener, imap_rotation, |listener| {
                imap::serve_imap(listener, imap_settings.clone(), imap_tls_config.clone())
            })
            .await?;
        } else {
            std::future::pending::<()>().await;
        }
        Ok::<(), Box<dyn Error>>(())
    };
    let imaps_tls_config = tls_config.clone();
    let imaps_rotation = rotation.clone();
    let imaps_future = async move {
        if let (Some(listener), Some(tls_config)) = (imaps_listener, imaps_tls_config) {
            rotation::serve("imaps", listener, imaps_rotation, |listener| {
                imap::serve_imaps(listener, imaps_settings.clone(), tls_config.clone())
            })
            .await?;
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
        let smtp_rotation = rotation.clone();
        async move {
            if let Some(listener) = listener {
                rotation::serve(mode.service(), listener, smtp_rotation, |listener| {
                    smtp::serve(listener, settings.clone(), tls_config.clone(), mode)
                })
                .await?;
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
        dns_future,
        rdp_future,
        health_future,
        random_ports_future
    )?;
    Ok(())
}

fn host_key_with_suffix(path: &std::path::Path, suffix: &str) -> std::path::PathBuf {
    let mut path = path.as_os_str().to_os_string();
    path.push(suffix);
    path.into()
}

fn load_or_create_host_key(
    path: &std::path::Path,
    algorithm: Algorithm,
) -> Result<PrivateKey, Box<dyn Error>> {
    let key = if path.exists() {
        let contents = std_fs::read_to_string(path)?;
        decode_secret_key(&contents, None)?
    } else {
        let key = generate_host_key(algorithm.clone())?;
        let mut options = std_fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        std::io::Write::write_all(
            &mut file,
            key.to_openssh(russh::keys::ssh_key::LineEnding::LF)?
                .as_bytes(),
        )?;
        log::info!("generated SSH host key at {}", path.display());
        key
    };
    let found_algorithm = key.algorithm();
    if found_algorithm != algorithm {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "SSH host key {} uses {}, expected {}",
                path.display(),
                found_algorithm,
                algorithm
            ),
        )
        .into());
    }
    Ok(key)
}

fn generate_host_key(algorithm: Algorithm) -> Result<PrivateKey, Box<dyn Error>> {
    let mut rng = rand::rng();
    match algorithm {
        Algorithm::Rsa { .. } => {
            let keypair = russh::keys::ssh_key::private::RsaKeypair::random(&mut rng, 3072)?;
            Ok(PrivateKey::try_from(
                russh::keys::ssh_key::private::KeypairData::Rsa(keypair),
            )?)
        }
        algorithm => Ok(PrivateKey::random(&mut rng, algorithm)?),
    }
}

/// The `owl-policy` operator tool: key generation, signing, verification.
#[doc(hidden)]
pub fn policy_tool(args: &[String]) -> Result<(), String> {
    central::tool(args)
}

#[cfg(test)]
mod tests {
    use super::{Algorithm, generate_host_key, load_or_create_host_key};
    use russh::keys::EcdsaCurve;
    use std::error::Error;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT_HOST_KEY_TEST: AtomicUsize = AtomicUsize::new(0);

    #[test]
    fn ecdsa_host_key_is_created_reloaded_and_kept_private() -> Result<(), Box<dyn Error>> {
        let directory = std::env::temp_dir().join(format!(
            "owl-host-key-{}-{}",
            std::process::id(),
            NEXT_HOST_KEY_TEST.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory)?;
        let path = directory.join("ssh_host_ecdsa");
        let algorithm = Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        };

        let created = load_or_create_host_key(&path, algorithm.clone())?;
        let loaded = load_or_create_host_key(&path, algorithm.clone())?;

        assert_eq!(created.algorithm(), algorithm);
        assert_eq!(created.public_key(), loaded.public_key());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path)?.permissions().mode() & 0o777,
                0o600
            );
        }
        std::fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[test]
    fn generated_rsa_host_key_is_3072_bits() -> Result<(), Box<dyn Error>> {
        let key = generate_host_key(Algorithm::Rsa { hash: None })?;
        let keypair = key
            .key_data()
            .rsa()
            .ok_or("generated host key is not RSA")?;
        assert_eq!(keypair.key_size(), 3072);
        Ok(())
    }
}
