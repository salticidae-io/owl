use crate::config::{Config, TlsMode};
use crate::services::web::ChallengeMap;
use ::ring::digest::{SHA256, digest};
use ::ring::rand::{SecureRandom, SystemRandom};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, RetryPolicy,
};
use nix::unistd::{Gid, Uid, chown, geteuid};
use rcgen::{CertificateParams, DnType, KeyPair, SerialNumber};
use rustls::crypto::CryptoProvider;
use rustls::crypto::ring;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const RENEWAL_CHECK_INTERVAL: Duration = Duration::from_secs(60 * 60);
const INITIAL_RETRY_DELAY: Duration = Duration::from_secs(30);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(60 * 60);

#[derive(Clone)]
pub struct CertStore {
    current: Arc<RwLock<Arc<CertifiedKey>>>,
}

impl fmt::Debug for CertStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("CertStore").finish_non_exhaustive()
    }
}

impl CertStore {
    fn new(certified_key: CertifiedKey) -> Self {
        Self {
            current: Arc::new(RwLock::new(Arc::new(certified_key))),
        }
    }

    pub fn replace(&self, certified_key: CertifiedKey) {
        if let Ok(mut current) = self.current.write() {
            *current = Arc::new(certified_key);
        }
    }

    fn current(&self) -> Option<Arc<CertifiedKey>> {
        self.current.read().ok().map(|current| Arc::clone(&current))
    }
}

impl ResolvesServerCert for CertStore {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current()
    }
}

#[derive(Clone)]
struct AcmeSettings {
    domains: Vec<String>,
    ips: Vec<String>,
    email: Option<String>,
    directory: String,
    cache: PathBuf,
    profile: Option<String>,
}

pub struct AcmeTask {
    settings: AcmeSettings,
    store: Arc<CertStore>,
    provider: Arc<CryptoProvider>,
    challenges: ChallengeMap,
}

impl AcmeTask {
    pub fn start(self) {
        log::info!("starting ACME issuance and renewal task");
        tokio::spawn(async move {
            acme_renewal_loop(self.settings, self.store, self.provider, self.challenges).await;
        });
    }
}

pub fn acme_preflight(config: &Config) -> Vec<(log::Level, String)> {
    let mut messages = Vec::new();
    if config.tls_mode != TlsMode::Acme {
        if !config.acme_domains.is_empty()
            || !config.acme_ips.is_empty()
            || config.acme_email.is_some()
            || config.acme_profile.is_some()
            || config.acme_directory != "production"
            || config.acme_cache != Path::new("acme-cache")
        {
            messages.push((
                log::Level::Warn,
                "ACME options were supplied but --tls-mode is not acme; those options are ignored"
                    .into(),
            ));
        }
        return messages;
    }

    let identifiers = config
        .acme_domains
        .iter()
        .map(|domain| format!("DNS:{domain}"))
        .chain(config.acme_ips.iter().map(|ip| format!("IP:{ip}")))
        .collect::<Vec<_>>();
    messages.push((
        log::Level::Info,
        format!(
            "requested identifiers=[{}], directory={}, profile={}, cache={}, email={}",
            identifiers.join(", "),
            config.acme_directory,
            config.acme_profile.as_deref().unwrap_or("CA default"),
            config.acme_cache.display(),
            config.acme_email.as_deref().unwrap_or("not configured")
        ),
    ));

    if config.http_listen.port() != 80 {
        messages.push((
            log::Level::Warn,
            format!(
                "HTTP-01 validation must reach public port 80, but the HTTP listener is {}; forward public port 80 to this listener",
                config.http_listen
            ),
        ));
    }
    if config.no_https {
        messages.push((
            log::Level::Warn,
            "--no-https is set, so an issued ACME certificate will not be served by owl".into(),
        ));
    }
    if !config.acme_ips.is_empty() && config.acme_profile.as_deref() != Some("shortlived") {
        messages.push((
            log::Level::Warn,
            "IP address certificates require the shortlived ACME profile; the configured profile may be rejected"
                .into(),
        ));
    }
    for address in &config.acme_ips {
        if let Ok(ip) = address.parse::<IpAddr>()
            && !is_publicly_routable_ip(ip)
        {
            messages.push((
                log::Level::Warn,
                format!(
                    "ACME IP identifier {ip} is private, loopback, or unspecified and cannot be validated publicly"
                ),
            ));
        }
    }
    for domain in &config.acme_domains {
        let normalized = domain.trim_end_matches('.');
        if normalized.eq_ignore_ascii_case("localhost") || !normalized.contains('.') {
            messages.push((
                log::Level::Warn,
                format!(
                    "ACME domain {domain} is not a publicly valid hostname and cannot be validated"
                ),
            ));
        }
    }
    if config.acme_email.is_none() {
        messages.push((
            log::Level::Info,
            "no ACME account email is configured; issuance can continue without contact notifications"
                .into(),
        ));
    }
    if let Some(chroot) = &config.chroot {
        messages.push((
            log::Level::Warn,
            format!(
                "ACME runs after chroot to {}; DNS resolution and CA trust roots must be available inside it",
                chroot.display()
            ),
        ));
    }

    messages
}

pub fn prepare_acme_cache(config: &Config, uid: Uid, gid: Gid) -> io::Result<()> {
    if config.tls_mode != TlsMode::Acme {
        return Ok(());
    }

    let path = &config.acme_cache;
    match fs::symlink_metadata(path) {
        Ok(metadata) => validate_acme_cache(path, &metadata, uid, gid)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(path).map_err(|error| {
                io::Error::other(format!(
                    "unable to create ACME cache directory {}: {error}",
                    path.display()
                ))
            })?;
            let metadata = fs::symlink_metadata(path).map_err(|error| {
                io::Error::other(format!(
                    "unable to inspect new ACME cache directory {}: {error}",
                    path.display()
                ))
            })?;
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Err(io::Error::other(format!(
                    "ACME cache path {} was replaced while being created; use a real directory",
                    path.display()
                )));
            }
            if geteuid().is_root() {
                chown(path, Some(uid), Some(gid)).map_err(|error| {
                    io::Error::other(format!(
                        "unable to set ACME cache directory {} ownership to {}:{}: {error}",
                        path.display(),
                        uid.as_raw(),
                        gid.as_raw()
                    ))
                })?;
            }
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|error| {
                io::Error::other(format!(
                    "unable to set ACME cache directory {} permissions to 0700: {error}",
                    path.display()
                ))
            })?;
            let metadata = fs::symlink_metadata(path).map_err(|error| {
                io::Error::other(format!(
                    "unable to inspect prepared ACME cache directory {}: {error}",
                    path.display()
                ))
            })?;
            validate_acme_cache(path, &metadata, uid, gid)?;
            log::info!(
                "created ACME cache directory {} for uid {} gid {} with mode 0700",
                path.display(),
                uid.as_raw(),
                gid.as_raw()
            );
        }
        Err(error) => {
            return Err(io::Error::other(format!(
                "unable to inspect ACME cache directory {}: {error}",
                path.display()
            )));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn validate_acme_cache(path: &Path, metadata: &fs::Metadata, uid: Uid, gid: Gid) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if metadata.file_type().is_symlink() {
        return Err(io::Error::other(format!(
            "ACME cache path {} must be a real directory, not a symbolic link",
            path.display()
        )));
    }
    if !metadata.is_dir() {
        return Err(io::Error::other(format!(
            "ACME cache path {} exists but is not a directory",
            path.display()
        )));
    }

    check_cache_metadata(
        path,
        metadata.permissions().mode(),
        (metadata.uid(), metadata.gid()),
        uid,
        gid,
    )
}

#[cfg(unix)]
fn check_cache_metadata(
    path: &Path,
    mode: u32,
    owner: (u32, u32),
    target_uid: Uid,
    target_gid: Gid,
) -> io::Result<()> {
    let reason = if owner != (target_uid.as_raw(), target_gid.as_raw()) {
        Some(format!(
            "it is owned by {}:{}, but the service will run as {}:{}",
            owner.0,
            owner.1,
            target_uid.as_raw(),
            target_gid.as_raw()
        ))
    } else if mode & 0o7777 != 0o700 {
        Some(format!(
            "its permissions are {:04o}, expected 0700",
            mode & 0o7777
        ))
    } else {
        None
    };

    if let Some(reason) = reason {
        return Err(io::Error::other(format!(
            "ACME cache directory {} is not secure: {reason}; fix it with: chown {}:{} {} && chmod 0700 {}",
            path.display(),
            target_uid.as_raw(),
            target_gid.as_raw(),
            path.display(),
            path.display()
        )));
    }
    Ok(())
}

pub fn log_acme_preflight(config: &Config) {
    for (level, message) in acme_preflight(config) {
        log::log!(level, "ACME preflight: {message}");
    }
}

fn is_publicly_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !ip.is_private() && !ip.is_loopback() && !ip.is_unspecified(),
        IpAddr::V6(ip) => {
            let first_segment = ip.segments()[0];
            !ip.is_loopback() && !ip.is_unspecified() && first_segment & 0xfe00 != 0xfc00
        }
    }
}

pub async fn configure(
    config: &Config,
) -> io::Result<(
    Arc<rustls::ServerConfig>,
    ChallengeMap,
    Arc<CertStore>,
    Option<AcmeTask>,
)> {
    log::info!("configuring TLS in {:?} mode", config.tls_mode);
    let provider = Arc::new(openssl_provider());
    let initial_key = match config.tls_mode {
        TlsMode::SelfSigned | TlsMode::Acme => {
            let names = certificate_names(config);
            self_signed_key(names, &config.hostname, &provider)?
        }
        TlsMode::File => load_pem_key(
            config.tls_cert.as_deref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TLS certificate file is required",
                )
            })?,
            config.tls_key.as_deref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TLS private key file is required",
                )
            })?,
            &provider,
        )?,
    };
    let store = Arc::new(CertStore::new(initial_key));

    if config.tls_mode == TlsMode::Acme {
        let cert_path = config.acme_cache.join("certificate.pem");
        let key_path = config.acme_cache.join("private-key.pem");
        if cert_path.is_file() && key_path.is_file() {
            log::info!("found cached ACME certificate at {}", cert_path.display());
            match fs::read(&cert_path) {
                Ok(certificate) if !certificate_needs_renewal(&certificate) => {
                    match load_pem_key(&cert_path, &key_path, &provider) {
                        Ok(cached_key) => {
                            store.replace(cached_key);
                            log::info!("loaded valid cached ACME certificate");
                        }
                        Err(error) => log::warn!(
                            "unable to load cached ACME certificate from {}: {error}; serving the temporary self-signed certificate until issuance succeeds",
                            cert_path.display()
                        ),
                    }
                }
                Ok(_) => log::info!(
                    "cached ACME certificate at {} is expired or due for renewal",
                    cert_path.display()
                ),
                Err(error) => log::warn!(
                    "unable to read cached ACME certificate at {}: {error}; serving the temporary self-signed certificate until issuance succeeds",
                    cert_path.display()
                ),
            }
        } else {
            log::info!(
                "cached ACME certificate or key is missing under {}; serving a temporary self-signed certificate until issuance succeeds",
                config.acme_cache.display()
            );
        }
    }

    let mut server_config = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(invalid_data)?
        .with_no_client_auth()
        .with_cert_resolver(store.clone());
    server_config.ignore_client_order = true;
    let challenges = Arc::new(RwLock::new(Default::default()));

    let acme_task = if config.tls_mode == TlsMode::Acme {
        Some(AcmeTask {
            settings: AcmeSettings {
                domains: config.acme_domains.clone(),
                ips: config.acme_ips.clone(),
                email: config.acme_email.clone(),
                directory: config.acme_directory.clone(),
                cache: config.acme_cache.clone(),
                profile: config.acme_profile.clone(),
            },
            store: store.clone(),
            provider,
            challenges: challenges.clone(),
        })
    } else {
        None
    };

    Ok((Arc::new(server_config), challenges, store, acme_task))
}

fn openssl_provider() -> CryptoProvider {
    use rustls::crypto::ring::{cipher_suite, kx_group};

    let mut provider = ring::default_provider();
    provider.cipher_suites = vec![
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS13_AES_128_GCM_SHA256,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    ];
    provider.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
    provider
}

pub fn http_server_config(config: &Arc<rustls::ServerConfig>) -> Arc<rustls::ServerConfig> {
    let mut http_config = (**config).clone();
    http_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(http_config)
}

fn certificate_names(config: &Config) -> Vec<String> {
    let mut names = vec![config.hostname.clone()];
    names.extend(config.acme_domains.iter().cloned());
    names.extend(config.acme_ips.iter().cloned());
    names.sort();
    names.dedup();
    names
}

fn self_signed_key(
    names: Vec<String>,
    hostname: &str,
    provider: &CryptoProvider,
) -> io::Result<CertifiedKey> {
    let mut params = CertificateParams::new(names).map_err(invalid_data)?;
    params.distinguished_name.remove(DnType::CommonName);
    params
        .distinguished_name
        .push(DnType::CommonName, hostname.to_string());
    let digest = digest(&SHA256, hostname.as_bytes());
    let days_back =
        30 + u32::from_be_bytes(digest.as_ref()[..4].try_into().map_err(invalid_data)?) % 371;
    params.not_before =
        time::OffsetDateTime::now_utc() - time::Duration::days(i64::from(days_back));
    params.not_after = params.not_before + time::Duration::days(3652);
    let mut serial = [0u8; 19];
    SystemRandom::new()
        .fill(&mut serial)
        .map_err(invalid_data)?;
    serial[0] &= 0x7f;
    if serial.iter().all(|byte| *byte == 0) {
        serial[0] = 1;
    }
    params.serial_number = Some(SerialNumber::from_slice(&serial));

    let signing_key = KeyPair::generate().map_err(invalid_data)?;
    let certificate = params.self_signed(&signing_key).map_err(invalid_data)?;
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
    CertifiedKey::from_der(vec![certificate.der().clone()], private_key, provider)
        .map_err(invalid_data)
}

fn load_pem_key(
    cert_path: &Path,
    key_path: &Path,
    provider: &CryptoProvider,
) -> io::Result<CertifiedKey> {
    let cert_pem = fs::read(cert_path)?;
    let certificates = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(invalid_data)?;
    if certificates.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PEM certificate file contains no certificates",
        ));
    }
    let key_pem = fs::read(key_path)?;
    let private_key = PrivateKeyDer::from_pem_slice(&key_pem).map_err(invalid_data)?;
    CertifiedKey::from_der(certificates, private_key, provider).map_err(invalid_data)
}

fn invalid_data(error: impl fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

async fn acme_renewal_loop(
    settings: AcmeSettings,
    store: Arc<CertStore>,
    provider: Arc<CryptoProvider>,
    challenges: ChallengeMap,
) {
    let mut retry_delay = INITIAL_RETRY_DELAY;
    loop {
        let cert_path = settings.cache.join("certificate.pem");
        log::info!(
            "checking cached ACME certificate {} for renewal",
            cert_path.display()
        );
        let should_issue = match fs::read(&cert_path) {
            Ok(cert) => certificate_needs_renewal(&cert),
            Err(_) => true,
        };
        if !should_issue {
            log::info!(
                "next ACME renewal check in {} seconds",
                RENEWAL_CHECK_INTERVAL.as_secs()
            );
            tokio::time::sleep(RENEWAL_CHECK_INTERVAL).await;
            continue;
        }

        match issue_certificate(&settings, &challenges).await {
            Ok((cert_pem, key_pem)) => {
                let cert_path = settings.cache.join("certificate.pem");
                let key_path = settings.cache.join("private-key.pem");
                let result = write_cache_file(&cert_path, cert_pem.as_bytes())
                    .map_err(|error| {
                        io::Error::other(format!(
                            "writing ACME certificate {} failed: {error}",
                            cert_path.display()
                        ))
                    })
                    .and_then(|()| {
                        write_cache_file(&key_path, key_pem.as_bytes()).map_err(|error| {
                            io::Error::other(format!(
                                "writing ACME private key {} failed: {error}",
                                key_path.display()
                            ))
                        })
                    })
                    .and_then(|()| {
                        load_pem_key(&cert_path, &key_path, &provider).map_err(|error| {
                            io::Error::other(format!(
                                "loading cached ACME certificate and key failed: {error}"
                            ))
                        })
                    });
                match result {
                    Ok(certified_key) => {
                        store.replace(certified_key);
                        log::info!("ACME certificate installed and cached");
                        retry_delay = INITIAL_RETRY_DELAY;
                    }
                    Err(error) => {
                        log::error!(
                            "ACME certificate was issued but could not be stored or loaded from {}: {error}",
                            settings.cache.display()
                        );
                        log::warn!(
                            "retrying ACME certificate issuance in {} seconds",
                            retry_delay.as_secs()
                        );
                        tokio::time::sleep(retry_delay).await;
                        retry_delay = retry_delay.saturating_mul(2).min(MAX_RETRY_DELAY);
                    }
                }
            }
            Err(error) => {
                log::warn!("ACME certificate issuance failed: {error}");
                log::warn!(
                    "retrying ACME certificate issuance in {} seconds",
                    retry_delay.as_secs()
                );
                tokio::time::sleep(retry_delay).await;
                retry_delay = retry_delay.saturating_mul(2).min(MAX_RETRY_DELAY);
            }
        }
    }
}

fn certificate_needs_renewal(pem: &[u8]) -> bool {
    let Ok(mut certificates) = CertificateDer::pem_slice_iter(pem).collect::<Result<Vec<_>, _>>()
    else {
        return true;
    };
    let Some(certificate) = certificates.drain(..).next() else {
        return true;
    };
    let Ok((_, parsed)) = x509_parser::parse_x509_certificate(certificate.as_ref()) else {
        return true;
    };
    let validity = parsed.validity();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    renewal_due(
        validity.not_before.timestamp(),
        validity.not_after.timestamp(),
        now,
    )
}

fn renewal_due(not_before: i64, not_after: i64, now: i64) -> bool {
    if not_after <= not_before {
        return true;
    }
    let lifetime = not_after - not_before;
    let remaining = not_after - now;
    remaining <= lifetime / 3
}

fn write_cache_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents)
}

async fn issue_certificate(
    settings: &AcmeSettings,
    challenges: &ChallengeMap,
) -> Result<(String, String), Box<dyn std::error::Error + Send + Sync>> {
    fs::create_dir_all(&settings.cache)
        .map_err(|error| acme_stage_error("cache directory creation", error))?;
    log::info!("ACME cache directory ready at {}", settings.cache.display());
    let account_path = settings.cache.join("account.json");
    let credentials = match fs::read(&account_path) {
        Ok(bytes) => match serde_json::from_slice::<AccountCredentials>(&bytes) {
            Ok(credentials) => Some(credentials),
            Err(error) => {
                log::warn!(
                    "unable to parse ACME account credentials at {}: {error}; creating a new account",
                    account_path.display()
                );
                None
            }
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            log::info!(
                "ACME account credentials are missing at {}; creating an account",
                account_path.display()
            );
            None
        }
        Err(error) => {
            return Err(acme_stage_error(
                "account credentials read",
                format!("{}: {error}", account_path.display()),
            ));
        }
    };
    let account = if let Some(credentials) = credentials {
        log::info!(
            "loading ACME account credentials from {}",
            account_path.display()
        );
        Account::builder()
            .map_err(|error| acme_stage_error("account builder initialization", error))?
            .from_credentials(credentials)
            .await
            .map_err(|error| acme_stage_error("loading ACME account", error))?
    } else {
        let contact = settings
            .email
            .as_deref()
            .map(|email| format!("mailto:{email}"));
        let contacts: Vec<&str> = contact.iter().map(String::as_str).collect();
        let account_request = NewAccount {
            contact: &contacts,
            terms_of_service_agreed: true,
            only_return_existing: false,
        };
        let directory = directory_url(&settings.directory);
        log::info!("creating ACME account at {directory}");
        let (account, credentials) = Account::builder()
            .map_err(|error| acme_stage_error("account builder initialization", error))?
            .create(&account_request, directory, None)
            .await
            .map_err(|error| acme_stage_error("account creation", error))?;
        let credentials = serde_json::to_vec_pretty(&credentials)
            .map_err(|error| acme_stage_error("account credential serialization", error))?;
        write_cache_file(&account_path, &credentials).map_err(|error| {
            acme_stage_error(
                "account credential storage",
                format!("{}: {error}", account_path.display()),
            )
        })?;
        log::info!(
            "created and cached ACME account at {}",
            account_path.display()
        );
        account
    };

    let mut identifiers = settings
        .domains
        .iter()
        .cloned()
        .map(Identifier::Dns)
        .collect::<Vec<_>>();
    let ips = settings
        .ips
        .iter()
        .map(|address| address.parse::<IpAddr>().map(Identifier::Ip))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| acme_stage_error("identifier parsing", error))?;
    identifiers.extend(ips);
    let mut order_request = NewOrder::new(&identifiers);
    if let Some(profile) = settings.profile.as_deref() {
        order_request = order_request.profile(profile);
    }
    log::info!(
        "creating ACME order for {} identifier(s) using profile {}",
        identifiers.len(),
        settings.profile.as_deref().unwrap_or("CA default")
    );
    let mut order = account
        .new_order(&order_request)
        .await
        .map_err(|error| acme_stage_error("order creation", error))?;
    log::info!("ACME order created");
    let mut challenge_tokens = Vec::new();
    let challenge_result = async {
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization
                .map_err(|error| acme_stage_error("authorization retrieval", error))?;
            let identifier = authorization.identifier().to_string();
            log::info!(
                "ACME authorization for {identifier} has status {:?}",
                authorization.status
            );
            if authorization.status == AuthorizationStatus::Valid {
                continue;
            }
            let mut challenge =
                authorization
                    .challenge(ChallengeType::Http01)
                    .ok_or_else(|| {
                        acme_stage_error(
                            "HTTP-01 challenge selection",
                            format!("ACME server did not offer HTTP-01 for {identifier}"),
                        )
                    })?;
            let token = challenge.token.clone();
            let key_authorization = challenge.key_authorization().as_str().to_string();
            challenges
                .write()
                .map_err(|_| {
                    acme_stage_error("challenge publication", "challenge map is poisoned")
                })?
                .insert(token.clone(), key_authorization);
            challenge_tokens.push(token);
            log::info!(
                "published HTTP-01 challenge for {identifier} at /.well-known/acme-challenge/{}",
                challenge.token
            );
            challenge
                .set_ready()
                .await
                .map_err(|error| acme_stage_error("challenge notification", error))?;
        }
        let retry_policy = RetryPolicy::new()
            .timeout(Duration::from_secs(10 * 60))
            .initial_delay(Duration::from_secs(2));
        log::info!("waiting for ACME authorizations and order validation");
        order
            .poll_ready(&retry_policy)
            .await
            .map_err(|error| acme_stage_error("authorization validation", error))?;
        log::info!("ACME order is ready; finalizing certificate request");
        let private_key_pem = order
            .finalize()
            .await
            .map_err(|error| acme_stage_error("order finalization", error))?;
        log::info!("ACME order finalized; downloading certificate");
        let certificate_pem = order
            .poll_certificate(&retry_policy)
            .await
            .map_err(|error| acme_stage_error("certificate download", error))?;
        log::info!("downloaded ACME certificate");
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>((certificate_pem, private_key_pem))
    }
    .await;
    if let Ok(mut challenges) = challenges.write() {
        for token in challenge_tokens {
            challenges.remove(&token);
        }
    }
    challenge_result
}

fn acme_stage_error(
    stage: &str,
    error: impl fmt::Display,
) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(io::Error::other(format!("ACME {stage} failed: {error}")))
}

fn directory_url(directory: &str) -> String {
    match directory {
        "production" => "https://acme-v02.api.letsencrypt.org/directory".into(),
        "staging" => "https://acme-staging-v02.api.letsencrypt.org/directory".into(),
        url => url.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        acme_preflight, certificate_needs_renewal, check_cache_metadata, configure, load_pem_key,
        openssl_provider, prepare_acme_cache, renewal_due,
    };
    use crate::config::{Config, TlsMode};
    use rustls::crypto::ring;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, RootCertStore};
    use std::fs;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    fn temporary_directory() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "owl-tls-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn renewal_is_due_only_in_the_final_third_of_the_lifetime() {
        assert!(!renewal_due(100, 400, 200));
        assert!(renewal_due(100, 400, 301));
        assert!(renewal_due(400, 100, 50));
    }

    #[test]
    fn acme_preflight_reports_port_and_private_ip_blockers() {
        let config = Config::parse_args(
            [
                "owl",
                "--tls-mode",
                "acme",
                "--acme-ip",
                "127.0.0.1",
                "--http-listen",
                "0.0.0.0:8080",
            ]
            .map(str::to_string),
        )
        .unwrap();
        let messages = acme_preflight(&config);
        assert!(
            messages
                .iter()
                .any(|(_, message)| message.contains("public port 80"))
        );
        assert!(
            messages
                .iter()
                .any(|(_, message)| message.contains("127.0.0.1") && message.contains("publicly"))
        );
    }

    #[test]
    fn acme_preflight_warns_when_options_are_ignored_and_accepts_public_port_80() {
        let ignored =
            Config::parse_args(["owl", "--acme-domain", "example.org"].map(str::to_string))
                .unwrap();
        assert!(
            acme_preflight(&ignored)
                .iter()
                .any(|(_, message)| message.contains("not acme"))
        );

        let cache = temporary_directory();
        fs::create_dir_all(&cache).unwrap();
        let configured = Config::parse_args(
            [
                "owl",
                "--tls-mode",
                "acme",
                "--acme-domain",
                "service.example.org",
                "--acme-email",
                "ops@example.org",
                "--http-listen",
                "0.0.0.0:80",
                "--acme-cache",
                cache.to_str().unwrap(),
            ]
            .map(str::to_string),
        )
        .unwrap();
        let messages = acme_preflight(&configured);
        assert!(
            !messages
                .iter()
                .any(|(_, message)| message.contains("public port 80"))
        );
        assert!(messages.iter().all(|(level, _)| *level != log::Level::Warn));
        fs::remove_dir_all(cache).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn creates_missing_acme_cache_with_private_permissions() {
        use nix::unistd::{getgid, getuid};
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let cache = temporary_directory();
        let config = Config::parse_args(
            [
                "owl",
                "--tls-mode",
                "acme",
                "--acme-domain",
                "example.org",
                "--acme-cache",
                cache.to_str().unwrap(),
            ]
            .map(str::to_string),
        )
        .unwrap();

        prepare_acme_cache(&config, getuid(), getgid()).unwrap();

        let metadata = fs::symlink_metadata(&cache).unwrap();
        assert!(metadata.is_dir());
        assert_eq!(metadata.permissions().mode() & 0o7777, 0o700);
        assert_eq!(metadata.uid(), getuid().as_raw());
        assert_eq!(metadata.gid(), getgid().as_raw());
        fs::remove_dir_all(cache).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejects_group_readable_acme_cache() {
        use nix::unistd::{getgid, getuid};

        let error = check_cache_metadata(
            std::path::Path::new("/acme-cache"),
            0o740,
            (getuid().as_raw(), getgid().as_raw()),
            getuid(),
            getgid(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("expected 0700"));
        assert!(error.to_string().contains("chmod 0700"));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_acme_cache_owned_by_another_user() {
        use nix::unistd::{getgid, getuid};

        let other_uid = getuid().as_raw().wrapping_add(1);
        let error = check_cache_metadata(
            std::path::Path::new("/acme-cache"),
            0o700,
            (other_uid, getgid().as_raw()),
            getuid(),
            getgid(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("owned by"));
        assert!(error.to_string().contains("chown"));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_file_as_acme_cache_path() {
        use nix::unistd::{getgid, getuid};

        let cache = temporary_directory();
        fs::write(&cache, "not a directory").unwrap();
        let config = Config::parse_args(
            [
                "owl",
                "--tls-mode",
                "acme",
                "--acme-domain",
                "example.org",
                "--acme-cache",
                cache.to_str().unwrap(),
            ]
            .map(str::to_string),
        )
        .unwrap();

        let error = prepare_acme_cache(&config, getuid(), getgid()).unwrap_err();
        assert!(error.to_string().contains("not a directory"));
        fs::remove_file(cache).unwrap();
    }

    #[tokio::test]
    async fn self_signed_certificate_completes_a_trusted_tls_handshake() {
        let config =
            Config::parse_args(["owl", "--hostname", "localhost", "--no-http"].map(str::to_string))
                .unwrap();
        let (server_config, _, store, _) = configure(&config).await.unwrap();
        let certificate = store.current().unwrap().cert[0].clone();
        let mut roots = RootCertStore::empty();
        roots.add(certificate).unwrap();
        let provider = Arc::new(ring::default_provider());
        let client_config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(server_config);
        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(stream).await.unwrap();
            let mut message = [0; 4];
            stream.read_exact(&mut message).await.unwrap();
            stream.write_all(&message).await.unwrap();
        });
        let connector = TlsConnector::from(Arc::new(client_config));
        let stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let mut stream = connector
            .connect(
                ServerName::try_from("localhost".to_string()).unwrap(),
                stream,
            )
            .await
            .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut response = [0; 4];
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"ping");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn self_signed_certificate_has_host_identity_and_realistic_validity() {
        let config = Config::parse_args(
            ["owl", "--hostname", "web01.example.test", "--no-http"].map(str::to_string),
        )
        .unwrap();
        let (server_config, _, store, _) = configure(&config).await.unwrap();
        assert!(server_config.alpn_protocols.is_empty());
        let http_config = super::http_server_config(&server_config);
        assert_eq!(http_config.alpn_protocols, [b"http/1.1".to_vec()]);
        assert!(server_config.alpn_protocols.is_empty());
        let certificate = store.current().unwrap().cert[0].clone();
        let (_, certificate) = x509_parser::parse_x509_certificate(&certificate).unwrap();
        let common_name = certificate
            .subject()
            .iter_common_name()
            .next()
            .unwrap()
            .as_str()
            .unwrap();
        assert_eq!(common_name, "web01.example.test");

        let validity = certificate.validity();
        let before = validity.not_before.timestamp();
        let after = validity.not_after.timestamp();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!(before > 0);
        assert!(before <= now);
        assert!(now - before <= 400 * 86_400);
        assert!((3652 * 86_400..=3652 * 86_400).contains(&(after - before)));
    }

    #[test]
    fn tls_cipher_suites_follow_the_expected_server_preference() {
        let provider = openssl_provider();
        let names = provider
            .cipher_suites
            .iter()
            .map(|suite| format!("{:?}", suite.suite()))
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            [
                "TLS13_AES_256_GCM_SHA384",
                "TLS13_CHACHA20_POLY1305_SHA256",
                "TLS13_AES_128_GCM_SHA256",
                "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
                "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
                "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            ]
        );
    }

    #[tokio::test]
    async fn file_mode_loads_rcgen_pem_certificate_and_key() {
        let directory = temporary_directory();
        fs::create_dir_all(&directory).unwrap();
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_path = directory.join("cert.pem");
        let key_path = directory.join("key.pem");
        fs::write(&cert_path, generated.cert.pem()).unwrap();
        fs::write(&key_path, generated.signing_key.serialize_pem()).unwrap();
        let provider = ring::default_provider();
        let loaded = load_pem_key(&cert_path, &key_path, &provider).unwrap();
        assert_eq!(loaded.cert.len(), 1);
        let config = Config::parse_args(
            [
                "owl",
                "--tls-mode",
                "file",
                "--tls-cert",
                cert_path.to_str().unwrap(),
                "--tls-key",
                key_path.to_str().unwrap(),
            ]
            .map(str::to_string),
        )
        .unwrap();
        assert_eq!(config.tls_mode, TlsMode::File);
        let (server_config, _, _, _) = configure(&config).await.unwrap();
        assert_eq!(server_config.alpn_protocols.len(), 0);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn expiry_parser_requests_renewal_for_expired_or_malformed_certificates() {
        assert!(certificate_needs_renewal(b"not pem"));
        let cert = rcgen::generate_simple_self_signed(vec!["example.test".into()]).unwrap();
        assert!(!certificate_needs_renewal(cert.cert.pem().as_bytes()));
    }
}
