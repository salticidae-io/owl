use crate::config::{Config, TlsMode};
use crate::web::ChallengeMap;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, RetryPolicy,
};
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

pub async fn configure(
    config: &Config,
) -> io::Result<(Arc<rustls::ServerConfig>, ChallengeMap, Arc<CertStore>)> {
    let provider = Arc::new(ring::default_provider());
    let initial_key = match config.tls_mode {
        TlsMode::SelfSigned | TlsMode::Acme => {
            let names = certificate_names(config);
            self_signed_key(names, &provider)?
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
            match fs::read(&cert_path) {
                Ok(certificate) if !certificate_needs_renewal(&certificate) => {
                    match load_pem_key(&cert_path, &key_path, &provider) {
                        Ok(cached_key) => store.replace(cached_key),
                        Err(error) => log::warn!("unable to load cached ACME certificate: {error}"),
                    }
                }
                Ok(_) => log::info!("cached ACME certificate is expired or due for renewal"),
                Err(error) => log::warn!("unable to read cached ACME certificate: {error}"),
            }
        }
    }

    let server_config = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(invalid_data)?
        .with_no_client_auth()
        .with_cert_resolver(store.clone());
    let challenges = Arc::new(RwLock::new(Default::default()));

    if config.tls_mode == TlsMode::Acme {
        let settings = AcmeSettings {
            domains: config.acme_domains.clone(),
            ips: config.acme_ips.clone(),
            email: config.acme_email.clone(),
            directory: config.acme_directory.clone(),
            cache: config.acme_cache.clone(),
            profile: config.acme_profile.clone(),
        };
        let store = store.clone();
        let challenges_for_task = challenges.clone();
        tokio::spawn(async move {
            acme_renewal_loop(settings, store, provider, challenges_for_task).await;
        });
    }

    Ok((Arc::new(server_config), challenges, store))
}

fn certificate_names(config: &Config) -> Vec<String> {
    let mut names = vec![config.hostname.clone()];
    names.extend(config.acme_domains.iter().cloned());
    names.extend(config.acme_ips.iter().cloned());
    names.sort();
    names.dedup();
    names
}

fn self_signed_key(names: Vec<String>, provider: &CryptoProvider) -> io::Result<CertifiedKey> {
    let generated = rcgen::generate_simple_self_signed(names).map_err(invalid_data)?;
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        generated.signing_key.serialize_der(),
    ));
    CertifiedKey::from_der(vec![generated.cert.der().clone()], private_key, provider)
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
        let should_issue = match fs::read(&cert_path) {
            Ok(cert) => certificate_needs_renewal(&cert),
            Err(_) => true,
        };
        if !should_issue {
            tokio::time::sleep(RENEWAL_CHECK_INTERVAL).await;
            continue;
        }

        match issue_certificate(&settings, &challenges).await {
            Ok((cert_pem, key_pem)) => {
                let cert_path = settings.cache.join("certificate.pem");
                let key_path = settings.cache.join("private-key.pem");
                let result = write_cache_file(&cert_path, cert_pem.as_bytes())
                    .and_then(|()| write_cache_file(&key_path, key_pem.as_bytes()))
                    .and_then(|()| load_pem_key(&cert_path, &key_path, &provider));
                match result {
                    Ok(certified_key) => {
                        store.replace(certified_key);
                        log::info!("ACME certificate installed and cached");
                        retry_delay = INITIAL_RETRY_DELAY;
                    }
                    Err(error) => {
                        log::error!("unable to store ACME certificate: {error}");
                        tokio::time::sleep(retry_delay).await;
                        retry_delay = retry_delay.saturating_mul(2).min(MAX_RETRY_DELAY);
                    }
                }
            }
            Err(error) => {
                log::warn!("ACME certificate issuance failed: {error}");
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
    fs::create_dir_all(&settings.cache)?;
    let account_path = settings.cache.join("account.json");
    let account_builder = Account::builder()?;
    let account = if let Ok(credentials) = fs::read(&account_path)
        .map_err(|error| error.to_string())
        .and_then(|bytes| {
            serde_json::from_slice::<AccountCredentials>(&bytes).map_err(|error| error.to_string())
        }) {
        account_builder.from_credentials(credentials).await?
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
        let (account, credentials) = account_builder
            .create(&account_request, directory_url(&settings.directory), None)
            .await?;
        write_cache_file(&account_path, &serde_json::to_vec_pretty(&credentials)?)?;
        account
    };

    let mut identifiers = settings
        .domains
        .iter()
        .cloned()
        .map(Identifier::Dns)
        .collect::<Vec<_>>();
    identifiers.extend(
        settings
            .ips
            .iter()
            .map(|address| address.parse::<IpAddr>().map(Identifier::Ip))
            .collect::<Result<Vec<_>, _>>()?,
    );
    let mut order_request = NewOrder::new(&identifiers);
    if let Some(profile) = settings.profile.as_deref() {
        order_request = order_request.profile(profile);
    }
    let mut order = account.new_order(&order_request).await?;
    let mut challenge_tokens = Vec::new();
    let challenge_result = async {
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization?;
            if authorization.status == AuthorizationStatus::Valid {
                continue;
            }
            let mut challenge = authorization
                .challenge(ChallengeType::Http01)
                .ok_or("ACME server did not offer HTTP-01 for an identifier")?;
            let token = challenge.token.clone();
            let key_authorization = challenge.key_authorization().as_str().to_string();
            challenges
                .write()
                .map_err(|_| "ACME challenge map is poisoned")?
                .insert(token.clone(), key_authorization);
            challenge_tokens.push(token);
            challenge.set_ready().await?;
        }
        let retry_policy = RetryPolicy::new()
            .timeout(Duration::from_secs(10 * 60))
            .initial_delay(Duration::from_secs(2));
        order.poll_ready(&retry_policy).await?;
        let private_key_pem = order.finalize().await?;
        let certificate_pem = order.poll_certificate(&retry_policy).await?;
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

fn directory_url(directory: &str) -> String {
    match directory {
        "production" => "https://acme-v02.api.letsencrypt.org/directory".into(),
        "staging" => "https://acme-staging-v02.api.letsencrypt.org/directory".into(),
        url => url.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::{certificate_needs_renewal, configure, load_pem_key, renewal_due};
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

    #[tokio::test]
    async fn self_signed_certificate_completes_a_trusted_tls_handshake() {
        let config =
            Config::parse_args(["owl", "--hostname", "localhost", "--no-http"].map(str::to_string))
                .unwrap();
        let (server_config, _, store) = configure(&config).await.unwrap();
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
        let (server_config, _, _) = configure(&config).await.unwrap();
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
