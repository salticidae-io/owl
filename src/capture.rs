use crate::events::EventLogger;
use crate::shell::download::Download;
use ring::digest::{SHA256, digest};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Cursor, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

const MAX_ACTIVE_CAPTURES: usize = 4;
const MAX_SEEN_URLS: usize = 10_000;
const MAX_RESPONSE_HEADERS: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
pub(crate) struct CaptureSettings {
    pub directory: PathBuf,
    pub max_bytes: usize,
}

#[derive(Debug)]
struct CaptureResult {
    status: &'static str,
    sha256: Option<String>,
    size_bytes: Option<usize>,
    stored_path: Option<String>,
    error: Option<String>,
}

#[derive(Clone, Copy)]
pub(crate) struct EventContext<'a> {
    pub service: &'a str,
    pub peer: &'a str,
    pub username: Option<&'a str>,
    pub command: &'a str,
    pub cwd: &'a str,
    pub channel: &'a str,
}

#[derive(Debug)]
struct UrlParts {
    scheme: String,
    host: String,
    port: u16,
    path: String,
}

static SETTINGS: OnceLock<CaptureSettings> = OnceLock::new();
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
static SEEN_URLS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
static NEXT_TEMP_FILE: AtomicUsize = AtomicUsize::new(0);

struct ActiveCaptureGuard;

impl Drop for ActiveCaptureGuard {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) fn install(settings: CaptureSettings) {
    let _ = SETTINGS.set(settings);
}

pub(crate) fn submit(events: &EventLogger, download: Download, context: EventContext<'_>) {
    let Some(settings) = SETTINGS.get().cloned() else {
        return;
    };
    let seen = SEEN_URLS.get_or_init(|| Mutex::new(HashSet::new()));
    let admission = seen.lock().map(|mut urls| {
        if urls.contains(&download.url) {
            "URL was already queued for capture"
        } else if urls.len() >= MAX_SEEN_URLS {
            "capture URL deduplication limit reached"
        } else {
            urls.insert(download.url.clone());
            ""
        }
    });
    let skip_reason = match admission {
        Ok(reason) if !reason.is_empty() => Some(reason),
        Err(_) => Some("capture URL deduplication lock is unavailable"),
        _ => None,
    };
    if let Some(reason) = skip_reason {
        record_result(
            events,
            context,
            &download.url,
            CaptureResult {
                status: "skipped",
                sha256: None,
                size_bytes: None,
                stored_path: None,
                error: Some(reason.into()),
            },
        );
        return;
    }
    if ACTIVE
        .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
            (active < MAX_ACTIVE_CAPTURES).then_some(active + 1)
        })
        .is_err()
    {
        record_result(
            events,
            context,
            &download.url,
            CaptureResult {
                status: "skipped",
                sha256: None,
                size_bytes: None,
                stored_path: None,
                error: Some("capture concurrency limit reached".into()),
            },
        );
        return;
    }

    let worker_events = events.clone();
    let worker_service = context.service.to_string();
    let worker_peer = context.peer.to_string();
    let worker_username = context.username.map(str::to_string);
    let worker_url = download.url.clone();
    let worker_user_agent = download.user_agent.clone();
    let worker_command = context.command.to_string();
    let worker_cwd = context.cwd.to_string();
    let worker_channel = context.channel.to_string();
    let spawn = std::thread::Builder::new()
        .name("owl-download-capture".into())
        .spawn(move || {
            let _active = ActiveCaptureGuard;
            let result = capture_and_store(&worker_url, &worker_user_agent, &settings, false);
            let result = result.unwrap_or_else(|error| CaptureResult {
                status: "failed",
                sha256: None,
                size_bytes: None,
                stored_path: None,
                error: Some(error),
            });
            record_result(
                &worker_events,
                EventContext {
                    service: &worker_service,
                    peer: &worker_peer,
                    username: worker_username.as_deref(),
                    command: &worker_command,
                    cwd: &worker_cwd,
                    channel: &worker_channel,
                },
                &worker_url,
                result,
            );
        });
    if let Err(error) = spawn {
        ACTIVE.fetch_sub(1, Ordering::AcqRel);
        record_result(
            events,
            context,
            &download.url,
            CaptureResult {
                status: "failed",
                sha256: None,
                size_bytes: None,
                stored_path: None,
                error: Some(format!("cannot start capture worker: {error}")),
            },
        );
    }
}

fn record_result(
    events: &EventLogger,
    context: EventContext<'_>,
    url: &str,
    result: CaptureResult,
) {
    let fields = Map::from_iter([
        ("url".into(), Value::String(url.to_string())),
        ("capture_status".into(), Value::String(result.status.into())),
        (
            "sha256".into(),
            result.sha256.map_or(Value::Null, Value::String),
        ),
        (
            "size_bytes".into(),
            result.size_bytes.map_or(Value::Null, Value::from),
        ),
        (
            "stored_path".into(),
            result.stored_path.map_or(Value::Null, Value::String),
        ),
        (
            "error".into(),
            result.error.map_or(Value::Null, Value::String),
        ),
        ("command".into(), Value::String(context.command.into())),
        ("cwd".into(), Value::String(context.cwd.into())),
        ("channel".into(), Value::String(context.channel.into())),
    ]);
    events.record_with(
        &format!("{}_download_capture", context.service),
        context.peer,
        context.username,
        Some(url),
        fields,
    );
}

fn capture_and_store(
    url: &str,
    user_agent: &str,
    settings: &CaptureSettings,
    allow_private: bool,
) -> Result<CaptureResult, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("cannot create capture runtime: {error}"))?;
    let bytes = runtime.block_on(async {
        timeout(
            Duration::from_secs(30),
            fetch(url, user_agent, settings.max_bytes, allow_private),
        )
        .await
        .map_err(|_| "capture request exceeded its 30 second deadline".to_string())?
    })?;
    let hash = digest(&SHA256, &bytes);
    let sha256 = hash
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let path = store_bytes(&settings.directory, &sha256, &bytes)
        .map_err(|error| format!("cannot store captured payload: {error}"))?;
    Ok(CaptureResult {
        status: "stored",
        sha256: Some(sha256),
        size_bytes: Some(bytes.len()),
        stored_path: Some(path.display().to_string()),
        error: None,
    })
}

async fn fetch(
    url: &str,
    user_agent: &str,
    max_bytes: usize,
    allow_private: bool,
) -> Result<Vec<u8>, String> {
    if url.len() > 8 * 1024 || url.chars().any(char::is_control) {
        return Err("URL is too long or contains control characters".into());
    }
    let parts = parse_url(url)?;
    let addresses: Vec<SocketAddr> = timeout(
        CONNECT_TIMEOUT,
        tokio::net::lookup_host((parts.host.as_str(), parts.port)),
    )
    .await
    .map_err(|_| "DNS lookup timed out".to_string())?
    .map_err(|error| format!("DNS lookup failed: {error}"))?
    .collect();
    if addresses.is_empty() {
        return Err("host resolved to no addresses".into());
    }
    if !allow_private && addresses.iter().any(|address| !is_public_ip(address.ip())) {
        return Err("host resolves to a non-public address; refusing SSRF target".into());
    }

    let mut last_error = None;
    let mut tcp = None;
    for address in addresses {
        match timeout(CONNECT_TIMEOUT, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => {
                tcp = Some(stream);
                break;
            }
            Ok(Err(error)) => last_error = Some(error.to_string()),
            Err(_) => last_error = Some("connection timed out".into()),
        }
    }
    let tcp = tcp.ok_or_else(|| last_error.unwrap_or_else(|| "connection failed".into()))?;
    let mut stream: Box<dyn AsyncReadWrite + Unpin + Send> = if parts.scheme == "https" {
        let config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCertificate))
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let server_name = if let Ok(address) = parts.host.parse::<IpAddr>() {
            ServerName::IpAddress(address.into())
        } else {
            ServerName::try_from(parts.host.clone())
                .map_err(|error| format!("invalid TLS server name: {error}"))?
        };
        let tls = timeout(IO_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .map_err(|_| "TLS handshake timed out".to_string())?
            .map_err(|error| format!("TLS handshake failed: {error}"))?;
        Box::new(tls)
    } else {
        Box::new(tcp)
    };

    let agent: String = user_agent
        .chars()
        .filter(|character| !matches!(character, '\r' | '\n' | '\0'))
        .take(256)
        .collect();
    let host_name = if parts.host.parse::<Ipv6Addr>().is_ok() {
        format!("[{}]", parts.host)
    } else {
        parts.host.clone()
    };
    let host = if parts.port == if parts.scheme == "https" { 443 } else { 80 } {
        host_name
    } else {
        format!("{host_name}:{}", parts.port)
    };
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        parts.path, host, agent
    );
    timeout(IO_TIMEOUT, stream.write_all(request.as_bytes()))
        .await
        .map_err(|_| "request write timed out".to_string())?
        .map_err(|error| format!("request write failed: {error}"))?;

    let response_limit = max_bytes
        .checked_add(MAX_RESPONSE_HEADERS)
        .ok_or_else(|| "capture size limit overflow".to_string())?;
    let mut response = Vec::new();
    let mut chunk = [0u8; 8_192];
    loop {
        let read = match timeout(IO_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(read)) => read,
            Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => break,
            Ok(Err(error)) => return Err(format!("response read failed: {error}")),
            Err(_) => return Err("response read timed out".into()),
        };
        if read == 0 {
            break;
        }
        if response.len().saturating_add(read) > response_limit {
            return Err(format!(
                "response exceeds configured size cap of {max_bytes} bytes"
            ));
        }
        response.extend_from_slice(&chunk[..read]);
    }
    crate::central::read_http_response(Cursor::new(response), max_bytes)
        .map_err(|error| format!("HTTP response rejected: {error}"))
}

trait AsyncReadWrite: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite> AsyncReadWrite for T {}

#[derive(Debug)]
struct AcceptAnyCertificate;

impl ServerCertVerifier for AcceptAnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            _message,
            _certificate,
            _dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            _message,
            _certificate,
            _dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn parse_url(url: &str) -> Result<UrlParts, String> {
    let (scheme, remainder) = url
        .split_once("://")
        .ok_or_else(|| "URL must include http:// or https://".to_string())?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return Err("only http and https capture URLs are supported".into()),
    };
    let authority_end = remainder.find(['/', '?', '#']).unwrap_or(remainder.len());
    let authority = &remainder[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err("URL has an empty host or unsupported credentials".into());
    }
    let (host, port) = parse_authority(authority, default_port)?;
    let suffix = &remainder[authority_end..];
    let suffix = suffix.split('#').next().unwrap_or_default();
    let path = if suffix.is_empty() {
        "/".to_string()
    } else if suffix.starts_with('?') {
        format!("/{suffix}")
    } else {
        suffix.to_string()
    };
    Ok(UrlParts {
        scheme,
        host,
        port,
        path,
    })
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, suffix) = bracketed
            .split_once(']')
            .ok_or_else(|| "invalid bracketed IPv6 host".to_string())?;
        host.parse::<Ipv6Addr>()
            .map_err(|_| "invalid IPv6 host".to_string())?;
        let port = if suffix.is_empty() {
            default_port
        } else {
            parse_port(suffix.strip_prefix(':').ok_or("invalid URL port")?)?
        };
        (host.to_string(), port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return Err("IPv6 hosts must be enclosed in brackets".into());
        }
        (host.to_string(), parse_port(port)?)
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty()
        || !host.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
        }) && host.parse::<IpAddr>().is_err()
    {
        return Err("invalid URL host".into());
    }
    Ok((host, port))
}

fn parse_port(value: &str) -> Result<u16, String> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("invalid URL port".into());
    }
    value.parse().map_err(|_| "invalid URL port".to_string())
}

fn is_public_ip(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(address) => is_public_v4(address),
        IpAddr::V6(address) => is_public_v6(address),
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    !(a == 0
        || a == 10
        || a == 127
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224)
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    let octets = address.octets();
    octets[0] & 0xe0 == 0x20
        && !(octets[0] == 0x20 && octets[1] == 0x01 && octets[2] == 0x0d && octets[3] == 0xb8)
}

fn store_bytes(directory: &Path, sha256: &str, bytes: &[u8]) -> io::Result<PathBuf> {
    fs::create_dir_all(directory)?;
    let destination = directory.join(sha256);
    if let Ok(metadata) = fs::symlink_metadata(&destination) {
        if !metadata.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "hash path already exists and is not a regular file",
            ));
        }
        let existing = fs::read(&destination)?;
        if digest(&SHA256, &existing).as_ref() != digest(&SHA256, bytes).as_ref() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "existing hash path does not match payload contents",
            ));
        }
        set_non_executable_permissions(&destination)?;
        return Ok(destination);
    }
    let temporary = directory.join(format!(
        ".{sha256}.{}.{}.tmp",
        std::process::id(),
        NEXT_TEMP_FILE.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    set_non_executable_permissions(&temporary)?;
    match fs::rename(&temporary, &destination) {
        Ok(()) => {}
        Err(error) if destination.exists() => {
            let _ = fs::remove_file(&temporary);
            let _ = error;
        }
        Err(error) => {
            let _ = fs::remove_file(&temporary);
            return Err(error);
        }
    }
    set_non_executable_permissions(&destination)?;
    Ok(destination)
}

#[cfg(unix)]
fn set_non_executable_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o640))
}

#[cfg(not(unix))]
fn set_non_executable_permissions(path: &Path) -> io::Result<()> {
    let mut permissions = fs::metadata(path)?.permissions();
    permissions.set_readonly(false);
    fs::set_permissions(path, permissions)
}

#[cfg(test)]
mod tests {
    use super::{CaptureSettings, capture_and_store, is_public_ip, parse_url};
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, TcpListener};
    use std::path::PathBuf;
    use std::thread;

    #[test]
    fn refuses_loopback_private_and_documentation_addresses() {
        for address in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "203.0.113.1",
        ] {
            assert!(!is_public_ip(address.parse().unwrap()), "{address}");
        }
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(parse_url("https://[::1]:8443/path").is_ok());
    }

    #[test]
    fn fetches_to_a_hash_named_non_executable_file_with_a_size_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let body = b"sample payload".to_vec();
        let response_body = body.clone();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request).unwrap();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                response_body.len()
            )
            .unwrap();
            stream.write_all(&response_body).unwrap();
        });
        let directory = std::env::temp_dir().join(format!("owl-capture-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let settings = CaptureSettings {
            directory: directory.clone(),
            max_bytes: 1024,
        };
        let result = capture_and_store(
            &format!("http://{address}/payload"),
            "capture-test/1.0",
            &settings,
            true,
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(result.status, "stored");
        assert_eq!(result.size_bytes, Some(body.len()));
        let stored = PathBuf::from(result.stored_path.unwrap());
        assert_eq!(
            stored.file_name().unwrap().to_string_lossy(),
            result.sha256.unwrap()
        );
        assert_eq!(std::fs::read(&stored).unwrap(), body);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&stored).unwrap().permissions().mode() & 0o777,
                0o640
            );
        }
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn refuses_private_urls_before_connecting_and_rejects_oversize_bodies() {
        let settings = CaptureSettings {
            directory: std::env::temp_dir().join("owl-capture-refusal"),
            max_bytes: 4,
        };
        let refused =
            capture_and_store("http://127.0.0.1:80/", "test", &settings, false).unwrap_err();
        assert!(refused.contains("non-public"));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request).unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n12345678",
                )
                .unwrap();
        });
        let error = capture_and_store(&format!("http://{address}/large"), "test", &settings, true)
            .unwrap_err();
        server.join().unwrap();
        assert!(error.contains("too large"));
    }
}
