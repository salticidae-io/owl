use crate::config::{LogFormat, VectorHttp};
use crate::hooks::Hooks;
use crate::lures::injection::TokenStore;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::Serialize;
use serde_json::{Map, Value};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Serialize)]
pub struct Event<'a> {
    pub timestamp: u64,
    pub kind: &'a str,
    pub peer: &'a str,
    pub username: Option<&'a str>,
    pub detail: Option<&'a str>,
}

#[derive(Clone)]
pub struct EventLogger {
    output: Arc<Mutex<Output>>,
    format: LogFormat,
    hostname: Arc<str>,
    vector_sender: Option<SyncSender<Vec<u8>>>,
    vector_http_sender: Option<SyncSender<Vec<u8>>>,
    token_scanner: Option<Arc<TokenStore>>,
    policy: Option<crate::central::Policy>,
    agents: Arc<crate::analysis::agent::Tracker>,
    games: Option<Arc<crate::lures::games::Games>>,
    hooks: Option<Arc<Hooks>>,
}

enum Output {
    File(File),
    Stderr,
    #[cfg(any(test, feature = "fuzzing"))]
    Discard,
}

impl EventLogger {
    pub fn new(
        path: Option<&Path>,
        format: LogFormat,
        hostname: String,
        vector_addr: Option<String>,
        vector_http: Option<VectorHttp>,
    ) -> io::Result<Self> {
        let output = match path {
            Some(path) => Output::File(OpenOptions::new().create(true).append(true).open(path)?),
            None => Output::Stderr,
        };
        let vector_sender = vector_addr.map(|address| {
            let (sender, receiver) = mpsc::sync_channel(1024);
            thread::spawn(move || run_vector_sink(address, receiver));
            sender
        });
        let vector_http_sender = vector_http.map(|settings| {
            let (sender, receiver) = mpsc::sync_channel(1024);
            thread::spawn(move || run_vector_http_sink(settings, receiver));
            sender
        });
        Ok(Self {
            output: Arc::new(Mutex::new(output)),
            format,
            hostname: Arc::from(hostname),
            vector_sender,
            vector_http_sender,
            token_scanner: None,
            policy: None,
            agents: Arc::default(),
            games: None,
            hooks: None,
        })
    }

    /// Scans every recorded event for prompt-injection tokens and records an
    /// `injection_token_seen` event for each one found.
    pub fn with_token_scanner(mut self, store: Arc<TokenStore>) -> Self {
        self.token_scanner = Some(store);
        self
    }

    /// Applies the central policy: events from ignored addresses are dropped
    /// and tagged addresses' events carry `ip_tags` and `ip_rules`.
    pub fn with_policy(mut self, policy: crate::central::Policy) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Scans every recorded event for the canary credentials the games hand
    /// out and records a `canary_credential_used` event for each one found.
    pub fn with_games(mut self, games: Arc<crate::lures::games::Games>) -> Self {
        self.games = Some(games);
        self
    }

    pub fn with_hooks(mut self, hooks: Arc<Hooks>) -> Self {
        self.hooks = Some(hooks);
        self
    }

    pub fn policy(&self) -> Option<&crate::central::Policy> {
        self.policy.as_ref()
    }

    /// What each source address has shown of being an LLM-driven agent.
    pub fn agents(&self) -> &crate::analysis::agent::Tracker {
        &self.agents
    }

    /// The same tracker, to keep.
    pub fn agents_handle(&self) -> Arc<crate::analysis::agent::Tracker> {
        self.agents.clone()
    }

    /// Whether a datagram from `peer` is handled (central policy blocks and
    /// tarpits drop them).
    pub fn admits_datagram(&self, peer: SocketAddr) -> bool {
        self.policy
            .as_ref()
            .is_none_or(|policy| policy.admits_datagram(peer))
    }

    /// A logger that formats every event (so serialization is exercised) and
    /// then drops it. For fuzzing, where millions of sessions must not each
    /// write to stderr or a file.
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn discard(format: LogFormat) -> Self {
        Self {
            output: Arc::new(Mutex::new(Output::Discard)),
            format,
            hostname: Arc::from("fuzz"),
            vector_sender: None,
            vector_http_sender: None,
            token_scanner: None,
            policy: None,
            agents: Arc::default(),
            games: None,
            hooks: None,
        }
    }

    pub fn record(&self, kind: &str, peer: &str, username: Option<&str>, detail: Option<&str>) {
        self.record_with(kind, peer, username, detail, Map::new());
    }

    pub fn record_with(
        &self,
        kind: &str,
        peer: &str,
        username: Option<&str>,
        detail: Option<&str>,
        mut fields: Map<String, Value>,
    ) {
        if let Some(policy) = &self.policy
            && policy.annotate(peer, &mut fields).is_none()
        {
            return;
        }
        crate::analysis::intel::annotate(detail, &mut fields);
        // A key from the games coming back in a login, a request or a command.
        let canary = self
            .games
            .as_ref()
            .filter(|_| kind != "canary_credential_used")
            .and_then(|games| {
                games
                    .scan(detail, &fields)
                    .or_else(|| games.scan(username, &Map::new()))
            });
        if let Some(canary) = &canary {
            fields.extend(canary.fields());
        }
        // The first event that takes an address over the agent threshold is
        // followed by one `agent_detected` event.
        let detected = (kind != "agent_detected" && self.agents.note(kind, peer, &mut fields))
            .then(|| {
                let mut detected = Map::new();
                for name in ["agent_score", "agent_signals"] {
                    if let Some(value) = fields.get(name) {
                        detected.insert(name.to_string(), value.clone());
                    }
                }
                detected.insert("seen_in_event".into(), Value::String(kind.to_string()));
                detected.insert("service".into(), Value::String(service_for(kind, &fields)));
                detected
            });
        let sightings = match &self.token_scanner {
            Some(store)
                if !matches!(
                    kind,
                    "http_injection_triggered"
                        | "ssh_injection_triggered"
                        | "ssh_injection_served"
                        | "injection_token_seen"
                ) =>
            {
                store.scan(detail, &fields)
            }
            _ => Vec::new(),
        };
        let service =
            (!sightings.is_empty() || canary.is_some()).then(|| service_for(kind, &fields));
        if let Some(hooks) = &self.hooks {
            hooks.dispatch(kind, peer, username, detail, &fields, &self.hostname);
        }
        self.write_event(kind, peer, username, detail, fields);
        if let Some(canary) = canary {
            let mut used = canary.fields();
            used.insert("seen_in_event".into(), Value::String(kind.to_string()));
            if let Some(service) = &service {
                used.insert("service".into(), Value::String(service.clone()));
            }
            self.write_event(
                "canary_credential_used",
                peer,
                username,
                Some(&format!(
                    "{} key from {} seen in {kind}",
                    canary.tier, canary.source
                )),
                used,
            );
        }
        if let Some(detected) = detected {
            let signals = detected
                .get("agent_signals")
                .map_or_else(String::new, Value::to_string);
            self.write_event(
                "agent_detected",
                peer,
                username,
                Some(&format!("agent signals {signals} after {kind}")),
                detected,
            );
        }
        for (token, issued) in sightings {
            let mut fields = Map::new();
            fields.insert("injection_token".into(), Value::String(token.clone()));
            fields.insert("seen_in_event".into(), Value::String(kind.to_string()));
            if let Some(service) = &service {
                fields.insert("service".into(), Value::String(service.clone()));
            }
            if let Ok(address) = peer.parse::<SocketAddr>() {
                crate::lures::injection::issued_fields(&issued, address, &mut fields);
            } else {
                fields.insert(
                    "injection_issued_peer".into(),
                    Value::String(issued.peer.to_string()),
                );
            }
            let detail = format!(
                "injection token {token} from {} seen in {kind}",
                issued.peer
            );
            self.write_event(
                "injection_token_seen",
                peer,
                username,
                Some(&detail),
                fields,
            );
        }
    }

    fn write_event(
        &self,
        kind: &str,
        peer: &str,
        username: Option<&str>,
        detail: Option<&str>,
        fields: Map<String, Value>,
    ) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let timestamp = now.as_secs();
        let vector_line = (self.format == LogFormat::Vector
            || self.vector_sender.is_some()
            || self.vector_http_sender.is_some())
        .then(|| {
            vector_event_line(
                now.as_millis(),
                kind,
                peer,
                username,
                detail,
                fields,
                &self.hostname,
            )
        });
        let line = match self.format {
            LogFormat::Legacy => {
                let event = Event {
                    timestamp,
                    kind,
                    peer,
                    username,
                    detail,
                };
                serde_json::to_vec(&event).unwrap_or_else(|_| b"{}".to_vec())
            }
            LogFormat::Vector => vector_line.clone().unwrap_or_else(|| b"{}".to_vec()),
        };
        let mut line = line;
        line.push(b'\n');

        if let Ok(mut output) = self.output.lock() {
            match &mut *output {
                Output::File(file) => {
                    let _ = file.write_all(&line);
                    let _ = file.flush();
                }
                Output::Stderr => {
                    let _ = io::stderr().write_all(&line);
                }
                #[cfg(any(test, feature = "fuzzing"))]
                Output::Discard => {}
            }
        }

        if let Some(mut vector_line) = vector_line {
            vector_line.push(b'\n');
            for sender in [&self.vector_sender, &self.vector_http_sender]
                .into_iter()
                .flatten()
            {
                if let Err(error) = sender.try_send(vector_line.clone()) {
                    match error {
                        TrySendError::Full(_) => {
                            log::warn!("dropping Vector event because the output queue is full");
                        }
                        TrySendError::Disconnected(_) => {
                            log::warn!("dropping Vector event because an output worker stopped");
                        }
                    }
                }
            }
        }
    }
}

fn vector_event_line(
    timestamp_millis: u128,
    kind: &str,
    peer: &str,
    username: Option<&str>,
    detail: Option<&str>,
    mut fields: Map<String, Value>,
    hostname: &str,
) -> Vec<u8> {
    if let Ok(address) = peer.parse::<SocketAddr>() {
        fields.insert(
            "src_ip".to_string(),
            Value::String(address.ip().to_string()),
        );
        fields.insert("src_port".to_string(), Value::from(address.port()));
    } else if let Ok(address) = peer.parse::<std::net::IpAddr>() {
        fields.insert("src_ip".to_string(), Value::String(address.to_string()));
    }
    fields.insert(
        "timestamp".to_string(),
        Value::String(format_timestamp(timestamp_millis)),
    );
    fields.insert(
        "message".to_string(),
        Value::String(detail.unwrap_or(kind).to_string()),
    );
    fields.insert("host".to_string(), Value::String(hostname.to_string()));
    // Mail services name themselves because STARTTLS makes `tls` ambiguous
    // (IMAP with STARTTLS is still "imap", not "imaps").
    if !fields.get("service").is_some_and(Value::is_string) {
        let service = service_for(kind, &fields);
        fields.insert("service".to_string(), Value::String(service));
    }
    fields.insert("event_type".to_string(), Value::String(kind.to_string()));
    if let Some(username) = username {
        fields.insert("username".to_string(), Value::String(username.to_string()));
    }
    serde_json::to_vec(&Value::Object(fields)).unwrap_or_else(|_| b"{}".to_vec())
}

pub(crate) fn service_for(kind: &str, fields: &Map<String, Value>) -> String {
    if let Some(service) = fields.get("service").and_then(Value::as_str) {
        return service.to_string();
    }
    let service = if kind.starts_with("mysql_") {
        "mysql"
    } else if kind.starts_with("port_") {
        "port"
    } else if kind.starts_with("rdp_") {
        "rdp"
    } else if kind.starts_with("netbios_") {
        "netbios"
    } else if kind.starts_with("dns_") {
        "dns"
    } else if kind.starts_with("http_") {
        if fields.get("tls").and_then(Value::as_bool) == Some(true) {
            "https"
        } else {
            "http"
        }
    } else if kind.starts_with("imap_") {
        "imap"
    } else if kind.starts_with("smtp_") {
        "smtp"
    } else if kind.starts_with("telnet_") {
        "telnet"
    } else if kind.starts_with("docker_") {
        "docker"
    } else if kind.starts_with("redis_") {
        "redis"
    } else if kind.starts_with("jupyter_") {
        "jupyter"
    } else if kind.starts_with("ray_") {
        "ray"
    } else {
        "ssh"
    };
    service.to_string()
}

fn format_timestamp(timestamp_millis: u128) -> String {
    let seconds = (timestamp_millis / 1000).min(i64::MAX as u128) as i64;
    let millis = timestamp_millis % 1000;
    let days = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = day_seconds / 3_600;
    let minute = (day_seconds % 3_600) / 60;
    let second = day_seconds % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

pub(crate) fn civil_from_days(days_since_epoch: i64) -> (i64, i64, i64) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    (year, month, day)
}

fn run_vector_sink(address: String, receiver: Receiver<Vec<u8>>) {
    let mut stream: Option<TcpStream> = None;
    let mut backoff = Duration::from_millis(100);
    while let Ok(line) = receiver.recv() {
        while stream.is_none() {
            match connect_vector(&address) {
                Ok(connection) => {
                    stream = Some(connection);
                    backoff = Duration::from_millis(100);
                }
                Err(error) => {
                    log::debug!("cannot connect to Vector at {address}: {error}");
                    thread::sleep(backoff);
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            }
        }
        if let Some(connection) = &mut stream
            && let Err(error) = connection.write_all(&line)
        {
            log::debug!("cannot write event to Vector at {address}: {error}");
            stream = None;
            thread::sleep(backoff);
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }
}

fn connect_vector(address: &str) -> io::Result<TcpStream> {
    let mut last_error = None;
    for socket_address in address.to_socket_addrs()? {
        match TcpStream::connect_timeout(&socket_address, Duration::from_secs(2)) {
            Ok(stream) => {
                stream.set_write_timeout(Some(Duration::from_secs(2)))?;
                return Ok(stream);
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Vector address resolved to no endpoints",
        )
    }))
}

#[derive(Debug, PartialEq, Eq)]
struct VectorHttpEndpoint {
    secure: bool,
    host: String,
    host_header: String,
    port: u16,
    path: String,
}

fn parse_vector_http_url(url: &str) -> io::Result<VectorHttpEndpoint> {
    let (secure, rest, default_port) = if let Some(rest) = url.strip_prefix("http://") {
        (false, rest, 80)
    } else if let Some(rest) = url.strip_prefix("https://") {
        (true, rest, 443)
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Vector HTTP URL must use http:// or https://",
        ));
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Vector HTTP URL must have a host and cannot include credentials",
        ));
    }

    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let close = bracketed.find(']').ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "malformed IPv6 host in Vector URL",
            )
        })?;
        let host = &bracketed[..close];
        let after = &bracketed[close + 1..];
        let port = if after.is_empty() {
            default_port
        } else {
            after
                .strip_prefix(':')
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "malformed Vector URL port")
                })?
                .parse::<u16>()
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid Vector URL port")
                })?
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid IPv6 host in Vector URL",
            ));
        }
        (host.to_string(), port)
    } else {
        let mut pieces = authority.split(':');
        let host = pieces.next().unwrap_or_default();
        let port = match (pieces.next(), pieces.next()) {
            (None, None) => default_port,
            (Some(port), None) => port.parse::<u16>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid Vector URL port")
            })?,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "IPv6 Vector URL hosts must be enclosed in brackets",
                ));
            }
        };
        if host.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Vector HTTP URL must have a host",
            ));
        }
        (host.to_string(), port)
    };
    if port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Vector URL port must be greater than zero",
        ));
    }

    let remainder = &rest[authority_end..];
    let path_and_query = remainder.split('#').next().unwrap_or_default();
    let path = if path_and_query.is_empty() {
        "/".to_string()
    } else if path_and_query.starts_with('?') {
        format!("/{path_and_query}")
    } else {
        path_and_query.to_string()
    };

    Ok(VectorHttpEndpoint {
        secure,
        host,
        host_header: authority.to_string(),
        port,
        path,
    })
}

pub(crate) fn validate_vector_http_url(url: &str) -> Result<(), String> {
    parse_vector_http_url(url)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

fn run_vector_http_sink(settings: VectorHttp, receiver: Receiver<Vec<u8>>) {
    let endpoint = match parse_vector_http_url(&settings.url) {
        Ok(endpoint) => endpoint,
        Err(error) => {
            log::error!("invalid Vector HTTP URL {}: {error}", settings.url);
            return;
        }
    };
    let tls_config = if endpoint.secure {
        match vector_http_tls_config() {
            Ok(config) => Some(config),
            Err(error) => {
                log::error!("cannot initialize TLS for Vector HTTP output: {error}");
                return;
            }
        }
    } else {
        None
    };
    let mut backoff = Duration::from_millis(100);

    loop {
        let first = match receiver.recv() {
            Ok(line) => line,
            Err(_) => return,
        };
        let mut batch = first;
        let mut lines = 1;
        let mut disconnected = false;
        let deadline = Instant::now() + settings.flush_interval;
        while lines < settings.batch_size {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match receiver.recv_timeout(remaining) {
                Ok(line) => {
                    batch.extend_from_slice(&line);
                    lines += 1;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => break,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            }
        }

        loop {
            let result = send_vector_http_batch(&endpoint, tls_config.as_ref(), &settings, &batch);
            match result {
                Ok(()) => {
                    backoff = Duration::from_millis(100);
                    break;
                }
                Err(error) => {
                    log::warn!(
                        "cannot send Vector HTTP batch to {}: {error}; retrying in {backoff:?}",
                        settings.url
                    );
                    thread::sleep(backoff);
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            }
        }
        if disconnected {
            return;
        }
    }
}

/// GETs `url` (http or https, verified against the system roots) and returns
/// the body, refusing bodies over `limit` bytes and non-2xx statuses.
pub(crate) fn http_get(url: &str, limit: usize) -> io::Result<Vec<u8>> {
    static TLS: std::sync::OnceLock<Result<Arc<ClientConfig>, String>> = std::sync::OnceLock::new();
    let endpoint = parse_vector_http_url(url)?;
    let address = (endpoint.host.as_str(), endpoint.port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "host resolved to no addresses"))?;
    let mut tcp = TcpStream::connect_timeout(&address, Duration::from_secs(10))?;
    tcp.set_read_timeout(Some(Duration::from_secs(30)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(10)))?;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: owl/{}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        endpoint.path,
        endpoint.host_header,
        env!("CARGO_PKG_VERSION")
    );
    if !endpoint.secure {
        tcp.write_all(request.as_bytes())?;
        return crate::central::read_http_response(tcp, limit);
    }
    let tls = TLS
        .get_or_init(|| vector_http_tls_config().map_err(|error| error.to_string()))
        .clone()
        .map_err(io::Error::other)?;
    let server_name = endpoint
        .host
        .parse::<IpAddr>()
        .map(|address| ServerName::IpAddress(address.into()))
        .or_else(|_| ServerName::try_from(endpoint.host.clone()).map_err(|_| ()))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name"))?;
    let connection = ClientConnection::new(tls, server_name).map_err(invalid_data)?;
    let mut stream = StreamOwned::new(connection, tcp);
    stream.write_all(request.as_bytes())?;
    stream.flush()?;
    crate::central::read_http_response(stream, limit)
}

pub(crate) fn script_http_request(
    method: &str,
    url: &str,
    body: &[u8],
    headers: &[(String, String)],
) -> io::Result<Vec<u8>> {
    const MAX_REQUEST_BODY: usize = 1024 * 1024;
    const MAX_HEADERS: usize = 64;
    const MAX_HEADER_BYTES: usize = 16 * 1024;
    const MAX_RESPONSE_BODY: usize = 64 * 1024;
    const IO_TIMEOUT: Duration = Duration::from_secs(3);

    if method.is_empty()
        || method.len() > 32
        || !method
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid HTTP method",
        ));
    }
    if body.len() > MAX_REQUEST_BODY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "script HTTP request body exceeds 1 MiB",
        ));
    }
    if headers.len() > MAX_HEADERS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "script HTTP request has too many headers",
        ));
    }
    let header_bytes = headers
        .iter()
        .map(|(name, value)| name.len().saturating_add(value.len()).saturating_add(4))
        .sum::<usize>();
    if header_bytes > MAX_HEADER_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "script HTTP request headers exceed 16 KiB",
        ));
    }
    let endpoint = parse_vector_http_url(url)?;
    if endpoint.path.bytes().any(|byte| byte.is_ascii_control())
        || endpoint
            .host_header
            .bytes()
            .any(|byte| byte.is_ascii_control())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "script HTTP URL contains control characters",
        ));
    }
    for (name, value) in headers {
        let valid_name = !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte));
        let valid_value = !value
            .bytes()
            .any(|byte| byte.is_ascii_control() && byte != b'\t');
        if !valid_name || !valid_value {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid script HTTP header",
            ));
        }
        if matches!(
            name.to_ascii_lowercase().as_str(),
            "host" | "content-length" | "transfer-encoding" | "connection"
        ) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("script HTTP header {name} is managed by owl"),
            ));
        }
    }

    let address = (endpoint.host.as_str(), endpoint.port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "host resolved to no addresses"))?;
    let tcp = TcpStream::connect_timeout(&address, IO_TIMEOUT)?;
    tcp.set_read_timeout(Some(IO_TIMEOUT))?;
    tcp.set_write_timeout(Some(IO_TIMEOUT))?;
    if !endpoint.secure {
        return run_script_http_request(tcp, method, &endpoint, body, headers, MAX_RESPONSE_BODY);
    }

    static TLS: std::sync::OnceLock<Result<Arc<ClientConfig>, String>> = std::sync::OnceLock::new();
    let tls = TLS
        .get_or_init(|| vector_http_tls_config().map_err(|error| error.to_string()))
        .clone()
        .map_err(io::Error::other)?;
    let server_name = endpoint
        .host
        .parse::<IpAddr>()
        .map(|address| ServerName::IpAddress(address.into()))
        .or_else(|_| ServerName::try_from(endpoint.host.clone()).map_err(|_| ()))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name"))?;
    let connection = ClientConnection::new(tls, server_name).map_err(invalid_data)?;
    run_script_http_request(
        StreamOwned::new(connection, tcp),
        method,
        &endpoint,
        body,
        headers,
        MAX_RESPONSE_BODY,
    )
}

fn run_script_http_request(
    mut stream: impl Read + Write,
    method: &str,
    endpoint: &VectorHttpEndpoint,
    body: &[u8],
    headers: &[(String, String)],
    response_limit: usize,
) -> io::Result<Vec<u8>> {
    write!(
        stream,
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: owl/{}\r\nContent-Length: {}\r\nConnection: close\r\n",
        endpoint.path,
        endpoint.host_header,
        env!("CARGO_PKG_VERSION"),
        body.len()
    )?;
    for (name, value) in headers {
        write!(stream, "{name}: {value}\r\n")?;
    }
    stream.write_all(b"\r\n")?;
    stream.write_all(body)?;
    stream.flush()?;
    crate::central::read_http_response(stream, response_limit)
}

fn vector_http_tls_config() -> io::Result<Arc<ClientConfig>> {
    let native_roots = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    for certificate in native_roots.certs {
        roots.add(certificate).map_err(invalid_data)?;
    }
    if roots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no native root certificates were loaded",
        ));
    }
    if !native_roots.errors.is_empty() {
        log::warn!(
            "some native certificate roots could not be loaded: {:?}",
            native_roots.errors
        );
    }
    ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(invalid_data)
        .map(|builder| Arc::new(builder.with_root_certificates(roots).with_no_client_auth()))
}

fn send_vector_http_batch(
    endpoint: &VectorHttpEndpoint,
    tls_config: Option<&Arc<ClientConfig>>,
    settings: &VectorHttp,
    body: &[u8],
) -> io::Result<()> {
    let address = (endpoint.host.as_str(), endpoint.port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "Vector HTTP host resolved to no endpoints",
            )
        })?;
    let mut tcp = TcpStream::connect_timeout(&address, Duration::from_secs(5))?;
    tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(5)))?;
    if let Some(tls_config) = tls_config {
        let server_name = endpoint
            .host
            .parse::<IpAddr>()
            .map(|address| ServerName::IpAddress(address.into()))
            .or_else(|_| ServerName::try_from(endpoint.host.clone()).map_err(|_| ()))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name"))?;
        let connection =
            ClientConnection::new(Arc::clone(tls_config), server_name).map_err(invalid_data)?;
        let mut stream = StreamOwned::new(connection, tcp);
        write_vector_http_request(&mut stream, endpoint, settings, body)
    } else {
        write_vector_http_request(&mut tcp, endpoint, settings, body)
    }
}

fn write_vector_http_request(
    stream: &mut (impl Read + Write),
    endpoint: &VectorHttpEndpoint,
    settings: &VectorHttp,
    body: &[u8],
) -> io::Result<()> {
    write!(
        stream,
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n",
        endpoint.path,
        endpoint.host_header,
        body.len()
    )?;
    for (name, value) in &settings.headers {
        write!(stream, "{name}: {value}\r\n")?;
    }
    stream.write_all(b"\r\n")?;
    stream.write_all(body)?;
    stream.flush()?;

    let mut status_line = String::new();
    BufReader::new(stream).read_line(&mut status_line)?;
    let status = status_line
        .split_ascii_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Vector HTTP status line",
            )
        })?;
    if !(200..300).contains(&status) {
        return Err(io::Error::other(format!(
            "Vector HTTP endpoint returned status {status}"
        )));
    }
    Ok(())
}

fn invalid_data(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::{Event, EventLogger, format_timestamp};
    use crate::config::{LogFormat, VectorHttp};
    use serde_json::{Map, Value};
    use std::io::{BufRead, Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;

    #[test]
    fn formats_epoch_as_rfc3339() {
        assert_eq!(format_timestamp(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_timestamp(1_700_000_000_123),
            "2023-11-14T22:13:20.123Z"
        );
    }

    #[test]
    fn vector_event_contains_expected_fields() {
        let mut fields = Map::new();
        fields.insert("accepted".to_string(), Value::Bool(true));
        let event = super::vector_event_line(
            0,
            "mysql_auth",
            "192.0.2.1:3306",
            Some("root"),
            Some("authentication"),
            fields,
            "db01",
        );
        let event: Value = serde_json::from_slice(&event).unwrap();
        assert_eq!(event["timestamp"], "1970-01-01T00:00:00.000Z");
        assert_eq!(event["message"], "authentication");
        assert_eq!(event["host"], "db01");
        assert_eq!(event["service"], "mysql");
        assert_eq!(event["event_type"], "mysql_auth");
        assert_eq!(event["src_ip"], "192.0.2.1");
        assert_eq!(event["src_port"], 3306);
        assert_eq!(event["username"], "root");
        assert_eq!(event["accepted"], true);
    }

    #[test]
    fn issued_injection_tokens_are_reported_when_seen_in_other_services() {
        use crate::lures::injection::{InjectionConfig, Injector, Placement};
        let injector = Injector::new(&InjectionConfig::for_tests(), &[0]);
        let mut body = Vec::new();
        let token = injector
            .inject(
                Placement::Robots,
                &mut body,
                "203.0.113.7:80".parse().unwrap(),
                "/robots.txt",
                None,
                false,
            )
            .unwrap()
            .token;
        let path =
            std::env::temp_dir().join(format!("owl-injection-events-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let logger = EventLogger::new(Some(&path), LogFormat::Vector, "h".into(), None, None)
            .unwrap()
            .with_token_scanner(injector.store());
        let command = format!("curl -s http://x/api/v1/session/verify?t={token}");
        logger.record_with(
            "ssh_command",
            "198.51.100.9:5555",
            Some("root"),
            Some(&command),
            Map::from_iter([("command".to_string(), Value::String(command.clone()))]),
        );
        logger.record("ssh_command", "198.51.100.9:5555", Some("root"), Some("ls"));
        let events: Vec<Value> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let _ = std::fs::remove_file(&path);
        assert_eq!(events.len(), 3);
        let seen = &events[1];
        assert_eq!(seen["event_type"], "injection_token_seen");
        assert_eq!(seen["service"], "ssh");
        assert_eq!(seen["seen_in_event"], "ssh_command");
        assert_eq!(seen["injection_token"], Value::String(token));
        assert_eq!(seen["injection_issued_peer"], "203.0.113.7:80");
        assert_eq!(seen["injection_issued_path"], "/robots.txt");
        assert_eq!(seen["injection_same_ip"], false);
        assert_eq!(seen["src_ip"], "198.51.100.9");
        assert_eq!(seen["username"], "root");
    }

    #[test]
    fn http_service_label_tracks_tls() {
        for (tls, expected) in [(false, "http"), (true, "https")] {
            let fields = Map::from_iter([("tls".to_string(), Value::Bool(tls))]);
            let event: Value = serde_json::from_slice(&super::vector_event_line(
                0,
                "http_request",
                "127.0.0.1:8080",
                None,
                None,
                fields,
                "webhost",
            ))
            .unwrap();
            assert_eq!(event["service"], expected);
        }
    }

    #[test]
    fn optional_honeypots_are_labelled_by_prefix() {
        for (kind, expected) in [
            ("telnet_auth", "telnet"),
            ("telnet_command", "telnet"),
            ("telnet_download", "telnet"),
            ("dns_query", "dns"),
            ("dns_axfr", "dns"),
            ("docker_request", "docker"),
            ("docker_container_create", "docker"),
            ("redis_command", "redis"),
            ("jupyter_request", "jupyter"),
            ("ray_request", "ray"),
            ("ray_job_submit", "ray"),
            ("ssh_upload", "ssh"),
            ("ssh_port_forward", "ssh"),
            ("auth_password", "ssh"),
        ] {
            let event: Value = serde_json::from_slice(&super::vector_event_line(
                0,
                kind,
                "127.0.0.1:2375",
                None,
                None,
                Map::new(),
                "sensor",
            ))
            .unwrap();
            assert_eq!(event["service"], expected, "{kind}");
        }
    }

    #[test]
    fn mail_services_are_labelled_by_prefix_or_explicit_field() {
        for (kind, fields, expected) in [
            ("smtp_connect", Map::new(), "smtp"),
            ("imap_auth", Map::new(), "imap"),
            (
                "imap_auth",
                Map::from_iter([("service".to_string(), Value::from("imaps"))]),
                "imaps",
            ),
        ] {
            let event: Value = serde_json::from_slice(&super::vector_event_line(
                0,
                kind,
                "127.0.0.1:25",
                None,
                None,
                fields,
                "mx",
            ))
            .unwrap();
            assert_eq!(event["service"], expected);
        }
    }

    #[test]
    fn legacy_event_shape_is_unchanged() {
        let event = Event {
            timestamp: 1,
            kind: "ssh_connect",
            peer: "127.0.0.1:22",
            username: None,
            detail: None,
        };
        let value = serde_json::to_value(event).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 5);
        assert_eq!(value["timestamp"], 1);
        assert_eq!(value["kind"], "ssh_connect");
        assert_eq!(value["peer"], "127.0.0.1:22");
    }

    #[test]
    fn vector_sink_sends_a_json_line_over_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let receiver = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            std::io::BufReader::new(stream)
                .read_line(&mut line)
                .unwrap();
            line
        });
        let logger = EventLogger::new(
            None,
            LogFormat::Vector,
            "test-host".to_string(),
            Some(address.to_string()),
            None,
        )
        .unwrap();
        logger.record("ssh_connect", "127.0.0.1:12345", None, None);
        drop(logger);
        let line = receiver.join().unwrap();
        let event: Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(event["event_type"], "ssh_connect");
        assert_eq!(event["service"], "ssh");
        assert_eq!(event["src_port"], 12345);
    }

    #[test]
    fn parses_vector_http_urls_with_ports_paths_queries_and_ipv6() {
        assert_eq!(
            super::parse_vector_http_url("http://vector.example.test:9000/events?source=owl")
                .unwrap(),
            super::VectorHttpEndpoint {
                secure: false,
                host: "vector.example.test".into(),
                host_header: "vector.example.test:9000".into(),
                port: 9000,
                path: "/events?source=owl".into(),
            }
        );
        let endpoint = super::parse_vector_http_url("https://[::1]/ingest").unwrap();
        assert_eq!(endpoint.host, "::1");
        assert_eq!(endpoint.port, 443);
        assert_eq!(endpoint.path, "/ingest");
        assert_eq!(
            super::parse_vector_http_url("http://host?source=owl")
                .unwrap()
                .path,
            "/?source=owl"
        );
        for invalid in [
            "ftp://vector.example.test",
            "http://user@vector.example.test",
            "http://vector.example.test:bad",
            "https://[::1",
        ] {
            assert!(super::parse_vector_http_url(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn vector_http_sink_posts_batched_ndjson_to_local_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = std::io::BufReader::new(stream);
            let mut request = String::new();
            let mut content_length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                if let Some(value) = line
                    .strip_prefix("Content-Length:")
                    .or_else(|| line.strip_prefix("content-length:"))
                {
                    content_length = value.trim().parse::<usize>().unwrap();
                }
                request.push_str(&line);
            }
            let mut body = vec![0; content_length];
            reader.read_exact(&mut body).unwrap();
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .unwrap();
            (request, String::from_utf8(body).unwrap())
        });
        let logger = EventLogger::new(
            None,
            LogFormat::Legacy,
            "http-test".into(),
            None,
            Some(VectorHttp {
                url: format!("http://{address}/ingest"),
                headers: vec![("X-Token".into(), "test-token".into())],
                batch_size: 2,
                flush_interval: Duration::from_secs(2),
            }),
        )
        .unwrap();
        logger.record("ssh_connect", "127.0.0.1:2222", None, None);
        logger.record("mysql_connect", "127.0.0.1:3306", Some("root"), None);
        drop(logger);

        let (request, body) = server.join().unwrap();
        assert!(request.starts_with("POST /ingest HTTP/1.1\r\n"));
        assert!(request.contains("Content-Type: application/x-ndjson\r\n"));
        assert!(request.contains("X-Token: test-token\r\n"));
        assert_eq!(body.lines().count(), 2);
        let events: Vec<Value> = body
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events[0]["event_type"], "ssh_connect");
        assert_eq!(events[1]["event_type"], "mysql_connect");
        assert_eq!(events[1]["username"], "root");
    }
}
