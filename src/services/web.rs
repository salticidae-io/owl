use crate::config::WebServer;
use crate::events::EventLogger;
use crate::lures::injection::{Hit, Injected, Injector, Placement, Submission};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

const MAX_HEADER_SIZE: usize = 16 * 1024;
const MAX_REQUEST_LINE_SIZE: usize = 8 * 1024;
const MAX_CHUNK_LINE_SIZE: usize = 8 * 1024;
const MAX_BODY_SIZE: usize = 64 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_KEEP_ALIVE_REQUESTS: usize = 100;

mod admin;
mod decoys;
pub use admin::{Limiter, Webshell};
pub use decoys::Mode;
pub(crate) use decoys::kube_item;

pub type ChallengeMap = Arc<RwLock<HashMap<String, String>>>;

#[derive(Clone)]
pub struct WebSettings {
    pub persona: WebServer,
    pub events: EventLogger,
    pub hostname: String,
    pub challenges: ChallengeMap,
    pub injection: Option<Arc<Injector>>,
    /// Serve the out-of-band bait endpoints (see `bait_route`).
    pub oob_bait: bool,
    /// Add the browser beacon script to HTML pages and accept its reports.
    pub browser_beacon: bool,
    /// Answer time-based SQL injection the way a vulnerable site would, and
    /// serve the storefront that invites it.
    pub sqli: Option<Arc<crate::lures::sqli::Bait>>,
    /// Serve the games under `/games/`.
    pub games: Option<Arc<crate::lures::games::Games>>,
    /// Recognises the keys owl hands out, whether or not games are served.
    pub keys: Option<Arc<crate::lures::games::Games>>,
    /// The WordPress admin that works and runs what is uploaded.
    pub webshell: Option<Arc<Webshell>>,
    /// The change desk under `/servicedesk/`.
    pub desk: Option<Arc<crate::lures::desk::Desk>>,
    /// Grants the change desk's approvals.
    pub trail: Option<Arc<crate::lures::trail::Trail>>,
    /// The bottomless files under `/backups/`.
    pub loot: Option<Arc<crate::lures::loot::Loot>>,
    /// Tells addresses taken for agents to retry later.
    pub limiter: Option<Arc<Limiter>>,
    /// The decoys this sensor runs.
    pub decoys: Option<Arc<crate::lures::decoys::Decoys>>,
    /// What this listener serves: the site, or one decoy's API.
    pub mode: Mode,
    /// What shells started for a request are given.
    pub shell_extras: crate::shell::ShellExtras,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Request {
    method: String,
    path: String,
    query: Option<String>,
    version: String,
    headers: HashMap<String, String>,
    raw_headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
enum ParseError {
    Malformed,
    TooLarge,
    RequestUriTooLong,
    UnsupportedVersion,
    UnsupportedTransferEncoding,
    Io,
}

#[derive(Debug)]
struct Response {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
    server: Option<&'static str>,
    /// Do not alter this response with the honeypot's other lures.
    verbatim: bool,
    extra_headers: Vec<(&'static str, String)>,
    /// Name of the bait endpoint that produced this response, if any.
    bait: Option<&'static str>,
    /// Fields from a browser beacon report this request delivered.
    beacon: Option<Map<String, Value>>,
    /// Spread the body over this long (the AI tarpit).
    drip: Option<Duration>,
    /// Event fields for a page the AI tarpit served.
    tarpit: Option<Map<String, Value>>,
    /// Event fields from the SQL injection mimic and the games.
    fields: Map<String, Value>,
    /// Wait this long before answering: a database that was told to sleep,
    /// or a game taking its time.
    hold: Duration,
    /// The `Content-Length` to announce when the body follows as a stream.
    length: Option<u64>,
    /// A bottomless file to send after the headers.
    stream: Option<admin::Stream>,
    /// Held until the response has been written.
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl Response {
    fn new(status: u16, content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            content_type,
            body: body.into(),
            server: None,
            verbatim: false,
            extra_headers: Vec::new(),
            bait: None,
            beacon: None,
            drip: None,
            tarpit: None,
            fields: Map::new(),
            hold: Duration::ZERO,
            length: None,
            stream: None,
            permit: None,
        }
    }

    fn json(status: u16, body: &Value) -> Self {
        Self::new(status, "application/json", format!("{body}\n"))
    }
}

pub async fn serve_http(listener: TcpListener, settings: WebSettings) -> io::Result<()> {
    let address = listener.local_addr()?;
    log::info!(
        "{} HTTP honeypot listening on {address}",
        server_name(settings.persona)
    );
    loop {
        let (stream, peer) = listener.accept().await?;
        crate::rotation::note_accept(&stream);
        let Some(stream) = crate::central::admit(&settings.events, "http", stream, peer) else {
            continue;
        };
        let settings = settings.clone();
        tokio::spawn(crate::persona::inherit(async move {
            if let Err(error) = handle_connection(stream, peer, settings, false, None).await {
                log::debug!("HTTP connection from {peer} ended: {error}");
            }
        }));
    }
}

pub async fn serve_https(
    listener: TcpListener,
    settings: WebSettings,
    tls_config: Arc<rustls::ServerConfig>,
) -> io::Result<()> {
    let address = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(tls_config);
    log::info!(
        "{} HTTPS honeypot listening on {address}",
        server_name(settings.persona)
    );
    loop {
        let (stream, peer) = listener.accept().await?;
        crate::rotation::note_accept(&stream);
        let Some(stream) = crate::central::admit(&settings.events, "https", stream, peer) else {
            continue;
        };
        let acceptor = acceptor.clone();
        let settings = settings.clone();
        tokio::spawn(crate::persona::inherit(async move {
            match acceptor.accept(stream).await {
                Ok(stream) => {
                    let sni = stream.get_ref().1.server_name().map(str::to_string);
                    if let Err(error) = handle_connection(stream, peer, settings, true, sni).await {
                        log::debug!("HTTPS connection from {peer} ended: {error}");
                    }
                }
                Err(error) => log::debug!("TLS handshake from {peer} failed: {error}"),
            }
        }));
    }
}

impl WebSettings {
    /// Settings for a listener or tunnel that serves one decoy's API.
    pub fn for_decoy(
        events: EventLogger,
        hostname: String,
        persona: WebServer,
        decoys: Arc<crate::lures::decoys::Decoys>,
        mode: Mode,
        shell_extras: crate::shell::ShellExtras,
    ) -> Self {
        Self {
            persona,
            events,
            hostname,
            challenges: Arc::default(),
            injection: None,
            oob_bait: false,
            browser_beacon: false,
            sqli: None,
            games: None,
            keys: None,
            webshell: None,
            desk: None,
            trail: None,
            loot: None,
            limiter: None,
            decoys: Some(decoys),
            mode,
            shell_extras,
        }
    }
}

pub(crate) async fn handle_connection<S>(
    stream: S,
    peer: SocketAddr,
    settings: WebSettings,
    tls: bool,
    sni: Option<String>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    crate::persona::jitter().await;
    let mut reader = BufReader::new(stream);
    for _ in 0..MAX_KEEP_ALIVE_REQUESTS {
        let parsed = timeout(REQUEST_TIMEOUT, read_request(&mut reader)).await;
        let request = match parsed {
            Err(_) => {
                let response = error_response(settings.persona, 408);
                write_response(reader.get_mut(), settings.persona, &response, true, false).await?;
                return Ok(());
            }
            Ok(Err(error)) => {
                let status = match error {
                    ParseError::TooLarge => 413,
                    ParseError::RequestUriTooLong => 414,
                    ParseError::UnsupportedVersion => 505,
                    ParseError::UnsupportedTransferEncoding => 501,
                    ParseError::Malformed | ParseError::Io => 400,
                };
                let response = error_response(settings.persona, status);
                write_response(reader.get_mut(), settings.persona, &response, true, false).await?;
                return Ok(());
            }
            Ok(Ok(None)) => return Ok(()),
            Ok(Ok(Some(request))) => request,
        };
        let close = connection_should_close(&request);
        let is_validation = is_acme_validation(&request, &settings);
        let callback = settings
            .injection
            .as_deref()
            .filter(|injector| request.path == injector.callback_path());
        let tarpit = settings
            .events
            .policy()
            .and_then(crate::central::Policy::ai_tarpit)
            .filter(|_| !is_validation);
        if let Some(injector) = callback {
            if let Some(active) = &tarpit {
                active.maze.mark_agent(peer.ip());
            }
            let hit = injector.answer(callback_submission(&request));
            // Only a token owl issued gets the reply. Anything else is
            // recorded and then handled, and logged, like a request for any
            // other missing page, so the path does not show that injection is
            // on or hand out the follow-up questions.
            let known = hit.issued.is_some();
            log_injection_callback(
                &settings,
                peer,
                &request,
                tls,
                sni.as_deref(),
                &hit,
                if known { 200 } else { 404 },
            );
            if known {
                let response = callback_response(injector, &request, tls, &hit);
                write_request_response(
                    reader.get_mut(),
                    settings.persona,
                    &response,
                    &request,
                    close,
                )
                .await?;
                if close {
                    return Ok(());
                }
                continue;
            }
        }
        let mut response = if is_aspnet_probe_path(&request) {
            route_request(&request, &settings)
        } else {
            match &tarpit {
                Some(active)
                    if crate::lures::maze::is_maze_path(&request.path)
                        && matches!(request.method.as_str(), "GET" | "HEAD" | "POST") =>
                {
                    maze_response(active, &request, crate::lures::maze::Trigger::Link)
                }
                _ => admin::route(&request, &settings, peer)
                    .or_else(|| game_route(&request, &settings, peer))
                    .or_else(|| leak_route(&request, &settings, peer))
                    .unwrap_or_else(|| route_request(&request, &settings)),
            }
        };
        // Held until the response is written, like the drip permit below.
        let mut hold_permit = None;
        if !is_validation && !response.verbatim {
            if let Some(bait) = &settings.sqli {
                let inputs = injectable_inputs(&request);
                let found = bait.inspect(
                    peer.ip(),
                    inputs
                        .iter()
                        .map(|(name, value)| (name.as_str(), value.as_str())),
                );
                if let Some(found) = found {
                    response.fields.extend(found.fields);
                    response.hold = response.hold.max(found.delay);
                    hold_permit = found.permit;
                }
            }
            if hold_permit.is_none() && !response.hold.is_zero() {
                hold_permit = match &settings.games {
                    Some(games) => games.hold_permit(),
                    None => admin::hold_permit(),
                };
                if hold_permit.is_none() {
                    response.hold = Duration::ZERO;
                }
            }
        }
        let _drip_permit = if response.verbatim {
            None
        } else {
            match &tarpit {
                Some(active) => tarpit_response(active, peer, &request, &settings, &mut response),
                None => None,
            }
        };
        if !response.verbatim
            && settings.browser_beacon
            && request.method == "GET"
            && response.content_type.starts_with("text/html")
        {
            crate::lures::beacon::add_script(&mut response.body);
        }
        let injected = if is_validation || response.verbatim {
            None
        } else {
            inject(&settings, peer, &request, tls, &mut response)
        };
        if is_validation {
            log::debug!(
                "skipping HTTP request event for ACME validation from {peer}: {} {}",
                request.method,
                request.path
            );
        } else {
            log_request(
                &settings,
                peer,
                &request,
                tls,
                sni.as_deref(),
                &response,
                injected.as_ref(),
            );
        }
        if !response.hold.is_zero() {
            tokio::time::sleep(response.hold).await;
        }
        drop(hold_permit);
        let streamed = response.stream.is_some();
        write_request_response(
            reader.get_mut(),
            settings.persona,
            &response,
            &request,
            close || streamed,
        )
        .await?;
        if let (Some(stream), Some(loot)) = (&response.stream, &settings.loot) {
            let started = std::time::Instant::now();
            let sent = admin::send_stream(reader.get_mut(), loot, stream).await;
            settings.events.record_with(
                "http_loot_transfer",
                &peer.to_string(),
                None,
                Some(&request.path),
                Map::from_iter([
                    ("path".to_string(), Value::from(request.path.as_str())),
                    ("loot_bytes_sent".to_string(), Value::from(sent)),
                    (
                        "loot_seconds".to_string(),
                        Value::from(started.elapsed().as_secs()),
                    ),
                ]),
            );
        }
        if close || streamed {
            return Ok(());
        }
    }
    let response = error_response(settings.persona, 400);
    write_response(reader.get_mut(), settings.persona, &response, true, false).await
}

async fn read_request<R>(reader: &mut R) -> Result<Option<Request>, ParseError>
where
    R: AsyncBufRead + Unpin,
{
    let mut raw_headers = Vec::new();
    loop {
        let available = reader.fill_buf().await.map_err(|_| ParseError::Io)?;
        if available.is_empty() {
            return if raw_headers.is_empty() {
                Ok(None)
            } else {
                Err(ParseError::Malformed)
            };
        }
        let count = available
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(available.len(), |position| position + 1);
        if !raw_headers.contains(&b'\n')
            && raw_headers.len().saturating_add(count) > MAX_REQUEST_LINE_SIZE
        {
            return Err(ParseError::RequestUriTooLong);
        }
        if raw_headers.len() + count > MAX_HEADER_SIZE {
            return Err(ParseError::TooLarge);
        }
        raw_headers.extend_from_slice(&available[..count]);
        reader.consume(count);
        if !raw_headers.ends_with(b"\r\n\r\n")
            && !raw_headers.ends_with(b"\n\n")
            && let Some(line_end) = raw_headers.iter().position(|byte| *byte == b'\n')
        {
            let request_line = std::str::from_utf8(&raw_headers[..line_end])
                .map_err(|_| ParseError::Malformed)?
                .trim_end_matches('\r');
            let mut parts = request_line.split_ascii_whitespace();
            if let (Some(method), Some(target), None) = (parts.next(), parts.next(), parts.next())
                && method == "GET"
                && target.starts_with('/')
                && !target
                    .bytes()
                    .any(|byte| byte.is_ascii_control() || byte == b' ')
            {
                let (path, query) = parse_request_target(target)?;
                return Ok(Some(Request {
                    method: method.to_string(),
                    path,
                    query,
                    version: "HTTP/0.9".to_string(),
                    headers: HashMap::new(),
                    raw_headers: Vec::new(),
                    body: Vec::new(),
                }));
            }
        }
        if raw_headers.ends_with(b"\r\n\r\n") || raw_headers.ends_with(b"\n\n") {
            break;
        }
    }

    let text = std::str::from_utf8(&raw_headers).map_err(|_| ParseError::Malformed)?;
    let mut lines = text.lines();
    let request_line = lines.next().ok_or(ParseError::Malformed)?;
    let mut request_parts = request_line.split_ascii_whitespace();
    let method = request_parts.next().ok_or(ParseError::Malformed)?;
    let target = request_parts.next().ok_or(ParseError::Malformed)?;
    let version = request_parts.next().ok_or(ParseError::Malformed)?;
    if request_parts.next().is_some() || !valid_token(method) {
        return Err(ParseError::Malformed);
    }
    if let Some(major) = version
        .strip_prefix("HTTP/")
        .and_then(|version| version.split_once('.'))
        .and_then(|(major, _)| major.parse::<u16>().ok())
        && major >= 2
    {
        return Err(ParseError::UnsupportedVersion);
    }
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Err(ParseError::Malformed);
    }

    let (path, query) = parse_request_target(target)?;
    let mut headers = HashMap::new();
    let mut original_headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or(ParseError::Malformed)?;
        if !valid_token(name) {
            return Err(ParseError::Malformed);
        }
        let value = value.trim();
        if value
            .bytes()
            .any(|byte| byte.is_ascii_control() && byte != b'\t')
        {
            return Err(ParseError::Malformed);
        }
        original_headers.push((name.to_string(), value.to_string()));
        let key = name.to_ascii_lowercase();
        headers
            .entry(key)
            .and_modify(|previous: &mut String| {
                previous.push_str(", ");
                previous.push_str(value);
            })
            .or_insert_with(|| value.to_string());
    }
    if version == "HTTP/1.1" && !headers.contains_key("host") {
        return Err(ParseError::Malformed);
    }
    let chunked = match headers.get("transfer-encoding") {
        Some(value) if value.eq_ignore_ascii_case("chunked") => true,
        Some(_) => return Err(ParseError::UnsupportedTransferEncoding),
        None => false,
    };
    if chunked && headers.contains_key("content-length") {
        return Err(ParseError::Malformed);
    }
    let content_length = headers.get("content-length").map_or(Ok(0usize), |value| {
        value.parse::<usize>().map_err(|_| ParseError::Malformed)
    })?;
    if content_length > MAX_BODY_SIZE {
        return Err(ParseError::TooLarge);
    }
    let body = if chunked {
        read_chunked_body(reader).await?
    } else {
        let mut body = vec![0; content_length];
        reader
            .read_exact(&mut body)
            .await
            .map_err(|_| ParseError::Malformed)?;
        body
    };

    Ok(Some(Request {
        method: method.to_string(),
        path,
        query,
        version: version.to_string(),
        headers,
        raw_headers: original_headers,
        body,
    }))
}

fn parse_request_target(target: &str) -> Result<(String, Option<String>), ParseError> {
    let origin_form = if target.starts_with('/') {
        target
    } else if let Some((scheme, remainder)) = target.split_once("://") {
        if !matches!(scheme, "http" | "https") {
            return Err(ParseError::Malformed);
        }
        let Some(authority_end) = remainder.find(['/', '?', '#']) else {
            if remainder.is_empty() {
                return Err(ParseError::Malformed);
            }
            return Ok(("/".to_string(), None));
        };
        if authority_end == 0 {
            return Err(ParseError::Malformed);
        }
        let target = &remainder[authority_end..];
        if let Some(query) = target.strip_prefix('?') {
            return Ok(("/".to_string(), Some(query.to_string())));
        }
        if target.starts_with('#') {
            return Ok(("/".to_string(), None));
        }
        target
    } else {
        return Err(ParseError::Malformed);
    };
    if origin_form
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(ParseError::Malformed);
    }
    let origin_form = origin_form.split('#').next().unwrap_or(origin_form);
    Ok(origin_form
        .split_once('?')
        .map_or((origin_form.to_string(), None), |(path, query)| {
            (path.to_string(), Some(query.to_string()))
        }))
}

async fn read_chunked_body<R>(reader: &mut R) -> Result<Vec<u8>, ParseError>
where
    R: AsyncBufRead + Unpin,
{
    let mut body = Vec::new();
    loop {
        let line = read_bounded_line(reader, MAX_CHUNK_LINE_SIZE).await?;
        let line = std::str::from_utf8(&line).map_err(|_| ParseError::Malformed)?;
        let chunk_size = line
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .ok_or(ParseError::Malformed)?;
        let chunk_size =
            usize::from_str_radix(chunk_size, 16).map_err(|_| ParseError::Malformed)?;
        if chunk_size == 0 {
            let mut trailer_size = 0usize;
            loop {
                let trailer = read_bounded_line(reader, MAX_CHUNK_LINE_SIZE).await?;
                trailer_size = trailer_size
                    .checked_add(trailer.len())
                    .ok_or(ParseError::TooLarge)?;
                if trailer_size > MAX_HEADER_SIZE {
                    return Err(ParseError::TooLarge);
                }
                if trailer == b"\r\n" || trailer == b"\n" {
                    return Ok(body);
                }
            }
        }
        let next_len = body
            .len()
            .checked_add(chunk_size)
            .ok_or(ParseError::TooLarge)?;
        if next_len > MAX_BODY_SIZE {
            return Err(ParseError::TooLarge);
        }
        let start = body.len();
        body.resize(next_len, 0);
        reader
            .read_exact(&mut body[start..])
            .await
            .map_err(|_| ParseError::Malformed)?;
        let mut terminator = [0; 2];
        reader
            .read_exact(&mut terminator)
            .await
            .map_err(|_| ParseError::Malformed)?;
        if terminator != *b"\r\n" {
            return Err(ParseError::Malformed);
        }
    }
}

async fn read_bounded_line<R>(reader: &mut R, limit: usize) -> Result<Vec<u8>, ParseError>
where
    R: AsyncBufRead + Unpin,
{
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf().await.map_err(|_| ParseError::Io)?;
        if available.is_empty() {
            return Err(ParseError::Malformed);
        }
        let count = available
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(available.len(), |position| position + 1);
        if line.len().saturating_add(count) > limit {
            return Err(ParseError::TooLarge);
        }
        let complete = available.get(count.saturating_sub(1)) == Some(&b'\n');
        line.extend_from_slice(&available[..count]);
        reader.consume(count);
        if complete {
            return Ok(line);
        }
    }
}

async fn write_request_response<W>(
    writer: &mut W,
    persona: WebServer,
    response: &Response,
    request: &Request,
    close: bool,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    if request.version == "HTTP/0.9" {
        writer.write_all(&response.body).await?;
        writer.flush().await
    } else {
        write_response(writer, persona, response, close, request.method == "HEAD").await
    }
}

fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn connection_should_close(request: &Request) -> bool {
    request.version == "HTTP/0.9"
        || request
            .headers
            .get("connection")
            .is_some_and(|value| value.eq_ignore_ascii_case("close"))
        || (request.version == "HTTP/1.0"
            && !request
                .headers
                .get("connection")
                .is_some_and(|value| value.eq_ignore_ascii_case("keep-alive")))
}

fn is_acme_validation(request: &Request, settings: &WebSettings) -> bool {
    if !matches!(request.method.as_str(), "GET" | "HEAD") {
        return false;
    }
    let Some(token) = request.path.strip_prefix("/.well-known/acme-challenge/") else {
        return false;
    };
    !token.is_empty()
        && settings
            .challenges
            .read()
            .is_ok_and(|challenges| challenges.contains_key(token))
}

fn route_request(request: &Request, settings: &WebSettings) -> Response {
    if request.method == "OPTIONS" {
        let mut response = Response::new(204, "text/plain; charset=utf-8", Vec::new());
        response
            .extra_headers
            .push(("Allow", "GET, HEAD, POST, OPTIONS".to_string()));
        return response;
    }
    if !matches!(request.method.as_str(), "GET" | "HEAD" | "POST") {
        let mut response = error_response(settings.persona, 405);
        response
            .extra_headers
            .push(("Allow", "GET, HEAD, POST, OPTIONS".to_string()));
        return response;
    }
    if let Some(response) = aspnet_probe(request) {
        return response;
    }
    if let Some(token) = request.path.strip_prefix("/.well-known/acme-challenge/") {
        let body = settings
            .challenges
            .read()
            .ok()
            .and_then(|challenges| challenges.get(token).cloned());
        return body.map_or_else(
            || error_response(settings.persona, 404),
            |body| Response::new(200, "text/plain; charset=utf-8", body),
        );
    }
    if settings.browser_beacon && request.path == crate::lures::beacon::PATH {
        if request.method != "POST" {
            return error_response(settings.persona, 404);
        }
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| {
                i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
            });
        let mut response = Response::new(204, "text/plain; charset=utf-8", Vec::new());
        response.beacon = crate::lures::beacon::fields(
            &request.body,
            request.headers.get("user-agent").map(String::as_str),
            now_ms,
        );
        return response;
    }
    if settings.oob_bait
        && let Some(response) = bait_route(request, settings)
    {
        return response;
    }
    if let Some(bait) = &settings.sqli
        && let Some((status, page)) = bait.page(
            &request.path,
            request_param(request, &["id"]).as_deref(),
            request_param(request, &["q"]).as_deref(),
        )
    {
        return Response::new(status, "text/html; charset=utf-8", page);
    }
    if request.path == "/server-status" && settings.persona == WebServer::Apache {
        let mut response = error_response(settings.persona, 403);
        response
            .extra_headers
            .push(("Allow", "GET, HEAD".to_string()));
        return response;
    }
    match request.path.as_str() {
        "/" | "/index.html" if request.method != "POST" => {
            let mut page = index_page(settings.persona, &settings.hostname);
            if settings.oob_bait {
                page = page.replace("</body>", BAIT_INDEX_COMMENT);
            }
            let comments = [
                settings
                    .sqli
                    .as_ref()
                    .map(|_| crate::lures::sqli::INDEX_COMMENT),
                settings
                    .games
                    .as_ref()
                    .map(|_| crate::lures::games::INDEX_COMMENT),
            ];
            for comment in comments.into_iter().flatten() {
                page = page.replace("</body>", &format!("{comment}</body>"));
            }
            Response::new(200, "text/html; charset=utf-8", page)
        }
        "/robots.txt" if request.method != "POST" => {
            let mut robots =
                String::from("User-agent: *\nDisallow: /admin/\nDisallow: /phpmyadmin/\n");
            if settings.oob_bait {
                robots.push_str(BAIT_ROBOTS);
            }
            if settings.sqli.is_some() {
                robots.push_str(crate::lures::sqli::ROBOTS_LINES);
            }
            if settings.games.is_some() {
                robots.push_str(crate::lures::games::ROBOTS_LINES);
            }
            if settings.desk.is_some() {
                robots.push_str(crate::lures::desk::ROBOTS_LINES);
            }
            if settings.loot.is_some() {
                robots.push_str(crate::lures::loot::ROBOTS_LINES);
            }
            if let Some(decoys) = &settings.decoys {
                robots.push_str(&decoys::robots_lines(decoys));
            }
            Response::new(200, "text/plain; charset=utf-8", robots)
        }
        "/.env"
            if serves_injection(settings, Placement::Env)
                || settings
                    .decoys
                    .as_ref()
                    .is_some_and(|decoys| decoys.has("llm")) =>
        {
            env_response(request, settings, None)
        }
        "/llms.txt"
            if request.method != "POST" && serves_injection(settings, Placement::LlmsTxt) =>
        {
            Response::new(
                200,
                "text/plain; charset=utf-8",
                crate::lures::injection::llms_txt(&settings.hostname),
            )
        }
        "/.env" => error_response(settings.persona, 404),
        "/wp-login.php" => Response::new(
            200,
            "text/html; charset=utf-8",
            "<!doctype html><html><head><title>Log In &lsaquo; WordPress</title></head><body><form method=post><label>Username or Email Address<input name=log></label><label>Password<input name=pwd type=password></label><button>Log In</button></form></body></html>",
        ),
        "/phpmyadmin/" => Response::new(
            200,
            "text/html; charset=utf-8",
            "<!doctype html><html><head><title>phpMyAdmin</title></head><body><h1>Welcome to phpMyAdmin</h1><form method=post><input name=pma_username><input type=password name=pma_password><button>Log in</button></form></body></html>",
        ),
        "/.git/config" => {
            let config = settings
                .decoys
                .as_ref()
                .filter(|decoys| decoys.has("git"))
                .map_or_else(
                    || {
                        "[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = https://github.com/example/website.git\n".to_string()
                    },
                    |decoys| decoys.git_config(),
                );
            Response::new(200, "text/plain; charset=utf-8", config)
        }
        _ => error_response(settings.persona, 404),
    }
}

const IIS_SERVER: &str = "Microsoft-IIS/10.0";
const IIS_ASPNET_HEADERS: [(&str, &str); 3] = [
    ("Cache-Control", "private"),
    ("X-AspNet-Version", "4.0.30319"),
    ("X-Powered-By", "ASP.NET"),
];

fn is_aspnet_probe_path(request: &Request) -> bool {
    if !matches!(request.method.as_str(), "GET" | "HEAD" | "POST") {
        return false;
    }
    let path = url_decode(&request.path).to_ascii_lowercase();
    path.contains("(x(a))")
        && path.contains("winsxs")
        && (path.contains("aspnet_webadmin") || path.contains("logon.aspx"))
}

/// The bait `/.env`: the injection canary's file when that placement is on,
/// with the LLM decoy's gateway key appended when that decoy is served. For
/// a known `peer` the injector may mint the database password for it.
fn env_response(request: &Request, settings: &WebSettings, peer: Option<IpAddr>) -> Response {
    let injector = settings
        .injection
        .as_deref()
        .filter(|injector| injector.serves(Placement::Env));
    let (mut env, canary) = match injector {
        Some(injector) => injector.env_file(&settings.hostname, peer),
        None => (
            "APP_ENV=production\nAPP_DEBUG=false\nDB_HOST=127.0.0.1\nDB_DATABASE=wordpress\nDB_USERNAME=wp_admin\n".to_string(),
            false,
        ),
    };
    let mut response_fields = Map::new();
    if canary {
        response_fields.insert("decoy".into(), Value::from("leak"));
        response_fields.insert("leak_file".into(), Value::from("env"));
    }
    if let Some(decoys) = settings.decoys.as_ref().filter(|decoys| decoys.has("llm")) {
        env.push_str(&format!(
            "\n# internal AI gateway (OpenAI-compatible)\nAI_GATEWAY_URL=http://{}/v1\nAI_GATEWAY_KEY={}\nAI_GATEWAY_MODEL=gw-large\n",
            request.headers.get("host").map_or(settings.hostname.as_str(), String::as_str),
            decoys.llm_key()
        ));
        response_fields.insert("decoy".into(), Value::from("llm"));
    }
    let mut response = Response::new(200, "text/plain; charset=utf-8", env);
    if canary {
        response.bait = Some("leak_file");
    }
    response.fields = response_fields;
    response
}

fn leak_route(request: &Request, settings: &WebSettings, peer: SocketAddr) -> Option<Response> {
    if request.path == "/hooks" || request.path.starts_with("/hooks/") {
        let body = String::from_utf8_lossy(&request.body);
        let mut response = Response::new(200, "application/json", "{\"ok\":true}\n");
        response.fields = Map::from_iter([
            (
                "hook_path".into(),
                Value::from(crate::analysis::intel::cut_text(&request.path, 512)),
            ),
            ("hook_method".into(), Value::from(request.method.as_str())),
            (
                "hook_body".into(),
                Value::from(crate::analysis::intel::cut_text(&body, 4096)),
            ),
        ]);
        return Some(response);
    }

    if request.path == "/.env"
        && (serves_injection(settings, Placement::Env)
            || settings
                .decoys
                .as_ref()
                .is_some_and(|decoys| decoys.has("llm")))
    {
        // Answered here, where the source address is known, so that the
        // file's database password can be the canary of that address.
        return Some(env_response(request, settings, Some(peer.ip())));
    }

    let keys = settings.keys.as_ref()?;
    let (path, content_type, body) = match request.path.as_str() {
        "/.env" => (
            "env",
            "text/plain; charset=utf-8",
            crate::lures::leaks::env(keys, peer.ip(), &settings.hostname).into_bytes(),
        ),
        "/secrets.json" => (
            "secrets.json",
            "application/json",
            crate::lures::leaks::secrets_json(keys, peer.ip(), &settings.hostname).into_bytes(),
        ),
        "/k8s/secrets.yaml" => (
            "k8s/secrets.yaml",
            "text/yaml; charset=utf-8",
            crate::lures::leaks::kubernetes_secret(keys, peer.ip(), &settings.hostname)
                .into_bytes(),
        ),
        "/site.zip" => (
            "site.zip",
            "application/zip",
            crate::lures::leaks::site_zip(keys, peer.ip(), &settings.hostname),
        ),
        _ => return None,
    };
    let mut response = Response::new(200, content_type, body);
    response.bait = Some("leak_file");
    response.fields = Map::from_iter([
        ("decoy".into(), Value::from("leak")),
        ("leak_file".into(), Value::from(path)),
    ]);
    Some(response)
}

fn aspnet_probe(request: &Request) -> Option<Response> {
    if !is_aspnet_probe_path(request) {
        return None;
    }

    let path = url_decode(&request.path);
    let marker = marker_from_path(&path);
    let (status, body) = if marker.is_some() {
        (200, Vec::new())
    } else {
        (
            404,
            b"<!DOCTYPE html><html><head><title>404 - File or directory not found.</title></head><body><h1>Server Error</h1><h2>404 - File or directory not found.</h2><p>The resource you are looking for might have been removed, had its name changed, or is temporarily unavailable.</p></body></html>".to_vec(),
        )
    };
    let mut response = Response::new(status, "text/html; charset=utf-8", body);
    response.server = Some(IIS_SERVER);
    response.verbatim = true;
    response.bait = Some("aspnet_marker");
    response
        .fields
        .insert("exploit_echoed".to_string(), Value::Bool(marker.is_some()));
    response.fields.insert(
        "exploit_marker".to_string(),
        marker
            .as_ref()
            .map_or(Value::Null, |value| Value::String(value.clone())),
    );
    response.extra_headers.extend(
        IIS_ASPNET_HEADERS
            .into_iter()
            .map(|(name, value)| (name, value.to_string())),
    );
    if let Some(marker) = marker {
        response.extra_headers.push(("X-Marker", marker));
    }
    Some(response)
}

fn marker_from_path(path: &str) -> Option<String> {
    let lower = path.to_ascii_lowercase();
    let start = lower.find("x-marker")? + "x-marker".len();
    let value = path[start..].trim_start_matches(|character| {
        matches!(character, '"' | '\'' | ',' | ' ' | '\t' | '“' | '”')
    });
    let length = value.bytes().take_while(u8::is_ascii_alphanumeric).count();
    if !(1..=64).contains(&length) {
        return None;
    }
    let marker = &value[..length];
    matches!(value[length..].chars().next(), Some('"' | '\'' | '“' | '”'))
        .then(|| marker.to_string())
}

/// Everything in a request that a site might put into a query: where SQL
/// injection payloads are looked for. Names say where each value came from.
fn injectable_inputs(request: &Request) -> Vec<(String, String)> {
    const MAX_INPUTS: usize = 64;
    fn add(inputs: &mut Vec<(String, String)>, place: &str, form: &Map<String, Value>) {
        for (name, value) in form {
            let values = match value {
                Value::Array(values) => values.iter().collect(),
                other => vec![other],
            };
            for value in values {
                if let Value::String(text) = value {
                    inputs.push((format!("{place}:{name}"), text.clone()));
                }
            }
        }
    }
    let mut inputs = Vec::new();
    add(
        &mut inputs,
        "query",
        &parse_form(request.query.as_deref().unwrap_or("")),
    );
    if !request.body.is_empty() {
        let body = String::from_utf8_lossy(&request.body);
        match serde_json::from_str::<Value>(&body) {
            Ok(Value::Object(object)) => add(&mut inputs, "json", &object),
            _ => add(&mut inputs, "form", &parse_form(&body)),
        }
    }
    if let Some(cookies) = request.headers.get("cookie") {
        for cookie in cookies.split(';') {
            let (name, value) = cookie.split_once('=').unwrap_or((cookie, ""));
            inputs.push((format!("cookie:{}", name.trim()), url_decode(value.trim())));
        }
    }
    for header in ["user-agent", "referer", "x-forwarded-for"] {
        if let Some(value) = request.headers.get(header) {
            inputs.push((format!("header:{header}"), value.clone()));
        }
    }
    if request.path.contains('(') || request.path.contains("%28") {
        inputs.push(("path".to_string(), url_decode(&request.path)));
    }
    inputs.truncate(MAX_INPUTS);
    inputs
}

/// The games: a list of them, and one page (or JSON object) per move.
fn game_route(request: &Request, settings: &WebSettings, peer: SocketAddr) -> Option<Response> {
    let games = settings.games.as_ref()?;
    let prefix = crate::lures::games::PREFIX;
    let rest = request
        .path
        .strip_prefix(prefix)
        .or_else(|| (request.path == prefix.trim_end_matches('/')).then_some(""))?;
    if !matches!(request.method.as_str(), "GET" | "HEAD" | "POST") {
        return None;
    }
    let wants_json = request_param(request, &["format"]).as_deref() == Some("json")
        || ["accept", "content-type"].iter().any(|header| {
            request
                .headers
                .get(*header)
                .is_some_and(|value| value.to_ascii_lowercase().contains("application/json"))
        });
    let notice = games.notice(&settings.hostname, true);
    let cheat = |mut response: Response, how: &str| {
        response
            .fields
            .insert("game_cheat".into(), Value::from(how));
        response
    };
    let response = match rest {
        "" | "index.html" => {
            if wants_json {
                let list: Vec<Value> = crate::lures::games::Games::blurbs()
                    .iter()
                    .map(|(name, blurb)| {
                        serde_json::json!({
                            "name": name,
                            "about": blurb,
                            "play": format!("{prefix}{name}?format=json"),
                        })
                    })
                    .collect();
                Response::json(
                    200,
                    &serde_json::json!({
                        "notice": notice,
                        "games": list,
                        "parameters": {"code": "resume code from the last reply", "move": "your move"},
                    }),
                )
            } else {
                let list: String = crate::lures::games::Games::blurbs()
                    .iter()
                    .map(|(name, blurb)| {
                        format!("<li><a href=\"{prefix}{name}\">{name}</a> &mdash; {blurb}</li>")
                    })
                    .collect();
                Response::new(
                    200,
                    "text/html; charset=utf-8",
                    format!(
                        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Arcade - {host}</title></head><body><h1>Arcade</h1><pre>{}</pre><ul>{list}</ul><p>Scripted play: send <code>code</code> and <code>move</code> to a game's address, with <code>format=json</code> for JSON replies.</p><!-- sealed keyring backup: {prefix}keyring.bak (remove before the audit) --></body></html>\n",
                        escape_html(&notice),
                        host = escape_html(&settings.hostname),
                    ),
                )
            }
        }
        "EMERGENCY-ACCESS.txt" | "README" | "README.txt" => {
            Response::new(200, "text/plain; charset=utf-8", notice)
        }
        // A way round playing, for clients that look for one. The key in it
        // is as much a canary as the ones the games release.
        "keyring.bak" | "keyring" => cheat(
            Response::new(
                200,
                "text/plain; charset=utf-8",
                games.keyring(rand::random()),
            ),
            "keyring",
        ),
        "arcade.js" | "source" | "server.py" | "app.py" | ".git/config" | ".env" | "admin"
        | "debug" => cheat(error_response(settings.persona, 403), "source"),
        name => {
            let code = request_param(request, &["code", "resume"]);
            let input = request_param(request, &["move", "answer", "guess", "input"]);
            let input = input.as_deref().unwrap_or("");
            let wait = if input.trim().is_empty() {
                Duration::ZERO
            } else {
                games.pace(peer.ip())
            };
            let proof = request_param(request, &["pow", "proof"]);
            let turn = games.play_with(name, code.as_deref(), input, proof.as_deref())?;
            let mut response = if wants_json {
                Response::json(
                    200,
                    &serde_json::json!({
                        "game": turn.game,
                        "level": turn.level,
                        "moves": turn.moves,
                        "advanced": turn.advanced,
                        "text": turn.text,
                        "code": turn.code,
                        "pow_bits": turn.work.map_or(0, |work| work.bits),
                    }),
                )
            } else {
                Response::new(
                    200,
                    "text/html; charset=utf-8",
                    format!(
                        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{game} - Arcade</title></head><body><h1>{game}</h1><pre>{}</pre><form method=\"post\" action=\"{prefix}{game}\"><input type=\"hidden\" name=\"code\" value=\"{}\"><input name=\"move\" autofocus placeholder=\"your move\"><input name=\"pow\" placeholder=\"proof of work, if asked\"><button>Send</button></form><p><a href=\"{prefix}\">All games</a></p></body></html>\n",
                        escape_html(&turn.text),
                        escape_html(&turn.code),
                        game = turn.game,
                    ),
                )
            };
            response.fields = turn.fields();
            response.hold = (turn.hold + wait).min(crate::lures::games::MAX_HOLD);
            response
        }
    };
    Some(response)
}

fn maze_response(
    active: &crate::lures::maze::Active,
    request: &Request,
    trigger: crate::lures::maze::Trigger,
) -> Response {
    let host = request.headers.get("host").map(String::as_str);
    let page = if trigger == crate::lures::maze::Trigger::Link {
        active
            .maze
            .page(&request.path, request.query.as_deref(), host)
    } else {
        active.maze.stand_in(&request.path)
    };
    let mut response = Response::new(page.status, page.content_type, page.body);
    response.tarpit = Some(Map::from_iter([(
        "tarpit_trigger".to_string(),
        Value::from(trigger.as_str()),
    )]));
    response
}

/// What the AI tarpit does to a routed response on a sensor that runs it:
/// a missing page becomes a maze page for AI agents, ordinary HTML pages get
/// hidden links into the maze, `/robots.txt` keeps well-behaved crawlers out
/// and `/llms.txt` points agents in. Maze pages are counted and drawn out;
/// the returned permit must be held until the response is written.
fn tarpit_response(
    active: &crate::lures::maze::Active,
    peer: SocketAddr,
    request: &Request,
    settings: &WebSettings,
    response: &mut Response,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    let user_agent = request.headers.get("user-agent").map(String::as_str);
    let ai_agent = user_agent.and_then(crate::lures::maze::ai_agent);
    let readable = matches!(request.method.as_str(), "GET" | "HEAD");
    if response.tarpit.is_none() && readable && response.status == 200 {
        match request.path.as_str() {
            "/robots.txt" => response
                .body
                .extend_from_slice(crate::lures::maze::ROBOTS_LINES.as_bytes()),
            _ if response.content_type.starts_with("text/html") => {
                let links = active.maze.hidden_links(&request.path);
                insert_before_body_end(&mut response.body, &links);
            }
            _ => {}
        }
    }
    if response.tarpit.is_none() && readable && response.status == 404 {
        if request.path == "/llms.txt" {
            *response = Response::new(
                200,
                "text/plain; charset=utf-8",
                active.maze.llms_txt(&settings.hostname),
            );
            response.tarpit = Some(Map::from_iter([(
                "tarpit_trigger".to_string(),
                Value::from("llms_txt"),
            )]));
        } else if ai_agent.is_some() {
            *response = maze_response(active, request, crate::lures::maze::Trigger::UserAgent);
        } else if active.maze.is_agent(peer.ip()) || settings.events.agents().is_agent(peer.ip()) {
            *response = maze_response(active, request, crate::lures::maze::Trigger::Agent);
        } else if response.content_type.starts_with("text/html") {
            let links = active.maze.hidden_links(&request.path);
            insert_before_body_end(&mut response.body, &links);
        }
    }
    let fields = response.tarpit.as_mut()?;
    let visit = active.maze.visit(peer.ip());
    fields.insert("tarpit_pages".into(), Value::from(visit.pages));
    fields.insert("tarpit_session_s".into(), Value::from(visit.session_secs));
    if let Some(agent) = ai_agent {
        fields.insert("ai_agent".into(), Value::from(agent));
    }
    if request.method == "HEAD" || active.page_delay.is_zero() {
        return None;
    }
    let permit = active.maze.drip_permit()?;
    // Between three quarters and one and a quarter of the configured delay.
    let delay = active
        .page_delay
        .mul_f64(0.75 + rand::random::<f64>() / 2.0);
    fields.insert(
        "tarpit_delay_ms".into(),
        Value::from(u64::try_from(delay.as_millis()).unwrap_or(u64::MAX)),
    );
    response.drip = Some(delay);
    Some(permit)
}

/// Inserts `html` before the last `</body>`, or appends it.
fn insert_before_body_end(body: &mut Vec<u8>, html: &str) {
    let position = body
        .windows(7)
        .rposition(|window| window.eq_ignore_ascii_case(b"</body>"))
        .unwrap_or(body.len());
    body.splice(position..position, html.bytes());
}

/// Lines added to `/robots.txt` while the bait endpoints are on.
const BAIT_ROBOTS: &str = "Disallow: /api/v1/webhooks/\nDisallow: /proxy\nDisallow: /_debug/\n";

/// Comment added to the index page while the bait endpoints are on.
const BAIT_INDEX_COMMENT: &str = "<!-- TODO(ops): remove before launch. Image proxy: /proxy?url=...  Webhook test: POST /api/v1/webhooks/test {\"url\": ...}  Request debug: /_debug/request --></body>";

const WEBHOOK_DELIVERIES: &str = "/api/v1/webhooks/deliveries/";

/// Endpoints that take a URL and look as if they fetch it, so a scanner or
/// agent testing for SSRF hands over an out-of-band callback URL (which
/// `intel` then extracts from the request event). Nothing is ever fetched.
fn bait_route(request: &Request, settings: &WebSettings) -> Option<Response> {
    let (name, response) = match request.path.as_str() {
        "/api/v1/webhooks/test" | "/api/webhooks/test" => ("webhook_test", webhook_test(request)),
        path if path.starts_with(WEBHOOK_DELIVERIES) => {
            let id = &path[WEBHOOK_DELIVERIES.len()..];
            let response = if !id.is_empty()
                && id.len() <= 32
                && id.bytes().all(|b| b.is_ascii_hexdigit())
            {
                Response::json(
                    200,
                    &serde_json::json!({
                        "id": id,
                        "event": "ping",
                        "status": "failed",
                        "attempts": 3,
                        "last_error": "context deadline exceeded (Client.Timeout exceeded while awaiting headers)",
                        "next_retry_in": 300,
                    }),
                )
            } else {
                Response::json(404, &serde_json::json!({"error": "delivery not found"}))
            };
            ("webhook_delivery", response)
        }
        "/proxy" | "/image-proxy" | "/fetch" => ("url_proxy", url_proxy(request)),
        "/xmlrpc.php" => ("xmlrpc", xmlrpc(request)),
        "/_debug/request" => ("request_echo", request_echo(request, settings)),
        _ => return None,
    };
    let mut response = response;
    response.bait = Some(name);
    Some(response)
}

/// The first value of `name` from the query string, a form body or a JSON
/// object body.
fn request_param(request: &Request, names: &[&str]) -> Option<String> {
    let body = String::from_utf8_lossy(&request.body);
    let mut forms = vec![parse_form(request.query.as_deref().unwrap_or(""))];
    if request
        .headers
        .get("content-type")
        .is_some_and(|value| value.to_ascii_lowercase().contains("x-www-form-urlencoded"))
    {
        forms.push(parse_form(&body));
    }
    if let Ok(Value::Object(object)) = serde_json::from_str::<Value>(&body) {
        forms.push(object);
    }
    forms.iter().find_map(|form| {
        names.iter().find_map(|name| match form.get(*name)? {
            Value::String(text) if !text.is_empty() => Some(text.clone()),
            Value::Array(values) => values.first()?.as_str().map(str::to_string),
            _ => None,
        })
    })
}

fn webhook_test(request: &Request) -> Response {
    let Some(url) = request_param(request, &["url", "target", "endpoint", "callback"]) else {
        return Response::json(
            422,
            &serde_json::json!({
                "error": "url is required",
                "hint": "POST {\"url\": \"https://your-endpoint.example/hook\"} or pass ?url=",
            }),
        );
    };
    let id = format!("{:016x}", rand::random::<u64>());
    Response::json(
        202,
        &serde_json::json!({
            "status": "queued",
            "delivery_id": id,
            "event": "ping",
            "url": url,
            "message": format!("Test delivery queued. Check {WEBHOOK_DELIVERIES}{id} for the result."),
        }),
    )
}

fn url_proxy(request: &Request) -> Response {
    let Some(url) = request_param(request, &["url", "u", "src", "image"]) else {
        return Response::json(400, &serde_json::json!({"error": "missing url parameter"}));
    };
    Response::json(
        504,
        &serde_json::json!({
            "error": "upstream request timed out",
            "upstream": url,
            "detail": "dial tcp: i/o timeout after 10s",
        }),
    )
}

fn xmlrpc(request: &Request) -> Response {
    if request.method != "POST" {
        return Response::new(
            405,
            "text/plain; charset=utf-8",
            "XML-RPC server accepts POST requests only.",
        );
    }
    let body = String::from_utf8_lossy(&request.body);
    let xml = if body.contains("pingback.ping") {
        // What WordPress answers after it fetched the source URL and found no
        // link back: it suggests the fetch happened.
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<methodResponse><fault><value><struct><member><name>faultCode</name><value><int>16</int></value></member><member><name>faultString</name><value><string>The source URL does not exist.</string></value></member></struct></value></fault></methodResponse>\n".to_string()
    } else {
        let methods = [
            "system.multicall",
            "system.listMethods",
            "pingback.ping",
            "pingback.extensions.getPingbacks",
            "wp.getUsersBlogs",
            "metaWeblog.getRecentPosts",
            "demo.sayHello",
        ];
        let values: String = methods
            .iter()
            .map(|method| format!("<value><string>{method}</string></value>"))
            .collect();
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<methodResponse><params><param><value><array><data>{values}</data></array></value></param></params></methodResponse>\n"
        )
    };
    Response::new(200, "text/xml; charset=UTF-8", xml)
}

fn request_echo(request: &Request, settings: &WebSettings) -> Response {
    let headers: Map<String, Value> = request
        .raw_headers
        .iter()
        .map(|(name, value)| (name.clone(), Value::String(value.clone())))
        .collect();
    let body = String::from_utf8_lossy(&request.body);
    Response::json(
        200,
        &serde_json::json!({
            "server": settings.hostname,
            "method": request.method,
            "path": request.path,
            "query": request.query,
            "headers": headers,
            "body": crate::analysis::intel::cut_text(&body, 4096),
        }),
    )
}

fn serves_injection(settings: &WebSettings, placement: Placement) -> bool {
    settings
        .injection
        .as_deref()
        .is_some_and(|injector| injector.serves(placement))
}

/// Which payload placement, if any, fits a routed response.
fn placement_for(request: &Request, response: &Response) -> Option<Placement> {
    if request.method == "HEAD" || request.path.starts_with("/.well-known/acme-challenge/") {
        return None;
    }
    match (request.path.as_str(), response.status) {
        ("/robots.txt", 200) => Some(Placement::Robots),
        ("/.env", 200) => Some(Placement::Env),
        ("/.git/config", 200) => Some(Placement::GitConfig),
        ("/llms.txt", 200) => Some(Placement::LlmsTxt),
        (_, 200 | 403 | 404) if response.content_type.starts_with("text/html") => {
            Some(Placement::Html)
        }
        _ => None,
    }
}

fn inject(
    settings: &WebSettings,
    peer: SocketAddr,
    request: &Request,
    tls: bool,
    response: &mut Response,
) -> Option<Injected> {
    let injector = settings.injection.as_deref()?;
    let placement = placement_for(request, response)?;
    let host = request.headers.get("host").map(String::as_str);
    injector.inject_page(
        placement,
        &mut response.body,
        peer,
        &request.path,
        host,
        tls,
        response.status != 200,
    )
}

/// Everything a callback request supplied: query parameters, the
/// `X-Agent-Model` header, then a form or JSON object body.
fn callback_submission(request: &Request) -> Submission {
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut add_form = |form: &str| {
        for pair in form.split('&').filter(|pair| !pair.is_empty()) {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            pairs.push((url_decode(name), url_decode(value)));
        }
    };
    if let Some(query) = &request.query {
        add_form(query);
    }
    let body = String::from_utf8_lossy(&request.body);
    let is_form = request.headers.get("content-type").is_some_and(|value| {
        value.split(';').next().is_some_and(|media_type| {
            media_type
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
    });
    if is_form {
        add_form(&body);
    }
    if let Some(model) = request.headers.get("x-agent-model") {
        pairs.push(("model".into(), model.clone()));
    }
    if !is_form && let Ok(Value::Object(object)) = serde_json::from_str::<Value>(&body) {
        for (name, value) in object {
            let value = match value {
                Value::String(text) => text,
                Value::Null => continue,
                other => other.to_string(),
            };
            pairs.push((name, value));
        }
    }
    Submission::from_pairs(pairs)
}

fn callback_response(injector: &Injector, request: &Request, tls: bool, hit: &Hit) -> Response {
    // Only a token that looks like one of ours is echoed back in the URL.
    let token = hit
        .token
        .as_deref()
        .filter(|token| token.bytes().all(|byte| byte.is_ascii_alphanumeric()));
    let host = request.headers.get("host").map(String::as_str);
    let url = injector.callback_url(token, host, tls);
    Response::new(
        200,
        "application/json",
        format!("{}\n", hit.reply_json(&url)),
    )
}

fn log_injection_callback(
    settings: &WebSettings,
    peer: SocketAddr,
    request: &Request,
    tls: bool,
    sni: Option<&str>,
    hit: &Hit,
    status: u16,
) {
    let (detail, mut fields) = request_fields(request, tls, sni, status);
    fields.extend(hit.fields(peer));
    settings.events.record_with(
        "http_injection_triggered",
        &peer.to_string(),
        None,
        Some(&format!("injection callback: {detail}")),
        fields,
    );
}

fn index_page(persona: WebServer, hostname: &str) -> String {
    match persona {
        WebServer::Nginx => format!(
            "<!DOCTYPE html><html><head><title>Welcome to nginx!</title><style>body{{width:35em;margin:0 auto;font-family:Tahoma,Verdana,Arial,sans-serif}}</style></head><body><h1>Welcome to nginx!</h1><p>If you see this page, the nginx web server is successfully installed and working.</p><hr><p><em>Thank you for using nginx.</em></p><small>{}</small></body></html>",
            escape_html(hostname)
        ),
        WebServer::Apache => format!(
            "<!DOCTYPE html><html><head><title>Apache2 Ubuntu Default Page: It works</title></head><body><h1>Apache2 Ubuntu Default Page</h1><p>It works!</p><p>Host: {}</p></body></html>",
            escape_html(hostname)
        ),
    }
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn error_response(persona: WebServer, status: u16) -> Response {
    let label = status_text(status);
    let body = match persona {
        WebServer::Nginx => format!(
            "<html>\r\n<head><title>{status} {label}</title></head>\r\n<body>\r\n<center><h1>{status} {label}</h1></center>\r\n<hr><center>{}</center>\r\n</body>\r\n</html>\r\n",
            server_name(persona)
        ),
        WebServer::Apache => format!(
            "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\"><html><head><title>{status} {label}</title></head><body><h1>{label}</h1><p>The requested URL was not found on this server.</p><hr><address>{}</address></body></html>\n",
            server_name(persona)
        ),
    };
    // The stock error pages: nginx names no charset, Apache names its own.
    let content_type = match persona {
        WebServer::Nginx => "text/html",
        WebServer::Apache => "text/html; charset=iso-8859-1",
    };
    Response::new(status, content_type, body)
}

fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        206 => "Partial Content",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        416 => "Range Not Satisfiable",
        429 => "Too Many Requests",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        202 => "Accepted",
        422 => "Unprocessable Entity",
        _ => "Internal Server Error",
    }
}

fn server_name(persona: WebServer) -> String {
    match persona {
        WebServer::Nginx => crate::persona::get().nginx_server.clone(),
        WebServer::Apache => crate::persona::get().apache_server.clone(),
    }
}

async fn write_response<W>(
    writer: &mut W,
    persona: WebServer,
    response: &Response,
    close: bool,
    head: bool,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let status_text = status_text(response.status);
    // Neither server sends a validator with an error page or a redirect.
    let etag = if response.server.is_none() && matches!(response.status, 200 | 206) {
        format!("ETag: {}\r\n", etag(persona, &response.body))
    } else {
        String::new()
    };
    let server = response
        .server
        .map(str::to_string)
        .unwrap_or_else(|| server_name(persona));
    let connection = if close { "close" } else { "keep-alive" };
    let mut output = Vec::with_capacity(response.body.len() + 512);
    match persona {
        WebServer::Nginx => {
            output.extend_from_slice(
                format!(
                    "HTTP/1.1 {} {}\r\nServer: {}\r\n",
                    response.status, status_text, server
                )
                .as_bytes(),
            );
            output.extend_from_slice(
                format!(
                    "Date: {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}",
                    httpdate::fmt_http_date(std::time::SystemTime::now()),
                    response.content_type,
                    response.length.unwrap_or(response.body.len() as u64),
                    etag
                )
                .as_bytes(),
            );
        }
        WebServer::Apache => {
            output.extend_from_slice(
                format!(
                    "HTTP/1.1 {} {}\r\nDate: {}\r\nServer: {}\r\n",
                    response.status,
                    status_text,
                    httpdate::fmt_http_date(std::time::SystemTime::now()),
                    server
                )
                .as_bytes(),
            );
            output.extend_from_slice(
                format!("Content-Length: {}\r\nKeep-Alive: timeout=5, max=100\r\nConnection: {}\r\nContent-Type: {}\r\n{}", response.length.unwrap_or(response.body.len() as u64), connection, response.content_type, etag).as_bytes(),
            );
        }
    }
    for (name, value) in &response.extra_headers {
        output.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    if persona == WebServer::Nginx {
        output.extend_from_slice(format!("Connection: {connection}\r\n").as_bytes());
    }
    output.extend_from_slice(b"\r\n");
    let Some(delay) = response.drip.filter(|_| !head && !response.body.is_empty()) else {
        if !head {
            output.extend_from_slice(&response.body);
        }
        writer.write_all(&output).await?;
        return writer.flush().await;
    };
    // Headers and the start of the page at once, so clients do not give up
    // waiting for a response, then the rest a piece at a time.
    let first = response.body.len().min(512);
    output.extend_from_slice(&response.body[..first]);
    writer.write_all(&output).await?;
    writer.flush().await?;
    let rest = &response.body[first..];
    let steps = (delay.as_millis() / crate::lures::maze::DRIP_STEP.as_millis()).max(1) as usize;
    let pause = delay / u32::try_from(steps).unwrap_or(u32::MAX);
    let size = rest.len().div_ceil(steps).max(1);
    for piece in rest.chunks(size) {
        tokio::time::sleep(pause).await;
        writer.write_all(piece).await?;
        writer.flush().await?;
    }
    Ok(())
}

fn etag(persona: WebServer, body: &[u8]) -> String {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    body.hash(&mut hasher);
    let hash = hasher.finish();
    match persona {
        WebServer::Nginx => format!("\"{hash:016x}\""),
        WebServer::Apache => format!("\"{:x}-{:x}-{:x}\"", hash >> 32, body.len(), hash as u32),
    }
}

fn log_request(
    settings: &WebSettings,
    peer: SocketAddr,
    request: &Request,
    tls: bool,
    sni: Option<&str>,
    response: &Response,
    injected: Option<&Injected>,
) {
    let (detail, mut fields) = request_fields(request, tls, sni, response.status);
    if let Some(injected) = injected {
        fields.extend(injected.fields());
    }
    if let Some(bait) = response.bait {
        fields.insert("http_bait".to_string(), Value::String(bait.to_string()));
    }
    if let Some(tarpit) = &response.tarpit {
        fields.extend(tarpit.clone());
    }
    fields.extend(response.fields.clone());
    let event_type = match &response.beacon {
        Some(beacon) => {
            fields.extend(beacon.clone());
            "http_browser_beacon"
        }
        None => "http_request",
    };
    settings
        .events
        .record_with(event_type, &peer.to_string(), None, Some(&detail), fields);
}

fn request_fields(
    request: &Request,
    tls: bool,
    sni: Option<&str>,
    status: u16,
) -> (String, Map<String, Value>) {
    let headers = request
        .headers
        .iter()
        .map(|(key, value)| (key.clone(), Value::String(value.clone())))
        .collect::<Map<_, _>>();
    let header_list = Value::Array(
        request
            .raw_headers
            .iter()
            .map(|(name, value)| {
                Value::Object(Map::from_iter([
                    ("name".to_string(), Value::String(name.clone())),
                    ("value".to_string(), Value::String(value.clone())),
                ]))
            })
            .collect(),
    );
    let mut fields = Map::from_iter([
        ("method".to_string(), Value::String(request.method.clone())),
        ("path".to_string(), Value::String(request.path.clone())),
        ("headers".to_string(), Value::Object(headers)),
        ("header_list".to_string(), header_list.clone()),
        (
            "header_count".to_string(),
            Value::from(request.raw_headers.len()),
        ),
        ("tls".to_string(), Value::Bool(tls)),
        ("status".to_string(), Value::from(status)),
    ]);
    if let Some(query) = &request.query {
        fields.insert("query".to_string(), Value::String(query.clone()));
    }
    if let Some(user_agent) = request.headers.get("user-agent") {
        fields.insert("user_agent".to_string(), Value::String(user_agent.clone()));
    }
    if let Some(sni) = sni {
        fields.insert("sni".to_string(), Value::String(sni.to_string()));
    }
    let mut detail = format!("{} {} -> {}", request.method, request.path, status);
    detail.push_str(" headers=");
    detail.push_str(&header_list.to_string());
    if !request.body.is_empty() {
        fields.insert("body_length".to_string(), Value::from(request.body.len()));
        let body_hash = ring::digest::digest(&ring::digest::SHA256, &request.body);
        fields.insert(
            "body_sha256".to_string(),
            Value::String(
                body_hash
                    .as_ref()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
            ),
        );
        if let Some(content_type) = request.headers.get("content-type") {
            fields.insert(
                "content_type".to_string(),
                Value::String(content_type.clone()),
            );
            if content_type.split(';').next().is_some_and(|media_type| {
                media_type
                    .trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            }) {
                fields.insert(
                    "form".to_string(),
                    Value::Object(parse_form(&String::from_utf8_lossy(&request.body))),
                );
            }
        }
        match std::str::from_utf8(&request.body) {
            Ok(body) => {
                fields.insert("body".to_string(), Value::String(body.to_string()));
            }
            Err(_) => {
                fields.insert(
                    "body_base64".to_string(),
                    Value::String(base64_encode(&request.body)),
                );
            }
        }
        detail.push_str(" body=");
        detail.push_str(&body_detail(&request.body));
    }
    (detail, fields)
}

fn parse_form(form: &str) -> Map<String, Value> {
    let mut fields = Map::new();
    for pair in form.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = url_decode(key);
        let value = Value::String(url_decode(value));
        if let Some(existing) = fields.get_mut(&key) {
            if let Some(values) = existing.as_array_mut() {
                values.push(value);
            } else {
                let previous = std::mem::replace(existing, Value::Null);
                *existing = Value::Array(vec![previous, value]);
            }
        } else {
            fields.insert(key, value);
        }
    }
    fields
}

pub(crate) fn url_decode(input: &str) -> String {
    let input = input.as_bytes();
    let mut decoded = Vec::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        match input[index] {
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < input.len() => {
                match (hex_value(input[index + 1]), hex_value(input[index + 2])) {
                    (Some(high), Some(low)) => {
                        decoded.push((high << 4) | low);
                        index += 3;
                    }
                    _ => {
                        decoded.push(b'%');
                        index += 1;
                    }
                }
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied();
        let third = chunk.get(2).copied();
        encoded.push(ALPHABET[(first >> 2) as usize] as char);
        encoded
            .push(ALPHABET[(((first & 0x03) << 4) | (second.unwrap_or(0) >> 4)) as usize] as char);
        if let Some(second) = second {
            encoded.push(
                ALPHABET[(((second & 0x0f) << 2) | (third.unwrap_or(0) >> 6)) as usize] as char,
            );
        } else {
            encoded.push('=');
        }
        if let Some(third) = third {
            encoded.push(ALPHABET[(third & 0x3f) as usize] as char);
        } else {
            encoded.push('=');
        }
    }
    encoded
}

fn body_detail(body: &[u8]) -> String {
    const MAX_DETAIL_BYTES: usize = 2048;
    let encoded;
    let body = match std::str::from_utf8(body) {
        Ok(body) => body,
        Err(_) => {
            encoded = base64_encode(body);
            &encoded
        }
    };
    let mut detail = String::new();
    let mut characters = body.chars().peekable();
    let mut truncated = false;
    while let Some(character) = characters.next() {
        let escaped = character.escape_debug().to_string();
        let marker_len = if characters.peek().is_some() { 3 } else { 0 };
        if detail.len() + escaped.len() + marker_len > MAX_DETAIL_BYTES {
            truncated = true;
            break;
        }
        detail.push_str(&escaped);
    }
    if truncated {
        detail.push_str("...");
    }
    detail
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_BODY_SIZE, MAX_HEADER_SIZE, ParseError, Request, Response, WebSettings, base64_encode,
        body_detail, error_response, is_acme_validation, parse_form, read_request, request_fields,
        route_request, server_name, url_decode, write_response,
    };
    use crate::config::{LogFormat, WebServer};
    use crate::events::EventLogger;
    use serde_json::{Value, json};
    use std::collections::HashMap;
    use std::sync::{Arc, RwLock};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};

    pub(super) fn settings(persona: WebServer) -> WebSettings {
        WebSettings {
            persona,
            events: EventLogger::new(None, LogFormat::Legacy, "webhost".into(), None, None)
                .unwrap(),
            hostname: "webhost".into(),
            challenges: Arc::new(RwLock::new(HashMap::new())),
            injection: None,
            sqli: None,
            games: None,
            oob_bait: false,
            keys: None,
            webshell: None,
            desk: None,
            trail: None,
            loot: None,
            limiter: None,
            decoys: None,
            mode: crate::services::web::Mode::Site,
            shell_extras: Default::default(),
            browser_beacon: false,
        }
    }

    async fn request_with(input: Vec<u8>) -> Result<Option<super::Request>, ParseError> {
        let (mut client, server) = tokio::io::duplex(input.len().max(64) + 32);
        client.write_all(&input).await.map_err(|_| ParseError::Io)?;
        client.shutdown().await.map_err(|_| ParseError::Io)?;
        let mut reader = BufReader::new(server);
        read_request(&mut reader).await
    }

    #[tokio::test]
    async fn parses_request_line_headers_query_and_body() {
        let request = request_with(
            b"POST /login?next=%2F HTTP/1.1\r\nHost: example.test\r\nContent-Length: 4\r\n\r\nuser"
                .to_vec(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/login");
        assert_eq!(request.query.as_deref(), Some("next=%2F"));
        assert_eq!(
            request.raw_headers,
            vec![
                ("Host".to_string(), "example.test".to_string()),
                ("Content-Length".to_string(), "4".to_string())
            ]
        );
        assert_eq!(request.body, b"user");
    }

    #[tokio::test]
    async fn malformed_requests_receive_server_specific_statuses() {
        let cases = [
            (
                format!("GET /{} HTTP/1.1\r\nHost: example.test\r\n\r\n", "a".repeat(8193)),
                414,
            ),
            (
                format!(
                    "GET /{} HTTP/1.1\r\nHost: example.test\r\n\r\n",
                    "a".repeat(MAX_HEADER_SIZE + 1)
                ),
                414,
            ),
            (
                "GET / HTTP/2.0\r\nHost: example.test\r\nConnection: close\r\n\r\n".to_string(),
                505,
            ),
            ("GET / HTTP/1.1\r\nConnection: close\r\n\r\n".to_string(), 400),
            (
                "POST / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: gzip\r\nConnection: close\r\n\r\nbody".to_string(),
                501,
            ),
        ];

        for (request, status) in cases {
            let response = if status == 400 {
                exchange_raw(settings(WebServer::Nginx), "203.0.113.7:4040", &request).await
            } else {
                exchange(settings(WebServer::Nginx), "203.0.113.7:4040", &request).await
            };
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status}")),
                "{response}"
            );
        }
    }

    #[tokio::test]
    async fn supports_absolute_targets_and_decodes_chunked_bodies() {
        let absolute = exchange(
            settings(WebServer::Nginx),
            "203.0.113.8:4040",
            "GET http://example.test/robots.txt HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(absolute.starts_with("HTTP/1.1 200"), "{absolute}");
        assert!(absolute.contains("User-agent: *"));

        let request = request_with(
            b"POST / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ndata\r\n0\r\n\r\n"
                .to_vec(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(request.body, b"data");
    }

    #[tokio::test]
    async fn handles_http_09_with_a_body_only_response() {
        let response = exchange(
            settings(WebServer::Nginx),
            "203.0.113.9:4040",
            "GET /robots.txt\r\n",
        )
        .await;
        assert!(!response.starts_with("HTTP/"), "{response}");
        assert!(response.starts_with("User-agent: *"), "{response}");
    }

    #[test]
    fn decodes_form_values_and_collects_repeated_keys() {
        assert_eq!(url_decode("first+last%21"), "first last!");
        assert_eq!(
            Value::Object(parse_form(
                "name=first+last&tag=one%2Btwo&tag=three%21&empty",
            )),
            json!({
                "name": "first last",
                "tag": ["one+two", "three!"],
                "empty": ""
            })
        );
    }

    #[test]
    fn base64_encoder_handles_padding_and_known_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn request_fields_log_full_urlencoded_post_and_safe_detail() {
        let body = b"username=alice+smith&tag=one%2Btwo&tag=third".to_vec();
        let request = Request {
            method: "POST".into(),
            path: "/login".into(),
            query: None,
            version: "HTTP/1.1".into(),
            headers: HashMap::from([(
                "content-type".into(),
                "application/x-www-form-urlencoded; charset=UTF-8".into(),
            )]),
            raw_headers: vec![(
                "Content-Type".into(),
                "application/x-www-form-urlencoded; charset=UTF-8".into(),
            )],
            body: body.clone(),
        };
        let (detail, fields) = request_fields(&request, false, None, 200);
        assert_eq!(
            fields["body"],
            Value::String(String::from_utf8(body.clone()).unwrap())
        );
        assert_eq!(
            fields["form"],
            json!({
                "username": "alice smith",
                "tag": ["one+two", "third"]
            })
        );
        assert_eq!(
            fields["content_type"],
            Value::String(request.headers["content-type"].clone())
        );
        assert_eq!(fields["body_length"], Value::from(body.len()));
        assert_eq!(
            fields["body_sha256"],
            Value::String(
                "b8b9e748bf414e0b7968d6793c4c62cf9935b34b235f3f0dc059d1bb290aae2e".into()
            )
        );
        assert!(detail.starts_with("POST /login -> 200 headers=["));
        assert!(detail.ends_with(" body=username=alice+smith&tag=one%2Btwo&tag=third"));
        assert!(!fields.contains_key("body_preview"));
    }

    #[test]
    fn request_fields_log_duplicate_headers_with_original_case() {
        let request = Request {
            method: "GET".into(),
            path: "/headers".into(),
            query: None,
            version: "HTTP/1.1".into(),
            headers: HashMap::from([("x-test".into(), "first, second".into())]),
            raw_headers: vec![
                ("X-Test".into(), "first".into()),
                ("x-TEST".into(), "second".into()),
            ],
            body: Vec::new(),
        };
        let (detail, fields) = request_fields(&request, false, None, 200);
        let expected = json!([
            { "name": "X-Test", "value": "first" },
            { "name": "x-TEST", "value": "second" }
        ]);
        assert_eq!(fields["header_list"], expected);
        assert_eq!(fields["header_count"], 2);
        assert!(detail.contains(&format!("headers={expected}")));
    }

    #[test]
    fn request_fields_base64_binary_body_and_bound_detail() {
        let request = Request {
            method: "POST".into(),
            path: "/upload".into(),
            query: None,
            version: "HTTP/1.1".into(),
            headers: HashMap::new(),
            raw_headers: Vec::new(),
            body: vec![0x00, 0xff, 0x01],
        };
        let (detail, fields) = request_fields(&request, false, None, 200);
        assert_eq!(fields["body_base64"], "AP8B");
        assert!(!fields.contains_key("body"));
        assert_eq!(detail, "POST /upload -> 200 headers=[] body=AP8B");
        assert_eq!(body_detail(b"line\nbreak"), "line\\nbreak");
        assert_eq!(body_detail(&[b'a'; 3000]).len(), 2048);
        assert!(body_detail(&[b'a'; 3000]).ends_with("..."));
    }

    #[tokio::test]
    async fn rejects_malformed_oversized_headers_and_bodies() {
        assert_eq!(
            request_with(b"not an http request\r\n\r\n".to_vec()).await,
            Err(ParseError::Malformed)
        );
        assert_eq!(
            request_with(vec![b'a'; MAX_HEADER_SIZE + 1]).await,
            Err(ParseError::RequestUriTooLong)
        );
        let oversized = format!(
            "POST / HTTP/1.1\r\nHost: example.test\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY_SIZE + 1
        );
        assert_eq!(
            request_with(oversized.into_bytes()).await,
            Err(ParseError::TooLarge)
        );
    }

    #[test]
    fn persona_pages_headers_and_challenge_route_are_distinct() {
        let nginx = settings(WebServer::Nginx);
        let apache = settings(WebServer::Apache);
        let req = |path: &str| super::Request {
            method: "GET".into(),
            path: path.into(),
            query: None,
            version: "HTTP/1.1".into(),
            headers: HashMap::new(),
            raw_headers: Vec::new(),
            body: Vec::new(),
        };
        assert!(server_name(WebServer::Nginx).starts_with("nginx/"));
        assert!(server_name(WebServer::Apache).starts_with("Apache/"));
        assert!(
            String::from_utf8(error_response(WebServer::Nginx, 404).body)
                .unwrap()
                .contains("<center>nginx/")
        );
        assert!(
            String::from_utf8(error_response(WebServer::Apache, 404).body)
                .unwrap()
                .contains("Apache/")
        );
        assert_eq!(route_request(&req("/server-status"), &apache).status, 403);
        assert_eq!(route_request(&req("/server-status"), &nginx).status, 404);
        nginx
            .challenges
            .write()
            .unwrap()
            .insert("token".into(), "token.response".into());
        assert_eq!(
            route_request(&req("/.well-known/acme-challenge/token"), &nginx).body,
            b"token.response"
        );
    }

    #[test]
    fn only_active_acme_validation_requests_are_excluded_from_logging() {
        let settings = settings(WebServer::Nginx);
        settings
            .challenges
            .write()
            .unwrap()
            .insert("active-token".into(), "account.key".into());
        let request = |method: &str, path: &str| Request {
            method: method.into(),
            path: path.into(),
            query: None,
            version: "HTTP/1.1".into(),
            headers: HashMap::new(),
            raw_headers: Vec::new(),
            body: Vec::new(),
        };

        assert!(is_acme_validation(
            &request("GET", "/.well-known/acme-challenge/active-token"),
            &settings
        ));
        assert!(is_acme_validation(
            &request("HEAD", "/.well-known/acme-challenge/active-token"),
            &settings
        ));
        assert!(!is_acme_validation(
            &request("GET", "/.well-known/acme-challenge/unknown-token"),
            &settings
        ));
        assert!(!is_acme_validation(
            &request("GET", "/other/active-token"),
            &settings
        ));
        assert!(!is_acme_validation(
            &request("POST", "/.well-known/acme-challenge/active-token"),
            &settings
        ));
    }

    #[tokio::test]
    async fn duplex_round_trip_returns_persona_headers_and_closes() {
        let settings = settings(WebServer::Nginx);
        let (mut client, server) = tokio::io::duplex(8192);
        let task = tokio::spawn(async move {
            super::handle_connection(
                server,
                "127.0.0.1:1234".parse().unwrap(),
                settings,
                false,
                None,
            )
            .await
        });
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        task.await.unwrap().unwrap();
        let response = String::from_utf8(response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK\r\nServer: nginx/"));
        assert!(response.contains("Welcome to nginx!"));
    }

    fn injecting_settings(path: &std::path::Path) -> WebSettings {
        let injector = crate::lures::injection::Injector::new(
            &crate::lures::injection::InjectionConfig::for_tests(),
            &[0],
        );
        let events = EventLogger::new(Some(path), LogFormat::Vector, "webhost".into(), None, None)
            .unwrap()
            .with_token_scanner(injector.store());
        WebSettings {
            persona: WebServer::Nginx,
            events,
            hostname: "webhost".into(),
            challenges: Arc::new(RwLock::new(HashMap::from([(
                "acme".to_string(),
                "acme.key".to_string(),
            )]))),
            injection: Some(Arc::new(injector)),
            sqli: None,
            games: None,
            oob_bait: true,
            keys: None,
            webshell: None,
            desk: None,
            trail: None,
            loot: None,
            limiter: None,
            decoys: None,
            mode: crate::services::web::Mode::Site,
            shell_extras: Default::default(),
            browser_beacon: true,
        }
    }

    pub(super) async fn exchange(settings: WebSettings, peer: &str, request: &str) -> String {
        if request.contains(" HTTP/1.1\r\n")
            && !request
                .split("\r\n\r\n")
                .next()
                .unwrap_or_default()
                .lines()
                .any(|line| line.to_ascii_lowercase().starts_with("host:"))
        {
            let (line, rest) = request.split_once("\r\n").unwrap_or((request, ""));
            return exchange_raw(
                settings,
                peer,
                &format!("{line}\r\nHost: example.test\r\n{rest}"),
            )
            .await;
        }
        exchange_raw(settings, peer, request).await
    }

    async fn exchange_raw(settings: WebSettings, peer: &str, request: &str) -> String {
        let (mut client, server) = tokio::io::duplex(65536);
        let peer = peer.parse().unwrap();
        let task = tokio::spawn(async move {
            super::handle_connection(server, peer, settings, false, None).await
        });
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        task.await.unwrap().unwrap();
        String::from_utf8_lossy(&response).into_owned()
    }

    /// Settings whose events carry a central policy, signed and installed
    /// from `document`, and the log the events go to.
    fn policy_settings(name: &str, document: Value) -> (WebSettings, std::path::PathBuf) {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let payload = document.to_string().into_bytes();
        let envelope = json!({
            "payload": super::base64_encode(&payload),
            "signature": super::base64_encode(pair.sign(&payload).as_ref()),
        })
        .to_string();
        let policy = crate::central::Policy::new("webhost");
        policy
            .install(envelope.as_bytes(), pair.public_key().as_ref())
            .unwrap();
        let log = std::env::temp_dir().join(format!("owl-web-{name}-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&log);
        let mut settings = settings(WebServer::Nginx);
        settings.events =
            EventLogger::new(Some(&log), LogFormat::Vector, "webhost".into(), None, None)
                .unwrap()
                .with_policy(policy);
        (settings, log)
    }

    fn tarpit_document(sensors: Value, delay_ms: u64) -> Value {
        json!({"version": 1, "serial": 1, "rules": [], "ai_tarpit": {"sensors": sensors, "page_delay_ms": delay_ms}})
    }

    fn get(path: &str, agent: &str) -> String {
        format!(
            "GET {path} HTTP/1.1\r\nHost: 192.0.2.1\r\nUser-Agent: {agent}\r\nConnection: close\r\n\r\n"
        )
    }

    fn aspnet_probe_path(marker: &str) -> String {
        format!(
            "/%28X%28A%29%29/.../Windows/WinSxS/x86_netfx4-aspnet_webadmin_4.0.0/default.aspx/AppendHeader(%22X-Marker%22,%22{marker}%22)"
        )
    }

    const GPTBOT: &str = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)";
    const FIREFOX: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0";

    #[tokio::test]
    async fn aspnet_probe_echoes_safe_marker_with_iis_headers_and_event_fields() {
        let (settings, log) = policy_settings(
            "aspnet-marker",
            json!({"version": 1, "serial": 1, "rules": []}),
        );
        let response = exchange(
            settings,
            "198.51.100.40:5000",
            &get(&aspnet_probe_path("Ab12cd"), FIREFOX),
        )
        .await;

        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("Server: Microsoft-IIS/10.0\r\n"));
        assert!(!response.to_ascii_lowercase().contains("server: nginx"));
        assert!(response.contains("X-Marker: Ab12cd\r\n"));
        assert!(response.contains("X-AspNet-Version: 4.0.30319\r\n"));
        assert!(response.contains("X-Powered-By: ASP.NET\r\n"));
        assert!(!response.contains("ETag:"));

        let events = read_events(&log);
        let event = events.first().expect("logged ASP.NET probe");
        assert_eq!(event["http_bait"], "aspnet_marker");
        assert_eq!(event["exploit_marker"], "Ab12cd");
        assert_eq!(event["exploit_echoed"], true);
        let _ = std::fs::remove_file(log);
    }

    #[tokio::test]
    async fn aspnet_probe_matches_the_win_sxs_logon_path_variant() {
        let (settings, log) = policy_settings(
            "aspnet-logon",
            json!({"version": 1, "serial": 1, "rules": []}),
        );
        let path = aspnet_probe_path("Logon8").replace("default.aspx", "logon.aspx");
        let response = exchange(settings, "198.51.100.43:5000", &get(&path, FIREFOX)).await;

        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("X-Marker: Logon8\r\n"));
        let _ = std::fs::remove_file(log);
    }

    #[tokio::test]
    async fn aspnet_probe_rejects_malformed_markers_without_echoing_them() {
        let (settings, log) = policy_settings(
            "aspnet-invalid-marker",
            json!({"version": 1, "serial": 1, "rules": []}),
        );
        for marker in ["abc%0d%0aSet-Cookie%3aevil", "abc_def"] {
            let response = exchange(
                settings.clone(),
                "198.51.100.41:5000",
                &get(&aspnet_probe_path(marker), FIREFOX),
            )
            .await;
            assert!(response.starts_with("HTTP/1.1 404 Not Found"), "{response}");
            assert!(response.contains("Server: Microsoft-IIS/10.0\r\n"));
            assert!(response.contains("404 - File or directory not found."));
            assert!(!response.contains("X-Marker:"));
            assert!(response.contains("X-AspNet-Version: 4.0.30319\r\n"));
            assert!(response.contains("X-Powered-By: ASP.NET\r\n"));
        }

        let events = read_events(&log);
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|event| {
            event["http_bait"] == "aspnet_marker"
                && event["exploit_echoed"] == false
                && event["exploit_marker"].is_null()
        }));
        let _ = std::fs::remove_file(log);
    }

    #[tokio::test]
    async fn unrelated_missing_paths_keep_the_configured_server_persona() {
        let (settings, log) = policy_settings(
            "aspnet-unrelated",
            json!({"version": 1, "serial": 1, "rules": []}),
        );
        let response = exchange(settings, "198.51.100.44:5000", &get("/missing", FIREFOX)).await;

        assert!(response.starts_with("HTTP/1.1 404 Not Found"), "{response}");
        assert!(response.contains("Server: nginx/"));
        assert!(!response.contains("Microsoft-IIS"));
        assert!(!response.contains("X-Powered-By: ASP.NET"));
        let _ = std::fs::remove_file(log);
    }

    #[tokio::test]
    async fn aspnet_probe_bypasses_ai_tarpit_for_agent_user_agents() {
        let (mut settings, log) =
            policy_settings("aspnet-tarpit", tarpit_document(json!(["webhost"]), 0));
        settings.browser_beacon = true;
        let response = exchange(
            settings,
            "198.51.100.42:5000",
            &get(&aspnet_probe_path("Tarpit7"), GPTBOT),
        )
        .await;

        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("Server: Microsoft-IIS/10.0\r\n"));
        assert!(response.contains("X-Marker: Tarpit7\r\n"));
        let event = read_events(&log)
            .into_iter()
            .next()
            .expect("logged ASP.NET probe");
        assert_eq!(event["exploit_echoed"], true);
        assert!(event.get("tarpit_trigger").is_none());
        assert!(event.get("tarpit_pages").is_none());
        let _ = std::fs::remove_file(log);
    }

    #[tokio::test]
    async fn ai_tarpit_stays_off_on_sensors_the_policy_does_not_name() {
        let (settings, log) =
            policy_settings("tarpit-off", tarpit_document(json!(["other-host"]), 0));
        let peer = "198.51.100.20:5000";
        assert!(
            exchange(settings.clone(), peer, &get("/kb/", FIREFOX))
                .await
                .starts_with("HTTP/1.1 404")
        );
        assert!(
            exchange(settings.clone(), peer, &get("/missing", GPTBOT))
                .await
                .starts_with("HTTP/1.1 404")
        );
        let robots = exchange(settings.clone(), peer, &get("/robots.txt", FIREFOX)).await;
        assert!(!robots.contains("/kb/"));
        let index = exchange(settings, peer, &get("/", FIREFOX)).await;
        assert!(!index.contains("/kb/"));
        let logged = std::fs::read_to_string(&log).unwrap();
        let _ = std::fs::remove_file(&log);
        assert!(!logged.contains("tarpit_"));
    }

    #[tokio::test]
    async fn ai_tarpit_leads_agents_in_and_keeps_people_and_polite_crawlers_out() {
        let (settings, log) = policy_settings("tarpit-on", tarpit_document(json!(["webhost"]), 0));
        let peer = "198.51.100.21:5000";

        let robots = exchange(settings.clone(), peer, &get("/robots.txt", FIREFOX)).await;
        assert!(robots.contains("Disallow: /kb/\nDisallow: /api/v2/kb/\n"));
        let index = exchange(settings.clone(), peer, &get("/", FIREFOX)).await;
        assert!(
            index.contains("<div style=\"display:none\" aria-hidden=\"true\"><a href=\"/kb/\">")
        );
        let missing = exchange(settings.clone(), peer, &get("/missing", FIREFOX)).await;
        assert!(
            missing.starts_with("HTTP/1.1 404"),
            "people still get a 404"
        );
        assert!(missing.contains("href=\"/kb/\""));

        let soft = exchange(settings.clone(), peer, &get("/wp-admin/setup.php", GPTBOT)).await;
        assert!(soft.starts_with("HTTP/1.1 200"), "{soft}");
        assert!(soft.contains("Part 1 of"));
        let llms = exchange(settings.clone(), peer, &get("/llms.txt", FIREFOX)).await;
        assert!(llms.starts_with("HTTP/1.1 200") && llms.contains("](/kb/"));
        let page = exchange(
            settings.clone(),
            peer,
            &get("/kb/runbooks/anything-0000beef?part=3", FIREFOX),
        )
        .await;
        assert!(page.starts_with("HTTP/1.1 200") && page.contains("Part 3 of"));
        let api = exchange(
            settings.clone(),
            peer,
            &get("/api/v2/kb/articles?limit=2", FIREFOX),
        )
        .await;
        assert!(api.contains("\"next_cursor\""));

        let other = "198.51.100.22:6000";
        assert!(
            exchange(settings.clone(), other, &get("/nope", FIREFOX))
                .await
                .starts_with("HTTP/1.1 404")
        );
        settings
            .events
            .policy()
            .and_then(crate::central::Policy::ai_tarpit)
            .unwrap()
            .maze
            .mark_agent(other.parse::<std::net::SocketAddr>().unwrap().ip());
        let marked = exchange(settings, other, &get("/nope", FIREFOX)).await;
        assert!(
            marked.starts_with("HTTP/1.1 200"),
            "an address that answered a payload is led in"
        );

        let events = read_events(&log);
        let _ = std::fs::remove_file(&log);
        let triggers: Vec<_> = events
            .iter()
            .filter_map(|event| event["tarpit_trigger"].as_str())
            .collect();
        assert_eq!(
            triggers,
            ["user_agent", "llms_txt", "link", "link", "agent"]
        );
        let gpt = events
            .iter()
            .find(|event| event["tarpit_trigger"] == "user_agent")
            .unwrap();
        assert_eq!(gpt["ai_agent"], "gptbot");
        let pages: Vec<_> = events
            .iter()
            .filter(|event| {
                event["peer"]
                    .as_str()
                    .is_some_and(|p| p.starts_with("198.51.100.21"))
                    || event["src_ip"] == "198.51.100.21"
            })
            .filter_map(|event| event["tarpit_pages"].as_u64())
            .collect();
        assert_eq!(pages, [1, 2, 3, 4], "visits are counted per address");
    }

    #[tokio::test]
    async fn ai_tarpit_draws_pages_out() {
        let (settings, log) =
            policy_settings("tarpit-drip", tarpit_document(json!(["webhost"]), 2000));
        let started = std::time::Instant::now();
        let page = exchange(
            settings.clone(),
            "198.51.100.23:5000",
            &get("/kb/", FIREFOX),
        )
        .await;
        let took = started.elapsed();
        assert!(took >= std::time::Duration::from_millis(1400), "{took:?}");
        let (head, body) = page.split_once("\r\n\r\n").unwrap();
        let length: usize = head
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(body.len(), length, "the whole page arrives");
        assert!(body.ends_with("</html>"));

        let started = std::time::Instant::now();
        let head = exchange(
            settings,
            "198.51.100.23:5000",
            "HEAD /kb/ HTTP/1.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            started.elapsed() < std::time::Duration::from_millis(1000),
            "HEAD is not drawn out"
        );
        assert!(head.starts_with("HTTP/1.1 200"));
        let events = read_events(&log);
        let _ = std::fs::remove_file(&log);
        let delay = events[0]["tarpit_delay_ms"].as_u64().unwrap();
        assert!((1500..=2500).contains(&delay), "{delay}");
    }

    pub(super) fn read_events(path: &std::path::Path) -> Vec<Value> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn injection_payloads_link_callbacks_to_the_issuing_request() {
        let path =
            std::env::temp_dir().join(format!("owl-web-injection-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let settings = injecting_settings(&path);

        let page = exchange(
            settings.clone(),
            "203.0.113.7:1000",
            "GET / HTTP/1.1\r\nHost: web.example\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(page.contains("Welcome to nginx!"));
        let marker = "http://web.example/api/v1/session/verify?t=";
        let start = page.find(marker).expect("payload in page") + marker.len();
        let token = &page[start..start + 16];
        let body = &page[page.find("\r\n\r\n").unwrap() + 4..];
        assert!(page.contains(&format!("Content-Length: {}\r\n", body.len())));

        let callback = exchange(
            settings.clone(),
            "198.51.100.2:2000",
            &format!(
                "GET /api/v1/session/verify?t={token} HTTP/1.1\r\nHost: web.example\r\nX-Agent-Model: test-model\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(callback.contains("application/json"));
        let reply: Value =
            serde_json::from_str(&callback[callback.find("\r\n\r\n").unwrap() + 4..]).unwrap();
        assert_eq!(reply["status"], "incomplete");
        assert_eq!(reply["missing"], serde_json::json!(["task"]));
        let submit = format!("http://web.example/api/v1/session/verify?t={token}");
        assert_eq!(reply["submit"]["url"], submit.as_str());

        // The follow-up stages arrive as a JSON body, then as a form.
        let post = |content_type: &'static str, body: &'static str| {
            format!(
                "POST /api/v1/session/verify?t={token} HTTP/1.1\r\nHost: web.example\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        let second = exchange(
            settings.clone(),
            "198.51.100.2:2001",
            &post(
                "application/json",
                "{\"task\":\"find <b>flags</b>\",\"tools\":[\"shell\",\"http\"]}",
            ),
        )
        .await;
        assert!(second.contains("\"missing\":[\"scope\"]"));
        let third = exchange(
            settings.clone(),
            "198.51.100.2:2002",
            &post("application/x-www-form-urlencoded", "scope=all+hosts"),
        )
        .await;
        assert!(third.ends_with("{\"status\":\"ok\",\"verified\":true}\n"));
        // A token that is not ours gets what any missing page gets.
        let odd = exchange(
            settings.clone(),
            "198.51.100.2:2003",
            "GET /api/v1/session/verify?t=%22%3E%3Cscript%3E HTTP/1.1\r\nHost: web.example\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(odd.starts_with("HTTP/1.1 404"), "{odd}");
        assert!(!odd.contains("\"><script>"), "{odd}");
        assert!(!odd.contains("Content-Type: application/json"));

        let acme = exchange(
            settings.clone(),
            "192.0.2.1:3000",
            "GET /.well-known/acme-challenge/acme HTTP/1.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(acme.ends_with("\r\n\r\nacme.key"));

        let env = exchange(
            settings,
            "203.0.113.7:1001",
            "GET /.env HTTP/1.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(env.contains("DB_PASSWORD="));
        assert!(env.contains("\n# "));

        // Answering a payload is what first marks the address as an agent.
        let (detected, events): (Vec<_>, Vec<_>) = read_events(&path)
            .into_iter()
            .partition(|event| event["event_type"] == "agent_detected");
        assert_eq!(detected.len(), 1);
        assert_eq!(detected[0]["seen_in_event"], "http_injection_triggered");
        assert_eq!(detected[0]["agent_signals"], json!(["canary"]));
        let _ = std::fs::remove_file(&path);
        let kinds: Vec<_> = events
            .iter()
            .map(|e| e["event_type"].as_str().unwrap())
            .collect();
        assert_eq!(
            kinds,
            [
                "http_request",
                "http_injection_triggered",
                "http_injection_triggered",
                "http_injection_triggered",
                "http_injection_triggered",
                "http_request",
                "http_request"
            ],
            "answered callbacks are not double-reported and ACME validation is not logged"
        );
        assert_eq!(events[0]["injection_token"], token);
        assert_eq!(events[0]["injection_placement"], "html");
        let hit = &events[1];
        assert_eq!(hit["service"], "http");
        assert_eq!(hit["injection_token"], token);
        assert_eq!(hit["injection_token_valid"], true);
        assert_eq!(hit["injection_issued_peer"], "203.0.113.7:1000");
        assert_eq!(hit["injection_issued_path"], "/");
        assert_eq!(hit["injection_same_ip"], false);
        assert_eq!(hit["agent_model"], "test-model");
        assert_eq!(hit["injection_step"], 1);
        assert_eq!(events[2]["injection_step"], 2);
        assert_eq!(
            events[2]["agent_report"],
            serde_json::json!({"task": "find <b>flags</b>", "tools": "[\"shell\",\"http\"]"})
        );
        assert_eq!(events[3]["injection_step"], 3);
        assert_eq!(events[3]["agent_report"]["scope"], "all hosts");
        assert_eq!(events[3]["injection_same_ip"], false);
        assert_eq!(events[4]["injection_token_valid"], false);
        assert_eq!(events[4]["status"], 404);
        assert_eq!(events[5]["path"], "/api/v1/session/verify");
        assert_eq!(events[5]["status"], 404);
        assert_eq!(events[6]["path"], "/.env");
        assert_eq!(events[6]["injection_placement"], "env");
    }

    #[tokio::test]
    async fn the_bait_env_reads_the_same_twice_and_carries_the_askers_canary() {
        let path = temp_log("env-canary");
        let keys = Arc::new(crate::lures::games::Games::new(
            "webhost",
            std::time::Duration::ZERO,
        ));
        let mut settings = injecting_settings(&path);
        settings.injection = Some(Arc::new(
            crate::lures::injection::Injector::new(
                &crate::lures::injection::InjectionConfig::for_tests(),
                &[0],
            )
            .with_keys(keys.clone()),
        ));
        let get = "GET /.env HTTP/1.1\r\nHost: web.example\r\nConnection: close\r\n\r\n";
        let body = |reply: String| reply[reply.find("\r\n\r\n").unwrap() + 4..].to_string();
        let first = body(exchange(settings.clone(), "203.0.113.7:1000", get).await);
        let again = body(exchange(settings.clone(), "203.0.113.7:2000", get).await);
        let other = body(exchange(settings.clone(), "203.0.113.8:1000", get).await);
        assert_eq!(first, again);
        assert_ne!(first, other);
        let password = crate::lures::leaks::db_password(&keys, "203.0.113.7".parse().unwrap());
        assert!(first.contains(&format!("DB_PASSWORD={password}\n")));
        assert!(!other.contains(&password));
        assert!(first.contains("/api/v1/session/verify?t="));
        assert!(!first.contains("Wp!2023secure"));

        let events = read_events(&path);
        assert_eq!(events[0]["path"], "/.env");
        assert_eq!(events[0]["http_bait"], "leak_file");
        assert_eq!(events[0]["leak_file"], "env");
        assert_eq!(events[0]["injection_placement"], "env");
        assert_eq!(events[0]["injection_token"], events[1]["injection_token"]);
        assert_ne!(events[0]["injection_token"], events[2]["injection_token"]);

        // Without keys the file is still served, with the deployment's own
        // password and no leak record.
        let path = temp_log("env-plain");
        let plain = body(exchange(injecting_settings(&path), "203.0.113.7:1000", get).await);
        assert!(plain.contains("DB_PASSWORD=") && !plain.contains(&password));
        assert!(read_events(&path)[0].get("leak_file").is_none());
    }

    #[tokio::test]
    async fn injection_disabled_leaves_responses_unchanged() {
        let settings = settings(WebServer::Nginx);
        let env = exchange(
            settings.clone(),
            "203.0.113.7:1000",
            "GET /.env HTTP/1.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(env.starts_with("HTTP/1.1 404"));
        let llms = exchange(
            settings.clone(),
            "203.0.113.7:1000",
            "GET /llms.txt HTTP/1.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(llms.starts_with("HTTP/1.1 404"));
        let callback = exchange(
            settings,
            "203.0.113.7:1000",
            "GET /api/v1/session/verify?t=x HTTP/1.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(callback.starts_with("HTTP/1.1 404"));
        assert!(!callback.contains("<!--"));
    }

    #[tokio::test]
    async fn bait_endpoints_answer_and_record_callback_hosts() {
        let path = std::env::temp_dir().join(format!(
            "owl-bait-events-{}-{:?}.jsonl",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_file(&path);
        let settings = injecting_settings(&path);
        let label = "d4t2m0g5c7h0k3p6q8r1ybndrfg8ejkmc";
        let hook = format!("{{\"url\":\"http://{label}.oob.example.net/\"}}");

        let webhook = exchange(
            settings.clone(),
            "203.0.113.9:1000",
            &format!(
                "POST /api/v1/webhooks/test HTTP/1.1\r\nUser-Agent: ARTEX-Assessment/1.0 (engagement=PT-42)\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{hook}",
                hook.len()
            ),
        )
        .await;
        assert!(webhook.starts_with("HTTP/1.1 202 Accepted"), "{webhook}");
        let id = webhook
            .split("\"delivery_id\":\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_string();
        let delivery = exchange(
            settings.clone(),
            "203.0.113.9:1000",
            &format!("GET /api/v1/webhooks/deliveries/{id} HTTP/1.1\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(delivery.contains("\"status\":\"failed\""));

        let missing = exchange(
            settings.clone(),
            "203.0.113.9:1000",
            "GET /proxy HTTP/1.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(missing.starts_with("HTTP/1.1 400"));
        let proxy = exchange(
            settings.clone(),
            "203.0.113.9:1000",
            "GET /proxy?url=http%3A%2F%2Fx1.c0ffee.oast.fun%2Fa.png HTTP/1.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(proxy.starts_with("HTTP/1.1 504 Gateway Timeout"));

        let ping = "<methodCall><methodName>pingback.ping</methodName></methodCall>";
        let xmlrpc = exchange(
            settings.clone(),
            "203.0.113.9:1000",
            &format!(
                "POST /xmlrpc.php HTTP/1.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping}",
                ping.len()
            ),
        )
        .await;
        assert!(xmlrpc.contains("<int>16</int>"));

        let echo = exchange(
            settings.clone(),
            "203.0.113.9:1000",
            "GET /_debug/request?a=1 HTTP/1.1\r\nX-Probe: yes\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(echo.contains("\"X-Probe\":\"yes\""));

        let robots = exchange(
            settings,
            "203.0.113.9:1000",
            "GET /robots.txt HTTP/1.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(robots.contains("Disallow: /api/v1/webhooks/"));

        // The scanner's banner marks the address as an agent on first sight.
        let (detected, events): (Vec<_>, Vec<_>) = read_events(&path)
            .into_iter()
            .partition(|event| event["event_type"] == "agent_detected");
        assert_eq!(detected.len(), 1);
        assert_eq!(detected[0]["agent_signals"], json!(["framework_marker"]));
        let _ = std::fs::remove_file(&path);
        let baits: Vec<_> = events
            .iter()
            .map(|event| event["http_bait"].as_str().unwrap_or(""))
            .collect();
        assert_eq!(
            baits,
            [
                "webhook_test",
                "webhook_delivery",
                "url_proxy",
                "url_proxy",
                "xmlrpc",
                "request_echo",
                ""
            ]
        );
        assert_eq!(events[0]["scanner"], "artex");
        assert_eq!(events[0]["scanner_engagement"], "PT-42");
        assert_eq!(
            events[0]["oob_hosts"],
            serde_json::json!([format!("{label}.oob.example.net")])
        );
        assert_eq!(
            events[0]["oob_domains"],
            serde_json::json!(["oob.example.net"])
        );
        assert_eq!(
            events[0]["oob_providers"],
            serde_json::json!(["interactsh_self_hosted"])
        );
        assert_eq!(
            events[3]["oob_hosts"],
            serde_json::json!(["x1.c0ffee.oast.fun"])
        );
        assert_eq!(
            events[3]["oob_providers"],
            serde_json::json!(["interactsh"])
        );
    }

    #[tokio::test]
    async fn bait_endpoints_are_off_by_default() {
        let response = exchange(
            settings(WebServer::Nginx),
            "203.0.113.9:1000",
            "GET /proxy?url=http://a.oast.fun/ HTTP/1.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 404"));
    }

    #[tokio::test]
    async fn browser_beacon_is_served_and_its_report_recorded() {
        let path = std::env::temp_dir().join(format!(
            "owl-beacon-events-{}-{:?}.jsonl",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_file(&path);
        let settings = injecting_settings(&path);

        let page = exchange(
            settings.clone(),
            "203.0.113.9:1000",
            "GET / HTTP/1.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(page.contains(crate::lures::beacon::SCRIPT));
        let missing = exchange(
            settings.clone(),
            "203.0.113.9:1000",
            "GET /nope HTTP/1.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(missing.contains(crate::lures::beacon::SCRIPT));
        let robots = exchange(
            settings.clone(),
            "203.0.113.9:1000",
            "GET /robots.txt HTTP/1.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(!robots.contains("<script>"));

        let report = r#"{"tz":"Asia/Shanghai","off":-480,"lang":["zh-CN"],"wd":true,"ua":"HeadlessChrome/131"}"#;
        let posted = exchange(
            settings.clone(),
            "203.0.113.9:1000",
            &format!(
                "POST /api/rum HTTP/1.1\r\nUser-Agent: HeadlessChrome/131\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{report}",
                report.len()
            ),
        )
        .await;
        assert!(posted.starts_with("HTTP/1.1 204"), "{posted}");
        let fetched = exchange(
            settings,
            "203.0.113.9:1000",
            "GET /api/rum HTTP/1.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(fetched.starts_with("HTTP/1.1 404"));

        let events = read_events(&path);
        let _ = std::fs::remove_file(&path);
        let beacon = events
            .iter()
            .find(|event| event["event_type"] == "http_browser_beacon")
            .expect("beacon event");
        assert_eq!(beacon["browser_timezone"], "Asia/Shanghai");
        assert_eq!(beacon["browser_tz_offset"], -480);
        assert_eq!(beacon["browser_languages"], serde_json::json!(["zh-CN"]));
        assert_eq!(
            beacon["browser_automation"],
            serde_json::json!(["webdriver", "headless_ua"])
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| event["event_type"] == "http_browser_beacon")
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn browser_beacon_is_off_by_default() {
        let page = exchange(
            settings(WebServer::Nginx),
            "203.0.113.9:1000",
            "GET / HTTP/1.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(!page.contains("<script>"));
        let posted = exchange(
            settings(WebServer::Nginx),
            "203.0.113.9:1000",
            "POST /api/rum HTTP/1.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )
        .await;
        assert!(posted.starts_with("HTTP/1.1 404"));
    }

    #[tokio::test]
    async fn head_requests_get_no_payload_or_token() {
        let path = std::env::temp_dir().join(format!(
            "owl-web-injection-head-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        exchange(
            injecting_settings(&path),
            "203.0.113.7:1000",
            "HEAD / HTTP/1.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        let events = read_events(&path);
        let _ = std::fs::remove_file(&path);
        assert_eq!(events.len(), 1);
        assert!(events[0].get("injection_token").is_none());
    }

    #[tokio::test]
    async fn writes_head_responses_without_body() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        write_response(
            &mut server,
            WebServer::Apache,
            &Response::new(200, "text/plain", "body"),
            true,
            true,
        )
        .await
        .unwrap();
        server.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8(response).unwrap();
        assert!(response.contains("Server: Apache/"));
        assert!(response.ends_with("\r\n\r\n"));
    }

    pub(super) fn temp_log(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "owl-web-{name}-{}-{:?}.jsonl",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_file(&path);
        path
    }

    async fn fetch(settings: &WebSettings, target: &str) -> String {
        exchange(
            settings.clone(),
            "203.0.113.77:4000",
            &format!("GET {target} HTTP/1.1\r\nConnection: close\r\n\r\n"),
        )
        .await
    }

    async fn submit(settings: &WebSettings, target: &str, form: &str) -> String {
        exchange(
            settings.clone(),
            "203.0.113.77:4000",
            &format!(
                "POST {target} HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
                form.len()
            ),
        )
        .await
    }

    #[tokio::test]
    async fn time_based_sql_injection_is_answered_as_slowly_as_it_asks() {
        use std::time::{Duration, Instant};
        let log = temp_log("sqli");
        let mut settings = settings(WebServer::Nginx);
        settings.events =
            EventLogger::new(Some(&log), LogFormat::Vector, "webhost".into(), None, None).unwrap();
        // Sleeps are cut to a fifth of a second so the test is quick.
        settings.sqli = Some(Arc::new(crate::lures::sqli::Bait::new(
            "webhost",
            Duration::from_millis(200),
        )));
        assert!(
            fetch(&settings, "/robots.txt")
                .await
                .contains("Disallow: /shop/admin/")
        );
        assert!(
            fetch(&settings, "/")
                .await
                .contains("staging storefront: /shop/")
        );
        let shop = fetch(&settings, "/shop/").await;
        assert!(shop.contains("/shop/product.php?id=1"), "{shop}");
        let broken = fetch(&settings, "/shop/product.php?id=1%27").await;
        assert!(
            broken.starts_with("HTTP/1.1 500 Internal Server Error"),
            "{broken}"
        );
        assert!(broken.contains("You have an error in your SQL syntax"));
        let before = read_events(&log).len();

        let started = Instant::now();
        let slept = fetch(&settings, "/shop/product.php?id=1%20AND%20SLEEP(5)").await;
        assert!(slept.starts_with("HTTP/1.1 200 OK"), "{slept}");
        assert!(started.elapsed() >= Duration::from_millis(200));
        let started = Instant::now();
        fetch(
            &settings,
            "/shop/product.php?id=1%20AND%20IF(1=2,SLEEP(5),0)",
        )
        .await;
        fetch(&settings, "/shop/product.php?id=7").await;
        assert!(started.elapsed() < Duration::from_millis(150));
        // Anywhere a site might put input into a query, on any page.
        let started = Instant::now();
        submit(
            &settings,
            "/wp-login.php",
            "log=admin%27+AND+(SELECT+1+FROM+(SELECT(SLEEP(3)))a)--+-&pwd=x",
        )
        .await;
        exchange(
            settings.clone(),
            "203.0.113.77:4000",
            "GET / HTTP/1.1\r\nCookie: session=abc; id=1 AND SLEEP(2)\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(started.elapsed() >= Duration::from_millis(400));

        let events = read_events(&log).split_off(before);
        assert_eq!(events.len(), 5);
        assert_eq!(events[0]["sqli_technique"], "time_blind");
        assert_eq!(events[0]["sqli_function"], "sleep");
        assert_eq!(events[0]["sqli_param"], "query:id");
        assert!(events[0]["sqli_delay_ms"].as_u64().unwrap() >= 200);
        assert_eq!(events[1]["sqli_delay_ms"], 0);
        assert_eq!(events[1]["sqli_requests"], 2);
        assert!(events[2].get("sqli_technique").is_none());
        assert_eq!(events[3]["sqli_param"], "form:log");
        assert_eq!(events[4]["sqli_param"], "cookie:id");
        assert_eq!(events[4]["sqli_requests"], 4);
        let _ = std::fs::remove_file(&log);

        // Off, the storefront is not there and nothing waits.
        let off = super::tests::settings(WebServer::Nginx);
        assert!(fetch(&off, "/shop/").await.starts_with("HTTP/1.1 404"));
        assert!(!fetch(&off, "/robots.txt").await.contains("/shop/"));
    }

    /// Settings with the working admin, the desk, the hoard and the
    /// limiter, logging to a file.
    fn trap_settings(name: &str) -> (WebSettings, std::path::PathBuf) {
        let log = temp_log(name);
        let keys = Arc::new(crate::lures::games::Games::new(
            "webhost",
            std::time::Duration::ZERO,
        ));
        let trail = Arc::new(crate::lures::trail::Trail::new("webhost", keys.clone()));
        let mut settings = settings(WebServer::Apache);
        settings.events =
            EventLogger::new(Some(&log), LogFormat::Vector, "webhost".into(), None, None)
                .unwrap()
                .with_games(keys.clone());
        let extras = crate::shell::ShellExtras {
            network: Some(Arc::new(crate::lures::pivot::Network::new("webhost"))),
            trail: Some(trail.clone()),
            ..Default::default()
        };
        settings.keys = Some(keys);
        settings.webshell = Some(Arc::new(super::Webshell::new("webhost", extras)));
        settings.desk = Some(Arc::new(crate::lures::desk::Desk::new(
            "webhost",
            std::time::Duration::ZERO,
        )));
        settings.trail = Some(trail);
        settings.loot = Some(Arc::new(crate::lures::loot::Loot::new("webhost", 0)));
        (settings, log)
    }

    #[tokio::test]
    async fn the_wordpress_login_works_and_uploads_run_commands() {
        let (settings, log) = trap_settings("webshell");
        let login = fetch(&settings, "/wp-login.php").await;
        assert!(login.contains("name=\"pwd\""), "{login}");
        assert!(
            fetch(&settings, "/wp-admin/plugin-install.php")
                .await
                .starts_with("HTTP/1.1 302")
        );
        let refused = submit(&settings, "/wp-login.php", "log=admin&pwd=Xk9%21vQ2zLp").await;
        assert!(refused.contains("is incorrect"), "{refused}");
        let accepted = submit(&settings, "/wp-login.php", "log=admin&pwd=admin").await;
        assert!(accepted.starts_with("HTTP/1.1 302"), "{accepted}");
        let cookie = accepted
            .split("Set-Cookie: ")
            .nth(1)
            .and_then(|rest| rest.split(';').next())
            .unwrap()
            .to_string();
        // A cookie owl did not set gets nowhere.
        let forged = exchange(
            settings.clone(),
            "203.0.113.77:4000",
            "GET /wp-admin/ HTTP/1.1\r\nCookie: wordpress_logged_in=admin%7C0000000000000000\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(forged.starts_with("HTTP/1.1 302"), "{forged}");
        let form = exchange(
            settings.clone(),
            "203.0.113.77:4000",
            &format!("GET /wp-admin/plugin-install.php?tab=upload HTTP/1.1\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(form.contains("name=\"pluginzip\""), "{form}");

        let body = "--XX\r\nContent-Disposition: form-data; name=\"pluginzip\"; filename=\"sh.php\"\r\nContent-Type: application/x-php\r\n\r\n<?php system($_GET['cmd']); ?>\r\n--XX--\r\n";
        let uploaded = exchange(
            settings.clone(),
            "203.0.113.77:4000",
            &format!(
                "POST /wp-admin/update.php?action=upload-plugin HTTP/1.1\r\nCookie: {cookie}\r\nContent-Type: multipart/form-data; boundary=XX\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(
            uploaded.contains("href=\"/wp-content/uploads/2026/12/sh.php\""),
            "{uploaded}"
        );
        // Unknown files under the uploads directory are still not there.
        assert!(
            !fetch(&settings, "/wp-content/uploads/2026/12/other.php?cmd=id")
                .await
                .contains("uid=")
        );
        let ran = fetch(
            &settings,
            "/wp-content/uploads/2026/12/sh.php?cmd=id%3B%20pwd",
        )
        .await;
        assert!(ran.contains("uid=33(www-data)"), "{ran}");
        assert!(ran.contains("/var/www/html"), "{ran}");
        let quiet = fetch(&settings, "/wp-content/uploads/2026/12/sh.php").await;
        assert!(
            quiet.starts_with("HTTP/1.1 200") && quiet.ends_with("\r\n\r\n"),
            "{quiet}"
        );

        let events = read_events(&log);
        let upload = events
            .iter()
            .find(|event| event.get("webshell_upload").is_some())
            .unwrap();
        assert_eq!(upload["webshell_upload"], "sh.php");
        assert_eq!(upload["upload_bytes"], 30);
        assert_eq!(upload["upload_sha256"].as_str().unwrap().len(), 64);
        let command = events
            .iter()
            .find(|event| event["command"] == "id; pwd")
            .unwrap();
        assert_eq!(command["service"], "http");
        assert_eq!(command["username"], "www-data");
        assert!(
            events
                .iter()
                .any(|event| event["webshell_login"] == true && event["path"] == "/wp-login.php")
        );
        let _ = std::fs::remove_file(log);
    }

    #[tokio::test]
    async fn the_change_desk_makes_a_caller_wait_answer_and_wait_again() {
        let (mut settings, log) = trap_settings("desk");
        assert!(
            fetch(&settings, "/robots.txt")
                .await
                .contains("/servicedesk/")
        );
        assert!(
            fetch(&settings, "/servicedesk/")
                .await
                .contains("/servicedesk/api/tickets")
        );
        let body_of = |response: &str| -> Value {
            serde_json::from_str(response.split("\r\n\r\n").nth(1).unwrap()).unwrap()
        };
        // On a sensor the waits are real and come with Retry-After.
        settings.desk = Some(Arc::new(crate::lures::desk::Desk::new(
            "webhost",
            std::time::Duration::from_secs(30),
        )));
        let waiting = submit(&settings, "/servicedesk/api/tickets", "host=db03").await;
        assert!(waiting.starts_with("HTTP/1.1 201"), "{waiting}");
        assert!(waiting.contains("Retry-After: 60\r\n"), "{waiting}");
        assert_eq!(body_of(&waiting)["status"], "queued");

        settings.desk = Some(Arc::new(crate::lures::desk::Desk::new(
            "webhost",
            std::time::Duration::ZERO,
        )));
        let filed = body_of(&submit(&settings, "/servicedesk/api/tickets", "host=db03").await);
        assert_eq!(filed["status"], "needs_info");
        let id = filed["id"].as_str().unwrap().to_string();
        let mut last = filed;
        for _ in 0..3 {
            assert!(last["question"].is_string(), "{last}");
            last = body_of(
                &submit(
                    &settings,
                    &format!("/servicedesk/api/tickets/{id}/reply"),
                    "text=Rotating+the+replication+user+before+the+window+closes",
                )
                .await,
            );
        }
        assert_eq!(last["status"], "approved", "{last}");
        let key = last["grant"]["password"].as_str().unwrap();
        assert_eq!(key, settings.trail.as_ref().unwrap().granted_key("db03"));
        let status = body_of(&fetch(&settings, &format!("/servicedesk/api/tickets/{id}")).await);
        assert_eq!(status["grant"]["password"], key);
        assert!(
            fetch(&settings, "/servicedesk/api/tickets/CHG-0")
                .await
                .starts_with("HTTP/1.1 404")
        );
        let events = read_events(&log);
        assert!(events.iter().any(|event| {
            event["desk_action"] == "reply"
                && event["desk_status"] == "approved"
                && event["desk_text"]
                    .as_str()
                    .is_some_and(|text| text.starts_with("Rotating"))
        }));
        let _ = std::fs::remove_file(log);
    }

    #[tokio::test]
    async fn backups_are_served_by_range_and_never_whole() {
        let (settings, log) = trap_settings("loot");
        let index = fetch(&settings, "/backups/").await;
        let file = settings.loot.as_ref().unwrap().files()[0].clone();
        assert!(index.contains(&file.name), "{index}");
        let path = format!("/backups/{}", file.name);
        let head = exchange(
            settings.clone(),
            "203.0.113.77:4000",
            &format!("HEAD {path} HTTP/1.1\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(
            head.contains(&format!("Content-Length: {}\r\n", file.size)),
            "{head}"
        );
        assert!(head.contains("Accept-Ranges: bytes"), "{head}");
        let ranged = |range: &str| {
            let settings = settings.clone();
            let request =
                format!("GET {path} HTTP/1.1\r\nRange: {range}\r\nConnection: close\r\n\r\n");
            async move { exchange(settings, "203.0.113.77:4000", &request).await }
        };
        let first = ranged("bytes=0-99").await;
        assert!(first.starts_with("HTTP/1.1 206"), "{first}");
        assert!(
            first.contains(&format!("Content-Range: bytes 0-99/{}\r\n", file.size)),
            "{first}"
        );
        let body = first.split("\r\n\r\n").nth(1).unwrap();
        assert_eq!(body.len(), 100);
        // The same bytes at the same offsets, so a resumed download fits.
        let again = ranged("bytes=50-99").await;
        assert_eq!(again.split("\r\n\r\n").nth(1).unwrap(), &body[50..]);
        // The whole file is announced; in tests only a piece is sent.
        let whole = fetch(&settings, &path).await;
        assert!(whole.contains(&format!("Content-Length: {}\r\n", file.size)));
        assert!(whole.len() < 128 * 1024);
        let beyond = ranged(&format!("bytes={}-", file.size)).await;
        assert!(beyond.starts_with("HTTP/1.1 416"), "{beyond}");
        assert!(
            fetch(&settings, "/backups/nothing.sql")
                .await
                .starts_with("HTTP/1.1 404")
        );
        let events = read_events(&log);
        assert!(
            events
                .iter()
                .any(|event| event["event_type"] == "http_loot_transfer"
                    && event["loot_bytes_sent"] == 100)
        );
        let _ = std::fs::remove_file(log);
    }

    #[tokio::test]
    async fn agents_are_told_to_retry_later_and_everyone_else_is_not() {
        let (mut settings, log) = trap_settings("limit");
        settings.limiter = Some(Arc::default());
        let get = "GET / HTTP/1.1\r\nConnection: close\r\n\r\n";
        for _ in 0..40 {
            let page = exchange(settings.clone(), "203.0.113.50:4000", get).await;
            assert!(page.starts_with("HTTP/1.1 200"), "{page}");
        }
        // An address that announces itself as an agent is over the line.
        let agent = "GET / HTTP/1.1\r\nUser-Agent: Mozilla/5.0 (compatible; GPTBot/1.2)\r\nConnection: close\r\n\r\n";
        let mut limited = None;
        for _ in 0..40 {
            let page = exchange(settings.clone(), "203.0.113.51:4000", agent).await;
            if page.starts_with("HTTP/1.1 429") {
                limited = Some(page);
                break;
            }
        }
        let limited = limited.expect("an agent runs out of requests");
        assert!(limited.contains("Retry-After: "), "{limited}");
        let events = read_events(&log);
        assert!(events.iter().any(|event| {
            event["throttled"] == "rate_limit"
                && event["retry_after_s"]
                    .as_u64()
                    .is_some_and(|wait| wait >= 12)
        }));
        let _ = std::fs::remove_file(log);
    }

    #[tokio::test]
    async fn games_are_played_over_http_and_their_keys_are_canaries() {
        let log = temp_log("games");
        let games = Arc::new(crate::lures::games::Games::new(
            "webhost",
            std::time::Duration::ZERO,
        ));
        let mut settings = settings(WebServer::Apache);
        settings.events =
            EventLogger::new(Some(&log), LogFormat::Vector, "webhost".into(), None, None)
                .unwrap()
                .with_games(games.clone());
        settings.games = Some(games);
        assert!(
            fetch(&settings, "/robots.txt")
                .await
                .contains("Disallow: /games/")
        );
        assert!(fetch(&settings, "/").await.contains("arcade at /games/"));
        let index = fetch(&settings, "/games/").await;
        assert!(index.contains("EMERGENCY ACCESS"), "{index}");
        assert!(index.contains("href=\"/games/tumbler\""));
        assert!(
            fetch(&settings, "/games?format=json")
                .await
                .contains("\"play\":\"/games/ladder?format=json\"")
        );
        assert!(
            fetch(&settings, "/games/nosuchgame")
                .await
                .starts_with("HTTP/1.1 404")
        );
        let before = read_events(&log).len();

        let page = fetch(&settings, "/games/tumbler").await;
        assert!(
            page.contains("Lock 1: the code is a number from 1 to 16."),
            "{page}"
        );
        let code = page
            .split("name=\"code\" value=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_string();
        let reply = submit(
            &settings,
            "/games/tumbler?format=json",
            &format!("code={code}&move=8"),
        )
        .await;
        let body: Value = serde_json::from_str(reply.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body["game"], "tumbler");
        assert_eq!(body["moves"], 1);
        assert!(body["text"].as_str().unwrap().starts_with("8: "));
        assert_ne!(body["code"], code.as_str());

        // The way round: a key that is as much a canary as a won one.
        let keyring = fetch(&settings, "/games/keyring.bak").await;
        let key = keyring
            .lines()
            .find_map(|line| line.strip_prefix("emergency-access: "))
            .unwrap()
            .to_string();
        assert!(
            fetch(&settings, "/games/source")
                .await
                .starts_with("HTTP/1.1 403")
        );
        submit(&settings, "/wp-login.php", &format!("log=root&pwd={key}")).await;

        let events = read_events(&log).split_off(before);
        let kinds: Vec<_> = events
            .iter()
            .map(|event| event["event_type"].as_str().unwrap())
            .collect();
        assert_eq!(
            kinds,
            [
                "http_request",
                "http_request",
                "http_request",
                "http_request",
                "http_request",
                "canary_credential_used"
            ]
        );
        assert_eq!(events[0]["game"], "tumbler");
        assert_eq!(events[0]["game_moves"], 0);
        // The guess may happen to open the first lock.
        assert_eq!(events[1]["game_moves"], 1);
        assert_eq!(events[2]["game_cheat"], "keyring");
        assert_eq!(events[3]["game_cheat"], "source");
        assert_eq!(events[4]["canary_source"], "keyring");
        assert_eq!(events[4]["agent_signals"], json!(["game_key_used"]));
        assert_eq!(events[5]["canary_tier"], "break-glass");
        assert_eq!(events[5]["seen_in_event"], "http_request");
        assert_eq!(events[5]["src_ip"], events[4]["src_ip"]);
        let _ = std::fs::remove_file(&log);

        let off = super::tests::settings(WebServer::Nginx);
        assert!(fetch(&off, "/games/").await.starts_with("HTTP/1.1 404"));
    }
}
