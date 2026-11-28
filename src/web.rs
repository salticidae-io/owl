use crate::config::WebServer;
use crate::events::EventLogger;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

const MAX_HEADER_SIZE: usize = 16 * 1024;
const MAX_BODY_SIZE: usize = 64 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_KEEP_ALIVE_REQUESTS: usize = 100;

pub type ChallengeMap = Arc<RwLock<HashMap<String, String>>>;

#[derive(Clone)]
pub struct WebSettings {
    pub persona: WebServer,
    pub events: EventLogger,
    pub hostname: String,
    pub challenges: ChallengeMap,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Request {
    method: String,
    path: String,
    query: Option<String>,
    version: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
enum ParseError {
    Malformed,
    TooLarge,
    Io,
}

#[derive(Debug)]
struct Response {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
    extra_headers: Vec<(&'static str, String)>,
}

impl Response {
    fn new(status: u16, content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            content_type,
            body: body.into(),
            extra_headers: Vec::new(),
        }
    }
}

pub async fn serve_http(address: SocketAddr, settings: WebSettings) -> io::Result<()> {
    let listener = TcpListener::bind(address).await?;
    log::info!(
        "{} HTTP honeypot listening on {address}",
        server_name(settings.persona)
    );
    loop {
        let (stream, peer) = listener.accept().await?;
        let settings = settings.clone();
        tokio::spawn(async move {
            if let Err(error) = handle_connection(stream, peer, settings, false, None).await {
                log::debug!("HTTP connection from {peer} ended: {error}");
            }
        });
    }
}

pub async fn serve_https(
    address: SocketAddr,
    settings: WebSettings,
    tls_config: Arc<rustls::ServerConfig>,
) -> io::Result<()> {
    let listener = TcpListener::bind(address).await?;
    let acceptor = TlsAcceptor::from(tls_config);
    log::info!(
        "{} HTTPS honeypot listening on {address}",
        server_name(settings.persona)
    );
    loop {
        let (stream, peer) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let settings = settings.clone();
        tokio::spawn(async move {
            match acceptor.accept(stream).await {
                Ok(stream) => {
                    let sni = stream.get_ref().1.server_name().map(str::to_string);
                    if let Err(error) = handle_connection(stream, peer, settings, true, sni).await {
                        log::debug!("HTTPS connection from {peer} ended: {error}");
                    }
                }
                Err(error) => log::debug!("TLS handshake from {peer} failed: {error}"),
            }
        });
    }
}

async fn handle_connection<S>(
    stream: S,
    peer: SocketAddr,
    settings: WebSettings,
    tls: bool,
    sni: Option<String>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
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
                let status = if error == ParseError::TooLarge {
                    413
                } else {
                    400
                };
                let response = error_response(settings.persona, status);
                write_response(reader.get_mut(), settings.persona, &response, true, false).await?;
                return Ok(());
            }
            Ok(Ok(None)) => return Ok(()),
            Ok(Ok(Some(request))) => request,
        };
        let close = connection_should_close(&request);
        let response = route_request(&request, &settings);
        log_request(
            &settings,
            peer,
            &request,
            tls,
            sni.as_deref(),
            response.status,
        );
        write_response(
            reader.get_mut(),
            settings.persona,
            &response,
            close,
            request.method == "HEAD",
        )
        .await?;
        if close {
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
        if raw_headers.len() + count > MAX_HEADER_SIZE {
            return Err(ParseError::TooLarge);
        }
        raw_headers.extend_from_slice(&available[..count]);
        reader.consume(count);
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
    if request_parts.next().is_some()
        || !valid_token(method)
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || !target.starts_with('/')
        || target
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(ParseError::Malformed);
    }

    let (path, query) = target
        .split_once('?')
        .map_or((target.to_string(), None), |(path, query)| {
            (path.to_string(), Some(query.to_string()))
        });
    let mut headers = HashMap::new();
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
        let key = name.to_ascii_lowercase();
        headers
            .entry(key)
            .and_modify(|previous: &mut String| {
                previous.push_str(", ");
                previous.push_str(value);
            })
            .or_insert_with(|| value.to_string());
    }
    if headers
        .get("transfer-encoding")
        .is_some_and(|value| !value.eq_ignore_ascii_case("identity"))
    {
        return Err(ParseError::Malformed);
    }
    let content_length = headers.get("content-length").map_or(Ok(0usize), |value| {
        value.parse::<usize>().map_err(|_| ParseError::Malformed)
    })?;
    if content_length > MAX_BODY_SIZE {
        return Err(ParseError::TooLarge);
    }
    let mut body = vec![0; content_length];
    reader
        .read_exact(&mut body)
        .await
        .map_err(|_| ParseError::Malformed)?;

    Ok(Some(Request {
        method: method.to_string(),
        path,
        query,
        version: version.to_string(),
        headers,
        body,
    }))
}

fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn connection_should_close(request: &Request) -> bool {
    request
        .headers
        .get("connection")
        .is_some_and(|value| value.eq_ignore_ascii_case("close"))
        || (request.version == "HTTP/1.0"
            && !request
                .headers
                .get("connection")
                .is_some_and(|value| value.eq_ignore_ascii_case("keep-alive")))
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
    if request.path == "/server-status" && settings.persona == WebServer::Apache {
        let mut response = error_response(settings.persona, 403);
        response
            .extra_headers
            .push(("Allow", "GET, HEAD".to_string()));
        return response;
    }
    match request.path.as_str() {
        "/" | "/index.html" if request.method != "POST" => Response::new(
            200,
            "text/html; charset=utf-8",
            index_page(settings.persona, &settings.hostname),
        ),
        "/robots.txt" if request.method != "POST" => Response::new(
            200,
            "text/plain; charset=utf-8",
            "User-agent: *\nDisallow: /admin/\nDisallow: /phpmyadmin/\n",
        ),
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
        "/.git/config" => Response::new(
            200,
            "text/plain; charset=utf-8",
            "[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = https://github.com/example/website.git\n",
        ),
        _ => error_response(settings.persona, 404),
    }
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
    Response::new(status, "text/html; charset=utf-8", body)
}

fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    }
}

fn server_name(persona: WebServer) -> &'static str {
    match persona {
        WebServer::Nginx => "nginx/1.24.0 (Ubuntu)",
        WebServer::Apache => "Apache/2.4.58 (Ubuntu)",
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
    let etag = etag(persona, &response.body);
    let connection = if close { "close" } else { "keep-alive" };
    let mut output = Vec::with_capacity(response.body.len() + 512);
    match persona {
        WebServer::Nginx => {
            output.extend_from_slice(
                format!(
                    "HTTP/1.1 {} {}\r\nServer: {}\r\n",
                    response.status,
                    status_text,
                    server_name(persona)
                )
                .as_bytes(),
            );
            output.extend_from_slice(
                format!(
                    "Date: {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nETag: {}\r\n",
                    httpdate::fmt_http_date(std::time::SystemTime::now()),
                    response.content_type,
                    response.body.len(),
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
                    server_name(persona)
                )
                .as_bytes(),
            );
            output.extend_from_slice(
                format!("Content-Length: {}\r\nKeep-Alive: timeout=5, max=100\r\nConnection: {}\r\nContent-Type: {}\r\nETag: {}\r\n", response.body.len(), connection, response.content_type, etag).as_bytes(),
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
    if !head {
        output.extend_from_slice(&response.body);
    }
    writer.write_all(&output).await?;
    writer.flush().await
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
    status: u16,
) {
    let headers = request
        .headers
        .iter()
        .map(|(key, value)| (key.clone(), Value::String(value.clone())))
        .collect::<Map<_, _>>();
    let mut fields = Map::from_iter([
        ("method".to_string(), Value::String(request.method.clone())),
        ("path".to_string(), Value::String(request.path.clone())),
        ("headers".to_string(), Value::Object(headers)),
        ("tls".to_string(), Value::Bool(tls)),
        ("status".to_string(), Value::from(status)),
        (
            "body_preview".to_string(),
            Value::String(
                String::from_utf8_lossy(&request.body[..request.body.len().min(512)]).into_owned(),
            ),
        ),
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
    settings.events.record_with(
        "http_request",
        &peer.to_string(),
        None,
        Some(&format!(
            "{} {} -> {}",
            request.method, request.path, status
        )),
        fields,
    );
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_BODY_SIZE, MAX_HEADER_SIZE, ParseError, Response, WebSettings, error_response,
        read_request, route_request, server_name, write_response,
    };
    use crate::config::{LogFormat, WebServer};
    use crate::events::EventLogger;
    use std::collections::HashMap;
    use std::sync::{Arc, RwLock};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};

    fn settings(persona: WebServer) -> WebSettings {
        WebSettings {
            persona,
            events: EventLogger::new(None, LogFormat::Legacy, "webhost".into(), None).unwrap(),
            hostname: "webhost".into(),
            challenges: Arc::new(RwLock::new(HashMap::new())),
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
        assert_eq!(request.body, b"user");
    }

    #[tokio::test]
    async fn rejects_malformed_oversized_headers_and_bodies() {
        assert_eq!(
            request_with(b"not an http request\r\n\r\n".to_vec()).await,
            Err(ParseError::Malformed)
        );
        assert_eq!(
            request_with(vec![b'a'; MAX_HEADER_SIZE + 1]).await,
            Err(ParseError::TooLarge)
        );
        let oversized = format!(
            "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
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
}
