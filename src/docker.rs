use crate::events::EventLogger;
use serde_json::{Map, Value, json};
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const MAX_REQUEST: usize = 1024 * 1024;

pub async fn serve(listener: TcpListener, events: EventLogger) -> io::Result<()> {
    let address = listener.local_addr()?;
    log::info!("Docker API honeypot listening on {address}");
    loop {
        let (stream, peer) = listener.accept().await?;
        let Some(stream) = crate::central::admit(&events, "docker", stream, peer) else {
            continue;
        };
        let events = events.clone();
        tokio::spawn(async move {
            if let Err(error) = handle_client(stream, peer, events).await {
                log::debug!("Docker API client {peer} disconnected: {error}");
            }
        });
    }
}

async fn handle_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    events: EventLogger,
) -> io::Result<()> {
    let request = timeout(Duration::from_secs(10), read_request(&mut stream)).await??;
    let Some((method, path, body)) = request else {
        return Ok(());
    };
    let peer = peer.ip().to_string();
    let body_text = String::from_utf8_lossy(&body);
    let detail = format!("{method} {path}");
    let fields = Map::from_iter([
        ("method".into(), Value::String(method.clone())),
        ("path".into(), Value::String(path.clone())),
        ("body".into(), Value::String(body_text.to_string())),
    ]);
    events.record_with("docker_request", &peer, None, Some(&detail), fields);

    let response = route(&method, &path, &body);
    if let Some((kind, fields)) = response.event {
        events.record_with(kind, &peer, None, Some(&detail), fields);
    }
    write_response(&mut stream, response.status, &response.body).await
}

struct Response {
    status: u16,
    body: Vec<u8>,
    event: Option<(&'static str, Map<String, Value>)>,
}

fn route(method: &str, path: &str, body: &[u8]) -> Response {
    let (status, body, event) = match (method, path.trim_end_matches('/')) {
        ("GET", "/_ping") => (200, b"OK".to_vec(), None),
        ("GET", "/version") | ("GET", "/v1.24/version") | ("GET", "/v1.41/version") => (
            200,
            json!({
                "Version": "24.0.7",
                "ApiVersion": "1.43",
                "MinAPIVersion": "1.12",
                "GitCommit": "311b9ff",
                "GoVersion": "go1.21.3",
                "Os": "linux",
                "Arch": "amd64"
            })
            .to_string()
            .into_bytes(),
            None,
        ),
        ("GET", "/info") | ("GET", "/v1.41/info") => (
            200,
            json!({"ID":"owl-engine","Containers":0,"Images":0,"Driver":"overlay2","OperatingSystem":"Ubuntu 24.04.1 LTS","NCPU":8,"MemTotal":34359738368u64,"ServerVersion":"24.0.7"})
                .to_string().into_bytes(),
            None,
        ),
        ("GET", "/containers/json") | ("GET", "/v1.41/containers/json")
        | ("GET", "/images/json") | ("GET", "/v1.41/images/json") => {
            (200, b"[]".to_vec(), None)
        }
        ("POST", path) if path.ends_with("/containers/create") => {
            match serde_json::from_slice::<Value>(body) {
                Ok(document) => {
                    let config = document.as_object().cloned().unwrap_or_default();
                    let fields = Map::from_iter([
                        ("image".into(), config.get("Image").cloned().unwrap_or(Value::Null)),
                        ("cmd".into(), config.get("Cmd").cloned().unwrap_or(Value::Null)),
                        ("env".into(), config.get("Env").cloned().unwrap_or(Value::Null)),
                    ]);
                    (
                        201,
                        json!({"Id":"6f3a5b207c9d4b8e9f2a1c0d7e6b5a43","Warnings":[]}).to_string().into_bytes(),
                        Some(("docker_container_create", fields)),
                    )
                }
                Err(_) => (400, json!({"message":"invalid container configuration"}).to_string().into_bytes(), None),
            }
        }
        ("POST", path) if path.contains("/containers/") && path.ends_with("/start") => {
            (204, Vec::new(), None)
        }
        ("POST", path) if path.contains("/containers/") && path.ends_with("/exec") => (
            201,
            json!({"Id":"a923ed8c79c84ac0b2a01f4e3d5c6b7a"}).to_string().into_bytes(),
            None,
        ),
        ("POST", path) if path.ends_with("/exec") && path.contains("/exec/") => {
            (200, json!({"Id":"owl-exec"}).to_string().into_bytes(), None)
        }
        _ => (404, json!({"message":"page not found"}).to_string().into_bytes(), None),
    };
    Response {
        status,
        body,
        event,
    }
}

async fn read_request(stream: &mut TcpStream) -> io::Result<Option<(String, String, Vec<u8>)>> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(index) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break index + 4;
        }
        if bytes.len() >= MAX_REQUEST {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request too large",
            ));
        }
        let count = stream.read(&mut chunk).await?;
        if count == 0 {
            return Ok(None);
        }
        bytes.extend_from_slice(&chunk[..count]);
    };
    let headers = std::str::from_utf8(&bytes[..header_end])
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let mut lines = headers.lines();
    let mut request_line = lines.next().unwrap_or_default().split_whitespace();
    let method = request_line.next().unwrap_or_default().to_string();
    let path = request_line.next().unwrap_or("/").to_string();
    let content_length = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let total = header_end
        .checked_add(content_length)
        .filter(|length| *length <= MAX_REQUEST)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "request too large"))?;
    while bytes.len() < total {
        let count = stream.read(&mut chunk).await?;
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
    let body_end = bytes.len().min(total);
    Ok(Some((method, path, bytes[header_end..body_end].to_vec())))
}

async fn write_response(stream: &mut TcpStream, status: u16, body: &[u8]) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.shutdown().await
}

#[cfg(test)]
mod tests {
    use super::{handle_client, route};
    use crate::config::LogFormat;
    use crate::events::EventLogger;
    use serde_json::Value;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[test]
    fn create_logs_container_image_command_and_environment() {
        let response = route(
            "POST",
            "/v1.41/containers/create",
            br#"{"Image":"xmrig/test","Cmd":["xmrig","-o","pool"],"Env":["X=1"]}"#,
        );
        assert_eq!(response.status, 201);
        let (_, fields) = response.event.expect("create event");
        assert_eq!(fields["image"], Value::String("xmrig/test".into()));
        assert_eq!(fields["cmd"][0], "xmrig");
        assert_eq!(fields["env"][0], "X=1");
    }

    #[tokio::test]
    async fn create_request_round_trips_over_http_and_emits_event() {
        let log_path =
            std::env::temp_dir().join(format!("owl-docker-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&log_path);
        let events = EventLogger::new(
            Some(&log_path),
            LogFormat::Vector,
            "sensor".into(),
            None,
            None,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            handle_client(stream, peer, events).await.unwrap();
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        let body = br#"{"Image":"xmrig/test","Cmd":["xmrig"],"Env":["POOL=x"]}"#;
        let request = format!(
            "POST /v1.41/containers/create HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        client.write_all(request.as_bytes()).await.unwrap();
        client.write_all(body).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        server.await.unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 201 Created"));
        assert!(response.contains("6f3a5b207c9d4b8e9f2a1c0d7e6b5a43"));
        let events = std::fs::read_to_string(&log_path).unwrap();
        let events: Vec<Value> = events
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let create = events
            .iter()
            .find(|event| event["event_type"] == "docker_container_create")
            .unwrap();
        assert_eq!(create["image"], "xmrig/test");
        assert_eq!(create["cmd"][0], "xmrig");
        assert_eq!(create["env"][0], "POOL=x");
        let _ = std::fs::remove_file(log_path);
    }
}
