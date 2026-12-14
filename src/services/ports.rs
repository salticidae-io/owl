use crate::config::{Config, Proto};
use crate::events::EventLogger;
use crate::persona::SeedRng;
use crate::services::mail;
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;

const MAX_SERVICES_FILE_SIZE: usize = 1024 * 1024;
const MAX_CAPTURE_BYTES: usize = 64 * 1024;
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_TOTAL_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const MAX_TCP_CONNECTIONS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServiceEntry {
    pub(crate) name: String,
    pub(crate) port: u16,
    pub(crate) proto: Proto,
}

enum BoundSocket {
    Tcp(TcpListener),
    Udp(UdpSocket),
}

pub(crate) struct Bound {
    entry: ServiceEntry,
    socket: BoundSocket,
}

pub(crate) fn parse_services(text: &str) -> Vec<ServiceEntry> {
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default();
        let mut columns = line.split_whitespace();
        let Some(name) = columns.next() else {
            continue;
        };
        let Some(port_proto) = columns.next() else {
            continue;
        };
        let Some((port, protocol)) = port_proto.split_once('/') else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let proto = match protocol.to_ascii_lowercase().as_str() {
            "tcp" => Proto::Tcp,
            "udp" => Proto::Udp,
            _ => continue,
        };
        if seen.insert((port, proto)) {
            entries.push(ServiceEntry {
                name: name.to_string(),
                port,
                proto,
            });
        }
    }
    entries
}

pub(crate) fn choose(
    entries: &[ServiceEntry],
    reserved: &[(u16, Proto)],
    count: usize,
    seed: &[u8],
) -> Vec<ServiceEntry> {
    let reserved: HashSet<_> = reserved.iter().copied().collect();
    let mut candidates: Vec<_> = entries
        .iter()
        .filter(|entry| !reserved.contains(&(entry.port, entry.proto)))
        .cloned()
        .collect();
    let mut rng = SeedRng::new(seed);
    for index in (1..candidates.len()).rev() {
        let upper_bound = u64::try_from(index + 1).unwrap_or(u64::MAX);
        let selected = usize::try_from(rng.next() % upper_bound).unwrap_or(0);
        candidates.swap(index, selected);
    }
    candidates.truncate(count);
    candidates
}

pub(crate) async fn bind_random(config: &Config, seed: &[u8]) -> io::Result<Vec<Bound>> {
    if config.random_ports == 0 {
        return Ok(Vec::new());
    }
    let file = tokio::fs::File::open(&config.random_ports_file)
        .await
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "cannot open random services file {}: {error}",
                    config.random_ports_file.display()
                ),
            )
        })?;
    let mut contents = String::new();
    file.take(u64::try_from(MAX_SERVICES_FILE_SIZE + 1).unwrap_or(u64::MAX))
        .read_to_string(&mut contents)
        .await
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "cannot read random services file {}: {error}",
                    config.random_ports_file.display()
                ),
            )
        })?;
    if contents.len() > MAX_SERVICES_FILE_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "services file {} exceeds the {} byte limit",
                config.random_ports_file.display(),
                MAX_SERVICES_FILE_SIZE
            ),
        ));
    }
    bind_entries(
        &parse_services(&contents),
        &config.reserved_ports(),
        config.random_ports,
        seed,
        config.random_ports_address,
        config.random_ports_udp,
    )
    .await
}

async fn bind_entries(
    entries: &[ServiceEntry],
    reserved: &[(u16, Proto)],
    count: usize,
    seed: &[u8],
    address: IpAddr,
    udp_enabled: bool,
) -> io::Result<Vec<Bound>> {
    let candidates: Vec<_> = entries
        .iter()
        .filter(|entry| udp_enabled || entry.proto == Proto::Tcp)
        .cloned()
        .collect();
    let candidates = choose(&candidates, reserved, candidates.len(), seed);
    let mut bound = Vec::with_capacity(count.min(candidates.len()));
    for entry in candidates {
        if bound.len() >= count {
            break;
        }
        let socket_address = SocketAddr::new(address, entry.port);
        let socket = match entry.proto {
            Proto::Tcp => match TcpListener::bind(socket_address).await {
                Ok(listener) => BoundSocket::Tcp(listener),
                Err(error) => {
                    log::debug!(
                        "skipping random TCP service {} on {}: {error}",
                        entry.name,
                        socket_address
                    );
                    continue;
                }
            },
            Proto::Udp => match UdpSocket::bind(socket_address).await {
                Ok(socket) => BoundSocket::Udp(socket),
                Err(error) => {
                    log::debug!(
                        "skipping random UDP service {} on {}: {error}",
                        entry.name,
                        socket_address
                    );
                    continue;
                }
            },
        };
        log::info!(
            "bound random {} service {} on {}",
            protocol_name(entry.proto),
            entry.name,
            socket_address
        );
        bound.push(Bound { entry, socket });
    }
    if bound.len() < count {
        log::warn!(
            "requested {count} random service ports, but only {} could be bound",
            bound.len()
        );
    }
    Ok(bound)
}

pub(crate) async fn serve_all(bound: Vec<Bound>, events: EventLogger) -> io::Result<()> {
    if bound.is_empty() {
        std::future::pending::<()>().await;
    }
    let mut tasks = JoinSet::new();
    for bound in bound {
        let events = events.clone();
        match bound.socket {
            BoundSocket::Tcp(listener) => {
                tasks.spawn(async move { serve_tcp(listener, bound.entry, events).await });
            }
            BoundSocket::Udp(socket) => {
                tasks.spawn(async move { serve_udp(socket, bound.entry, events).await });
            }
        }
    }
    if let Some(result) = tasks.join_next().await {
        return match result {
            Ok(result) => result,
            Err(error) => Err(io::Error::other(format!(
                "random-port listener failed: {error}"
            ))),
        };
    }
    Ok(())
}

async fn serve_tcp(
    listener: TcpListener,
    entry: ServiceEntry,
    events: EventLogger,
) -> io::Result<()> {
    let local_port = listener.local_addr()?.port();
    let connections = std::sync::Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));
    loop {
        let (stream, peer) = listener.accept().await?;
        let Some(stream) = crate::central::admit(&events, "port", stream, peer) else {
            continue;
        };
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            log::debug!("dropping random-port connection from {peer}: connection limit reached");
            drop(stream);
            continue;
        };
        let entry = entry.clone();
        let events = events.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let protocol = protocol_name(entry.proto);
            let mut fields = port_fields(local_port, protocol, &entry.name);
            events.record_with(
                "port_connect",
                &peer.to_string(),
                None,
                Some(&format!(
                    "{} {protocol}/{local_port} connection",
                    entry.name
                )),
                std::mem::take(&mut fields),
            );
            capture_tcp(stream, peer, local_port, entry, events).await;
        });
    }
}

async fn capture_tcp(
    mut stream: TcpStream,
    peer: SocketAddr,
    port: u16,
    entry: ServiceEntry,
    events: EventLogger,
) {
    let started = Instant::now();
    let mut captured = Vec::with_capacity(MAX_CAPTURE_BYTES);
    let mut bytes_received = 0u64;
    let mut truncated = false;
    let mut buffer = [0u8; 8192];
    loop {
        let remaining = TCP_TOTAL_TIMEOUT.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            break;
        }
        let read_len = if captured.len() == MAX_CAPTURE_BYTES {
            1
        } else {
            buffer.len()
        };
        let result = timeout(
            TCP_IDLE_TIMEOUT.min(remaining),
            stream.read(&mut buffer[..read_len]),
        )
        .await;
        match result {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(length)) => {
                bytes_received =
                    bytes_received.saturating_add(u64::try_from(length).unwrap_or(u64::MAX));
                let available = MAX_CAPTURE_BYTES.saturating_sub(captured.len());
                let to_capture = available.min(length);
                captured.extend_from_slice(&buffer[..to_capture]);
                if to_capture < length {
                    truncated = true;
                    break;
                }
            }
            Ok(Err(error)) => {
                log::debug!("error capturing data from {peer} on port {port}: {error}");
                break;
            }
        }
    }
    let elapsed = started.elapsed().as_millis();
    let fields = data_fields(
        port,
        protocol_name(entry.proto),
        &entry.name,
        bytes_received,
        truncated,
        u64::try_from(elapsed).unwrap_or(u64::MAX),
        &captured,
    );
    let detail = data_detail(port, protocol_name(entry.proto), &entry.name, &captured);
    events.record_with("port_data", &peer.to_string(), None, Some(&detail), fields);
    let _ = stream.shutdown().await;
}

async fn serve_udp(socket: UdpSocket, entry: ServiceEntry, events: EventLogger) -> io::Result<()> {
    let local_port = socket.local_addr()?.port();
    let mut buffer = [0u8; MAX_CAPTURE_BYTES + 1];
    loop {
        let (length, peer) = socket.recv_from(&mut buffer).await?;
        if !events.admits_datagram(peer) {
            continue;
        }
        let captured_length = length.min(MAX_CAPTURE_BYTES);
        let captured = &buffer[..captured_length];
        let truncated = length > MAX_CAPTURE_BYTES;
        let fields = data_fields(
            local_port,
            protocol_name(entry.proto),
            &entry.name,
            u64::try_from(length).unwrap_or(u64::MAX),
            truncated,
            0,
            captured,
        );
        let detail = data_detail(
            local_port,
            protocol_name(entry.proto),
            &entry.name,
            captured,
        );
        events.record_with("port_data", &peer.to_string(), None, Some(&detail), fields);
    }
}

fn port_fields(port: u16, protocol: &str, service_name: &str) -> Map<String, Value> {
    Map::from_iter([
        ("service".into(), Value::String("port".into())),
        ("port".into(), Value::from(port)),
        ("protocol".into(), Value::String(protocol.into())),
        ("service_name".into(), Value::String(service_name.into())),
    ])
}

fn data_fields(
    port: u16,
    protocol: &str,
    service_name: &str,
    bytes_received: u64,
    truncated: bool,
    duration_ms: u64,
    data: &[u8],
) -> Map<String, Value> {
    let mut fields = port_fields(port, protocol, service_name);
    fields.insert("bytes_received".into(), Value::from(bytes_received));
    fields.insert("truncated".into(), Value::Bool(truncated));
    fields.insert("duration_ms".into(), Value::from(duration_ms));
    mail::insert_body_fields(&mut fields, data);
    fields.remove("body_length");
    if let Some(value) = fields.remove("body_sha256") {
        fields.insert("data_sha256".into(), value);
    }
    if let Some(value) = fields.remove("body") {
        fields.insert("data".into(), value);
    }
    if let Some(value) = fields.remove("body_base64") {
        fields.insert("data_base64".into(), value);
    }
    fields
}

fn data_detail(port: u16, protocol: &str, service_name: &str, data: &[u8]) -> String {
    let content = match std::str::from_utf8(data) {
        Ok(text) => format!("{:?}", text),
        Err(_) => format!("base64:{}", mail::base64_encode(data)),
    };
    format!("{service_name} {protocol}/{port} data={content}")
}

fn protocol_name(protocol: Proto) -> &'static str {
    match protocol {
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_CAPTURE_BYTES, ServiceEntry, bind_entries, capture_tcp, choose, data_fields,
        parse_services, serve_udp,
    };
    use crate::config::{LogFormat, Proto};
    use crate::events::EventLogger;
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    #[test]
    fn services_parser_handles_comments_protocols_and_invalid_lines() {
        let entries = parse_services(
            "# comment\nhttp 80/tcp www\ndomain 53/udp\nhttp-alt 80/tcp\ninvalid\nbad-port abc/tcp\nzero 0/tcp\nother 12/sctp\n",
        );
        assert_eq!(
            entries,
            [
                ServiceEntry {
                    name: "http".into(),
                    port: 80,
                    proto: Proto::Tcp,
                },
                ServiceEntry {
                    name: "domain".into(),
                    port: 53,
                    proto: Proto::Udp,
                },
            ]
        );
    }

    #[test]
    fn selection_is_deterministic_excludes_reserved_and_honours_count() {
        let entries = parse_services("one 1001/tcp\ntwo 1002/udp\nthree 1003/tcp\n");
        let reserved = [(1002, Proto::Udp)];
        let first = choose(&entries, &reserved, 1, b"seed1234");
        assert_eq!(first, choose(&entries, &reserved, 1, b"seed1234"));
        assert_eq!(first.len(), 1);
        assert_ne!((first[0].port, first[0].proto), reserved[0]);
        assert_eq!(choose(&entries, &reserved, 50, b"seed1234").len(), 2);
    }

    #[test]
    fn structured_payload_fields_preserve_text_and_binary_data() {
        let text = data_fields(80, "tcp", "http", 5, false, 2, b"hello");
        assert_eq!(text["service"], "port");
        assert_eq!(text["service_name"], "http");
        assert_eq!(text["bytes_received"], 5);
        assert_eq!(text["data"], "hello");
        assert!(text.get("data_base64").is_none());
        assert_eq!(text["data_sha256"].as_str().unwrap().len(), 64);

        let binary = data_fields(53, "udp", "domain", 2, false, 0, &[0xff, 0x00]);
        assert_eq!(binary["data_base64"], "/wA=");
        assert!(binary.get("data").is_none());
    }

    #[tokio::test]
    async fn binding_skips_an_occupied_service_port() {
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied_port = occupied.local_addr().unwrap().port();
        let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let free_port = free.local_addr().unwrap().port();
        drop(free);
        let entries = [
            ServiceEntry {
                name: "occupied".into(),
                port: occupied_port,
                proto: Proto::Tcp,
            },
            ServiceEntry {
                name: "available".into(),
                port: free_port,
                proto: Proto::Tcp,
            },
        ];
        let bound = bind_entries(
            &entries,
            &[],
            2,
            b"binding-seed",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            true,
        )
        .await
        .unwrap();
        assert_eq!(bound.len(), 1);
        assert_ne!(bound[0].entry.port, occupied_port);
        drop(occupied);
    }

    #[tokio::test]
    async fn tcp_round_trip_records_sent_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let log_path =
            std::env::temp_dir().join(format!("owl-port-event-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&log_path);
        let logger = EventLogger::new(
            Some(&log_path),
            LogFormat::Legacy,
            "test".into(),
            None,
            None,
        )
        .unwrap();
        let entry = ServiceEntry {
            name: "test-service".into(),
            port,
            proto: Proto::Tcp,
        };
        let task = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            capture_tcp(stream, peer, port, entry, logger).await;
        });
        let mut client =
            tokio::net::TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
                .await
                .unwrap();
        client.write_all(b"GET /bait\r\n\x00").await.unwrap();
        client.shutdown().await.unwrap();
        task.await.unwrap();
        let log = fs::read_to_string(&log_path).unwrap();
        let _ = fs::remove_file(&log_path);
        let event: serde_json::Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
        assert_eq!(event["kind"], "port_data");
        assert!(event["detail"].as_str().unwrap().contains("GET /bait"));
        assert!(
            event["detail"]
                .as_str()
                .unwrap()
                .contains("test-service tcp/")
        );
        assert!(MAX_CAPTURE_BYTES >= b"GET /bait\r\n\x00".len());
    }

    #[tokio::test]
    async fn udp_datagram_is_logged() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let log_path =
            std::env::temp_dir().join(format!("owl-port-udp-event-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&log_path);
        let logger = EventLogger::new(
            Some(&log_path),
            LogFormat::Legacy,
            "test".into(),
            None,
            None,
        )
        .unwrap();
        let entry = ServiceEntry {
            name: "domain".into(),
            port: address.port(),
            proto: Proto::Udp,
        };
        let task = tokio::spawn(async move { serve_udp(server, entry, logger).await });
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"dns payload", address).await.unwrap();
        let mut log = String::new();
        for _ in 0..100 {
            if let Ok(contents) = fs::read_to_string(&log_path)
                && !contents.is_empty()
            {
                log = contents;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        task.abort();
        let _ = task.await;
        let _ = fs::remove_file(&log_path);
        assert!(!log.is_empty(), "UDP datagram did not produce an event");
        let event: serde_json::Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
        assert_eq!(event["kind"], "port_data");
        assert!(event["detail"].as_str().unwrap().contains("dns payload"));
    }
}
