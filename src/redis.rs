use crate::events::EventLogger;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const MAX_COMMAND: usize = 1024 * 1024;

pub async fn serve(listener: TcpListener, events: EventLogger) -> io::Result<()> {
    let address = listener.local_addr()?;
    log::info!("Redis honeypot listening on {address}");
    loop {
        let (stream, peer) = listener.accept().await?;
        let Some(stream) = crate::central::admit(&events, "redis", stream, peer) else {
            continue;
        };
        let events = events.clone();
        tokio::spawn(async move {
            if let Err(error) = handle_client(stream, peer, events).await {
                log::debug!("Redis client {peer} disconnected: {error}");
            }
        });
    }
}

async fn handle_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    events: EventLogger,
) -> io::Result<()> {
    let peer = peer.ip().to_string();
    let mut buffer = Vec::new();
    let mut state = RedisState::default();
    loop {
        let mut chunk = [0u8; 4096];
        let count = timeout(Duration::from_secs(60), stream.read(&mut chunk))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Redis idle timeout"))??;
        if count == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&chunk[..count]);
        if buffer.len() > MAX_COMMAND {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Redis request too large",
            ));
        }
        while let Some((args, consumed)) = parse_command(&buffer)? {
            buffer.drain(..consumed);
            if args.is_empty() {
                continue;
            }
            let command = args[0].to_ascii_uppercase();
            let detail = args.join(" ");
            let fields = Map::from_iter([
                ("command".into(), Value::String(command.clone())),
                (
                    "args".into(),
                    Value::Array(args.iter().cloned().map(Value::String).collect()),
                ),
            ]);
            events.record_with("redis_command", &peer, None, Some(&detail), fields);
            let response = state.execute(&args);
            stream.write_all(response.as_bytes()).await?;
        }
    }
}

#[derive(Default)]
struct RedisState {
    values: BTreeMap<String, String>,
    config: BTreeMap<String, String>,
}

impl RedisState {
    fn execute(&mut self, args: &[String]) -> String {
        let command = args[0].to_ascii_uppercase();
        match command.as_str() {
            "PING" => args
                .get(1)
                .map_or_else(|| "+PONG\r\n".to_string(), |v| bulk(v)),
            "ECHO" => args.get(1).map_or_else(
                || error("wrong number of arguments for 'echo' command"),
                |v| bulk(v),
            ),
            "AUTH" => "+OK\r\n".into(),
            "QUIT" => "+OK\r\n".into(),
            "INFO" => bulk(
                "# Server\r\nredis_version:7.0.15\r\nredis_mode:standalone\r\n# Clients\r\nconnected_clients:1\r\n# Keyspace\r\ndb0:keys=0,expires=0,avg_ttl=0\r\n",
            ),
            "CONFIG" => self.config_command(&args[1..]),
            "SLAVEOF" | "REPLICAOF" => "+OK\r\n".into(),
            "SET" if args.len() >= 3 => {
                self.values.insert(args[1].clone(), args[2].clone());
                "+OK\r\n".into()
            }
            "GET" if args.len() >= 2 => self
                .values
                .get(&args[1])
                .map_or_else(|| "$-1\r\n".into(), |value| bulk(value)),
            "DEL" if args.len() >= 2 => {
                let removed = args[1..]
                    .iter()
                    .filter(|key| self.values.remove(*key).is_some())
                    .count();
                format!(":{removed}\r\n")
            }
            "KEYS" => {
                let pattern = args.get(1).map(String::as_str).unwrap_or("*");
                let keys: Vec<_> = self
                    .values
                    .keys()
                    .filter(|key| pattern == "*" || *key == pattern)
                    .collect();
                let mut output = format!("*{}\r\n", keys.len());
                for key in keys {
                    output.push_str(&bulk(key));
                }
                output
            }
            "SAVE" | "BGSAVE" | "BGREWRITEAOF" | "FLUSHDB" | "FLUSHALL" => "+OK\r\n".into(),
            "MODULE" => error("module loading is disabled"),
            "EVAL" | "EVALSHA" => ":1\r\n".into(),
            "SELECT" if args.get(1).is_some() => "+OK\r\n".into(),
            _ => error(&format!(
                "unknown command '{}', with args beginning with: ",
                args[0]
            )),
        }
    }

    fn config_command(&mut self, args: &[String]) -> String {
        match args
            .first()
            .map(|value| value.to_ascii_uppercase())
            .as_deref()
        {
            Some("GET") if args.len() > 1 => {
                let key = args[1].to_ascii_lowercase();
                let value = self
                    .config
                    .get(&key)
                    .cloned()
                    .unwrap_or_else(|| match key.as_str() {
                        "dir" => "/var/lib/redis".into(),
                        "dbfilename" => "dump.rdb".into(),
                        _ => String::new(),
                    });
                format!("*2\r\n{}{}", bulk(&key), bulk(&value))
            }
            Some("SET") if args.len() > 2 => {
                self.config
                    .insert(args[1].to_ascii_lowercase(), args[2].clone());
                "+OK\r\n".into()
            }
            Some("RESETSTAT") => "+OK\r\n".into(),
            _ => error("wrong number of arguments for 'config' command"),
        }
    }
}

fn parse_command(input: &[u8]) -> io::Result<Option<(Vec<String>, usize)>> {
    if input.is_empty() {
        return Ok(None);
    }
    if input[0] != b'*' {
        let Some(end) = input.windows(2).position(|window| window == b"\r\n") else {
            return Ok(None);
        };
        let line = std::str::from_utf8(&input[..end])
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        return Ok(Some((
            line.split_whitespace().map(str::to_string).collect(),
            end + 2,
        )));
    }
    let Some(line_end) = input.windows(2).position(|window| window == b"\r\n") else {
        return Ok(None);
    };
    let count = std::str::from_utf8(&input[1..line_end])
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value <= 1024)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid RESP array length"))?;
    let mut cursor = line_end + 2;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        if input.get(cursor) != Some(&b'$') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected RESP bulk string",
            ));
        }
        let Some(length_end_relative) = input[cursor..]
            .windows(2)
            .position(|window| window == b"\r\n")
        else {
            return Ok(None);
        };
        let length_end = cursor + length_end_relative;
        let length = std::str::from_utf8(&input[cursor + 1..length_end])
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .filter(|value| *value <= MAX_COMMAND)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid RESP bulk length")
            })?;
        cursor = length_end + 2;
        let end = cursor
            .checked_add(length)
            .filter(|end| end.checked_add(2).is_some_and(|end| end <= input.len()));
        let Some(end) = end else {
            return Ok(None);
        };
        if input.get(end..end + 2) != Some(b"\r\n") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid RESP terminator",
            ));
        }
        args.push(String::from_utf8_lossy(&input[cursor..end]).into_owned());
        cursor = end + 2;
    }
    Ok(Some((args, cursor)))
}

fn bulk(value: &str) -> String {
    format!("${}\r\n{value}\r\n", value.len())
}

fn error(message: &str) -> String {
    format!("-ERR {message}\r\n")
}

#[cfg(test)]
mod tests {
    use super::{RedisState, handle_client, parse_command};
    use crate::config::LogFormat;
    use crate::events::EventLogger;
    use serde_json::Value;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[test]
    fn parses_inline_and_resp_array_commands() {
        assert_eq!(parse_command(b"PING\r\n").unwrap().unwrap().0, ["PING"]);
        assert_eq!(
            parse_command(b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n")
                .unwrap()
                .unwrap()
                .0,
            ["SET", "k", "v"]
        );
    }

    #[test]
    fn config_set_is_simulated_and_visible_to_config_get() {
        let mut state = RedisState::default();
        assert_eq!(
            state.execute(&["CONFIG".into(), "SET".into(), "dir".into(), "/tmp".into()]),
            "+OK\r\n"
        );
        assert!(
            state
                .execute(&["CONFIG".into(), "GET".into(), "dir".into()])
                .contains("/tmp")
        );
        assert!(
            state
                .execute(&["MODULE".into(), "LOAD".into(), "evil.so".into()])
                .starts_with("-ERR")
        );
    }

    #[tokio::test]
    async fn resp_command_round_trips_and_is_recorded() {
        let log_path = std::env::temp_dir().join(format!("owl-redis-{}.jsonl", std::process::id()));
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
        client.write_all(b"PING\r\n").await.unwrap();
        let mut response = [0u8; 7];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"+PONG\r\n");
        client.shutdown().await.unwrap();
        server.await.unwrap();
        let records = std::fs::read_to_string(&log_path).unwrap();
        let records: Vec<Value> = records
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let command = records
            .iter()
            .find(|event| event["event_type"] == "redis_command")
            .unwrap();
        assert_eq!(command["command"], "PING");
        let _ = std::fs::remove_file(log_path);
    }
}
