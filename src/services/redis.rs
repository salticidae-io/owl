use crate::events::EventLogger;
use crate::persona::{self, Persona};
use crate::services::jupyter::unix_now;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const MAX_COMMAND: usize = 1024 * 1024;

pub async fn serve(listener: TcpListener, events: EventLogger) -> io::Result<()> {
    let address = listener.local_addr()?;
    log::info!("Redis honeypot listening on {address}");
    let runtime = Arc::new(RedisRuntime::new((*persona::get()).clone(), address.port()));
    loop {
        let (stream, peer) = listener.accept().await?;
        crate::rotation::note_accept(&stream);
        let Some(stream) = crate::central::admit(&events, "redis", stream, peer) else {
            continue;
        };
        let events = events.clone();
        let runtime = runtime.clone();
        tokio::spawn(crate::persona::inherit(async move {
            if let Err(error) = handle_client(stream, peer, events, &runtime).await {
                log::debug!("Redis client {peer} disconnected: {error}");
            }
        }));
    }
}

async fn handle_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    events: EventLogger,
    runtime: &RedisRuntime,
) -> io::Result<()> {
    let peer = peer.ip().to_string();
    let mut buffer = Vec::new();
    let mut state = RedisState::new(runtime.clone());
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

struct RedisState {
    values: BTreeMap<String, String>,
    config: BTreeMap<String, String>,
    runtime: RedisRuntime,
}

#[derive(Clone)]
struct RedisRuntime {
    version: &'static str,
    gcc: &'static str,
    kernel: String,
    port: u16,
    seed: u64,
    run_id: String,
    process_id: u32,
    used_memory: u64,
    uptime_offset: u64,
    started: Instant,
}

impl RedisRuntime {
    fn new(persona: Persona, port: u16) -> Self {
        let seed = persona.host_seed();
        let run_id = rand::random::<[u8; 20]>()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Self {
            version: persona.redis_version(),
            gcc: persona.gcc_version(),
            kernel: persona.kernel,
            port,
            seed,
            run_id,
            process_id: u32::try_from(500 + seed % 50_000).unwrap_or(500),
            used_memory: 1_000_000 + seed % 1_000_000,
            uptime_offset: seed % 7 * 86_400,
            started: Instant::now(),
        }
    }

    fn uptime(&self) -> u64 {
        self.uptime_offset
            .saturating_add(self.started.elapsed().as_secs())
    }

    fn gcc_version(&self) -> &'static str {
        self.gcc
    }
}

impl RedisState {
    fn new(runtime: RedisRuntime) -> Self {
        Self {
            values: BTreeMap::new(),
            config: BTreeMap::new(),
            runtime,
        }
    }
}

impl Default for RedisState {
    fn default() -> Self {
        Self::new(RedisRuntime::new(Persona::default(), 6379))
    }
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
            "INFO" => bulk(&self.info(args.get(1).map(String::as_str))),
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

    fn info(&self, section: Option<&str>) -> String {
        let runtime = &self.runtime;
        let uptime = runtime.uptime();
        let used_memory = runtime.used_memory;
        let used_memory_human = format!(
            "{}.{:02}M",
            used_memory / 1_000_000,
            used_memory % 1_000_000 / 10_000
        );
        let keyspace = if self.values.is_empty() {
            String::new()
        } else {
            format!(
                "# Keyspace\r\ndb0:keys={},expires=0,avg_ttl=0\r\n",
                self.values.len()
            )
        };
        let server = format!(
            "# Server\r\nredis_version:{}\r\nredis_git_sha1:{:08x}\r\nredis_git_dirty:0\r\nredis_build_id:{:016x}\r\nredis_mode:standalone\r\nos:Linux {} x86_64\r\narch_bits:64\r\nmultiplexing_api:epoll\r\natomicvar_api:c11-builtin\r\ngcc_version:{}\r\nprocess_id:{}\r\nprocess_supervised:no\r\nrun_id:{}\r\ntcp_port:{}\r\nserver_time_usec:{}\r\nuptime_in_seconds:{}\r\nuptime_in_days:{}\r\nhz:10\r\nconfigured_hz:10\r\nlru_clock:{}\r\nexecutable:/usr/bin/redis-server\r\nconfig_file:/etc/redis/redis.conf\r\n",
            runtime.version,
            runtime.seed & 0xffff_ffff,
            runtime.seed,
            runtime.kernel,
            runtime.gcc_version(),
            runtime.process_id,
            runtime.run_id,
            runtime.port,
            unix_now().saturating_mul(1_000_000),
            uptime,
            uptime / 86_400,
            runtime.seed % 16_777_216,
        );
        let clients = "# Clients\r\nconnected_clients:1\r\ncluster_connections:0\r\nmaxclients:10000\r\nclient_recent_max_input_buffer:20480\r\nclient_recent_max_output_buffer:0\r\nblocked_clients:0\r\ntracking_clients:0\r\nclients_in_timeout_table:0\r\n";
        let memory = format!(
            "# Memory\r\nused_memory:{used_memory}\r\nused_memory_human:{used_memory_human}\r\nused_memory_rss:{}\r\nused_memory_peak:{}\r\nused_memory_peak_human:{used_memory_human}\r\nused_memory_overhead:0\r\nused_memory_dataset:{used_memory}\r\nused_memory_dataset_perc:100.00%\r\nallocator_allocated:{used_memory}\r\nallocator_active:{}\r\nallocator_resident:{}\r\nmaxmemory:0\r\nmaxmemory_human:0B\r\nmaxmemory_policy:noeviction\r\n",
            used_memory.saturating_add(1_048_576),
            used_memory.saturating_add(512_000),
            used_memory.saturating_add(1_048_576),
            used_memory.saturating_add(1_048_576),
        );
        let persistence = "# Persistence\r\nloading:0\r\nrdb_changes_since_last_save:0\r\nrdb_bgsave_in_progress:0\r\nrdb_last_save_time:0\r\nrdb_last_bgsave_status:ok\r\nrdb_last_bgsave_time_sec:-1\r\nrdb_current_bgsave_time_sec:-1\r\nrdb_saves:0\r\naof_enabled:0\r\naof_rewrite_in_progress:0\r\naof_rewrite_scheduled:0\r\naof_last_rewrite_status:ok\r\naof_last_bgrewrite_status:ok\r\n";
        let stats = "# Stats\r\ntotal_connections_received:1\r\ntotal_commands_processed:1\r\ninstantaneous_ops_per_sec:0\r\ntotal_net_input_bytes:0\r\ntotal_net_output_bytes:0\r\nrejected_connections:0\r\nsync_full:0\r\nsync_partial_ok:0\r\nsync_partial_err:0\r\nexpired_keys:0\r\nevicted_keys:0\r\nkeyspace_hits:0\r\nkeyspace_misses:0\r\n";
        let replication = format!(
            "# Replication\r\nrole:master\r\nconnected_slaves:0\r\nmaster_failover_state:no-failover\r\nmaster_replid:{}\r\nmaster_replid2:0000000000000000000000000000000000000000\r\nmaster_repl_offset:0\r\nsecond_repl_offset:-1\r\nrepl_backlog_active:0\r\n",
            runtime.run_id
        );
        let cpu = "# CPU\r\nused_cpu_sys:0.125000\r\nused_cpu_user:0.250000\r\nused_cpu_sys_children:0.000000\r\nused_cpu_user_children:0.000000\r\n";
        let sections = [
            ("server", server.as_str()),
            ("clients", clients),
            ("memory", memory.as_str()),
            ("persistence", persistence),
            ("stats", stats),
            ("replication", replication.as_str()),
            ("cpu", cpu),
            ("keyspace", keyspace.as_str()),
        ];
        match section.map(str::to_ascii_lowercase).as_deref() {
            Some("default") | None => {
                sections
                    .iter()
                    .fold(String::new(), |mut output, (_, text)| {
                        output.push_str(text);
                        output
                    })
            }
            Some(name) => sections
                .iter()
                .find_map(|(section, contents)| (*section == name).then_some(*contents))
                .unwrap_or_default()
                .to_string(),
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
    use super::{RedisRuntime, RedisState, handle_client, parse_command};
    use crate::config::LogFormat;
    use crate::events::EventLogger;
    use crate::persona::Persona;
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

    #[test]
    fn info_contains_persona_runtime_and_keyspace_data() {
        let mut state = RedisState::default();
        let info = state.execute(&["INFO".into()]);
        assert!(info.contains("redis_version:7.0.15"));
        assert!(info.contains("os:Linux 6.8.0-41-generic x86_64"));
        let run_id = info
            .split("run_id:")
            .nth(1)
            .unwrap()
            .split("\r\n")
            .next()
            .unwrap();
        assert_eq!(run_id.len(), 40);
        assert!(run_id.bytes().all(|byte| byte.is_ascii_hexdigit()));

        let server = state.execute(&["INFO".into(), "server".into()]);
        assert!(server.contains("# Server\r\n"));
        assert!(server.contains("redis_version:7.0.15"));
        assert!(!server.contains("# Clients\r\n"));

        state.execute(&["SET".into(), "one".into(), "value".into()]);
        let keyspace = state.execute(&["INFO".into(), "keyspace".into()]);
        assert!(keyspace.contains("db0:keys=1,expires=0,avg_ttl=0"));
    }

    #[test]
    fn info_uses_distro_redis_versions() {
        for (os_id, version_id, expected, gcc) in [
            ("ubuntu", "22.04", "6.0.16", "11.4.0"),
            ("debian", "12", "7.0.15", "12.2.0"),
            ("debian", "11", "6.0.16", "10.2.1"),
            ("debian", "10", "5.0.14", "8.3.0"),
            ("rhel", "9", "6.2.7", "11.5.0"),
            ("rhel", "8", "5.0.3", "8.5.0"),
            ("arch", "", "7.4.2", "14.2.1"),
        ] {
            let persona = (0u32..10_000)
                .map(|seed| Persona::from_seed(&seed.to_be_bytes()))
                .find(|persona| {
                    persona.os_id == os_id
                        && if os_id == "rhel" {
                            persona.os_version_id.split('.').next().unwrap_or_default()
                                == version_id
                        } else {
                            persona.os_version_id == version_id
                        }
                })
                .unwrap_or_else(|| panic!("{os_id} {version_id} profile should be reachable"));
            let mut state = RedisState::new(RedisRuntime::new(persona.clone(), 16379));
            let info = state.execute(&["INFO".into(), "server".into()]);
            assert!(info.contains(&format!("redis_version:{expected}")));
            assert!(info.contains(&format!("gcc_version:{gcc}")));
            assert!(info.contains("tcp_port:16379"));
            assert!(info.contains(&format!("os:Linux {} x86_64", persona.kernel)));
        }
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
            let runtime = RedisRuntime::new(Persona::default(), address.port());
            handle_client(stream, peer, events, &runtime).await.unwrap();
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
