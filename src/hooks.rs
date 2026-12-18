use crate::config::HooksConfig;
use rhai::{AST, Dynamic, Engine, EvalAltResult, Map, Position, Scope};
use serde_json::{Map as JsonMap, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const QUEUE_CAPACITY: usize = 1024;
const MAX_SCRIPT_BYTES: usize = 256 * 1024;
const MAX_EVENT_CACHE_ENTRIES: usize = 100_000;

struct CompiledHook {
    name: String,
    path: PathBuf,
    ast: AST,
    events: HashSet<String>,
    services: HashSet<String>,
    cooldown: Duration,
}

struct Job {
    hook: usize,
    event: Dynamic,
}

struct HookRunner {
    hooks: Arc<Vec<CompiledHook>>,
    sender: SyncSender<Job>,
    cooldowns: Mutex<HashMap<(usize, String), Instant>>,
}

/// A bounded asynchronous dispatcher for configured, sandboxed Rhai hooks.
#[derive(Clone)]
pub struct Hooks {
    runner: Arc<HookRunner>,
}

impl Hooks {
    /// Compiles configured scripts and starts their worker pool.
    pub fn new(config: &HooksConfig) -> Result<Self, String> {
        let compile_engine = make_engine(config.timeout, Arc::new(AtomicBool::new(false)));
        let mut hooks = Vec::with_capacity(config.scripts.len());
        for script in &config.scripts {
            let source = fs::read_to_string(&script.path).map_err(|error| {
                format!("cannot read hook script {}: {error}", script.path.display())
            })?;
            if source.len() > MAX_SCRIPT_BYTES {
                return Err(format!(
                    "hook script {} exceeds the 256 KiB source limit",
                    script.path.display()
                ));
            }
            let ast = compile_engine.compile(&source).map_err(|error| {
                format!(
                    "cannot compile hook script {}: {error}",
                    script.path.display()
                )
            })?;
            hooks.push(CompiledHook {
                name: script.name.clone(),
                path: script.path.clone(),
                ast,
                events: script.events.iter().cloned().collect(),
                services: script.services.iter().cloned().collect(),
                cooldown: script.cooldown,
            });
        }

        let hooks = Arc::new(hooks);
        let (sender, receiver) = mpsc::sync_channel(QUEUE_CAPACITY);
        if !hooks.is_empty() {
            let receiver = Arc::new(Mutex::new(receiver));
            for worker in 0..config.workers {
                let hooks = Arc::clone(&hooks);
                let receiver = Arc::clone(&receiver);
                let timeout = config.timeout;
                thread::Builder::new()
                    .name(format!("owl-hook-{worker}"))
                    .spawn(move || run_worker(hooks, receiver, timeout))
                    .map_err(|error| format!("cannot start hook worker: {error}"))?;
            }
        }

        Ok(Self {
            runner: Arc::new(HookRunner {
                hooks,
                sender,
                cooldowns: Mutex::new(HashMap::new()),
            }),
        })
    }

    pub(crate) fn dispatch(
        &self,
        kind: &str,
        peer: &str,
        username: Option<&str>,
        detail: Option<&str>,
        fields: &JsonMap<String, Value>,
        hostname: &str,
    ) {
        let service = crate::events::service_for(kind, fields);
        let eligible: Vec<usize> = self
            .runner
            .hooks
            .iter()
            .enumerate()
            .filter_map(|(index, hook)| {
                let event_matches = if hook.events.is_empty() {
                    kind.ends_with("_connect")
                } else {
                    hook.events.contains(kind)
                };
                let service_matches = hook.services.is_empty() || hook.services.contains(&service);
                (event_matches && service_matches).then_some(index)
            })
            .collect();
        if eligible.is_empty() {
            return;
        }

        let mut event = JsonMap::new();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        event.insert("kind".into(), Value::String(kind.to_string()));
        event.insert("service".into(), Value::String(clipped(&service, 128)));
        event.insert("peer".into(), Value::String(clipped(peer, 256)));
        event.insert(
            "username".into(),
            username.map_or(Value::Null, |value| {
                Value::String(clipped(value, 16 * 1024))
            }),
        );
        event.insert(
            "detail".into(),
            detail.map_or(Value::Null, |value| {
                Value::String(clipped(value, 16 * 1024))
            }),
        );
        event.insert("host".into(), Value::String(hostname.to_string()));
        let timestamp = u64::try_from(now.as_millis()).unwrap_or(u64::MAX);
        event.insert("timestamp".into(), Value::from(timestamp));
        match peer.parse::<SocketAddr>() {
            Ok(address) => {
                event.insert("src_ip".into(), Value::String(address.ip().to_string()));
                event.insert("src_port".into(), Value::from(address.port()));
            }
            Err(_) if let Ok(address) = peer.parse::<std::net::IpAddr>() => {
                event.insert("src_ip".into(), Value::String(address.to_string()));
                event.insert("src_port".into(), Value::Null);
            }
            Err(_) => {
                event.insert("src_ip".into(), Value::Null);
                event.insert("src_port".into(), Value::Null);
            }
        }

        let source_ip = event
            .get("src_ip")
            .and_then(Value::as_str)
            .unwrap_or(peer)
            .to_string();
        let event = match rhai::serde::to_dynamic(Value::Object(event)) {
            Ok(event) => event,
            Err(error) => {
                log::warn!("cannot convert event for scripts: {error}");
                return;
            }
        };
        for index in eligible {
            let hook = &self.runner.hooks[index];
            if !self.admit(index, &source_ip, hook.cooldown) {
                continue;
            }
            match self.runner.sender.try_send(Job {
                hook: index,
                event: event.clone(),
            }) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    log::warn!("dropping hook event because the queue is full");
                }
                Err(TrySendError::Disconnected(_)) => {
                    log::warn!("dropping hook event because all workers stopped");
                }
            }
        }
    }

    fn admit(&self, hook: usize, source_ip: &str, cooldown: Duration) -> bool {
        if cooldown.is_zero() {
            return true;
        }
        let now = Instant::now();
        let key = (hook, source_ip.to_string());
        let Ok(mut cooldowns) = self.runner.cooldowns.lock() else {
            log::warn!("hook cooldown cache is unavailable");
            return false;
        };
        if cooldowns
            .get(&key)
            .is_some_and(|last| now.duration_since(*last) < cooldown)
        {
            return false;
        }
        if cooldowns.len() >= MAX_EVENT_CACHE_ENTRIES && !cooldowns.contains_key(&key) {
            let hooks = &self.runner.hooks;
            cooldowns.retain(|(hook_index, _), last| {
                hooks
                    .get(*hook_index)
                    .is_some_and(|hook| now.duration_since(*last) < hook.cooldown)
            });
            if cooldowns.len() >= MAX_EVENT_CACHE_ENTRIES {
                return false;
            }
        }
        cooldowns.insert(key, now);
        true
    }
}

fn run_worker(
    hooks: Arc<Vec<CompiledHook>>,
    receiver: Arc<Mutex<Receiver<Job>>>,
    timeout: Duration,
) {
    let timed_out = Arc::new(AtomicBool::new(false));
    let (engine, deadline) = make_engine_with_deadline(timeout, Arc::clone(&timed_out));
    loop {
        let received = match receiver.lock() {
            Ok(receiver) => receiver.recv(),
            Err(error) => error.into_inner().recv(),
        };
        let Ok(job) = received else {
            return;
        };
        let Some(hook) = hooks.get(job.hook) else {
            continue;
        };
        if let Ok(mut deadline) = deadline.lock() {
            *deadline = Instant::now() + timeout;
        }
        timed_out.store(false, Ordering::Relaxed);
        let mut scope = Scope::new();
        scope.push_dynamic("event", job.event);
        if let Err(error) = engine.eval_ast_with_scope::<Dynamic>(&mut scope, &hook.ast) {
            log::warn!(
                "hook '{}' failed from {}: {error}",
                hook.name,
                hook.path.display()
            );
        } else if timed_out.load(Ordering::Relaxed) {
            log::warn!(
                "hook '{}' exceeded its {:?} execution deadline",
                hook.name,
                timeout
            );
        }
    }
}

fn make_engine(timeout: Duration, timed_out: Arc<AtomicBool>) -> Engine {
    make_engine_with_deadline(timeout, timed_out).0
}

fn make_engine_with_deadline(
    timeout: Duration,
    timed_out: Arc<AtomicBool>,
) -> (Engine, Arc<Mutex<Instant>>) {
    let deadline = Arc::new(Mutex::new(Instant::now() + timeout));
    let mut engine = Engine::new();
    engine.disable_symbol("eval");
    engine.disable_symbol("print");
    engine.disable_symbol("debug");
    engine.set_max_modules(0);
    engine.set_max_operations(100_000);
    engine.set_max_string_size(256 * 1024);
    engine.set_max_array_size(2_048);
    engine.set_max_map_size(2_048);
    engine.set_max_call_levels(32);
    engine.set_max_expr_depths(64, 32);
    let deadline_for_progress = Arc::clone(&deadline);
    engine.on_progress(move |_| {
        let expired = deadline_for_progress
            .lock()
            .map(|deadline| Instant::now() >= *deadline)
            .unwrap_or(true);
        if expired {
            timed_out.store(true, Ordering::Relaxed);
            Some(Dynamic::UNIT)
        } else {
            None
        }
    });

    engine.register_fn("http_get", http_get);
    engine.register_fn("http_post", |url: String, body: String| {
        http_post(url, body, Map::new())
    });
    engine.register_fn("http_post", http_post);
    engine.register_fn("post_json", post_json);
    engine.register_fn("tcp_send", tcp_send);
    engine.register_fn("tcp_probe", |ip: String, port: i64| {
        tcp_probe(ip, port, DEFAULT_PROBE_TIMEOUT_MS)
    });
    engine.register_fn("tcp_probe", tcp_probe);
    engine.register_fn("udp_send", udp_send);
    engine.register_fn("json", json);
    engine.register_fn("log", log_message);
    (engine, deadline)
}

fn http_get(url: String) -> Result<String, Box<EvalAltResult>> {
    script_http_request("GET", &url, &[], &[])
        .map(body_string)
        .map_err(runtime_error)
}

fn http_post(url: String, body: String, headers: Map) -> Result<String, Box<EvalAltResult>> {
    let headers = into_headers(headers)?;
    script_http_request("POST", &url, body.as_bytes(), &headers)
        .map(body_string)
        .map_err(runtime_error)
}

fn post_json(url: String, value: Dynamic) -> Result<String, Box<EvalAltResult>> {
    let body = json(value)?;
    http_post(
        url,
        body,
        Map::from_iter([("Content-Type".into(), Dynamic::from("application/json"))]),
    )
}

fn into_headers(headers: Map) -> Result<Vec<(String, String)>, Box<EvalAltResult>> {
    headers
        .into_iter()
        .map(|(name, value)| {
            let value = value
                .into_string()
                .map_err(|error| runtime_error(error.to_string()))?;
            Ok((name.to_string(), value))
        })
        .collect()
}

fn tcp_send(address: String, data: String) -> Result<bool, Box<EvalAltResult>> {
    if data.len() > 64 * 1024 {
        return Err(runtime_error("TCP payload exceeds 64 KiB"));
    }
    let address = parse_socket_address(&address)?;
    let mut stream =
        TcpStream::connect_timeout(&address, Duration::from_secs(3)).map_err(runtime_error)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(runtime_error)?;
    stream.write_all(data.as_bytes()).map_err(runtime_error)?;
    Ok(true)
}

const DEFAULT_PROBE_TIMEOUT_MS: i64 = 500;
const MAX_PROBE_TIMEOUT_MS: i64 = 5_000;

/// Reports whether a TCP connection to `ip:port` completes within the timeout.
/// Refused, unreachable, and timed-out connections all return `false`; only
/// invalid arguments raise script errors. Nothing is sent over the socket.
fn tcp_probe(ip: String, port: i64, timeout_ms: i64) -> Result<bool, Box<EvalAltResult>> {
    let ip = ip
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .map_err(|error| runtime_error(format!("invalid IP address: {error}")))?;
    let port = u16::try_from(port)
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| runtime_error("port must be between 1 and 65535"))?;
    if !(1..=MAX_PROBE_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(runtime_error(format!(
            "probe timeout must be between 1 and {MAX_PROBE_TIMEOUT_MS} ms"
        )));
    }
    let timeout = Duration::from_millis(timeout_ms as u64);
    Ok(TcpStream::connect_timeout(&SocketAddr::new(ip, port), timeout).is_ok())
}

fn udp_send(address: String, data: String) -> Result<bool, Box<EvalAltResult>> {
    if data.len() > 65_507 {
        return Err(runtime_error("UDP payload exceeds 65507 bytes"));
    }
    let address = parse_socket_address(&address)?;
    let bind_address = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind_address).map_err(runtime_error)?;
    socket
        .send_to(data.as_bytes(), address)
        .map_err(runtime_error)?;
    Ok(true)
}

fn parse_socket_address(address: &str) -> Result<SocketAddr, Box<EvalAltResult>> {
    address
        .parse()
        .map_err(|error| runtime_error(format!("invalid socket address: {error}")))
}

fn json(value: Dynamic) -> Result<String, Box<EvalAltResult>> {
    let value = rhai::serde::from_dynamic::<Value>(&value)
        .map_err(|error| runtime_error(error.to_string()))?;
    serde_json::to_string(&value).map_err(runtime_error)
}

fn log_message(message: String) {
    let message: String = message.chars().take(2_048).collect();
    log::info!(target: "owl::hooks", "{}", message.escape_debug());
}

fn body_string(body: Vec<u8>) -> String {
    String::from_utf8_lossy(&body).into_owned()
}

fn clipped(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

fn script_http_request(
    method: &str,
    url: &str,
    body: &[u8],
    headers: &[(String, String)],
) -> io::Result<Vec<u8>> {
    crate::events::script_http_request(method, url, body, headers)
}

fn runtime_error(error: impl std::fmt::Display) -> Box<EvalAltResult> {
    Box::new(EvalAltResult::ErrorRuntime(
        error.to_string().into(),
        Position::NONE,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::HookScriptConfig;
    use std::io::Read;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    struct TestScripts {
        directory: PathBuf,
    }

    impl TestScripts {
        fn new() -> Self {
            let directory = std::env::temp_dir().join(format!(
                "owl-hooks-{}-{}",
                std::process::id(),
                NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&directory).expect("create test script directory");
            Self { directory }
        }

        fn add(&self, name: &str, source: &str) -> PathBuf {
            let path = self.directory.join(name);
            fs::write(&path, source).expect("write test script");
            path
        }
    }

    impl Drop for TestScripts {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    struct HttpCapture {
        url: String,
        receiver: mpsc::Receiver<String>,
        worker: thread::JoinHandle<()>,
    }

    impl HttpCapture {
        fn new(expected_requests: usize) -> Self {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind test HTTP");
            let address = listener.local_addr().expect("test HTTP address");
            listener
                .set_nonblocking(true)
                .expect("set nonblocking test listener");
            let (sender, receiver) = mpsc::channel();
            let worker = thread::spawn(move || {
                for _ in 0..expected_requests {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    let (mut stream, _) = loop {
                        match listener.accept() {
                            Ok(connection) => break connection,
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                                assert!(
                                    Instant::now() < deadline,
                                    "timed out accepting test hook request"
                                );
                                thread::sleep(Duration::from_millis(5));
                            }
                            Err(error) => panic!("accept test hook request: {error}"),
                        }
                    };
                    // BSD/macOS accepted sockets inherit the listener's O_NONBLOCK.
                    stream
                        .set_nonblocking(false)
                        .expect("set blocking test stream");
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .expect("set test stream timeout");
                    let mut request = Vec::new();
                    let mut buffer = [0; 4096];
                    let (body_start, body_length) = loop {
                        let count = stream.read(&mut buffer).expect("read hook request");
                        assert_ne!(count, 0, "hook closed before sending its HTTP request");
                        request.extend_from_slice(&buffer[..count]);
                        if let Some(position) =
                            request.windows(4).position(|bytes| bytes == b"\r\n\r\n")
                        {
                            let body_start = position + 4;
                            let header = String::from_utf8_lossy(&request[..position]);
                            let body_length = header
                                .lines()
                                .find_map(|line| {
                                    let (name, value) = line.split_once(':')?;
                                    name.eq_ignore_ascii_case("content-length")
                                        .then(|| value.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            if request.len() >= body_start + body_length {
                                break (body_start, body_length);
                            }
                        }
                    };
                    let body =
                        String::from_utf8_lossy(&request[body_start..body_start + body_length])
                            .into_owned();
                    sender.send(body).expect("send captured hook body");
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .expect("respond to hook request");
                }
            });
            Self {
                url: format!("http://{address}/hook"),
                receiver,
                worker,
            }
        }

        fn finish(self, expected_requests: usize) -> Vec<Value> {
            let bodies = (0..expected_requests)
                .map(|_| {
                    let body = self
                        .receiver
                        .recv_timeout(Duration::from_secs(5))
                        .expect("receive hook request body");
                    serde_json::from_str(&body).expect("hook body is JSON")
                })
                .collect();
            self.worker.join().expect("test HTTP worker succeeds");
            bodies
        }
    }

    fn hook_script(
        name: &str,
        path: PathBuf,
        events: &[&str],
        services: &[&str],
        cooldown_secs: u64,
    ) -> HookScriptConfig {
        HookScriptConfig {
            name: name.into(),
            path,
            events: events.iter().map(|event| (*event).into()).collect(),
            services: services.iter().map(|service| (*service).into()).collect(),
            cooldown: Duration::from_secs(cooldown_secs),
        }
    }

    fn config(scripts: Vec<HookScriptConfig>) -> HooksConfig {
        HooksConfig {
            timeout: Duration::from_secs(2),
            workers: 4,
            scripts,
        }
    }

    #[test]
    fn matches_default_connect_explicit_event_and_service_filter_and_posts_fields() {
        let files = TestScripts::new();
        let capture = HttpCapture::new(4);
        let post = |url: &str| format!("http_post(\"{url}\", json(event));");
        let default_path = files.add("default.rhai", &post(&capture.url));
        let explicit_path = files.add("explicit.rhai", &post(&capture.url));
        let service_path = files.add("service.rhai", &post(&capture.url));
        let hooks = Hooks::new(&config(vec![
            hook_script("default", default_path, &[], &[], 0),
            hook_script("explicit", explicit_path, &["ssh_login"], &["ssh"], 0),
            hook_script("https-only", service_path, &["ssh_connect"], &["https"], 0),
        ]))
        .expect("compile hook scripts");

        hooks.dispatch(
            "ssh_connect",
            "192.0.2.10:4321",
            Some("attacker"),
            Some("initial connection"),
            &JsonMap::new(),
            "sensor-a",
        );
        hooks.dispatch(
            "ssh_login",
            "192.0.2.10:4321",
            Some("attacker"),
            Some("login attempt"),
            &JsonMap::new(),
            "sensor-a",
        );
        let mut fields = JsonMap::new();
        fields.insert("service".into(), Value::String("https".into()));
        hooks.dispatch(
            "ssh_connect",
            "198.51.100.20:8443",
            None,
            None,
            &fields,
            "sensor-b",
        );

        let bodies = capture.finish(4);
        let mut event_counts = HashMap::new();
        for body in &bodies {
            *event_counts
                .entry(body["kind"].as_str().expect("event kind"))
                .or_insert(0) += 1;
        }
        assert_eq!(event_counts.get("ssh_connect"), Some(&3));
        assert_eq!(event_counts.get("ssh_login"), Some(&1));
        assert!(bodies.iter().any(|body| {
            body["src_ip"] == "192.0.2.10"
                && body["src_port"] == 4321
                && body["username"] == "attacker"
                && body["detail"] == "initial connection"
                && body["host"] == "sensor-a"
                && body["timestamp"].as_u64().is_some()
        }));
        assert!(bodies.iter().any(|body| body["service"] == "https"));
    }

    #[test]
    fn cooldown_is_per_script_and_source_ip() {
        let files = TestScripts::new();
        let capture = HttpCapture::new(2);
        let path = files.add(
            "cooldown.rhai",
            &format!("http_post(\"{}\", json(event));", capture.url),
        );
        let hooks = Hooks::new(&config(vec![hook_script(
            "cooldown",
            path,
            &["ssh_connect"],
            &[],
            60,
        )]))
        .expect("compile cooldown script");

        for peer in ["192.0.2.1:2222", "192.0.2.1:2222", "192.0.2.2:2222"] {
            hooks.dispatch("ssh_connect", peer, None, None, &JsonMap::new(), "sensor");
        }
        let bodies = capture.finish(2);
        let source_ips: HashSet<_> = bodies
            .iter()
            .map(|body| body["src_ip"].as_str().expect("source IP"))
            .collect();
        assert_eq!(source_ips, HashSet::from(["192.0.2.1", "192.0.2.2"]));
    }

    #[test]
    fn operation_limit_stops_infinite_loop_and_eval_is_disabled() {
        let engine = make_engine(Duration::from_secs(2), Arc::new(AtomicBool::new(false)));
        let loop_ast = engine.compile("loop { }").expect("compile loop");
        assert!(engine.eval_ast::<Dynamic>(&loop_ast).is_err());
        assert!(engine.compile("eval(\"1 + 1\")").is_err());
    }

    #[test]
    fn reports_script_compile_errors_with_the_path() {
        let files = TestScripts::new();
        let path = files.add("broken.rhai", "let = @;");
        let error = Hooks::new(&config(vec![hook_script(
            "broken",
            path.clone(),
            &[],
            &[],
            0,
        )]))
        .err()
        .expect("syntax errors fail startup");
        assert!(error.contains("cannot compile hook script"));
        assert!(error.contains(&path.display().to_string()));
    }

    #[test]
    fn example_scripts_compile() {
        for name in ["webhook.rhai", "port_check.rhai"] {
            let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("scripts/hooks")
                .join(name);
            let settings = config(vec![hook_script("example", path, &[], &[], 0)]);
            Hooks::new(&settings).expect("compile documented example script");
        }
    }

    #[test]
    fn tcp_probe_reports_open_and_closed_ports_and_rejects_bad_arguments() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind probe target");
        let open = listener.local_addr().expect("probe address").port();
        let closed = {
            let unused = std::net::TcpListener::bind("127.0.0.1:0").expect("bind unused port");
            unused.local_addr().expect("unused address").port()
        };
        let engine = make_engine(Duration::from_secs(2), Arc::new(AtomicBool::new(false)));
        let probe = |script: String| engine.eval::<bool>(&script);

        assert!(probe(format!("tcp_probe(\"127.0.0.1\", {open})")).unwrap());
        assert!(probe(format!("tcp_probe(\"127.0.0.1\", {open}, 1000)")).unwrap());
        assert!(!probe(format!("tcp_probe(\"127.0.0.1\", {closed}, 1000)")).unwrap());
        assert!(probe("tcp_probe(\"not-an-ip\", 22)".into()).is_err());
        assert!(probe("tcp_probe(\"127.0.0.1\", 0)".into()).is_err());
        assert!(probe("tcp_probe(\"127.0.0.1\", 65536)".into()).is_err());
        assert!(probe(format!("tcp_probe(\"127.0.0.1\", {open}, 60000)")).is_err());
    }
}
