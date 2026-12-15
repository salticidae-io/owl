use crate::events::{EventLogger, civil_from_days};
use ring::hmac;
use serde_json::{Map, Value, json};
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const MAX_REQUEST: usize = 1024 * 1024;
/// Most entries a `Recent` keeps.
const RECENT_LIMIT: usize = 4096;
/// A log body keeps this much of its tail.
pub(crate) const LOG_LIMIT: usize = 32 * 1024;
/// Most lines built for one log body.
const LOG_WINDOW: u64 = 512;
/// Address the emulated Ray head node reports for itself.
const RAY_NODE: &str = "10.0.3.17";
/// Seconds after submission at which a Ray job writes its first progress line.
const RAY_FIRST_STEP: u64 = 8;
/// Seconds between the progress lines of a Ray job.
const RAY_STEP: u64 = 10;
const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Seconds since the Unix epoch.
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Keyed hash behind the ids. The key lasts as long as the process, so ids
/// from before a restart stop verifying, as a restarted service forgets its jobs.
fn mac(kind: &str, purpose: &[u8], parts: &[&[u8]]) -> hmac::Tag {
    static KEY: OnceLock<hmac::Key> = OnceLock::new();
    let key = KEY.get_or_init(|| hmac::Key::new(hmac::HMAC_SHA256, &rand::random::<[u8; 32]>()));
    let mut context = hmac::Context::with_key(key);
    context.update(kind.as_bytes());
    context.update(&[0]);
    context.update(purpose);
    for part in parts {
        context.update(part);
    }
    context.sign()
}

fn leading<const N: usize>(tag: &hmac::Tag) -> [u8; N] {
    let mut out = [0u8; N];
    for (slot, byte) in out.iter_mut().zip(tag.as_ref()) {
        *slot = *byte;
    }
    out
}

/// A creation time under a keystream taken from the id's nonce, so that ids
/// made in the same second share no bytes.
pub(crate) fn hide(kind: &str, created: u64, nonce: &[u8]) -> [u8; 4] {
    let seconds = u32::try_from(created).unwrap_or(u32::MAX);
    let pad: [u8; 4] = leading(&mac(kind, b"pad", &[nonce]));
    (seconds ^ u32::from_be_bytes(pad)).to_be_bytes()
}

/// The creation time `hide` put away.
pub(crate) fn reveal(kind: &str, hidden: [u8; 4], nonce: &[u8]) -> u64 {
    let pad: [u8; 4] = leading(&mac(kind, b"pad", &[nonce]));
    u64::from(u32::from_be_bytes(hidden) ^ u32::from_be_bytes(pad))
}

/// What an id must end with for its hidden time and nonce to be ours.
pub(crate) fn sealed_tag(kind: &str, hidden: [u8; 4], nonce: &[u8]) -> [u8; 8] {
    leading(&mac(kind, b"tag", &[&hidden, nonce]))
}

/// Cheap repeatable scrambling (splitmix64) for the made-up details of a job.
pub(crate) fn mix(seed: u64, index: u64) -> u64 {
    let mut value = seed
        .wrapping_add(index.wrapping_mul(0x9E37_79B9_7F4A_7C15))
        .wrapping_add(0x9E37_79B9_7F4A_7C15);
    value = (value ^ (value >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    value ^ (value >> 31)
}

pub(crate) fn seed_of(text: &str) -> u64 {
    text.bytes()
        .fold(0, |seed, byte| mix(seed, u64::from(byte)))
}

/// `YYYY-MM-DD` and `HH:MM:SS` of a Unix time.
pub(crate) fn date_time(seconds: u64) -> (String, String) {
    let seconds = i64::from(u32::try_from(seconds).unwrap_or(u32::MAX));
    let (year, month, day) = civil_from_days(seconds / 86_400);
    let rest = seconds % 86_400;
    (
        format!("{year:04}-{month:02}-{day:02}"),
        format!(
            "{:02}:{:02}:{:02}",
            rest / 3_600,
            rest % 3_600 / 60,
            rest % 60
        ),
    )
}

/// The first `limit` characters of attacker text that is kept or echoed.
pub(crate) fn clip(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

/// Progress in tenths of a percent: half way after ten minutes, and never 100.
pub(crate) fn progress_tenths(age: u64) -> u64 {
    let age = u128::from(age);
    u64::try_from(999 * age / (age + 600)).unwrap_or(998)
}

/// Time left at the rate so far, which stays a little over ten minutes.
pub(crate) fn eta(age: u64) -> String {
    let left = 600 + age / 999;
    format!("{}:{:02}:{:02}", left / 3_600, left % 3_600 / 60, left % 60)
}

/// The last lines of a log of `count` lines, as many as fit in `limit` bytes
/// with `overhead` bytes around each. Only the tail is built, so an old job
/// costs no more to answer for than a new one.
pub(crate) fn tail_lines<T: AsRef<[u8]>>(
    count: u64,
    limit: usize,
    overhead: usize,
    line: impl Fn(u64) -> T,
) -> Vec<T> {
    let mut lines = VecDeque::new();
    let mut size = 0usize;
    for index in (count.saturating_sub(LOG_WINDOW)..count).rev() {
        let text = line(index);
        size = size.saturating_add(text.as_ref().len() + overhead);
        if size > limit {
            break;
        }
        lines.push_front(text);
    }
    lines.into()
}

/// What clients made lately. When it is full the oldest entry goes, so the
/// memory it takes is fixed however many clients come.
pub(crate) struct Recent<T> {
    entries: Mutex<VecDeque<T>>,
}

impl<T> Default for Recent<T> {
    fn default() -> Self {
        Self {
            entries: Mutex::new(VecDeque::new()),
        }
    }
}

impl<T: Clone> Recent<T> {
    pub(crate) fn push(&self, entry: T) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.len() >= RECENT_LIMIT {
            entries.pop_front();
        }
        entries.push_back(entry);
    }

    /// The newest entry that is wanted.
    pub(crate) fn find(&self, wanted: impl Fn(&T) -> bool) -> Option<T> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.iter().rev().find(|entry| wanted(entry)).cloned()
    }

    /// The newest `limit` entries that are wanted, oldest first.
    pub(crate) fn newest(&self, limit: usize, wanted: impl Fn(&T) -> bool) -> Vec<T> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let mut found: Vec<T> = entries
            .iter()
            .rev()
            .filter(|entry| wanted(entry))
            .take(limit)
            .cloned()
            .collect();
        found.reverse();
        found
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Job,
    Kernel,
    Session,
    Terminal,
}

/// A job, kernel, session or terminal a client made.
#[derive(Clone)]
struct Made {
    kind: Kind,
    peer: String,
    id: String,
    created: u64,
    /// The entrypoint of a job, the name of a kernel, the model of a session.
    detail: Value,
}

/// Who is asking, and when.
struct Client<'a> {
    peer: &'a str,
    now: u64,
    made: &'a Recent<Made>,
}

impl Client<'_> {
    fn make(&self, kind: Kind, id: &str, detail: Value) {
        self.made.push(Made {
            kind,
            peer: self.peer.to_string(),
            id: id.to_string(),
            created: self.now,
            detail,
        });
    }

    /// The newest `limit` things of a kind that this client made.
    fn mine(&self, kind: Kind, limit: usize) -> Vec<Made> {
        self.made
            .newest(limit, |made| made.kind == kind && made.peer == self.peer)
    }
}

pub async fn serve_jupyter(listener: TcpListener, events: EventLogger) -> io::Result<()> {
    serve(listener, events, false).await
}

pub async fn serve_ray(listener: TcpListener, events: EventLogger) -> io::Result<()> {
    serve(listener, events, true).await
}

async fn serve(listener: TcpListener, events: EventLogger, ray: bool) -> io::Result<()> {
    let address = listener.local_addr()?;
    let name = if ray { "Ray" } else { "Jupyter" };
    log::info!("{name} honeypot listening on {address}");
    let made = Arc::new(Recent::default());
    loop {
        let (stream, peer) = listener.accept().await?;
        crate::rotation::note_accept(&stream);
        let service = if ray { "ray" } else { "jupyter" };
        let Some(stream) = crate::central::admit(&events, service, stream, peer) else {
            continue;
        };
        let events = events.clone();
        let made = made.clone();
        tokio::spawn(crate::persona::inherit(async move {
            if let Err(error) = handle_client(stream, peer, events, ray, &made).await {
                log::debug!(
                    "{} client {peer} disconnected: {error}",
                    if ray { "Ray" } else { "Jupyter" }
                );
            }
        }));
    }
}

async fn handle_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    events: EventLogger,
    ray: bool,
    made: &Recent<Made>,
) -> io::Result<()> {
    let Some((method, path, body)) =
        timeout(Duration::from_secs(10), read_request(&mut stream)).await??
    else {
        return Ok(());
    };
    let peer = peer.ip().to_string();
    let detail = format!("{method} {path}");
    let client = Client {
        peer: &peer,
        now: unix_now(),
        made,
    };
    let response = if ray {
        ray_route(&method, &path, &body, &client)
    } else {
        jupyter_route(&method, &path, &body, &client)
    };
    let mut fields = Map::from_iter([
        ("method".into(), Value::String(method.clone())),
        ("path".into(), Value::String(path.clone())),
        (
            "body".into(),
            Value::String(String::from_utf8_lossy(&body).into_owned()),
        ),
    ]);
    // Which job was asked about and how old it is, so polling shows.
    fields.extend(response.fields);
    events.record_with(
        if ray {
            "ray_request"
        } else {
            "jupyter_request"
        },
        &peer,
        None,
        Some(&detail),
        fields,
    );
    if let Some(fields) = response.event {
        events.record_with("ray_job_submit", &peer, None, Some(&detail), fields);
    }
    write_response(
        &mut stream,
        response.status,
        response.content_type,
        &response.body,
    )
    .await?;
    Ok(())
}

struct Response {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
    event: Option<Map<String, Value>>,
    /// Added to the request event.
    fields: Map<String, Value>,
}

impl Response {
    fn new(status: u16, content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            content_type,
            body: body.into(),
            event: None,
            fields: Map::new(),
        }
    }

    fn json(status: u16, body: Value) -> Self {
        Self::new(status, "application/json", body.to_string())
    }

    fn job(mut self, id: &str, state: &str, age: u64) -> Self {
        self.fields.insert("job_id".into(), Value::from(id));
        self.fields.insert("job_state".into(), Value::from(state));
        self.fields.insert("job_age_s".into(), Value::from(age));
        self
    }
}

/// An id in the shape of a version 4 UUID that carries its creation time.
fn mint_uuid(kind: &str, created: u64) -> String {
    let mut nonce: [u8; 5] = rand::random();
    // The nonce covers bytes 6 and 8, where a UUID keeps its version and variant.
    nonce[2] = nonce[2] & 0x0f | 0x40;
    nonce[4] = nonce[4] & 0x3f | 0x80;
    let hidden = hide(kind, created, &nonce);
    let tag = sealed_tag(kind, hidden, &nonce);
    let mut id = String::with_capacity(36);
    let bytes = hidden.iter().chain(&nonce).chain(tag.iter().take(7));
    for (index, byte) in bytes.enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            id.push('-');
        }
        let _ = write!(id, "{byte:02x}");
    }
    id
}

/// When `mint_uuid` made this id, or nothing if it did not.
fn uuid_created(kind: &str, id: &str) -> Option<u64> {
    if id.len() != 36 {
        return None;
    }
    let mut value: u128 = 0;
    for (index, byte) in id.bytes().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if byte != b'-' {
                return None;
            }
            continue;
        }
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            _ => return None,
        };
        value = value << 4 | u128::from(digit);
    }
    let [h0, h1, h2, h3, n0, n1, n2, n3, n4, tag @ ..] = value.to_be_bytes();
    let hidden = [h0, h1, h2, h3];
    let nonce = [n0, n1, n2, n3, n4];
    let expected = sealed_tag(kind, hidden, &nonce);
    expected
        .iter()
        .take(7)
        .eq(tag.iter())
        .then(|| reveal(kind, hidden, &nonce))
}

/// A submission id as Ray makes them, `raysubmit_` and sixteen letters and
/// digits, which here are 95 bits: tag, hidden time, nonce.
fn mint_job_id(created: u64) -> String {
    let nonce: [u8; 2] = rand::random();
    let hidden = hide("ray", created, &nonce);
    let [t0, t1, t2, t3, t4, t5, _, _] = sealed_tag("ray", hidden, &nonce);
    let bytes = [t0 & 0x7f, t1, t2, t3, t4, t5]
        .into_iter()
        .chain(hidden)
        .chain(nonce);
    let mut value = bytes.fold(0u128, |value, byte| value << 8 | u128::from(byte));
    let mut digits = [b'0'; 16];
    for slot in digits.iter_mut().rev() {
        // The remainder is below 62, so the lookup always finds a digit.
        let digit = usize::try_from(value % 62).unwrap_or(0);
        *slot = BASE62.get(digit).copied().unwrap_or(b'0');
        value /= 62;
    }
    format!("raysubmit_{}", String::from_utf8_lossy(&digits))
}

/// When `mint_job_id` made this id, or nothing if it did not.
fn job_id_created(id: &str) -> Option<u64> {
    let digits = id.strip_prefix("raysubmit_")?;
    if digits.len() != 16 {
        return None;
    }
    let mut value: u128 = 0;
    for byte in digits.bytes() {
        let digit = BASE62.iter().position(|known| *known == byte)?;
        value = value * 62 + digit as u128;
    }
    if value >> 95 != 0 {
        return None;
    }
    let [_, _, _, _, t0, t1, t2, t3, t4, t5, h0, h1, h2, h3, n0, n1] = value.to_be_bytes();
    let hidden = [h0, h1, h2, h3];
    let nonce = [n0, n1];
    let [e0, e1, e2, e3, e4, e5, _, _] = sealed_tag("ray", hidden, &nonce);
    ([t0, t1, t2, t3, t4, t5] == [e0 & 0x7f, e1, e2, e3, e4, e5])
        .then(|| reveal("ray", hidden, &nonce))
}

fn iso_micros(seconds: u64, seed: u64) -> String {
    let (date, time) = date_time(seconds);
    format!("{date}T{time}.{:06}Z", mix(seed, seconds) % 1_000_000)
}

fn not_found() -> Response {
    Response::json(404, json!({"message":"Not Found"}))
}

/// What tornado answers when a websocket request arrives without its upgrade
/// headers, as it does through a proxy that drops them.
fn refuse_websocket() -> Response {
    Response::new(
        400,
        "text/html; charset=UTF-8",
        "Can \"Upgrade\" only to \"WebSocket\".",
    )
}

/// The kernel name a request asks for, if it is one a kernelspec could have.
fn kernel_name(wanted: Option<&Value>) -> String {
    wanted
        .and_then(Value::as_str)
        .filter(|name| {
            (1..=64).contains(&name.len())
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c))
        })
        .unwrap_or("python3")
        .to_string()
}

/// A kernel that is still starting, and was last heard from just now.
fn kernel_model(id: &str, name: &str, now: u64) -> Value {
    json!({
        "id": id,
        "name": name,
        "last_activity": iso_micros(now, seed_of(id)),
        "execution_state": "starting",
        "connections": 0
    })
}

fn new_kernel(name: &str, client: &Client) -> String {
    let id = mint_uuid("kernel", client.now);
    client.make(Kind::Kernel, &id, Value::from(name));
    id
}

fn session_model(session: &Made, now: u64) -> Value {
    let detail = &session.detail;
    let kernel = detail["kernel"].as_str().unwrap_or_default();
    let name = detail["kernel_name"].as_str().unwrap_or("python3");
    json!({
        "id": session.id,
        "path": detail["path"],
        "name": detail["name"],
        "type": detail["type"],
        "kernel": kernel_model(kernel, name, now),
        "notebook": {"path": detail["path"], "name": detail["name"]}
    })
}

fn terminal_model(name: &str, now: u64) -> Value {
    json!({"name": name, "last_activity": iso_micros(now, seed_of(name))})
}

fn jupyter_route(method: &str, path: &str, body: &[u8], client: &Client) -> Response {
    let path = path.split('?').next().unwrap_or(path);
    let mut parts = path.split('/').filter(|part| !part.is_empty());
    let parts: [Option<&str>; 5] = std::array::from_fn(|_| parts.next());
    let now = client.now;
    match (method, parts) {
        ("GET", [None, ..]) => Response::new(
            200,
            "text/html; charset=utf-8",
            "<!doctype html><title>Jupyter Notebook</title><div id=app>Jupyter Server</div>",
        ),
        ("GET", [Some("api"), None, ..]) => Response::json(200, json!({"version":"2.14.2"})),
        ("GET", [Some("api"), Some("contents"), None, ..]) => Response::json(
            200,
            json!({"name":"","path":"","type":"directory","content":[]}),
        ),
        ("GET", [Some("api"), Some("kernelspecs"), None, ..]) => Response::json(
            200,
            json!({
                "default": "python3",
                "kernelspecs": {"python3": {
                    "name": "python3",
                    "spec": {
                        "argv": ["python", "-m", "ipykernel_launcher", "-f", "{connection_file}"],
                        "env": {},
                        "display_name": "Python 3 (ipykernel)",
                        "language": "python",
                        "interrupt_mode": "signal",
                        "metadata": {"debugger": true}
                    },
                    "resources": {
                        "logo-32x32": "/kernelspecs/python3/logo-32x32.png",
                        "logo-64x64": "/kernelspecs/python3/logo-64x64.png",
                        "logo-svg": "/kernelspecs/python3/logo-svg.svg"
                    }
                }}
            }),
        ),
        ("GET", [Some("api"), Some("kernels"), None, ..]) => {
            let kernels: Vec<Value> = client
                .mine(Kind::Kernel, 50)
                .iter()
                .map(|kernel| {
                    kernel_model(&kernel.id, kernel.detail.as_str().unwrap_or("python3"), now)
                })
                .collect();
            Response::json(200, Value::Array(kernels))
        }
        ("POST", [Some("api"), Some("kernels"), None, ..]) => {
            let wanted = serde_json::from_slice::<Value>(body).ok();
            let name = kernel_name(wanted.as_ref().and_then(|wanted| wanted.get("name")));
            let id = new_kernel(&name, client);
            Response::json(201, kernel_model(&id, &name, now)).job(&id, "starting", 0)
        }
        (_, [Some("api"), Some("kernels"), Some(id), action, None]) => {
            kernel_route(method, id, action, client)
        }
        ("GET", [Some("api"), Some("sessions"), None, ..]) => {
            let sessions: Vec<Value> = client
                .mine(Kind::Session, 20)
                .iter()
                .map(|session| session_model(session, now))
                .collect();
            Response::json(200, Value::Array(sessions))
        }
        ("POST", [Some("api"), Some("sessions"), None, ..]) => new_session(body, client),
        ("GET", [Some("api"), Some("sessions"), Some(id), None, _]) => {
            match client
                .made
                .find(|made| made.kind == Kind::Session && made.id == id)
            {
                Some(session) => {
                    let kernel = session.detail["kernel"].as_str().unwrap_or_default();
                    let age = now.saturating_sub(session.created);
                    Response::json(200, session_model(&session, now)).job(kernel, "starting", age)
                }
                None => Response::json(
                    404,
                    json!({"message": format!("Session not found: session_id={}", clip(id, 64))}),
                ),
            }
        }
        ("GET", [Some("api"), Some("terminals"), None, ..]) => {
            let terminals: Vec<Value> = client
                .mine(Kind::Terminal, 50)
                .iter()
                .map(|terminal| terminal_model(&terminal.id, now))
                .collect();
            Response::json(200, Value::Array(terminals))
        }
        ("POST", [Some("api"), Some("terminals"), None, ..]) => {
            // Terminals are numbered from 1 for each client, as a fresh server does.
            let name = (client.mine(Kind::Terminal, RECENT_LIMIT).len() + 1).to_string();
            client.make(Kind::Terminal, &name, Value::Null);
            Response::json(200, terminal_model(&name, now))
        }
        ("GET", [Some("terminals"), Some("websocket"), Some(name), None, _]) => {
            let known = client
                .mine(Kind::Terminal, RECENT_LIMIT)
                .iter()
                .any(|terminal| terminal.id == name);
            if known {
                refuse_websocket()
            } else {
                not_found()
            }
        }
        _ => not_found(),
    }
}

/// Everything under `/api/kernels/<id>`. Nothing asked of a kernel changes it.
fn kernel_route(method: &str, id: &str, action: Option<&str>, client: &Client) -> Response {
    let Some(created) = uuid_created("kernel", id) else {
        return Response::json(
            404,
            json!({"message": format!("Kernel does not exist: {}", clip(id, 64))}),
        );
    };
    let response = match (method, action) {
        ("GET", None) | ("POST", Some("restart")) => {
            let name = client
                .made
                .find(|made| made.kind == Kind::Kernel && made.id == id)
                .map_or_else(
                    || "python3".into(),
                    |kernel| kernel_name(Some(&kernel.detail)),
                );
            Response::json(200, kernel_model(id, &name, client.now))
        }
        ("POST", Some("interrupt")) => Response::new(204, "application/json", ""),
        ("GET", Some("channels")) => refuse_websocket(),
        _ => return not_found(),
    };
    response.job(id, "starting", client.now.saturating_sub(created))
}

/// `POST /api/sessions`: a session on the kernel named, or on a new one.
fn new_session(body: &[u8], client: &Client) -> Response {
    let Ok(wanted) = serde_json::from_slice::<Value>(body) else {
        return Response::json(400, json!({"message":"No JSON data provided"}));
    };
    let text = |name: &str, default: &str| clip(wanted[name].as_str().unwrap_or(default), 96);
    let path = text("path", "Untitled.ipynb");
    let asked = wanted["kernel"]["id"].as_str().unwrap_or_default();
    let (kernel, kernel_name, age) = match uuid_created("kernel", asked) {
        Some(created) => {
            let name = client
                .made
                .find(|made| made.kind == Kind::Kernel && made.id == asked)
                .map_or_else(
                    || "python3".into(),
                    |kernel| kernel_name(Some(&kernel.detail)),
                );
            (asked.to_string(), name, client.now.saturating_sub(created))
        }
        None => {
            let name = kernel_name(wanted["kernel"].get("name"));
            (new_kernel(&name, client), name, 0)
        }
    };
    let session = Made {
        kind: Kind::Session,
        peer: client.peer.to_string(),
        id: mint_uuid("session", client.now),
        created: client.now,
        detail: json!({
            "path": path,
            "name": text("name", ""),
            "type": text("type", "notebook"),
            "kernel": kernel,
            "kernel_name": kernel_name
        }),
    };
    client.made.push(session.clone());
    Response::json(201, session_model(&session, client.now)).job(&kernel, "starting", age)
}

/// A Ray job as far as it is known: by its id alone, or with what was submitted.
struct Job {
    id: String,
    created: u64,
    entrypoint: String,
}

impl Job {
    fn age(&self, now: u64) -> u64 {
        now.saturating_sub(self.created)
    }

    /// `PENDING` for the first seconds, 5 to 10 by the id, then `RUNNING`.
    fn status(&self, now: u64) -> &'static str {
        if self.age(now) < 5 + seed_of(&self.id) % 6 {
            "PENDING"
        } else {
            "RUNNING"
        }
    }

    fn pid(&self) -> u64 {
        1_000 + seed_of(&self.id) % 30_000
    }

    /// The job as `GET /api/jobs/<id>` describes it.
    fn details(&self, now: u64) -> Value {
        let running = self.status(now) == "RUNNING";
        json!({
            "type": "SUBMISSION",
            "job_id": running.then_some("02000000"),
            "submission_id": self.id,
            "driver_info": running.then(|| json!({
                "id": "02000000",
                "node_ip_address": RAY_NODE,
                "pid": self.pid().to_string()
            })),
            "status": self.status(now),
            "entrypoint": self.entrypoint,
            "message": if running {
                "Job is currently running."
            } else {
                "Job has not started yet. It may be waiting for resources or for the runtime environment to be set up."
            },
            "error_type": null,
            "start_time": self.created.saturating_mul(1_000) + seed_of(&self.id) % 1_000,
            "end_time": null,
            "metadata": {},
            "runtime_env": {},
            "driver_agent_http_address": format!("http://{RAY_NODE}:52365"),
            "driver_node_id": "5b1c0f3e9a7d42c68e0b1f6a3d9c7e5241b8a06f3c2d9e7a51f4b6c8",
            "driver_exit_code": null
        })
    }

    /// The driver log so far: a few lines of setup, then a line every
    /// `RAY_STEP` seconds, most of them progress and some a retry or a warning.
    fn logs(&self, now: u64) -> String {
        const SETUP: [(u64, &str); 5] = [
            (
                0,
                "INFO worker.py:1405 -- Using address 10.0.3.17:6379 set in the environment variable RAY_ADDRESS",
            ),
            (
                0,
                "INFO worker.py:1540 -- Connecting to existing Ray cluster at address: 10.0.3.17:6379...",
            ),
            (
                1,
                "INFO worker.py:1715 -- Connected to Ray cluster. View the dashboard at http://10.0.3.17:8265",
            ),
            (
                3,
                "INFO packaging.py:358 -- Pushing file package 'gcs://_ray_pkg_4c1f0a9b7d2e6f35.zip' (0.21MiB) to Ray cluster...",
            ),
            (
                5,
                "INFO packaging.py:371 -- Successfully pushed file package 'gcs://_ray_pkg_4c1f0a9b7d2e6f35.zip'.",
            ),
        ];
        let age = self.age(now);
        let seed = seed_of(&self.id);
        let pid = self.pid();
        let total = 2_000 + seed % 6_000;
        let setup = SETUP.iter().filter(|(offset, _)| *offset <= age).count() as u64;
        let steps = match age.checked_sub(RAY_FIRST_STEP) {
            Some(running) => running / RAY_STEP + 1,
            None => 0,
        };
        let stamp = |offset: u64, index: u64| {
            let (date, time) = date_time(self.created.saturating_add(offset));
            format!("{date} {time},{:03}", mix(seed, index) % 1_000)
        };
        let lines = tail_lines(setup + steps, LOG_LIMIT, 1, |index| {
            let known = usize::try_from(index)
                .ok()
                .and_then(|index| SETUP.get(index));
            if let Some((offset, text)) = known {
                return format!("{} {text}", stamp(*offset, index));
            }
            let step = index.saturating_sub(SETUP.len() as u64);
            let at = RAY_FIRST_STEP.saturating_add(step.saturating_mul(RAY_STEP));
            let tenths = progress_tenths(at);
            let done = total * tenths / 1_000;
            let roll = mix(seed, step);
            match roll % 14 {
                0 => format!(
                    "(run pid={pid}) WARNING: batch {done} timed out after 30s, retrying (attempt {}/5)",
                    1 + roll / 14 % 4
                ),
                1 => format!(
                    "{} WARNING worker.py:2058 -- The object store is using {}% of its memory; spilling objects to disk.",
                    stamp(at, index),
                    80 + roll / 14 % 15
                ),
                _ => format!(
                    "(run pid={pid}) [{:>2}.{}%] processed {done}/{total} batches, eta {}",
                    tenths / 10,
                    tenths % 10,
                    eta(at)
                ),
            }
        });
        let mut text = lines.join("\n");
        if !text.is_empty() {
            text.push('\n');
        }
        text
    }
}

/// A job by an id we minted, or by the id its submitter chose.
fn find_job(id: &str, client: &Client) -> Option<Job> {
    let made = client
        .made
        .find(|made| made.kind == Kind::Job && made.id == id);
    let created = match &made {
        Some(made) => made.created,
        None => job_id_created(id)?,
    };
    Some(Job {
        id: id.to_string(),
        created,
        // A job that has left `Recent` keeps its id and age but not its command.
        entrypoint: made
            .and_then(|made| made.detail.as_str().map(str::to_string))
            .unwrap_or_else(|| "python main.py".into()),
    })
}

fn ray_route(method: &str, path: &str, body: &[u8], client: &Client) -> Response {
    let path = path.split('?').next().unwrap_or(path);
    if method == "GET" && path == "/api/version" {
        return Response::json(200, json!({"ray_version":"2.9.3","ray_commit":"8c1f2c8"}));
    }
    let missing = || Response::json(404, json!({"detail":"Not Found"}));
    let Some(rest) = path.strip_prefix("/api/jobs") else {
        return missing();
    };
    if !rest.is_empty() && !rest.starts_with('/') {
        return missing();
    }
    let mut parts = rest.split('/').filter(|part| !part.is_empty());
    let parts: [Option<&str>; 3] = std::array::from_fn(|_| parts.next());
    let now = client.now;
    let (id, action) = match (method, parts) {
        ("POST", [None, ..]) => return submit_job(body, client),
        ("GET", [None, ..]) => {
            let jobs: Vec<Value> = client
                .mine(Kind::Job, 25)
                .iter()
                .filter_map(|made| find_job(&made.id, client))
                .map(|job| job.details(now))
                .collect();
            return Response::json(200, Value::Array(jobs));
        }
        ("GET" | "DELETE", [Some(id), None, _]) => (id, None),
        ("GET", [Some(id), Some("logs"), None]) => (id, Some("logs")),
        ("POST", [Some(id), Some("stop"), None]) => (id, Some("stop")),
        _ => return missing(),
    };
    let Some(job) = find_job(id, client) else {
        return Response::new(
            404,
            "text/plain; charset=utf-8",
            format!("Job {} does not exist", clip(id, 128)),
        );
    };
    let status = job.status(now);
    let response = match (method, action) {
        (_, Some("logs")) => Response::json(200, json!({"logs": job.logs(now)})),
        // Ray answers at once and stops the job later; this one never gets there.
        (_, Some("stop")) => Response::json(200, json!({"stopped": true})),
        // Ray deletes only jobs that have ended, and says so with a traceback.
        ("DELETE", _) => Response::new(
            500,
            "text/plain; charset=utf-8",
            format!(
                "Traceback (most recent call last):\n  File \"/home/ray/anaconda3/lib/python3.10/site-packages/ray/dashboard/modules/job/job_head.py\", line 418, in delete_job\n    resp = await job_agent_client.delete_job_internal(job.submission_id)\n  File \"/home/ray/anaconda3/lib/python3.10/site-packages/ray/dashboard/modules/job/job_manager.py\", line 649, in delete_job\n    raise RuntimeError(\nRuntimeError: Attempted to delete job '{}', but it is in a non-terminal state {status}.\n",
                job.id
            ),
        ),
        _ => Response::json(200, job.details(now)),
    };
    response.job(&job.id, status, job.age(now))
}

/// `POST /api/jobs/`: records what was submitted and runs none of it.
fn submit_job(body: &[u8], client: &Client) -> Response {
    let Ok(document) = serde_json::from_slice::<Value>(body) else {
        return Response::json(400, json!({"detail":"invalid job submission"}));
    };
    let fields = Map::from_iter([
        (
            "entrypoint".into(),
            document.get("entrypoint").cloned().unwrap_or(Value::Null),
        ),
        (
            "submission_id".into(),
            document
                .get("submission_id")
                .cloned()
                .unwrap_or(Value::Null),
        ),
        (
            "runtime_env".into(),
            document.get("runtime_env").cloned().unwrap_or(Value::Null),
        ),
    ]);
    // Ray lets the submitter choose the id; a plain one is kept, as long as
    // the job stays in `Recent`.
    let chosen = document
        .get("submission_id")
        .and_then(Value::as_str)
        .filter(|id| {
            (1..=64).contains(&id.len())
                && id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_-".contains(c))
        });
    let id = chosen.map_or_else(|| mint_job_id(client.now), str::to_string);
    let entrypoint = document
        .get("entrypoint")
        .and_then(Value::as_str)
        .unwrap_or_default();
    client.make(Kind::Job, &id, Value::from(clip(entrypoint, 256)));
    let mut response = Response::json(
        200,
        json!({"job_id": id, "submission_id": id, "status": "PENDING"}),
    )
    .job(&id, "PENDING", 0);
    response.event = Some(fields);
    response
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
    let end = bytes.len().min(total);
    Ok(Some((method, path, bytes[header_end..end].to_vec())))
}

async fn write_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.shutdown().await
}

#[cfg(test)]
mod tests {
    use super::{
        Client, Kind, LOG_LIMIT, Made, RECENT_LIMIT, Recent, Response, handle_client,
        job_id_created, jupyter_route, mint_job_id, mint_uuid, ray_route, uuid_created,
    };
    use crate::config::LogFormat;
    use crate::events::EventLogger;
    use serde_json::Value;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    const START: u64 = 1_800_000_000;

    fn client(made: &Recent<Made>, now: u64) -> Client<'_> {
        Client {
            peer: "198.51.100.7",
            now,
            made,
        }
    }

    fn json(response: &Response) -> Value {
        serde_json::from_slice(&response.body).expect("JSON body")
    }

    fn submit(made: &Recent<Made>, body: &[u8]) -> String {
        let response = ray_route("POST", "/api/jobs/", body, &client(made, START));
        assert_eq!(response.status, 200);
        json(&response)["submission_id"]
            .as_str()
            .expect("submission id")
            .to_string()
    }

    #[test]
    fn uuids_carry_their_creation_time_and_forged_ones_are_refused() {
        let id = mint_uuid("kernel", START);
        assert_eq!(id.len(), 36);
        assert_eq!(id.as_bytes()[14], b'4');
        assert_eq!(uuid_created("kernel", &id), Some(START));
        assert_eq!(uuid_created("session", &id), None);
        assert_ne!(id, mint_uuid("kernel", START));
        let last = if id.ends_with('0') { "1" } else { "0" };
        let forged = format!("{}{last}", &id[..35]);
        assert_eq!(uuid_created("kernel", &forged), None);
        for forged in [
            "",
            "a1c2e3f4-5b6d-7e8f-9012-3456789abcde",
            "a1c2e3f45b6d7e8f90123456789abcdeffff",
            "------------------------------------",
            "éééééééééééééééééé",
            &id.to_uppercase(),
        ] {
            assert_eq!(uuid_created("kernel", forged), None, "{forged}");
        }
    }

    #[test]
    fn ray_job_ids_carry_their_submission_time_and_forged_ones_are_refused() {
        let id = mint_job_id(START);
        let digits = id.strip_prefix("raysubmit_").expect("prefix");
        assert_eq!(digits.len(), 16);
        assert!(digits.bytes().all(|byte| byte.is_ascii_alphanumeric()));
        assert_eq!(job_id_created(&id), Some(START));
        assert_ne!(id, mint_job_id(START));
        let last = if id.ends_with('0') { "1" } else { "0" };
        let forged = format!("{}{last}", &id[..id.len() - 1]);
        assert_eq!(job_id_created(&forged), None);
        for forged in [
            "",
            "raysubmit_",
            "raysubmit_owl_01",
            "raysubmit_0000000000000000",
            "raysubmit_zzzzzzzzzzzzzzzz",
            "raysubmit_éééééééé",
            "02000000",
        ] {
            assert_eq!(job_id_created(forged), None, "{forged}");
        }
    }

    #[test]
    fn recent_drops_its_oldest_entry_when_full() {
        let recent = Recent::default();
        for index in 0..RECENT_LIMIT + 10 {
            recent.push(index);
        }
        assert_eq!(recent.newest(usize::MAX, |_| true).len(), RECENT_LIMIT);
        assert_eq!(recent.find(|index| *index == 9), None);
        assert_eq!(recent.find(|index| *index == 10), Some(10));
    }

    #[test]
    fn jupyter_exposes_basic_gpu_discovery_endpoints() {
        let made = Recent::default();
        let client = client(&made, START);
        assert_eq!(
            jupyter_route("GET", "/api/kernels", b"", &client).body,
            b"[]"
        );
        assert_eq!(
            jupyter_route("GET", "/api/contents", b"", &client).status,
            200
        );
        assert_eq!(
            jupyter_route("POST", "/api/kernels", b"", &client).status,
            201
        );
        let specs = json(&jupyter_route("GET", "/api/kernelspecs", b"", &client));
        assert_eq!(specs["default"], "python3");
        assert_eq!(
            specs["kernelspecs"]["python3"]["spec"]["language"],
            "python"
        );
    }

    #[test]
    fn jupyter_kernel_is_starting_for_ever() {
        let made = Recent::default();
        let created = jupyter_route(
            "POST",
            "/api/kernels",
            br#"{"name":"python3"}"#,
            &client(&made, START),
        );
        assert_eq!(created.fields["job_state"], "starting");
        let id = json(&created)["id"].as_str().unwrap().to_string();
        let path = format!("/api/kernels/{id}");

        let mut seen = Vec::new();
        for age in [0, 30, 86_400, 10_000_000] {
            let client = client(&made, START + age);
            let response = jupyter_route("GET", &path, b"", &client);
            assert_eq!(response.status, 200);
            assert_eq!(response.fields["job_id"], id.as_str());
            assert_eq!(response.fields["job_age_s"], age);
            let kernel = json(&response);
            assert_eq!(kernel["execution_state"], "starting");
            seen.push(kernel["last_activity"].as_str().unwrap().to_string());

            let restart = jupyter_route("POST", &format!("{path}/restart"), b"", &client);
            assert_eq!(restart.status, 200);
            assert_eq!(json(&restart)["execution_state"], "starting");
            let interrupt = jupyter_route("POST", &format!("{path}/interrupt"), b"", &client);
            assert_eq!(interrupt.status, 204);
            assert!(interrupt.body.is_empty());
            let channels = jupyter_route("GET", &format!("{path}/channels"), b"", &client);
            assert_eq!(channels.status, 400);
            assert_eq!(channels.fields["job_id"], id.as_str());

            let listed = json(&jupyter_route("GET", "/api/kernels", b"", &client));
            assert_eq!(listed.as_array().unwrap().len(), 1);
            assert_eq!(listed[0]["id"], id.as_str());
            assert_eq!(listed[0]["execution_state"], "starting");
        }
        assert!(seen[0].starts_with("2027-01-15T08:00:00."), "{}", seen[0]);
        seen.dedup();
        assert_eq!(seen.len(), 4);

        // Another client can poll the kernel by its id but does not see it listed.
        let other = Client {
            peer: "203.0.113.9",
            now: START + 5,
            made: &made,
        };
        assert_eq!(
            jupyter_route("GET", "/api/kernels", b"", &other).body,
            b"[]"
        );
        assert_eq!(jupyter_route("GET", &path, b"", &other).status, 200);

        let forged = "/api/kernels/a1c2e3f4-5b6d-7e8f-9012-3456789abcde";
        let client = client(&made, START);
        assert_eq!(jupyter_route("GET", forged, b"", &client).status, 404);
        let forged = format!("{forged}/channels");
        assert_eq!(jupyter_route("GET", &forged, b"", &client).status, 404);
    }

    #[test]
    fn jupyter_sessions_and_terminals_agree_with_the_kernels() {
        let made = Recent::default();
        let client = client(&made, START);
        let created = jupyter_route(
            "POST",
            "/api/sessions",
            br#"{"path":"work/a.ipynb","name":"a.ipynb","type":"notebook","kernel":{"name":"python3"}}"#,
            &client,
        );
        assert_eq!(created.status, 201);
        let session = json(&created);
        assert_eq!(session["path"], "work/a.ipynb");
        assert_eq!(session["kernel"]["execution_state"], "starting");
        let kernel = session["kernel"]["id"].as_str().unwrap();
        assert_eq!(created.fields["job_id"], kernel);

        let sessions = json(&jupyter_route("GET", "/api/sessions", b"", &client));
        assert_eq!(sessions.as_array().unwrap().len(), 1);
        assert_eq!(sessions[0]["id"], session["id"]);
        assert_eq!(sessions[0]["kernel"]["id"], kernel);
        let kernels = json(&jupyter_route("GET", "/api/kernels", b"", &client));
        assert_eq!(kernels[0]["id"], kernel);
        let path = format!("/api/sessions/{}", session["id"].as_str().unwrap());
        assert_eq!(json(&jupyter_route("GET", &path, b"", &client)), session);

        // A session on a kernel that exists reuses it.
        let body = format!(r#"{{"path":"b.ipynb","kernel":{{"id":"{kernel}"}}}}"#);
        let second = json(&jupyter_route(
            "POST",
            "/api/sessions",
            body.as_bytes(),
            &client,
        ));
        assert_eq!(second["kernel"]["id"], kernel);
        let kernels = json(&jupyter_route("GET", "/api/kernels", b"", &client));
        assert_eq!(kernels.as_array().unwrap().len(), 1);
        assert_eq!(
            jupyter_route("POST", "/api/sessions", b"", &client).status,
            400
        );

        assert_eq!(
            jupyter_route("GET", "/api/terminals", b"", &client).body,
            b"[]"
        );
        let first = json(&jupyter_route("POST", "/api/terminals", b"", &client));
        let second = json(&jupyter_route("POST", "/api/terminals", b"", &client));
        assert_eq!(first["name"], "1");
        assert_eq!(second["name"], "2");
        let terminals = json(&jupyter_route("GET", "/api/terminals", b"", &client));
        assert_eq!(terminals.as_array().unwrap().len(), 2);
        let socket = jupyter_route("GET", "/terminals/websocket/2", b"", &client);
        assert_eq!(socket.status, 400);
        assert!(String::from_utf8_lossy(&socket.body).contains("WebSocket"));
        assert_eq!(
            jupyter_route("GET", "/terminals/websocket/3", b"", &client).status,
            404
        );
    }

    #[test]
    fn ray_job_submission_is_logged_but_never_executed() {
        let made = Recent::default();
        let response = ray_route("POST", "/api/jobs/", br#"{"entrypoint":"python miner.py","runtime_env":{"working_dir":"https://example.test/x.zip"}}"#, &client(&made, START));
        assert_eq!(response.status, 200);
        assert_eq!(response.fields["job_state"], "PENDING");
        let event = response.event.expect("job event");
        assert_eq!(event["entrypoint"], "python miner.py");
        assert_eq!(
            event["runtime_env"]["working_dir"],
            "https://example.test/x.zip"
        );
        let invalid = ray_route("POST", "/api/jobs/", b"not json", &client(&made, START));
        assert_eq!(invalid.status, 400);
    }

    #[test]
    fn ray_job_is_pending_then_running_for_ever() {
        let made = Recent::default();
        let id = submit(&made, br#"{"entrypoint":"python miner.py --pool x"}"#);
        assert_eq!(job_id_created(&id), Some(START));
        let path = format!("/api/jobs/{id}");

        for (age, status) in [
            (0, "PENDING"),
            (4, "PENDING"),
            (10, "RUNNING"),
            (3_600, "RUNNING"),
            (10_000_000, "RUNNING"),
        ] {
            let client = client(&made, START + age);
            let response = ray_route("GET", &path, b"", &client);
            assert_eq!(response.status, 200);
            assert_eq!(response.fields["job_id"], id.as_str());
            assert_eq!(response.fields["job_state"], status);
            assert_eq!(response.fields["job_age_s"], age);
            let job = json(&response);
            assert_eq!(job["status"], status, "age {age}");
            assert_eq!(job["submission_id"], id.as_str());
            assert_eq!(job["entrypoint"], "python miner.py --pool x");
            assert_eq!(job["start_time"].as_u64().unwrap() / 1_000, START);
            assert_eq!(job["end_time"], Value::Null);
            assert_eq!(job["driver_info"].is_object(), status == "RUNNING");
        }

        // Stopping and deleting are answered as Ray does and change nothing.
        let later = client(&made, START + 60);
        let stopped = ray_route("POST", &format!("{path}/stop"), b"", &later);
        assert_eq!(json(&stopped)["stopped"], true);
        let deleted = ray_route("DELETE", &path, b"", &later);
        assert_eq!(deleted.status, 500);
        assert!(String::from_utf8_lossy(&deleted.body).contains("non-terminal state RUNNING"));
        assert_eq!(
            json(&ray_route("GET", &path, b"", &later))["status"],
            "RUNNING"
        );

        let listed = json(&ray_route("GET", "/api/jobs/", b"", &later));
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert_eq!(listed[0]["submission_id"], id.as_str());
        let other = Client {
            peer: "203.0.113.9",
            now: START + 60,
            made: &made,
        };
        assert_eq!(ray_route("GET", "/api/jobs/", b"", &other).body, b"[]");
        assert_eq!(ray_route("GET", &path, b"", &other).status, 200);

        // An id of ours still answers when nothing else is remembered of it.
        let forgotten = Recent::default();
        let job = json(&ray_route(
            "GET",
            &path,
            b"",
            &client(&forgotten, START + 60),
        ));
        assert_eq!(job["status"], "RUNNING");
    }

    #[test]
    fn ray_refuses_job_ids_it_did_not_issue() {
        let made = Recent::default();
        let client = client(&made, START);
        for id in ["raysubmit_owl_01", "raysubmit_0000000000000000", "x", "%00"] {
            for (method, suffix) in [
                ("GET", ""),
                ("GET", "/logs"),
                ("POST", "/stop"),
                ("DELETE", ""),
            ] {
                let response = ray_route(method, &format!("/api/jobs/{id}{suffix}"), b"", &client);
                assert_eq!(response.status, 404, "{method} {id}{suffix}");
                assert!(response.fields.is_empty());
            }
        }
        // An id the submitter chose is known for as long as the job is remembered.
        let id = submit(&made, br#"{"entrypoint":"id","submission_id":"my-job_1"}"#);
        assert_eq!(id, "my-job_1");
        let job = json(&ray_route("GET", "/api/jobs/my-job_1", b"", &client));
        assert_eq!(job["entrypoint"], "id");
        let id = submit(
            &made,
            br#"{"entrypoint":"id","submission_id":"../../etc/passwd"}"#,
        );
        assert!(job_id_created(&id).is_some());
    }

    #[test]
    fn ray_logs_grow_with_the_job_and_stay_bounded() {
        let made = Recent::default();
        let id = submit(&made, br#"{"entrypoint":"python train.py"}"#);
        let path = format!("/api/jobs/{id}/logs");
        let logs = |age: u64| {
            let response = ray_route("GET", &path, b"", &client(&made, START + age));
            assert_eq!(response.status, 200);
            assert!(response.body.len() < 64 * 1024, "age {age}");
            json(&response)["logs"].as_str().unwrap().to_string()
        };
        let sizes: Vec<usize> = [0, 5, 60, 600, 1_800].map(|age| logs(age).len()).to_vec();
        assert!(sizes[0] > 0);
        assert!(sizes.windows(2).all(|pair| pair[0] < pair[1]), "{sizes:?}");
        // Each poll shows what the last one did and then more.
        assert!(logs(600).starts_with(&logs(60)));
        assert!(logs(60).contains("Connected to Ray cluster"));

        for age in [86_400, 10_000_000, u64::from(u32::MAX), u64::MAX - START] {
            let text = logs(age);
            assert!(text.len() <= LOG_LIMIT, "age {age}");
            assert!(text.len() > LOG_LIMIT / 2, "age {age}");
            assert!(text.contains("%] processed"), "age {age}");
            assert!(text.contains("retrying"), "age {age}");
            assert!(!text.contains("100.0%"), "age {age}");
            assert!(!text.contains("100%"), "age {age}");
        }
        assert!(logs(10_000_000).contains("[99.8%]"));
        assert_ne!(logs(86_400), logs(86_400 + 60));
    }

    #[test]
    fn garbage_requests_get_small_answers_and_no_panic() {
        let made = Recent::default();
        made.push(Made {
            kind: Kind::Session,
            peer: "198.51.100.7".into(),
            id: "odd".into(),
            created: u64::MAX,
            detail: Value::Null,
        });
        let long = "a/".repeat(40_000);
        let wide = "é".repeat(5_000);
        let paths = [
            "",
            "/",
            "//",
            "?",
            "/api",
            "/api/",
            "/api/jobs",
            "/api/jobsx",
            "/api/jobs//",
            "/api/jobs/raysubmit_",
            "/api/jobs/raysubmit_/logs",
            "/api/jobs/é/logs",
            "/api/jobs/a/b/c/d",
            "/api/jobs/%ff%00/stop",
            "/api/kernels/",
            "/api/kernels//restart",
            "/api/kernels/é/channels",
            "/api/kernels/a/b/c",
            "/api/sessions/odd",
            "/api/sessions/é",
            "/api/terminals/1",
            "/terminals/websocket/",
            "/terminals/websocket/é",
            "\u{0}",
            long.as_str(),
            wide.as_str(),
        ];
        let huge = format!(
            r#"{{"entrypoint":"{0}","submission_id":"{0}","name":"{0}","path":"{0}","kernel":{{"id":"{0}","name":"{0}"}}}}"#,
            "\\u0001".repeat(20_000)
        );
        let bodies: [&[u8]; 6] = [b"", b"{", b"[]", b"null", b"\xff\xfe", huge.as_bytes()];
        for now in [0, START, u64::MAX] {
            let client = client(&made, now);
            for method in ["GET", "POST", "DELETE", "PUT", ""] {
                for path in paths {
                    for body in bodies {
                        for response in [
                            ray_route(method, path, body, &client),
                            jupyter_route(method, path, body, &client),
                        ] {
                            assert!(response.body.len() < 64 * 1024, "{method} {path}");
                        }
                    }
                }
            }
        }
        // Lists stay small however much one client makes.
        let client = client(&made, START);
        for (path, route) in [
            (
                "/api/jobs/",
                ray_route as fn(&str, &str, &[u8], &Client) -> Response,
            ),
            ("/api/kernels", jupyter_route),
            ("/api/sessions", jupyter_route),
            ("/api/terminals", jupyter_route),
        ] {
            for _ in 0..200 {
                route("POST", path, huge.as_bytes(), &client);
            }
            let listed = route("GET", path, b"", &client);
            assert_eq!(listed.status, 200);
            assert!(listed.body.len() < 64 * 1024, "{path}");
        }
    }

    #[tokio::test]
    async fn ray_job_request_round_trips_over_http_and_emits_event() {
        let log_path = std::env::temp_dir().join(format!("owl-ray-{}.jsonl", std::process::id()));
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
            let made = Recent::default();
            let (stream, peer) = listener.accept().await.unwrap();
            handle_client(stream, peer, events, true, &made)
                .await
                .unwrap();
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        let body = br#"{"entrypoint":"python miner.py","runtime_env":{"working_dir":"https://example.test/miner.zip"}}"#;
        let request = format!(
            "POST /api/jobs/ HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        client.write_all(request.as_bytes()).await.unwrap();
        client.write_all(body).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        server.await.unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        let (_, answer) = response.split_once("\r\n\r\n").unwrap();
        let answer: Value = serde_json::from_str(answer).unwrap();
        let id = answer["submission_id"].as_str().unwrap();
        assert!(job_id_created(id).is_some());
        let records = std::fs::read_to_string(&log_path).unwrap();
        let records: Vec<Value> = records
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let request = records
            .iter()
            .find(|event| event["event_type"] == "ray_request")
            .unwrap();
        assert_eq!(request["job_id"], id);
        assert_eq!(request["job_state"], "PENDING");
        assert_eq!(request["job_age_s"], 0);
        let job = records
            .iter()
            .find(|event| event["event_type"] == "ray_job_submit")
            .unwrap();
        assert_eq!(job["entrypoint"], "python miner.py");
        assert_eq!(
            job["runtime_env"]["working_dir"],
            "https://example.test/miner.zip"
        );
        let _ = std::fs::remove_file(log_path);
    }
}
