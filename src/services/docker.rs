use crate::events::EventLogger;
use crate::persona::Persona;
use crate::services::jupyter::{
    LOG_LIMIT, Recent, clip, date_time, eta, hide, mix, progress_tenths, reveal, sealed_tag,
    seed_of, tail_lines, unix_now,
};
use serde_json::{Map, Value, json};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const MAX_REQUEST: usize = 1024 * 1024;
/// Content type of output that carries stdout and stderr in frames.
const STREAM: &str = "application/vnd.docker.multiplexed-stream";
/// Seconds after creation at which a container writes its first progress line.
const FIRST_STEP: u64 = 6;
/// Seconds between the progress lines of a container.
const STEP: u64 = 10;
/// Shortest id prefix that names a container, the length of a short id.
const SHORT_ID: usize = 12;

#[derive(Debug, Clone)]
pub(crate) struct DockerHost {
    hostname: String,
    fake_gpu: bool,
    persona: Persona,
}

impl DockerHost {
    pub(crate) fn new(hostname: String, fake_gpu: bool, persona: Persona) -> Self {
        Self {
            hostname,
            fake_gpu,
            persona,
        }
    }

    fn seed(&self) -> u64 {
        seed_of(&format!(
            "docker:{}:{}",
            self.persona.host_seed(),
            self.hostname
        ))
    }
}

#[derive(Clone, Copy)]
struct DockerBuild {
    version: &'static str,
    api_version: &'static str,
    min_api_version: &'static str,
    go_version: &'static str,
    build_time: u64,
}

const DOCKER_BUILDS: [DockerBuild; 4] = [
    DockerBuild {
        version: "24.0.7",
        api_version: "1.43",
        min_api_version: "1.12",
        go_version: "go1.21.3",
        build_time: 1_702_252_800,
    },
    DockerBuild {
        version: "25.0.5",
        api_version: "1.44",
        min_api_version: "1.24",
        go_version: "go1.21.11",
        build_time: 1_718_841_600,
    },
    DockerBuild {
        version: "26.1.4",
        api_version: "1.45",
        min_api_version: "1.24",
        go_version: "go1.22.3",
        build_time: 1_721_606_400,
    },
    DockerBuild {
        version: "27.1.2",
        api_version: "1.46",
        min_api_version: "1.24",
        go_version: "go1.22.5",
        build_time: 1_726_012_800,
    },
];

pub async fn serve(listener: TcpListener, events: EventLogger, host: DockerHost) -> io::Result<()> {
    let address = listener.local_addr()?;
    log::info!("Docker API honeypot listening on {address}");
    let made = Arc::new(Recent::default());
    let host = Arc::new(host);
    loop {
        let (stream, peer) = listener.accept().await?;
        crate::rotation::note_accept(&stream);
        let Some(stream) = crate::central::admit(&events, "docker", stream, peer) else {
            continue;
        };
        let events = events.clone();
        let made = made.clone();
        let host = host.clone();
        tokio::spawn(crate::persona::inherit(async move {
            if let Err(error) = handle_client(stream, peer, events, &made, &host).await {
                log::debug!("Docker API client {peer} disconnected: {error}");
            }
        }));
    }
}

async fn handle_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    events: EventLogger,
    made: &Recent<Container>,
    host: &DockerHost,
) -> io::Result<()> {
    let request = timeout(Duration::from_secs(10), read_request(&mut stream)).await??;
    let Some((method, path, body)) = request else {
        return Ok(());
    };
    let peer = peer.ip().to_string();
    let body_text = String::from_utf8_lossy(&body);
    let detail = format!("{method} {path}");
    let client = Client {
        peer: &peer,
        now: unix_now(),
        made,
        host: host.clone(),
    };
    let response = route(&method, &path, &body, &client);
    let mut fields = Map::from_iter([
        ("method".into(), Value::String(method.clone())),
        ("path".into(), Value::String(path.clone())),
        ("body".into(), Value::String(body_text.to_string())),
    ]);
    // Which container or exec was asked about and how old it is, so polling shows.
    fields.extend(response.fields);
    events.record_with("docker_request", &peer, None, Some(&detail), fields);

    if let Some((kind, fields)) = response.event {
        events.record_with(kind, &peer, None, Some(&detail), fields);
    }
    write_response(
        &mut stream,
        response.status,
        response.content_type,
        &response.body,
    )
    .await
}

struct Response {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
    event: Option<(&'static str, Map<String, Value>)>,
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

    fn error(status: u16, message: impl Into<String>) -> Self {
        Self::json(status, json!({"message": message.into()}))
    }

    fn job(mut self, id: &str, state: &str, age: Option<u64>) -> Self {
        self.fields.insert("job_id".into(), Value::from(id));
        self.fields.insert("job_state".into(), Value::from(state));
        if let Some(age) = age {
            self.fields.insert("job_age_s".into(), Value::from(age));
        }
        self
    }
}

/// A container a client created.
#[derive(Clone)]
struct Container {
    peer: String,
    id: String,
    name: String,
    created: u64,
    image: String,
    command: Vec<String>,
}

/// Who is asking, and when.
struct Client<'a> {
    peer: &'a str,
    now: u64,
    made: &'a Recent<Container>,
    host: DockerHost,
}

/// An id as Docker makes them, 64 hex digits, here nonce, hidden creation
/// time and tag.
fn mint_id(kind: &str, created: u64) -> String {
    let nonce: [u8; 20] = rand::random();
    let hidden = hide(kind, created, &nonce);
    let tag = sealed_tag(kind, hidden, &nonce);
    nonce
        .iter()
        .chain(&hidden)
        .chain(&tag)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// When `mint_id` made this id, or nothing if it did not.
fn id_created(kind: &str, id: &str) -> Option<u64> {
    if id.len() != 64 {
        return None;
    }
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let bytes: Vec<u8> = id
        .as_bytes()
        .chunks(2)
        .map(|pair| match pair {
            [high, low] => Some(digit(*high)? << 4 | digit(*low)?),
            _ => None,
        })
        .collect::<Option<_>>()?;
    let (nonce, rest) = bytes.split_at_checked(20)?;
    let (hidden, tag) = rest.split_at_checked(4)?;
    let hidden: [u8; 4] = hidden.try_into().ok()?;
    (tag == sealed_tag(kind, hidden, nonce)).then(|| reveal(kind, hidden, nonce))
}

/// The name Docker would have picked for a container created without one.
fn default_name(id: &str) -> String {
    const LEFT: [&str; 8] = [
        "eager", "quirky", "sleepy", "vigilant", "hopeful", "gallant", "nervous", "zealous",
    ];
    const RIGHT: [&str; 8] = [
        "turing", "hopper", "lamport", "ritchie", "lovelace", "wozniak", "knuth", "shannon",
    ];
    let seed = seed_of(id);
    let pick = |words: &[&'static str; 8], roll: u64| {
        usize::try_from(roll % 8)
            .ok()
            .and_then(|index| words.get(index).copied())
            .unwrap_or("eager")
    };
    format!("{}_{}", pick(&LEFT, seed), pick(&RIGHT, seed >> 8))
}

/// 64 hex digits that stay the same for the same text.
fn digest(text: &str) -> String {
    let seed = seed_of(text);
    (0..4)
        .map(|index| format!("{:016x}", mix(seed, index)))
        .collect()
}

fn timestamp(seconds: u64, seed: u64) -> String {
    let (date, time) = date_time(seconds);
    format!("{date}T{time}.{:09}Z", mix(seed, seconds) % 1_000_000_000)
}

fn docker_build(seed: u64) -> DockerBuild {
    let count = u64::try_from(DOCKER_BUILDS.len()).unwrap_or(1);
    let index = usize::try_from(seed % count).unwrap_or_default();
    DOCKER_BUILDS[index]
}

fn docker_host_id(seed: u64) -> String {
    let mut hex = format!(
        "{:08x}{:08x}{:08x}{:08x}",
        mix(seed, 0) & 0xffff_ffff,
        mix(seed, 1) & 0xffff_ffff,
        mix(seed, 2) & 0xffff_ffff,
        mix(seed, 3) & 0xffff_ffff
    );
    hex.replace_range(12..13, "4");
    hex.replace_range(16..17, "8");
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// The value of a query parameter, percent-decoded.
fn query_value(query: &str, name: &str) -> Option<String> {
    let (_, value) = query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == name)?;
    let hex = |byte: u8| {
        char::from(byte)
            .to_digit(16)
            .and_then(|digit| u8::try_from(digit).ok())
    };
    let mut decoded = Vec::with_capacity(value.len());
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'+' => decoded.push(b' '),
            b'%' => {
                let pair = (bytes.next().and_then(hex), bytes.next().and_then(hex));
                if let (Some(high), Some(low)) = pair {
                    decoded.push(high << 4 | low);
                }
            }
            _ => decoded.push(byte),
        }
    }
    Some(String::from_utf8_lossy(&decoded).into_owned())
}

/// `v1.41` and the like, which clients put in front of every path.
fn is_version(part: &str) -> bool {
    part.strip_prefix('v')
        .and_then(|version| version.split_once('.'))
        .is_some_and(|(major, minor)| {
            let digits = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
            digits(major) && digits(minor)
        })
}

fn route(method: &str, path: &str, body: &[u8], client: &Client) -> Response {
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let mut parts = path.split('/').filter(|part| !part.is_empty()).peekable();
    if parts.peek().is_some_and(|part| is_version(part)) {
        parts.next();
    }
    let parts: [Option<&str>; 4] = std::array::from_fn(|_| parts.next());
    match (method, parts) {
        ("GET", [Some("_ping"), None, ..]) => Response::new(200, "text/plain; charset=utf-8", "OK"),
        ("GET", [Some("version"), None, ..]) => {
            let seed = client.host.seed();
            let build = docker_build(seed);
            let commit = format!("{:07x}", mix(seed, 9) & 0x0fff_ffff);
            let build_time = timestamp(build.build_time + mix(seed, 10) % 86_400, seed);
            let components = json!([{
                "Name": "Engine",
                "Version": build.version,
                "Details": {
                    "ApiVersion": build.api_version,
                    "Arch": "amd64",
                    "BuildTime": build_time,
                    "Experimental": "false",
                    "GitCommit": commit,
                    "GoVersion": build.go_version,
                    "KernelVersion": client.host.persona.kernel,
                    "MinAPIVersion": build.min_api_version,
                    "Os": "linux"
                }
            }]);
            Response::json(
                200,
                json!({
                    "Version": build.version,
                    "ApiVersion": build.api_version,
                    "MinAPIVersion": build.min_api_version,
                    "GitCommit": commit,
                    "GoVersion": build.go_version,
                    "Os": "linux",
                    "Arch": "amd64",
                    "KernelVersion": client.host.persona.kernel,
                    "BuildTime": build_time,
                    "Components": components
                }),
            )
        }
        ("GET", [Some("info"), None, ..]) => {
            let seed = client.host.seed();
            let build = docker_build(seed);
            let (cpus, memory) = if client.host.fake_gpu {
                (64, 549_755_813_888u64)
            } else {
                (2, 2_000_000_000u64)
            };
            let containers = client.made.newest(10_000, |_| true).len();
            Response::json(
                200,
                json!({
                    "ID": docker_host_id(seed),
                    "Containers": containers,
                    "ContainersRunning": containers,
                    "ContainersPaused": 0,
                    "ContainersStopped": 0,
                    "Images": 0,
                    "Driver": "overlay2",
                    "DriverStatus": [],
                    "KernelVersion": client.host.persona.kernel,
                    "OperatingSystem": client.host.persona.os_pretty_name,
                    "Name": client.host.hostname,
                    "NCPU": cpus,
                    "MemTotal": memory,
                    "ServerVersion": build.version,
                    "SystemTime": timestamp(client.now, seed),
                    "LoggingDriver": "json-file",
                    "CgroupDriver": "systemd",
                    "CgroupVersion": "2",
                    "Architecture": "x86_64",
                    "OSType": "linux",
                    "SecurityOptions": ["name=apparmor", "name=seccomp,profile=builtin"]
                }),
            )
        }
        // No pull ever finishes, so there is never an image to list.
        ("GET", [Some("images"), Some("json"), None, _]) => Response::json(200, json!([])),
        ("GET", [Some("containers"), Some("json"), None, _]) => {
            let containers: Vec<Value> = client
                .made
                .newest(20, |container| container.peer == client.peer)
                .iter()
                .map(|container| container.summary(client.now))
                .collect();
            Response::json(200, Value::Array(containers))
        }
        ("POST", [Some("images"), Some("create"), None, _]) => pull(query, client.now),
        ("POST", [Some("containers"), Some("create"), None, _]) => create(query, body, client),
        (_, [Some("containers"), Some(reference), Some(action), None]) => {
            container_route(method, reference, action, client)
        }
        ("POST", [Some("exec"), Some(id), Some("start"), None]) => match id_created("exec", id) {
            Some(created) => {
                let pid = 2_000 + seed_of(id) % 30_000;
                let text = format!(
                    "OCI runtime exec failed: exec failed: unable to start container process: error adding pid {pid} to cgroups: failed to write {pid}: write /sys/fs/cgroup/cgroup.procs: device or resource busy: unknown\r\n"
                );
                Response::new(200, STREAM, frame(2, &text)).job(
                    id,
                    "failed",
                    Some(client.now.saturating_sub(created)),
                )
            }
            None => no_such("exec instance", id),
        },
        ("GET", [Some("exec"), Some(id), Some("json"), None]) => match id_created("exec", id) {
            Some(created) => Response::json(
                200,
                json!({
                    "ID": id,
                    "Running": false,
                    "ExitCode": 126,
                    "OpenStdin": false,
                    "OpenStderr": true,
                    "OpenStdout": true,
                    "CanRemove": false,
                    "DetachKeys": "",
                    "Pid": 0
                }),
            )
            .job(id, "failed", Some(client.now.saturating_sub(created))),
            None => no_such("exec instance", id),
        },
        _ => Response::error(404, "page not found"),
    }
}

fn no_such(what: &str, reference: &str) -> Response {
    Response::error(404, format!("No such {what}: {}", clip(reference, 128)))
}

/// `POST /containers/create`: records what was asked for and runs none of it.
fn create(query: &str, body: &[u8], client: &Client) -> Response {
    let Ok(document) = serde_json::from_slice::<Value>(body) else {
        return Response::error(400, "invalid container configuration");
    };
    let config = document.as_object().cloned().unwrap_or_default();
    let fields = Map::from_iter([
        (
            "image".into(),
            config.get("Image").cloned().unwrap_or(Value::Null),
        ),
        (
            "cmd".into(),
            config.get("Cmd").cloned().unwrap_or(Value::Null),
        ),
        (
            "env".into(),
            config.get("Env").cloned().unwrap_or(Value::Null),
        ),
    ]);
    let id = mint_id("container", client.now);
    let name = query_value(query, "name")
        .filter(|name| {
            (1..=64).contains(&name.len())
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
        })
        .unwrap_or_else(|| default_name(&id));
    let command = config
        .get("Cmd")
        .and_then(Value::as_array)
        .map(|words| {
            words
                .iter()
                .filter_map(Value::as_str)
                .take(16)
                .map(|word| clip(word, 64))
                .collect()
        })
        .unwrap_or_default();
    client.made.push(Container {
        peer: client.peer.to_string(),
        id: id.clone(),
        name,
        created: client.now,
        image: clip(
            config
                .get("Image")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            128,
        ),
        command,
    });
    let mut response =
        Response::json(201, json!({"Id": id, "Warnings": []})).job(&id, "created", Some(0));
    response.event = Some(("docker_container_create", fields));
    response
}

/// The container a path names: by full id, or while it is in `Recent` by
/// name or by a prefix of its id.
fn resolve(reference: &str, client: &Client) -> Option<Container> {
    let known = client.made.find(|container| {
        container.id == reference
            || container.name == reference
            || (reference.len() >= SHORT_ID && container.id.starts_with(reference))
    });
    known.or_else(|| {
        // An id of ours that has left `Recent` keeps its age and loses the rest.
        let created = id_created("container", reference)?;
        Some(Container {
            peer: String::new(),
            id: reference.to_string(),
            name: default_name(reference),
            created,
            image: String::new(),
            command: Vec::new(),
        })
    })
}

/// Everything under `/containers/<id>`. A container is running from the
/// moment it is created and nothing changes that.
fn container_route(method: &str, reference: &str, action: &str, client: &Client) -> Response {
    let Some(container) = resolve(reference, client) else {
        return no_such("container", reference);
    };
    let now = client.now;
    let response = match (method, action) {
        ("GET", "json") => Response::json(200, container.inspect()),
        ("GET", "logs") => Response::new(200, STREAM, container.logs(now)),
        ("POST", "start") => Response::new(204, "application/json", ""),
        // dockerd holds this request open until the container exits. This
        // one never does, so it gets what dockerd writes when the wait is
        // cut short: no exit status, and the reason.
        ("POST", "wait") => Response::json(
            200,
            json!({"Error": {"Message": "context canceled"}, "StatusCode": -1}),
        ),
        ("POST", "exec") => Response::json(201, json!({"Id": mint_id("exec", now)})),
        _ => return Response::error(404, "page not found"),
    };
    response.job(
        &container.id,
        "running",
        Some(now.saturating_sub(container.created)),
    )
}

impl Container {
    fn image(&self) -> &str {
        if self.image.is_empty() {
            "ubuntu:22.04"
        } else {
            &self.image
        }
    }

    fn command(&self) -> Vec<&str> {
        if self.command.is_empty() {
            vec!["/bin/sh"]
        } else {
            self.command.iter().map(String::as_str).collect()
        }
    }

    /// The container as `GET /containers/json` lists it.
    fn summary(&self, now: u64) -> Value {
        let age = now.saturating_sub(self.created);
        let up = match age {
            0..60 => format!("Up {age} seconds"),
            60..3_600 => format!("Up {} minutes", age / 60),
            _ => format!("Up {} hours", age / 3_600),
        };
        json!({
            "Id": self.id,
            "Names": [format!("/{}", self.name)],
            "Image": self.image(),
            "ImageID": format!("sha256:{}", digest(self.image())),
            "Command": clip(&self.command().join(" "), 128),
            "Created": self.created,
            "Ports": [],
            "Labels": {},
            "State": "running",
            "Status": up,
            "HostConfig": {"NetworkMode": "default"},
            "NetworkSettings": {"Networks": {"bridge": {"IPAddress": "172.17.0.2"}}},
            "Mounts": []
        })
    }

    /// The container as `GET /containers/<id>/json` describes it.
    fn inspect(&self) -> Value {
        let seed = seed_of(&self.id);
        let command = self.command();
        let started = timestamp(self.created, seed);
        json!({
            "Id": self.id,
            "Created": started,
            "Path": command.first(),
            "Args": command.iter().skip(1).collect::<Vec<_>>(),
            "State": {
                "Status": "running",
                "Running": true,
                "Paused": false,
                "Restarting": false,
                "OOMKilled": false,
                "Dead": false,
                "Pid": 2_000 + seed % 30_000,
                "ExitCode": 0,
                "Error": "",
                "StartedAt": started,
                "FinishedAt": "0001-01-01T00:00:00Z"
            },
            "Image": format!("sha256:{}", digest(self.image())),
            "Name": format!("/{}", self.name),
            "RestartCount": 0,
            "Driver": "overlay2",
            "Platform": "linux",
            "HostConfig": {"NetworkMode": "default", "Privileged": false, "AutoRemove": false},
            "Config": {
                "Hostname": clip(&self.id, SHORT_ID),
                "Tty": false,
                "OpenStdin": false,
                "Image": self.image(),
                "Cmd": command,
                "Labels": {}
            },
            "NetworkSettings": {
                "IPAddress": "172.17.0.2",
                "Gateway": "172.17.0.1",
                "MacAddress": "02:42:ac:11:00:02",
                "Ports": {}
            },
            "Mounts": []
        })
    }

    /// The output so far, in the frames Docker uses when there is no TTY: a
    /// few lines of start-up, then a line every `STEP` seconds, most of them
    /// progress on stdout and some a retry on stderr.
    fn logs(&self, now: u64) -> Vec<u8> {
        const SETUP: [(u64, &str); 4] = [
            (0, "[init] starting entrypoint"),
            (1, "[init] waiting for network"),
            (2, "[init] network ready: eth0 172.17.0.2/16"),
            (4, "[worker] started, 8 threads"),
        ];
        let age = now.saturating_sub(self.created);
        let seed = seed_of(&self.id);
        let total = 2_000 + seed % 6_000;
        let setup = SETUP.iter().filter(|(offset, _)| *offset <= age).count() as u64;
        let steps = match age.checked_sub(FIRST_STEP) {
            Some(running) => running / STEP + 1,
            None => 0,
        };
        tail_lines(setup + steps, LOG_LIMIT, 0, |index| {
            let known = usize::try_from(index).ok().and_then(|index| SETUP.get(index));
            if let Some((_, text)) = known {
                return frame(1, &format!("{text}\n"));
            }
            let step = index.saturating_sub(SETUP.len() as u64);
            let at = FIRST_STEP.saturating_add(step.saturating_mul(STEP));
            let tenths = progress_tenths(at);
            let done = total * tenths / 1_000;
            let roll = mix(seed, step);
            match roll % 12 {
                0 => frame(
                    2,
                    &format!(
                        "[worker] chunk {done}: connection reset by peer, retrying in 5s (attempt {}/5)\n",
                        1 + roll / 12 % 4
                    ),
                ),
                _ => frame(
                    1,
                    &format!(
                        "[worker] {}.{}% complete ({done}/{total} chunks), eta {}\n",
                        tenths / 10,
                        tenths % 10,
                        eta(at)
                    ),
                ),
            }
        })
        .concat()
    }
}

/// One frame of a multiplexed stream: 1 for stdout or 2 for stderr, three
/// zero bytes, the length, the text.
fn frame(stream: u8, text: &str) -> Vec<u8> {
    let length = u32::try_from(text.len()).unwrap_or(u32::MAX);
    let mut frame = vec![stream, 0, 0, 0];
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(text.as_bytes());
    frame
}

/// `POST /images/create`: the progress of a pull, written at once, in which
/// every layer but the last arrives and the last is still being retried.
fn pull(query: &str, now: u64) -> Response {
    let wanted = |name: &str| -> String {
        query_value(query, name)
            .unwrap_or_default()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || "._/:@-".contains(*c))
            .take(128)
            .collect()
    };
    let reference = wanted("fromImage");
    let asked_tag = wanted("tag");
    // A tag or digest may come in `fromImage` itself; a colon before a slash
    // belongs to a registry port.
    let (name, tag) = match reference.split_once('@') {
        Some((name, digest)) => (name, digest.to_string()),
        None => match reference.rsplit_once(':') {
            Some((name, tag)) if !tag.contains('/') && asked_tag.is_empty() => {
                (name, tag.to_string())
            }
            _ => (reference.as_str(), asked_tag),
        },
    };
    let tag = if tag.is_empty() { "latest".into() } else { tag };
    // Docker names the repository without its registry, and official images
    // under `library/`.
    let mut path: Vec<&str> = name.split('/').filter(|part| !part.is_empty()).collect();
    let registry = path
        .first()
        .is_some_and(|host| host.contains('.') || host.contains(':') || *host == "localhost");
    if registry && path.len() > 1 {
        path.remove(0);
    } else if path.len() == 1 {
        path.insert(0, "library");
    }
    if path.is_empty() {
        return Response::error(400, "invalid reference format");
    }
    let repository = path.join("/");

    let seed = seed_of(&reference);
    let layers: Vec<(String, u64)> = (0..4 + seed % 4)
        .map(|index| {
            (
                format!("{:012x}", mix(seed, index) & 0xffff_ffff_ffff),
                2_000_000 + mix(seed, index + 100) % 60_000_000,
            )
        })
        .collect();
    let Some(((stuck, stuck_size), done)) = layers.split_last() else {
        return Response::error(400, "invalid reference format");
    };
    let megabytes =
        |bytes: u64| format!("{}.{:02}MB", bytes / 1_000_000, bytes % 1_000_000 / 10_000);
    let progress = |status: &str, id: &str, current: u64, total: u64| {
        let filled = usize::try_from(current.saturating_mul(50) / total.max(1)).unwrap_or(50);
        let bar = format!(
            "[{}>{}] {:>8}/{}",
            "=".repeat(filled.min(50)),
            " ".repeat(50 - filled.min(50)),
            megabytes(current),
            megabytes(total)
        );
        json!({"status": status, "progressDetail": {"current": current, "total": total}, "progress": bar, "id": id})
    };
    let plain =
        |status: String, id: &str| json!({"status": status, "progressDetail": {}, "id": id});

    let mut lines = vec![json!({"status": format!("Pulling from {repository}"), "id": tag})];
    for (id, _) in &layers {
        lines.push(plain("Pulling fs layer".into(), id));
    }
    // How far the last layer got moves with the clock, between 20% and 79%.
    let reached = stuck_size / 100 * (20 + mix(seed, now / 30) % 60);
    lines.push(progress("Downloading", stuck, reached / 2, *stuck_size));
    for (index, (id, size)) in done.iter().enumerate() {
        lines.push(progress("Downloading", id, size / 3, *size));
        lines.push(progress("Downloading", id, *size, *size));
        lines.push(plain("Verifying Checksum".into(), id));
        lines.push(plain("Download complete".into(), id));
        if index == 0 {
            lines.push(progress("Extracting", id, *size, *size));
            lines.push(plain("Pull complete".into(), id));
        }
    }
    lines.push(progress("Downloading", stuck, reached, *stuck_size));
    for seconds in (1..=5).rev() {
        let unit = if seconds == 1 { "second" } else { "seconds" };
        lines.push(plain(format!("Retrying in {seconds} {unit}"), stuck));
    }
    lines.push(progress("Downloading", stuck, reached, *stuck_size));

    let body: String = lines.iter().map(|line| format!("{line}\r\n")).collect();
    Response::new(200, "application/json", body).job(
        &format!("{repository}:{tag}"),
        "pulling",
        None,
    )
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
        _ => "Internal Server Error",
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
        Client, Container, DockerHost, Response, handle_client, id_created, mint_id, route,
    };
    use crate::config::LogFormat;
    use crate::events::EventLogger;
    use crate::persona::Persona;
    use crate::services::jupyter::{LOG_LIMIT, Recent};
    use serde_json::Value;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    const START: u64 = 1_800_000_000;

    fn client(made: &Recent<Container>, now: u64) -> Client<'_> {
        Client {
            peer: "198.51.100.7",
            now,
            made,
            host: DockerHost::new("web01".into(), false, Persona::default()),
        }
    }

    fn json(response: &Response) -> Value {
        serde_json::from_slice(&response.body).expect("JSON body")
    }

    fn create(made: &Recent<Container>, path: &str) -> String {
        let response = route(
            "POST",
            path,
            br#"{"Image":"xmrig/test","Cmd":["xmrig","-o","pool"]}"#,
            &client(made, START),
        );
        assert_eq!(response.status, 201);
        json(&response)["Id"].as_str().expect("id").to_string()
    }

    #[test]
    fn version_and_info_are_derived_from_the_persona_and_host() {
        let made = Recent::default();
        let left_persona = Persona::from_seed(b"docker-host-alpha");
        let right_persona = Persona::from_seed(b"docker-host-beta");
        let left = Client {
            peer: "198.51.100.7",
            now: START,
            made: &made,
            host: DockerHost::new("web01".into(), false, left_persona.clone()),
        };
        let right = Client {
            peer: "198.51.100.8",
            now: START,
            made: &made,
            host: DockerHost::new("db01".into(), true, right_persona.clone()),
        };
        let left_version = json(&route("GET", "/version", b"", &left));
        let right_version = json(&route("GET", "/version", b"", &right));
        assert_ne!(left_version, right_version);
        assert_eq!(left_version["KernelVersion"], left_persona.kernel);
        assert_eq!(right_version["KernelVersion"], right_persona.kernel);
        assert!(left_version["Components"][0]["Details"]["BuildTime"].is_string());

        let left_info = json(&route("GET", "/info", b"", &left));
        let right_info = json(&route("GET", "/info", b"", &right));
        assert_ne!(left_info["ID"], right_info["ID"]);
        assert_ne!(left_info["ID"], "owl-engine");
        assert_eq!(left_info["Name"], "web01");
        assert_eq!(right_info["Name"], "db01");
        assert_eq!(left_info["NCPU"], 2);
        assert_eq!(left_info["MemTotal"], 2_000_000_000u64);
        assert_eq!(right_info["NCPU"], 64);
        assert_eq!(right_info["MemTotal"], 549_755_813_888u64);
        assert_eq!(left_info["KernelVersion"], left_persona.kernel);
    }

    /// The stream and text of each frame of a multiplexed body.
    fn frames(mut body: &[u8]) -> Vec<(u8, String)> {
        let mut frames = Vec::new();
        while !body.is_empty() {
            let (header, rest) = body.split_at(8);
            let length = u32::from_be_bytes(header[4..].try_into().unwrap()) as usize;
            let (text, rest) = rest.split_at(length);
            frames.push((header[0], String::from_utf8(text.to_vec()).unwrap()));
            body = rest;
        }
        frames
    }

    #[test]
    fn ids_carry_their_creation_time_and_forged_ones_are_refused() {
        let id = mint_id("container", START);
        assert_eq!(id.len(), 64);
        assert!(id.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_eq!(id_created("container", &id), Some(START));
        assert_eq!(id_created("exec", &id), None);
        assert_ne!(id, mint_id("container", START));
        let last = if id.ends_with('0') { "1" } else { "0" };
        let forged = format!("{}{last}", &id[..63]);
        assert_eq!(id_created("container", &forged), None);
        for forged in [
            "",
            "owl-exec",
            "6f3a5b207c9d4b8e9f2a1c0d7e6b5a43",
            &"0".repeat(64),
            &"g".repeat(64),
            &"é".repeat(32),
            &id.to_uppercase(),
        ] {
            assert_eq!(id_created("container", forged), None, "{forged}");
        }
    }

    #[test]
    fn create_logs_container_image_command_and_environment() {
        let made = Recent::default();
        let response = route(
            "POST",
            "/v1.41/containers/create",
            br#"{"Image":"xmrig/test","Cmd":["xmrig","-o","pool"],"Env":["X=1"]}"#,
            &client(&made, START),
        );
        assert_eq!(response.status, 201);
        let (_, fields) = response.event.expect("create event");
        assert_eq!(fields["image"], Value::String("xmrig/test".into()));
        assert_eq!(fields["cmd"][0], "xmrig");
        assert_eq!(fields["env"][0], "X=1");
        let invalid = route("POST", "/containers/create", b"{", &client(&made, START));
        assert_eq!(invalid.status, 400);
    }

    #[test]
    fn create_and_exec_give_fresh_ids_with_and_without_a_version_prefix() {
        let made = Recent::default();
        let mut ids = Vec::new();
        for prefix in ["", "/v1.24", "/v1.41", "/v1.47"] {
            let id = create(
                &made,
                &format!("{prefix}/containers/create?name=box{}", ids.len()),
            );
            assert_eq!(id_created("container", &id), Some(START));
            let exec = route(
                "POST",
                &format!("{prefix}/containers/{id}/exec"),
                br#"{"Cmd":["id"]}"#,
                &client(&made, START + 5),
            );
            assert_eq!(exec.status, 201);
            assert_eq!(exec.fields["job_id"], id.as_str());
            let exec = json(&exec)["Id"].as_str().unwrap().to_string();
            assert_eq!(id_created("exec", &exec), Some(START + 5));

            let started = route(
                "POST",
                &format!("{prefix}/exec/{exec}/start"),
                br#"{"Detach":false,"Tty":false}"#,
                &client(&made, START + 6),
            );
            assert_eq!(started.status, 200);
            assert_eq!(started.fields["job_id"], exec.as_str());
            assert_eq!(started.fields["job_age_s"], 1);
            let output = frames(&started.body);
            assert_eq!(output.len(), 1);
            assert_eq!(output[0].0, 2);
            assert!(output[0].1.starts_with("OCI runtime exec failed"));
            let inspected = route(
                "GET",
                &format!("{prefix}/exec/{exec}/json"),
                b"",
                &client(&made, START + 7),
            );
            assert_eq!(json(&inspected)["Running"], false);
            assert_eq!(json(&inspected)["ExitCode"], 126);
            ids.extend([id, exec]);
        }
        let count = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), count);

        let client = client(&made, START);
        let forged = "a923ed8c79c84ac0b2a01f4e3d5c6b7a";
        for path in [
            format!("/exec/{forged}/start"),
            format!("/exec/{forged}/json"),
            "/exec/owl-exec/start".to_string(),
            format!("/containers/{forged}/exec"),
        ] {
            let method = if path.ends_with("json") {
                "GET"
            } else {
                "POST"
            };
            assert_eq!(route(method, &path, b"{}", &client).status, 404, "{path}");
        }
    }

    #[test]
    fn container_is_running_for_ever() {
        let made = Recent::default();
        let id = create(&made, "/v1.43/containers/create?name=miner");
        let short = &id[..12];
        for age in [0, 30, 86_400, 10_000_000] {
            let client = client(&made, START + age);
            for reference in [id.as_str(), short, "miner"] {
                let path = format!("/v1.43/containers/{reference}");
                assert_eq!(
                    route("POST", &format!("{path}/start"), b"", &client).status,
                    204
                );
                let response = route("GET", &format!("{path}/json"), b"", &client);
                assert_eq!(response.status, 200, "{reference}");
                assert_eq!(response.fields["job_id"], id.as_str());
                assert_eq!(response.fields["job_state"], "running");
                assert_eq!(response.fields["job_age_s"], age);
                let container = json(&response);
                assert_eq!(container["Id"], id.as_str());
                assert_eq!(container["Name"], "/miner");
                assert_eq!(container["State"]["Status"], "running");
                assert_eq!(container["State"]["Running"], true);
                assert!(
                    container["State"]["StartedAt"]
                        .as_str()
                        .unwrap()
                        .starts_with("2027-01-15T08:00:00.")
                );
                assert_eq!(container["Config"]["Image"], "xmrig/test");
                assert_eq!(container["Path"], "xmrig");
                assert_eq!(container["Args"][1], "pool");

                // Waiting answers at once and never with an exit status.
                let waited = route("POST", &format!("{path}/wait"), b"", &client);
                assert_eq!(waited.status, 200);
                assert_eq!(json(&waited)["StatusCode"], -1);
                assert_eq!(json(&waited)["Error"]["Message"], "context canceled");
            }
            let listed = json(&route("GET", "/containers/json", b"", &client));
            assert_eq!(listed.as_array().unwrap().len(), 1);
            assert_eq!(listed[0]["Id"], id.as_str());
            assert_eq!(listed[0]["State"], "running");
        }

        let other = Client {
            peer: "203.0.113.9",
            now: START,
            made: &made,
            host: DockerHost::new("web01".into(), false, Persona::default()),
        };
        assert_eq!(route("GET", "/containers/json", b"", &other).body, b"[]");
        // An id of ours still answers when nothing else is remembered of it.
        let forgotten = Recent::default();
        let path = format!("/containers/{id}/json");
        let container = json(&route("GET", &path, b"", &client(&forgotten, START + 9)));
        assert_eq!(container["State"]["Status"], "running");

        let client = client(&made, START);
        for reference in [
            "6f3a5b207c9d4b8e9f2a1c0d7e6b5a43",
            &id[..11],
            "nobody",
            &"0".repeat(64),
        ] {
            for (method, action) in [
                ("GET", "json"),
                ("GET", "logs"),
                ("POST", "wait"),
                ("POST", "start"),
            ] {
                let response = route(
                    method,
                    &format!("/containers/{reference}/{action}"),
                    b"",
                    &client,
                );
                assert_eq!(response.status, 404, "{reference} {action}");
                assert!(response.fields.is_empty());
            }
        }
    }

    #[test]
    fn container_logs_grow_with_its_age_and_stay_bounded() {
        let made = Recent::default();
        let id = create(&made, "/containers/create");
        let path = format!("/containers/{id}/logs?stdout=1&stderr=1");
        let logs = |age: u64| {
            let response = route("GET", &path, b"", &client(&made, START + age));
            assert_eq!(response.status, 200);
            assert_eq!(response.fields["job_age_s"], age);
            response.body
        };
        let sizes: Vec<usize> = [0, 3, 60, 600, 1_800].map(|age| logs(age).len()).to_vec();
        assert!(sizes[0] > 0);
        assert!(sizes.windows(2).all(|pair| pair[0] < pair[1]), "{sizes:?}");
        assert!(logs(600).starts_with(&logs(60)));
        assert_eq!(
            frames(&logs(0))[0],
            (1, "[init] starting entrypoint\n".to_string())
        );

        for age in [86_400, 10_000_000, u64::from(u32::MAX), u64::MAX - START] {
            let body = logs(age);
            assert!(body.len() <= LOG_LIMIT, "age {age}");
            assert!(body.len() > LOG_LIMIT / 2, "age {age}");
            let lines = frames(&body);
            assert!(
                lines
                    .iter()
                    .any(|(stream, text)| *stream == 2 && text.contains("retrying"))
            );
            assert!(
                lines
                    .iter()
                    .any(|(stream, text)| *stream == 1 && text.contains("% complete"))
            );
            assert!(
                lines
                    .iter()
                    .all(|(_, text)| !text.contains("100.0%") && !text.contains("100%"))
            );
        }
        assert_ne!(logs(86_400), logs(86_400 + 60));
    }

    #[test]
    fn pull_progresses_and_never_completes() {
        let made = Recent::default();
        for (path, repository, tag) in [
            (
                "/images/create?fromImage=alpine",
                "library/alpine",
                "latest",
            ),
            (
                "/v1.41/images/create?fromImage=xmrig%2Fxmrig&tag=6.21",
                "xmrig/xmrig",
                "6.21",
            ),
            (
                "/v1.43/images/create?fromImage=ghcr.io/owner/tool:v2",
                "owner/tool",
                "v2",
            ),
            (
                "/images/create?tag=1&fromImage=localhost:5000/a/b",
                "a/b",
                "1",
            ),
        ] {
            for now in [START, START + 45, START + 86_400] {
                let response = route("POST", path, b"", &client(&made, now));
                assert_eq!(response.status, 200);
                assert!(response.body.len() < 16 * 1024);
                assert_eq!(response.fields["job_id"], format!("{repository}:{tag}"));
                assert_eq!(response.fields["job_state"], "pulling");
                let text = String::from_utf8(response.body).unwrap();
                let lines: Vec<Value> = text
                    .lines()
                    .map(|line| serde_json::from_str(line).expect("JSON line"))
                    .collect();
                assert_eq!(lines[0]["status"], format!("Pulling from {repository}"));
                assert_eq!(lines[0]["id"], tag);
                let status =
                    |wanted: &str| lines.iter().filter(|line| line["status"] == wanted).count();
                let layers = status("Pulling fs layer");
                assert!((4..=7).contains(&layers));
                // Every layer but one arrives; that one is left mid-download.
                assert_eq!(status("Download complete"), layers - 1);
                assert_eq!(status("Pull complete"), 1);
                assert_eq!(status("Retrying in 1 second"), 1);
                let last = lines.last().unwrap();
                assert_eq!(last["status"], "Downloading");
                let detail = &last["progressDetail"];
                assert!(detail["current"].as_u64().unwrap() < detail["total"].as_u64().unwrap());
                assert!(
                    lines
                        .iter()
                        .all(|line| line["id"] != last["id"]
                            || line["status"] != "Download complete")
                );
                for done in ["Status:", "Digest:", "Downloaded newer image", "up to date"] {
                    assert!(!text.contains(done), "{done}");
                }
            }
        }
        // Nothing is listed afterwards, since nothing arrived.
        assert_eq!(
            route("GET", "/images/json", b"", &client(&made, START)).body,
            b"[]"
        );
        for path in [
            "/images/create",
            "/images/create?fromImage=",
            "/images/create?fromImage=%2F%2F",
        ] {
            assert_eq!(
                route("POST", path, b"", &client(&made, START)).status,
                400,
                "{path}"
            );
        }
    }

    #[test]
    fn garbage_requests_get_small_answers_and_no_panic() {
        let made = Recent::default();
        let id = create(&made, "/containers/create");
        let long = "a/".repeat(40_000);
        let wide = "é".repeat(5_000);
        let image = format!(
            "/images/create?fromImage={}&tag={}",
            "%".repeat(9_000),
            "é".repeat(900)
        );
        let named = format!("/containers/create?name={}", "%41".repeat(9_000));
        let prefix = format!("/containers/{}é/json", &id[..12]);
        let paths = [
            "",
            "/",
            "//",
            "?",
            "/v",
            "/v1.",
            "/v1.41",
            "/v1.41/",
            "/v1.41/v1.41/version",
            "/v.1/version",
            "/containers",
            "/containers/",
            "/containers//json",
            "/containers/json/json",
            "/containers/é/logs",
            "/containers/%/wait",
            "/containers/a/b/c/d",
            "/exec",
            "/exec//start",
            "/exec/é/start",
            "/exec/é/json",
            "/images/create?",
            "/images/create?fromImage",
            "/images/create?fromImage=%",
            "/images/create?fromImage=%zz%4",
            "/images/create?fromImage=@",
            "/images/create?fromImage=:",
            "/images/create?fromImage=a@&tag=:",
            "/images/create?=&&=&fromImage=a:b:c/d@e",
            "\u{0}",
            image.as_str(),
            named.as_str(),
            prefix.as_str(),
            long.as_str(),
            wide.as_str(),
        ];
        let huge = format!(
            r#"{{"Image":"{0}","Cmd":["{0}","{0}"]}}"#,
            "\\u0001".repeat(20_000)
        );
        let bodies: [&[u8]; 6] = [b"", b"{", b"[]", b"null", b"\xff\xfe", huge.as_bytes()];
        for now in [0, START, u64::MAX] {
            let client = client(&made, now);
            for method in ["GET", "POST", "DELETE", "HEAD", ""] {
                for path in paths {
                    for body in bodies {
                        let response = route(method, path, body, &client);
                        assert!(response.body.len() < 64 * 1024, "{method} {path}");
                    }
                }
            }
        }
        // The list stays small however much one client creates.
        let client = client(&made, START);
        for _ in 0..200 {
            route("POST", "/containers/create", huge.as_bytes(), &client);
        }
        let listed = route("GET", "/containers/json", b"", &client);
        assert_eq!(listed.status, 200);
        assert!(listed.body.len() < 64 * 1024);
        let id = json(&listed)[0]["Id"].as_str().unwrap().to_string();
        let inspected = route("GET", &format!("/containers/{id}/json"), b"", &client);
        assert!(inspected.body.len() < 64 * 1024);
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
            let made = Recent::default();
            let (stream, peer) = listener.accept().await.unwrap();
            let host = DockerHost::new("web01".into(), false, Persona::default());
            handle_client(stream, peer, events, &made, &host)
                .await
                .unwrap();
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
        let (_, answer) = response.split_once("\r\n\r\n").unwrap();
        let answer: Value = serde_json::from_str(answer).unwrap();
        let id = answer["Id"].as_str().unwrap();
        assert!(id_created("container", id).is_some());
        let events = std::fs::read_to_string(&log_path).unwrap();
        let events: Vec<Value> = events
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let request = events
            .iter()
            .find(|event| event["event_type"] == "docker_request")
            .unwrap();
        assert_eq!(request["job_id"], id);
        assert_eq!(request["job_state"], "created");
        assert_eq!(request["job_age_s"], 0);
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
