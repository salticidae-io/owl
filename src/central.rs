//! Central policy: per-address rules that owl polls from a URL, signed with
//! Ed25519 so that whoever can write to where the document is stored cannot
//! change what owl does unless they also hold the signing key.
//!
//! A rule matches an address or CIDR and can:
//! - tag: add labels to every event from the address (`ip_tags`, `ip_rules`);
//! - ignore: drop its events instead of logging them;
//! - block or tarpit its TCP connections (and drop its UDP datagrams);
//! - force or suppress prompt-injection payloads, overriding the rate.
//!
//! Besides rules, the document designates the sensors that run the AI tarpit
//! (see `crate::lures::maze`): it is off on every sensor the document does not name,
//! and there is no way to turn it on for all of them at once.
//!
//! The document is an envelope `{"payload": "<base64>", "signature":
//! "<base64>"}` whose payload is the JSON policy (see [`Document`]). A
//! document is only installed when its signature verifies, it parses and
//! every rule is valid, and its serial is not lower than the one in force;
//! otherwise the last good policy stays. The last good envelope is cached on
//! disk and loaded at startup, so a restart keeps the policy (and the serial
//! floor) without waiting for the network.

use crate::config::CentralConfig;
use crate::events::EventLogger;
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

/// Largest policy document accepted, in bytes.
const MAX_DOCUMENT_BYTES: usize = 4 * 1024 * 1024;
const MAX_RULES: usize = 20_000;
const MAX_TAGS_PER_RULE: usize = 8;
const MAX_TAG_LEN: usize = 64;
const MAX_ID_LEN: usize = 64;
/// How long a tarpitted connection is held open.
const TARPIT_HOLD: Duration = Duration::from_secs(600);
/// Tarpitted connections held at once; more are closed like a block.
const MAX_TARPITS: usize = 256;
/// Bytes read (and discarded) from a tarpitted connection before it is closed.
const MAX_TARPIT_BYTES: u64 = 64 * 1024;
/// Sensors one `ai_tarpit` section may name.
const MAX_TARPIT_SENSORS: usize = 256;
/// Longest a maze page may be drawn out, and the default.
const MAX_PAGE_DELAY_MS: u64 = 60_000;
const DEFAULT_PAGE_DELAY_MS: u64 = 8_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Connection {
    /// Close the connection without a word.
    Block,
    /// Hold the connection open, read and discard what arrives, never answer.
    Tarpit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Injection {
    /// Serve a payload on every eligible response, whatever the rate.
    Force,
    /// Never serve a payload.
    Suppress,
}

/// The signed policy document.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Document {
    /// Format version; only 1 is understood.
    pub version: u32,
    /// Increases with every published change; owl never goes back to a lower one.
    pub serial: u64,
    /// When the document was signed, Unix seconds. Informational.
    #[serde(default, rename = "issued_at")]
    _issued_at: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    pub rules: Vec<RuleSpec>,
    /// Sensors that run the AI tarpit; absent or empty means none.
    #[serde(default)]
    pub ai_tarpit: Option<AiTarpitSpec>,
}

/// Where the AI tarpit runs and how slowly it serves.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiTarpitSpec {
    /// Sensor hostnames, each named explicitly.
    pub sensors: Vec<String>,
    /// How long each maze page takes to arrive, in milliseconds (0-60000).
    #[serde(default)]
    pub page_delay_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    /// Stable identifier, logged in `ip_rules`.
    pub id: String,
    /// An address or CIDR, IPv4 or IPv6.
    pub cidr: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub ignore: bool,
    #[serde(default)]
    pub connection: Option<Connection>,
    #[serde(default)]
    pub injection: Option<Injection>,
    /// Sensor hostnames the rule applies to; empty means all.
    #[serde(default)]
    pub sensors: Vec<String>,
    /// Unix seconds after which the rule no longer applies.
    #[serde(default)]
    pub expires_at: Option<u64>,
    /// Free text for people; owl ignores it.
    #[serde(default, rename = "note")]
    _note: Option<serde::de::IgnoredAny>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Net {
    address: IpAddr,
    prefix: u8,
}

impl Net {
    fn parse(text: &str) -> Result<Self, String> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let address: IpAddr = address
            .parse()
            .map_err(|_| format!("invalid address in {text:?}"))?;
        let address = address.to_canonical();
        let max = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(prefix) => prefix
                .parse::<u8>()
                .ok()
                .filter(|prefix| *prefix <= max)
                .ok_or_else(|| format!("invalid prefix length in {text:?}"))?,
        };
        Ok(Self { address, prefix })
    }

    fn contains(&self, address: IpAddr) -> bool {
        match (self.address, address.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(address)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(net) & mask == u32::from(address) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(address)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(address) & mask
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
struct Rule {
    id: String,
    net: Net,
    tags: Vec<String>,
    ignore: bool,
    connection: Option<Connection>,
    injection: Option<Injection>,
    expires_at: Option<u64>,
}

/// The rules in force for this sensor, most specific prefix first.
#[derive(Debug, Default)]
pub struct RuleSet {
    serial: u64,
    rules: Vec<Rule>,
    /// Set when the document names this sensor for the AI tarpit.
    ai_tarpit: Option<Duration>,
}

impl RuleSet {
    /// Checks a document and keeps the rules that apply to `hostname`.
    fn from_document(document: Document, hostname: &str) -> Result<Self, String> {
        if document.version != 1 {
            return Err(format!("unsupported policy version {}", document.version));
        }
        if document.rules.len() > MAX_RULES {
            return Err(format!("more than {MAX_RULES} rules"));
        }
        let mut rules = Vec::new();
        for spec in document.rules {
            let context = |error: String| format!("rule {:?}: {error}", spec.id);
            if spec.id.is_empty() || spec.id.len() > MAX_ID_LEN || !spec.id.bytes().all(label_byte)
            {
                return Err(context("id must be 1-64 of [A-Za-z0-9._:-]".into()));
            }
            let net = Net::parse(&spec.cidr).map_err(context)?;
            if spec.tags.len() > MAX_TAGS_PER_RULE
                || spec.tags.iter().any(|tag| {
                    tag.is_empty() || tag.len() > MAX_TAG_LEN || !tag.bytes().all(label_byte)
                })
            {
                return Err(context(format!(
                    "at most {MAX_TAGS_PER_RULE} tags, each 1-{MAX_TAG_LEN} of [A-Za-z0-9._:-]"
                )));
            }
            if spec.tags.is_empty()
                && !spec.ignore
                && spec.connection.is_none()
                && spec.injection.is_none()
            {
                return Err(context("does nothing: give tags or an action".into()));
            }
            if !spec.sensors.is_empty() && !spec.sensors.iter().any(|sensor| sensor == hostname) {
                continue;
            }
            rules.push(Rule {
                id: spec.id,
                net,
                tags: spec.tags,
                ignore: spec.ignore,
                connection: spec.connection,
                injection: spec.injection,
                expires_at: spec.expires_at,
            });
        }
        rules.sort_by_key(|rule| std::cmp::Reverse(rule.net.prefix));
        let ai_tarpit = match document.ai_tarpit {
            None => None,
            Some(spec) => {
                if spec.sensors.len() > MAX_TARPIT_SENSORS
                    || spec.sensors.iter().any(|sensor| {
                        sensor.is_empty() || sensor.len() > 253 || !sensor.bytes().all(label_byte)
                    })
                {
                    return Err(format!(
                        "ai_tarpit: at most {MAX_TARPIT_SENSORS} sensor hostnames of [A-Za-z0-9._:-]"
                    ));
                }
                let delay = spec.page_delay_ms.unwrap_or(DEFAULT_PAGE_DELAY_MS);
                if delay > MAX_PAGE_DELAY_MS {
                    return Err(format!(
                        "ai_tarpit: page_delay_ms must be at most {MAX_PAGE_DELAY_MS}"
                    ));
                }
                (!hostname.is_empty() && spec.sensors.iter().any(|sensor| sensor == hostname))
                    .then(|| Duration::from_millis(delay))
            }
        };
        Ok(Self {
            serial: document.serial,
            rules,
            ai_tarpit,
        })
    }
}

fn label_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-')
}

/// What the rules say about one address.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub tags: Vec<String>,
    pub rules: Vec<String>,
    pub ignore: bool,
    pub connection: Option<Connection>,
    pub injection: Option<Injection>,
}

impl Verdict {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

/// The policy in force, shared by every service.
#[derive(Clone)]
pub struct Policy {
    rules: Arc<RwLock<Arc<RuleSet>>>,
    hostname: Arc<str>,
    tarpits: Arc<Semaphore>,
    maze: Arc<crate::lures::maze::Maze>,
}

impl Policy {
    pub fn new(hostname: &str) -> Self {
        Self {
            rules: Arc::new(RwLock::new(Arc::new(RuleSet::default()))),
            hostname: Arc::from(hostname),
            tarpits: Arc::new(Semaphore::new(MAX_TARPITS)),
            maze: Arc::new(crate::lures::maze::Maze::new(hostname)),
        }
    }

    /// The AI tarpit, when the policy in force names this sensor for it.
    pub fn ai_tarpit(&self) -> Option<crate::lures::maze::Active> {
        self.current()
            .ai_tarpit
            .map(|page_delay| crate::lures::maze::Active {
                maze: self.maze.clone(),
                page_delay,
            })
    }

    fn current(&self) -> Arc<RuleSet> {
        self.rules.read().map_or_else(
            |poisoned| poisoned.into_inner().clone(),
            |rules| rules.clone(),
        )
    }

    pub fn serial(&self) -> u64 {
        self.current().serial
    }

    pub fn verdict(&self, address: IpAddr) -> Verdict {
        self.verdict_at(address, unix_now())
    }

    fn verdict_at(&self, address: IpAddr, now: u64) -> Verdict {
        let rules = self.current();
        let mut verdict = Verdict::default();
        let mut tags = BTreeSet::new();
        // Most specific first: the first rule to set an exclusive action wins.
        for rule in rules.rules.iter().filter(|rule| {
            rule.net.contains(address) && rule.expires_at.is_none_or(|expires| now < expires)
        }) {
            verdict.rules.push(rule.id.clone());
            tags.extend(rule.tags.iter().cloned());
            verdict.ignore |= rule.ignore;
            verdict.connection = verdict.connection.or(rule.connection);
            verdict.injection = verdict.injection.or(rule.injection);
        }
        verdict.tags = tags.into_iter().collect();
        verdict
    }

    /// Verifies and installs a signed envelope. Returns the installed serial,
    /// or `None` when the document is the one already in force.
    pub fn install(&self, envelope: &[u8], public_key: &[u8]) -> Result<Option<u64>, String> {
        let document = open_envelope(envelope, public_key)?;
        let set = RuleSet::from_document(document, &self.hostname)?;
        let mut current = self
            .rules
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if set.serial < current.serial {
            return Err(format!(
                "serial {} is older than the policy in force ({})",
                set.serial, current.serial
            ));
        }
        if set.serial == current.serial && current.serial != 0 {
            return Ok(None);
        }
        let serial = set.serial;
        *current = Arc::new(set);
        Ok(Some(serial))
    }

    /// Fields to add to an event from `peer` (`ip:port` or a bare address),
    /// or `None` when its events are to be dropped.
    pub fn annotate(&self, peer: &str, fields: &mut Map<String, Value>) -> Option<()> {
        let Some(address) = peer_address(peer) else {
            return Some(());
        };
        let verdict = self.verdict(address);
        if verdict.ignore {
            return None;
        }
        if !verdict.is_empty() {
            fields.insert("ip_tags".into(), Value::from(verdict.tags));
            fields.insert("ip_rules".into(), Value::from(verdict.rules));
        }
        Some(())
    }

    /// Whether a datagram from `peer` is handled at all.
    pub fn admits_datagram(&self, peer: SocketAddr) -> bool {
        self.verdict(peer.ip()).connection.is_none()
    }
}

fn peer_address(peer: &str) -> Option<IpAddr> {
    peer.parse::<SocketAddr>()
        .map(|address| address.ip())
        .or_else(|_| peer.parse::<IpAddr>())
        .ok()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    payload: String,
    signature: String,
}

fn open_envelope(envelope: &[u8], public_key: &[u8]) -> Result<Document, String> {
    if envelope.len() > MAX_DOCUMENT_BYTES {
        return Err("policy document too large".into());
    }
    let envelope: Envelope =
        serde_json::from_slice(envelope).map_err(|error| format!("bad envelope: {error}"))?;
    let payload = base64_decode(&envelope.payload).ok_or("payload is not base64")?;
    let signature = base64_decode(&envelope.signature).ok_or("signature is not base64")?;
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(&payload, &signature)
        .map_err(|_| "signature does not verify".to_string())?;
    serde_json::from_slice(&payload).map_err(|error| format!("bad policy: {error}"))
}

/// Standard base64, padding optional, whitespace ignored.
pub(crate) fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut output = Vec::with_capacity(text.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0;
    let mut padding = false;
    for byte in text.bytes().filter(|byte| !byte.is_ascii_whitespace()) {
        if byte == b'=' {
            padding = true;
            continue;
        }
        if padding {
            return None;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    (bits < 6).then_some(output)
}

/// Decodes the configured public key: base64 of the 32-byte Ed25519 key.
pub(crate) fn parse_public_key(text: &str) -> Result<Vec<u8>, String> {
    base64_decode(text)
        .filter(|key| key.len() == 32)
        .ok_or_else(|| "central public key must be base64 of a 32-byte Ed25519 key".into())
}

/// Decides what happens to a new TCP connection. Returns the stream when the
/// service should handle it; otherwise closes it or tarpits it in the
/// background and records what was done.
pub fn admit(
    events: &EventLogger,
    service: &'static str,
    stream: TcpStream,
    peer: SocketAddr,
) -> Option<TcpStream> {
    let Some(policy) = events.policy() else {
        return Some(stream);
    };
    let verdict = policy.verdict(peer.ip());
    let Some(connection) = verdict.connection else {
        return Some(stream);
    };
    let tarpit = (connection == Connection::Tarpit)
        .then(|| policy.tarpits.clone().try_acquire_owned().ok())
        .flatten();
    let events = events.clone();
    match tarpit {
        None => {
            drop(stream);
            record_action(&events, service, peer, "block", 0, 0);
        }
        Some(permit) => {
            tokio::spawn(async move {
                let _permit = permit;
                let started = Instant::now();
                let received = hold(stream, TARPIT_HOLD).await;
                let held = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                record_action(&events, service, peer, "tarpit", held, received);
            });
        }
    }
    None
}

/// Reads and discards until the peer closes, the byte budget runs out or
/// `limit` passes. Returns the bytes received.
async fn hold(mut stream: TcpStream, limit: Duration) -> u64 {
    let deadline = tokio::time::Instant::now() + limit;
    let mut received = 0u64;
    let mut buffer = [0u8; 4096];
    while received < MAX_TARPIT_BYTES {
        match tokio::time::timeout_at(deadline, stream.read(&mut buffer)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(length)) => received += length as u64,
        }
    }
    let _ = stream.shutdown().await;
    received
}

fn record_action(
    events: &EventLogger,
    service: &str,
    peer: SocketAddr,
    action: &str,
    held_ms: u64,
    received: u64,
) {
    let mut fields = Map::from_iter([
        ("service".to_string(), Value::from(service)),
        ("ip_action".to_string(), Value::from(action)),
    ]);
    if action == "tarpit" {
        fields.insert("duration_ms".into(), Value::from(held_ms));
        fields.insert("bytes_received".into(), Value::from(received));
    }
    let kind = if action == "tarpit" {
        "connection_tarpitted"
    } else {
        "connection_blocked"
    };
    events.record_with(
        kind,
        &peer.to_string(),
        None,
        Some(&format!(
            "{service} connection {action}ed by central policy"
        )),
        fields,
    );
}

/// Loads the cached policy, then polls the URL in a background thread.
pub fn start(policy: &Policy, config: &CentralConfig) {
    let key = config.public_key.clone();
    match std::fs::read(&config.cache) {
        Ok(cached) => match policy.install(&cached, &key) {
            Ok(serial) => log::info!(
                "loaded cached central policy serial {}",
                serial.unwrap_or(policy.serial())
            ),
            Err(error) => log::warn!(
                "ignoring cached central policy {}: {error}",
                config.cache.display()
            ),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => log::warn!(
            "cannot read cached central policy {}: {error}",
            config.cache.display()
        ),
    }
    let policy = policy.clone();
    let config = config.clone();
    std::thread::spawn(move || {
        let mut last_error = String::new();
        loop {
            let outcome = fetch(&config.url).and_then(|body| {
                policy
                    .install(&body, &config.public_key)
                    .map(|serial| (serial, body))
            });
            match outcome {
                Ok((Some(serial), body)) => {
                    last_error.clear();
                    log::info!("installed central policy serial {serial}");
                    if let Err(error) = write_cache(&config.cache, &body) {
                        log::warn!(
                            "cannot cache central policy at {}: {error}",
                            config.cache.display()
                        );
                    }
                }
                Ok((None, _)) => last_error.clear(),
                Err(error) => {
                    // Log a failure once, not on every poll.
                    if error != last_error {
                        log::warn!(
                            "central policy from {}: {error}; keeping serial {}",
                            config.url,
                            policy.serial()
                        );
                        last_error = error;
                    }
                }
            }
            std::thread::sleep(config.interval);
        }
    });
}

fn write_cache(path: &Path, body: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension("tmp");
    std::fs::write(&temporary, body)?;
    std::fs::rename(&temporary, path)
}

/// Fetches the document: `https://`, `http://` or `file:` (a local path).
fn fetch(url: &str) -> Result<Vec<u8>, String> {
    if let Some(path) = url.strip_prefix("file:") {
        let mut body = Vec::new();
        std::fs::File::open(path)
            .and_then(|file| {
                file.take(MAX_DOCUMENT_BYTES as u64 + 1)
                    .read_to_end(&mut body)
            })
            .map_err(|error| error.to_string())?;
        return Ok(body);
    }
    crate::events::http_get(url, MAX_DOCUMENT_BYTES).map_err(|error| error.to_string())
}

/// Reads an HTTP/1.1 response: status, headers, then a body sent with
/// Content-Length, chunked, or until the connection closes. Refuses bodies
/// over `limit` bytes and statuses outside 2xx.
pub(crate) fn read_http_response(stream: impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let status = line
        .split_ascii_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status line"))?;
    if !(200..300).contains(&status) {
        return Err(io::Error::other(format!("HTTP status {status}")));
    }
    let mut length = None;
    let mut chunked = false;
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "headers ended early",
            ));
        }
        let header = line.trim_end();
        if header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                length = value.parse::<usize>().ok();
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                chunked = value.to_ascii_lowercase().contains("chunked");
            }
        }
    }
    let too_large = || io::Error::new(io::ErrorKind::InvalidData, "response body too large");
    let mut body = Vec::new();
    if chunked {
        loop {
            line.clear();
            reader.read_line(&mut line)?;
            let size = usize::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
            if size == 0 {
                break;
            }
            let Some(next_len) = body.len().checked_add(size) else {
                return Err(too_large());
            };
            if next_len > limit {
                return Err(too_large());
            }
            let start = body.len();
            body.resize(next_len, 0);
            reader.read_exact(&mut body[start..])?;
            line.clear();
            reader.read_line(&mut line)?;
        }
    } else if let Some(length) = length {
        if length > limit {
            return Err(too_large());
        }
        body.resize(length, 0);
        reader.read_exact(&mut body)?;
    } else {
        reader.take(limit as u64 + 1).read_to_end(&mut body)?;
        if body.len() > limit {
            return Err(too_large());
        }
    }
    Ok(body)
}

/// `owl-policy`: key generation, signing and verification for operators.
pub fn tool(args: &[String]) -> Result<(), String> {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let usage = "usage: owl-policy keygen PRIVATE_KEY_FILE\n       owl-policy sign PRIVATE_KEY_FILE POLICY.json > envelope.json\n       owl-policy verify PUBLIC_KEY_BASE64 ENVELOPE.json [HOSTNAME]";
    let read = |path: &String| std::fs::read(path).map_err(|error| format!("{path}: {error}"));
    let load_key = |path: &String| -> Result<Ed25519KeyPair, String> {
        let text = String::from_utf8(read(path)?).map_err(|_| format!("{path}: not text"))?;
        let der = base64_decode(text.trim()).ok_or(format!("{path}: not base64"))?;
        Ed25519KeyPair::from_pkcs8(&der).map_err(|_| format!("{path}: not an Ed25519 PKCS#8 key"))
    };
    match args {
        [command, path] if command == "keygen" => {
            if Path::new(path).exists() {
                return Err(format!("{path} exists; not overwriting"));
            }
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
                .map_err(|_| "key generation failed")?;
            let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| "bad key")?;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode_0600()
                .open(path)
                .map_err(|error| format!("{path}: {error}"))?;
            writeln!(
                file,
                "{}",
                crate::services::web::base64_encode(pkcs8.as_ref())
            )
            .map_err(|error| format!("{path}: {error}"))?;
            println!(
                "{}",
                crate::services::web::base64_encode(pair.public_key().as_ref())
            );
            eprintln!("private key (PKCS#8, base64) written to {path}; public key above");
            Ok(())
        }
        [command, key, policy] if command == "sign" => {
            let pair = load_key(key)?;
            let payload = read(policy)?;
            let document: Document =
                serde_json::from_slice(&payload).map_err(|error| format!("{policy}: {error}"))?;
            RuleSet::from_document(document, "")?;
            let signature = pair.sign(&payload);
            println!(
                "{}",
                serde_json::json!({
                    "payload": crate::services::web::base64_encode(&payload),
                    "signature": crate::services::web::base64_encode(signature.as_ref()),
                })
            );
            Ok(())
        }
        [command, key, envelope, rest @ ..] if command == "verify" && rest.len() <= 1 => {
            let key = parse_public_key(key)?;
            let policy = Policy::new(rest.first().map_or("", String::as_str));
            let serial = policy.install(&read(envelope)?, &key)?;
            let rules = policy.current().rules.len();
            let tarpit = policy.ai_tarpit().map_or(String::new(), |active| {
                format!(
                    "; AI tarpit on, {} ms per page",
                    active.page_delay.as_millis()
                )
            });
            println!(
                "ok: serial {}, {rules} rule(s) apply{}{tarpit}",
                serial.unwrap_or(0),
                rest.first()
                    .map_or(String::new(), |host| format!(" to {host}"))
            );
            Ok(())
        }
        _ => Err(usage.into()),
    }
}

trait CreateMode {
    fn mode_0600(&mut self) -> &mut Self;
}

impl CreateMode for std::fs::OpenOptions {
    fn mode_0600(&mut self) -> &mut Self {
        use std::os::unix::fs::OpenOptionsExt;
        self.mode(0o600)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::json;

    fn key_pair() -> Ed25519KeyPair {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
    }

    fn sign(pair: &Ed25519KeyPair, document: &Value) -> Vec<u8> {
        let payload = document.to_string().into_bytes();
        json!({
            "payload": crate::services::web::base64_encode(&payload),
            "signature": crate::services::web::base64_encode(pair.sign(&payload).as_ref()),
        })
        .to_string()
        .into_bytes()
    }

    fn document(serial: u64, rules: Value) -> Value {
        json!({"version": 1, "serial": serial, "rules": rules})
    }

    #[test]
    fn cidrs_match_v4_v6_and_mapped_addresses() {
        let net = Net::parse("203.0.113.0/24").unwrap();
        assert!(net.contains("203.0.113.77".parse().unwrap()));
        assert!(net.contains("::ffff:203.0.113.77".parse().unwrap()));
        assert!(!net.contains("203.0.114.1".parse().unwrap()));
        assert!(
            Net::parse("0.0.0.0/0")
                .unwrap()
                .contains("8.8.8.8".parse().unwrap())
        );
        let v6 = Net::parse("2001:db8::/32").unwrap();
        assert!(v6.contains("2001:db8:1::5".parse().unwrap()));
        assert!(!v6.contains("203.0.113.77".parse().unwrap()));
        assert!(
            Net::parse("198.51.100.7")
                .unwrap()
                .contains("198.51.100.7".parse().unwrap())
        );
        for bad in ["203.0.113.0/33", "nope", "2001:db8::/129", "1.2.3.4/"] {
            assert!(Net::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn signed_policy_installs_and_most_specific_rule_wins() {
        let pair = key_pair();
        let policy = Policy::new("sin-cntrl-hp");
        let rules = json!([
            {"id": "wide", "cidr": "203.0.113.0/24", "tags": ["campaign-x"], "connection": "block", "injection": "suppress"},
            {"id": "narrow", "cidr": "203.0.113.7/32", "tags": ["case-1"], "connection": "tarpit"},
            {"id": "elsewhere", "cidr": "203.0.113.7", "tags": ["other"], "sensors": ["iad-cntrl-hp"]},
            {"id": "expired", "cidr": "203.0.113.7", "ignore": true, "expires_at": 1000},
        ]);
        let installed = policy
            .install(
                &sign(&pair, &document(5, rules)),
                pair.public_key().as_ref(),
            )
            .unwrap();
        assert_eq!(installed, Some(5));

        let verdict = policy.verdict_at("203.0.113.7".parse().unwrap(), 2000);
        assert_eq!(verdict.rules, ["narrow", "wide"]);
        assert_eq!(verdict.tags, ["campaign-x", "case-1"]);
        assert_eq!(verdict.connection, Some(Connection::Tarpit));
        assert_eq!(verdict.injection, Some(Injection::Suppress));
        assert!(!verdict.ignore);

        let before_expiry = policy.verdict_at("203.0.113.7".parse().unwrap(), 999);
        assert!(before_expiry.ignore);
        assert!(policy.verdict("198.51.100.1".parse().unwrap()).is_empty());

        let mut fields = Map::new();
        assert!(policy.annotate("203.0.113.9:4444", &mut fields).is_some());
        assert_eq!(fields["ip_tags"], json!(["campaign-x"]));
        assert_eq!(fields["ip_rules"], json!(["wide"]));
    }

    #[test]
    fn bad_signatures_old_serials_and_invalid_rules_are_refused() {
        let pair = key_pair();
        let other = key_pair();
        let key = pair.public_key().as_ref().to_vec();
        let policy = Policy::new("h");
        let good = |serial| {
            sign(
                &pair,
                &document(
                    serial,
                    json!([{"id": "a", "cidr": "192.0.2.1", "ignore": true}]),
                ),
            )
        };
        assert_eq!(policy.install(&good(10), &key), Ok(Some(10)));
        assert_eq!(policy.install(&good(10), &key), Ok(None));
        assert!(
            policy
                .install(&good(9), &key)
                .unwrap_err()
                .contains("older")
        );

        let forged = sign(&other, &document(11, json!([])));
        assert!(
            policy
                .install(&forged, &key)
                .unwrap_err()
                .contains("signature")
        );

        let mut tampered: Value = serde_json::from_slice(&good(12)).unwrap();
        tampered["payload"] = Value::from(crate::services::web::base64_encode(
            document(12, json!([])).to_string().as_bytes(),
        ));
        assert!(
            policy
                .install(tampered.to_string().as_bytes(), &key)
                .unwrap_err()
                .contains("signature")
        );

        for rules in [
            json!([{"id": "a", "cidr": "192.0.2.0/40", "ignore": true}]),
            json!([{"id": "bad id", "cidr": "192.0.2.1", "ignore": true}]),
            json!([{"id": "a", "cidr": "192.0.2.1"}]),
            json!([{"id": "a", "cidr": "192.0.2.1", "tags": ["has space"]}]),
            json!([{"id": "a", "cidr": "192.0.2.1", "connection": "explode"}]),
            json!([{"id": "a", "cidr": "192.0.2.1", "ignore": true, "surprise": 1}]),
        ] {
            assert!(
                policy
                    .install(&sign(&pair, &document(20, rules.clone())), &key)
                    .is_err(),
                "{rules}"
            );
        }
        assert_eq!(policy.serial(), 10);
        assert!(policy.verdict("192.0.2.1".parse().unwrap()).ignore);
    }

    #[test]
    fn base64_round_trips_and_rejects_garbage() {
        for input in [&b""[..], b"f", b"fo", b"foo", b"foob", b"\x00\xff\x10"] {
            let encoded = crate::services::web::base64_encode(input);
            assert_eq!(base64_decode(&encoded).unwrap(), input);
        }
        assert!(base64_decode("a$b").is_none());
        assert!(base64_decode("ab=c").is_none());
        assert!(parse_public_key("AAAA").is_err());
    }

    #[test]
    fn http_responses_are_read_by_length_chunks_or_close() {
        let by_length = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        assert_eq!(read_http_response(&by_length[..], 100).unwrap(), b"hello");
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2;x=y\r\nlo\r\n0\r\n\r\n";
        assert_eq!(read_http_response(&chunked[..], 100).unwrap(), b"hello");
        let close = b"HTTP/1.0 200 OK\r\n\r\nhello";
        assert_eq!(read_http_response(&close[..], 100).unwrap(), b"hello");
        assert!(read_http_response(&b"HTTP/1.1 404 Not Found\r\n\r\n"[..], 100).is_err());
        assert!(read_http_response(&by_length[..], 4).is_err());
        assert!(read_http_response(&close[..], 4).is_err());
    }

    #[tokio::test]
    async fn blocked_connections_are_closed_and_recorded() {
        let path = std::env::temp_dir().join(format!("owl-central-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let pair = key_pair();
        let policy = Policy::new("h");
        let rules = json!([
            {"id": "b", "cidr": "127.0.0.1", "connection": "block", "tags": ["t"]},
            {"id": "tag-only", "cidr": "127.0.0.2", "tags": ["watch"]},
        ]);
        policy
            .install(
                &sign(&pair, &document(1, rules)),
                pair.public_key().as_ref(),
            )
            .unwrap();
        let events = EventLogger::new(
            Some(&path),
            crate::config::LogFormat::Vector,
            "h".into(),
            None,
            None,
        )
        .unwrap()
        .with_policy(policy);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let mut buffer = Vec::new();
            stream.read_to_end(&mut buffer).await.map(|_| buffer)
        });
        let (stream, peer) = listener.accept().await.unwrap();
        assert!(admit(&events, "rdp", stream, peer).is_none());
        // A rule without a connection action lets the connection through.
        let tagged = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tagged_address = tagged.local_addr().unwrap();
        let _caller = TcpStream::connect(tagged_address).await.unwrap();
        let (stream, _) = tagged.accept().await.unwrap();
        let from_tagged: SocketAddr = "127.0.0.2:5000".parse().unwrap();
        assert!(admit(&events, "rdp", stream, from_tagged).is_some());
        let (stream, _) = {
            let _other = TcpStream::connect(tagged_address).await.unwrap();
            tagged.accept().await.unwrap()
        };
        let unlisted: SocketAddr = "198.51.100.1:5000".parse().unwrap();
        assert!(admit(&events, "rdp", stream, unlisted).is_some());
        let read = client.await.unwrap();
        assert!(read.is_err() || read.unwrap().is_empty());

        let event: Value = serde_json::from_str(
            std::fs::read_to_string(&path)
                .unwrap()
                .lines()
                .next()
                .unwrap(),
        )
        .unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(event["event_type"], "connection_blocked");
        assert_eq!(event["service"], "rdp");
        assert_eq!(event["ip_action"], "block");
        assert_eq!(event["ip_tags"], json!(["t"]));
    }

    #[tokio::test]
    async fn tarpit_holds_reads_and_lets_go() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream.write_all(b"SSH-2.0-scanner\r\n").await.unwrap();
            let mut buffer = Vec::new();
            let _ = stream.read_to_end(&mut buffer).await;
            buffer
        });
        let (stream, _) = listener.accept().await.unwrap();
        let started = Instant::now();
        let received = hold(stream, Duration::from_millis(300)).await;
        assert!(started.elapsed() >= Duration::from_millis(250));
        assert_eq!(received, 17);
        assert!(client.await.unwrap().is_empty(), "a tarpit never answers");
    }

    #[test]
    fn ignored_addresses_log_nothing_and_file_urls_fetch() {
        let dir = std::env::temp_dir().join(format!("owl-central-ignore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pair = key_pair();
        let envelope = dir.join("policy.json");
        std::fs::write(
            &envelope,
            sign(
                &pair,
                &document(
                    2,
                    json!([{"id": "own-scanner", "cidr": "192.0.2.0/28", "ignore": true}]),
                ),
            ),
        )
        .unwrap();
        let body = fetch(&format!("file:{}", envelope.display())).unwrap();
        let policy = Policy::new("h");
        policy.install(&body, pair.public_key().as_ref()).unwrap();

        let log = dir.join("events.jsonl");
        let events = EventLogger::new(
            Some(&log),
            crate::config::LogFormat::Vector,
            "h".into(),
            None,
            None,
        )
        .unwrap()
        .with_policy(policy);
        events.record("ssh_connect", "192.0.2.5:4000", None, None);
        events.record("ssh_connect", "198.51.100.5:4000", None, None);
        assert!(
            events.admits_datagram("192.0.2.5:53".parse().unwrap()),
            "ignore is not a block"
        );
        let logged = std::fs::read_to_string(&log).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(logged.lines().count(), 1);
        assert!(logged.contains("198.51.100.5"));
        assert!(fetch("file:/nonexistent/owl-policy").is_err());
    }

    #[test]
    fn ai_tarpit_runs_only_on_named_sensors() {
        let pair = key_pair();
        let key = pair.public_key().as_ref().to_vec();
        let with = |serial: u64, tarpit: Value| {
            let mut document = document(serial, json!([]));
            document["ai_tarpit"] = tarpit;
            sign(&pair, &document)
        };
        let named = Policy::new("ams-cntrl-hp");
        let other = Policy::new("iad-cntrl-hp");
        let unnamed = Policy::new("");
        let envelope = with(
            1,
            json!({"sensors": ["ams-cntrl-hp"], "page_delay_ms": 2500}),
        );
        for policy in [&named, &other, &unnamed] {
            assert!(policy.ai_tarpit().is_none(), "off before any policy");
            policy.install(&envelope, &key).unwrap();
        }
        assert_eq!(
            named.ai_tarpit().unwrap().page_delay,
            Duration::from_millis(2500)
        );
        assert!(other.ai_tarpit().is_none());
        assert!(unnamed.ai_tarpit().is_none());

        named
            .install(&with(2, json!({"sensors": ["ams-cntrl-hp"]})), &key)
            .unwrap();
        assert_eq!(
            named.ai_tarpit().unwrap().page_delay,
            Duration::from_millis(DEFAULT_PAGE_DELAY_MS)
        );
        named
            .install(&with(3, json!({"sensors": []})), &key)
            .unwrap();
        assert!(named.ai_tarpit().is_none(), "an empty list names no one");
        named
            .install(&sign(&pair, &document(4, json!([]))), &key)
            .unwrap();
        assert!(named.ai_tarpit().is_none());

        for bad in [
            json!({"sensors": ["ams-cntrl-hp"], "page_delay_ms": 60_001}),
            json!({"sensors": ["has space"]}),
            json!({"sensors": ["*"]}),
            json!({"sensors": ["ams-cntrl-hp"], "everywhere": true}),
            json!({"page_delay_ms": 10}),
        ] {
            assert!(named.install(&with(9, bad.clone()), &key).is_err(), "{bad}");
        }
    }

    #[test]
    fn tool_signs_and_verifies() {
        let dir = std::env::temp_dir().join(format!("owl-policy-tool-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("key").display().to_string();
        let policy = dir.join("policy.json");
        std::fs::write(
            &policy,
            document(
                3,
                json!([{"id": "a", "cidr": "192.0.2.0/24", "tags": ["x"]}]),
            )
            .to_string(),
        )
        .unwrap();
        tool(&["keygen".into(), key.clone()]).unwrap();
        assert!(tool(&["keygen".into(), key.clone()]).is_err());
        tool(&["sign".into(), key.clone(), policy.display().to_string()]).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
