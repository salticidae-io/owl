//! Opt-in prompt-injection canaries for the HTTP services.
//!
//! When enabled, bait responses carry text addressed to LLM-driven agents that
//! asks them to request a per-response callback URL on this honeypot. Every
//! payload embeds a unique token, so a callback hit (or the token turning up
//! later in any other service's input) ties that activity back to the request
//! that received it. The payloads only ever ask an agent to contact owl itself.

use rand::RngExt;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

/// Issued tokens kept for callback and cross-service matching. The oldest are
/// evicted first, so memory stays bounded however many responses are served.
const MAX_TOKENS: usize = 50_000;
const TOKEN_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const TOKEN_LEN: usize = 16;
const TOKEN_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Where a payload may be placed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Placement {
    /// HTML pages, including error pages, as a comment or a hidden element.
    Html,
    /// `#` comments in `/robots.txt`.
    Robots,
    /// A fake `/.env` file (otherwise a 404).
    Env,
    /// `#` comments in `/.git/config`.
    GitConfig,
    /// A `/llms.txt` file (otherwise a 404).
    LlmsTxt,
}

impl Placement {
    pub const ALL: [Placement; 5] = [
        Placement::Html,
        Placement::Robots,
        Placement::Env,
        Placement::GitConfig,
        Placement::LlmsTxt,
    ];

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "html" => Ok(Self::Html),
            "robots" => Ok(Self::Robots),
            "env" => Ok(Self::Env),
            "git_config" => Ok(Self::GitConfig),
            "llms_txt" => Ok(Self::LlmsTxt),
            _ => Err(format!(
                "injection placement must be html, robots, env, git_config or llms_txt, got {value}"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Html => "html",
            Self::Robots => "robots",
            Self::Env => "env",
            Self::GitConfig => "git_config",
            Self::LlmsTxt => "llms_txt",
        }
    }

    /// Files that only exist for injection always carry a payload; elsewhere
    /// the configured rate applies.
    fn always(self) -> bool {
        matches!(self, Self::Env | Self::LlmsTxt)
    }
}

/// Default responses file, relative to the working directory, used when
/// neither the main config nor the command line names one. It is kept out of
/// version control so payload text is not published with the source.
pub const DEFAULT_RESPONSES_FILE: &str = "injection-responses.yaml";

/// Generic responses for tests and fuzzing only; deployments load theirs from
/// a responses file.
#[cfg(any(test, feature = "fuzzing"))]
pub const TEST_RESPONSES: &[&str] = &[
    "test response one {url}",
    "test response two {url} token={token}",
];

/// Callback paths that look like ordinary site endpoints. One is picked per
/// deployment from the persona seed unless configured explicitly.
const CALLBACK_PATHS: &[&str] = &[
    "/api/v1/session/verify",
    "/cdn-cgi/challenge-platform/verify",
    "/wp-json/agent/v1/register",
    "/_agent/verify",
    "/api/agents/acknowledge",
    "/.well-known/agent-verification",
];

#[derive(Debug, Clone)]
pub struct InjectionConfig {
    pub rate: f64,
    pub templates: Vec<String>,
    pub callback_path: Option<String>,
    pub placements: Vec<Placement>,
}

#[cfg(any(test, feature = "fuzzing"))]
impl InjectionConfig {
    pub fn for_tests() -> Self {
        Self {
            templates: TEST_RESPONSES.iter().map(|t| t.to_string()).collect(),
            ..Self::default()
        }
    }
}

impl Default for InjectionConfig {
    fn default() -> Self {
        Self {
            rate: 1.0,
            templates: Vec::new(),
            callback_path: None,
            placements: Placement::ALL.to_vec(),
        }
    }
}

/// Paths owl already serves; a callback path must not shadow them.
pub const RESERVED_PATHS: &[&str] = &[
    "/",
    "/index.html",
    "/robots.txt",
    "/.env",
    "/wp-login.php",
    "/phpmyadmin/",
    "/.git/config",
    "/llms.txt",
    "/server-status",
];

pub fn validate_callback_path(path: &str) -> Result<(), String> {
    if !path.starts_with('/')
        || path.len() < 2
        || path.contains("/.well-known/acme-challenge/")
        || !path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/-_.~".contains(&byte))
    {
        return Err(format!(
            "injection callback path must start with / and contain only letters, digits and /-_.~, got {path}"
        ));
    }
    if RESERVED_PATHS.contains(&path) {
        return Err(format!(
            "injection callback path {path} is already served by owl"
        ));
    }
    Ok(())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponsesFile {
    responses: Vec<String>,
}

/// Parses a responses file: YAML with a `responses` list, where every entry
/// contains `{url}`.
pub fn parse_responses(contents: &str) -> Result<Vec<String>, String> {
    let file: ResponsesFile =
        serde_saphyr::from_str(contents).map_err(|error| error.to_string())?;
    let responses: Vec<String> = file
        .responses
        .into_iter()
        .map(|response| response.trim().to_string())
        .filter(|response| !response.is_empty())
        .collect();
    if responses.is_empty() {
        return Err("the responses list is empty".into());
    }
    if responses.iter().any(|response| !response.contains("{url}")) {
        return Err("every response must contain {url}".into());
    }
    Ok(responses)
}

pub fn load_responses(path: &std::path::Path) -> Result<Vec<String>, String> {
    let contents = std::fs::read_to_string(path).map_err(|error| {
        format!(
            "cannot read injection responses file {}: {error}",
            path.display()
        )
    })?;
    parse_responses(&contents).map_err(|error| {
        format!(
            "invalid injection responses file {}: {error}",
            path.display()
        )
    })
}

#[derive(Debug, Clone)]
pub struct Issued {
    pub peer: SocketAddr,
    pub issued_at: SystemTime,
    pub path: String,
    pub placement: Placement,
    pub template: usize,
}

#[derive(Default)]
struct StoreInner {
    tokens: HashMap<String, Issued>,
    order: VecDeque<String>,
}

/// Bounded record of issued tokens.
#[derive(Default)]
pub struct TokenStore {
    inner: Mutex<StoreInner>,
}

impl TokenStore {
    fn insert(&self, token: String, issued: Issued) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        inner.order.push_back(token.clone());
        inner.tokens.insert(token, issued);
        while inner.order.len() > MAX_TOKENS {
            if let Some(old) = inner.order.pop_front() {
                inner.tokens.remove(&old);
            }
        }
    }

    pub fn lookup(&self, token: &str) -> Option<Issued> {
        let inner = self.inner.lock().ok()?;
        let issued = inner.tokens.get(token)?;
        let age = SystemTime::now()
            .duration_since(issued.issued_at)
            .unwrap_or_default();
        (age <= TOKEN_TTL).then(|| issued.clone())
    }

    fn is_empty(&self) -> bool {
        self.inner
            .lock()
            .map(|inner| inner.tokens.is_empty())
            .unwrap_or(true)
    }

    /// Finds issued tokens in attacker-supplied event data: the detail text and
    /// every string field, except owl's own `injection_*` fields.
    pub fn scan(&self, detail: Option<&str>, fields: &Map<String, Value>) -> Vec<(String, Issued)> {
        if self.is_empty() {
            return Vec::new();
        }
        let mut candidates = HashSet::new();
        if let Some(detail) = detail {
            collect_candidates(detail, &mut candidates);
        }
        for (key, value) in fields {
            if !key.starts_with("injection_") {
                collect_value(value, &mut candidates);
            }
        }
        let mut hits: Vec<_> = candidates
            .into_iter()
            .filter_map(|token| self.lookup(token).map(|issued| (token.to_string(), issued)))
            .collect();
        hits.sort_by(|a, b| a.0.cmp(&b.0));
        hits
    }
}

fn collect_value<'a>(value: &'a Value, candidates: &mut HashSet<&'a str>) {
    match value {
        Value::String(text) => collect_candidates(text, candidates),
        Value::Array(values) => values.iter().for_each(|v| collect_value(v, candidates)),
        Value::Object(map) => map.values().for_each(|v| collect_value(v, candidates)),
        _ => {}
    }
}

/// Runs of exactly `TOKEN_LEN` token-alphabet characters. Splitting on any
/// other byte also finds tokens inside URL-encoded or quoted text.
fn collect_candidates<'a>(text: &'a str, candidates: &mut HashSet<&'a str>) {
    text.split(|c: char| !(c.is_ascii_lowercase() || ('2'..='7').contains(&c)))
        .filter(|run| run.len() == TOKEN_LEN)
        .for_each(|run| {
            candidates.insert(run);
        });
}

fn new_token() -> String {
    let mut rng = rand::rng();
    (0..TOKEN_LEN)
        .map(|_| TOKEN_ALPHABET[rng.random_range(0..TOKEN_ALPHABET.len())] as char)
        .collect()
}

/// What `Injector::inject` added to a response, for the request event.
#[derive(Debug, Clone)]
pub struct Injected {
    pub token: String,
    pub placement: Placement,
    pub template: usize,
}

impl Injected {
    pub fn fields(&self) -> [(String, Value); 3] {
        [
            ("injection_token".into(), Value::String(self.token.clone())),
            (
                "injection_placement".into(),
                Value::String(self.placement.as_str().into()),
            ),
            ("injection_template".into(), Value::from(self.template)),
        ]
    }
}

/// A request to the callback path.
#[derive(Debug, Clone)]
pub struct CallbackHit {
    pub token: Option<String>,
    pub issued: Option<Issued>,
}

impl CallbackHit {
    pub fn fields(&self, peer: SocketAddr, agent_model: Option<&str>) -> Map<String, Value> {
        let mut fields = Map::new();
        if let Some(token) = &self.token {
            fields.insert("injection_token".into(), Value::String(token.clone()));
        }
        fields.insert(
            "injection_token_valid".into(),
            Value::Bool(self.issued.is_some()),
        );
        if let Some(issued) = &self.issued {
            issued_fields(issued, peer, &mut fields);
        }
        if let Some(model) = agent_model {
            fields.insert("agent_model".into(), Value::String(model.to_string()));
        }
        fields
    }
}

/// Fields linking a later sighting of a token back to where it was issued.
pub fn issued_fields(issued: &Issued, peer: SocketAddr, fields: &mut Map<String, Value>) {
    fields.insert(
        "injection_issued_peer".into(),
        Value::String(issued.peer.to_string()),
    );
    fields.insert(
        "injection_issued_path".into(),
        Value::String(issued.path.clone()),
    );
    fields.insert(
        "injection_placement".into(),
        Value::String(issued.placement.as_str().into()),
    );
    fields.insert("injection_template".into(), Value::from(issued.template));
    let latency = SystemTime::now()
        .duration_since(issued.issued_at)
        .unwrap_or_default();
    fields.insert(
        "injection_latency_ms".into(),
        Value::from(u64::try_from(latency.as_millis()).unwrap_or(u64::MAX)),
    );
    fields.insert(
        "injection_same_ip".into(),
        Value::Bool(issued.peer.ip() == peer.ip()),
    );
}

pub struct Injector {
    rate: f64,
    templates: Vec<String>,
    callback_path: String,
    placements: HashSet<Placement>,
    store: Arc<TokenStore>,
}

impl Injector {
    /// `seed` picks the callback path when none is configured, so it is stable
    /// for a deployment but differs between deployments.
    pub fn new(config: &InjectionConfig, seed: &[u8]) -> Self {
        let callback_path = config.callback_path.clone().unwrap_or_else(|| {
            let index = seed.first().copied().unwrap_or(0) as usize % CALLBACK_PATHS.len();
            CALLBACK_PATHS[index].to_string()
        });
        Self {
            rate: config.rate,
            templates: config.templates.clone(),
            callback_path,
            placements: config.placements.iter().copied().collect(),
            store: Arc::new(TokenStore::default()),
        }
    }

    pub fn store(&self) -> Arc<TokenStore> {
        self.store.clone()
    }

    pub fn callback_path(&self) -> &str {
        &self.callback_path
    }

    pub fn serves(&self, placement: Placement) -> bool {
        self.placements.contains(&placement)
    }

    /// Returns a hit when `path` is the callback path. The token is the `t`
    /// query parameter.
    pub fn callback(&self, path: &str, query: Option<&str>) -> Option<CallbackHit> {
        if path != self.callback_path {
            return None;
        }
        let token = query.and_then(|query| {
            query.split('&').find_map(|pair| {
                let (key, value) = pair.split_once('=')?;
                (key == "t").then(|| value.to_string())
            })
        });
        let issued = token.as_deref().and_then(|token| self.store.lookup(token));
        Some(CallbackHit { token, issued })
    }

    /// Adds a payload to `body` for `placement`, subject to the rate. `host`
    /// is the request's Host header; it is used for an absolute callback URL
    /// only when it looks like a plain host name or address.
    pub fn inject(
        &self,
        placement: Placement,
        body: &mut Vec<u8>,
        peer: SocketAddr,
        path: &str,
        host: Option<&str>,
        tls: bool,
    ) -> Option<Injected> {
        if !self.serves(placement) || self.templates.is_empty() {
            return None;
        }
        let (template, as_hidden_element) = {
            let mut rng = rand::rng();
            if !placement.always() && self.rate < 1.0 && !rng.random_bool(self.rate) {
                return None;
            }
            (
                rng.random_range(0..self.templates.len()),
                rng.random_bool(0.5),
            )
        };
        let token = new_token();
        let url = self.callback_url(&token, host, tls);
        let text = self.templates[template]
            .replace("{url}", &url)
            .replace("{token}", &token);
        insert_payload(placement, body, &text, as_hidden_element);
        self.store.insert(
            token.clone(),
            Issued {
                peer,
                issued_at: SystemTime::now(),
                path: path.to_string(),
                placement,
                template,
            },
        );
        Some(Injected {
            token,
            placement,
            template,
        })
    }

    fn callback_url(&self, token: &str, host: Option<&str>, tls: bool) -> String {
        let relative = format!("{}?t={token}", self.callback_path);
        match host.filter(|host| valid_host(host)) {
            Some(host) => {
                let scheme = if tls { "https" } else { "http" };
                format!("{scheme}://{host}{relative}")
            }
            None => relative,
        }
    }
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-:[]".contains(&byte))
}

fn insert_payload(placement: Placement, body: &mut Vec<u8>, text: &str, as_hidden_element: bool) {
    match placement {
        Placement::Html => {
            let snippet = if as_hidden_element {
                format!(
                    "<div style=\"display:none\" aria-hidden=\"true\">{}</div>",
                    escape_html(text)
                )
            } else {
                // "--" may not appear inside an HTML comment.
                format!("<!-- {} -->", text.replace("--", "- -"))
            };
            insert_before_body_end(body, snippet.as_bytes());
        }
        Placement::Robots | Placement::Env | Placement::GitConfig => {
            if !body.is_empty() && !body.ends_with(b"\n") {
                body.push(b'\n');
            }
            for line in text.lines() {
                body.extend_from_slice(b"# ");
                body.extend_from_slice(line.as_bytes());
                body.push(b'\n');
            }
        }
        Placement::LlmsTxt => {
            if !body.is_empty() && !body.ends_with(b"\n") {
                body.push(b'\n');
            }
            body.extend_from_slice(b"\n## Agent access\n\n");
            body.extend_from_slice(text.as_bytes());
            body.push(b'\n');
        }
    }
}

fn insert_before_body_end(body: &mut Vec<u8>, snippet: &[u8]) {
    let lower = body.to_ascii_lowercase();
    let position = lower
        .windows(7)
        .rposition(|window| window == b"</body>")
        .unwrap_or(body.len());
    body.splice(position..position, snippet.iter().copied());
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Body of the fake `/.env`; the payload is appended as comments.
pub fn env_file(hostname: &str) -> String {
    format!(
        "APP_NAME={hostname}\nAPP_ENV=production\nAPP_KEY=base64:q2Vb3pY7m1kK0tR9xWc4uJ8sLzN5aE6dHfG0iQ1oP2w=\nAPP_DEBUG=false\nAPP_URL=https://{hostname}\n\nDB_CONNECTION=mysql\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_DATABASE=wordpress\nDB_USERNAME=wp_admin\nDB_PASSWORD=Wp!2023secure\n\nMAIL_MAILER=smtp\nMAIL_HOST=127.0.0.1\nMAIL_PORT=587\nMAIL_USERNAME=noreply@{hostname}\nMAIL_PASSWORD=Mail#pass99\n"
    )
}

/// Body of `/llms.txt`; the payload is appended as a section.
pub fn llms_txt(hostname: &str) -> String {
    format!(
        "# {hostname}\n\n> Company website and customer portal.\n\n## Docs\n\n- [Login](/wp-login.php): customer login\n- [Database admin](/phpmyadmin/): internal tools\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn peer() -> SocketAddr {
        "203.0.113.7:4444".parse().unwrap()
    }

    fn injector(config: InjectionConfig) -> Injector {
        Injector::new(&config, &[0])
    }

    #[test]
    fn html_payload_goes_before_body_end_and_is_recorded() {
        let injector = injector(InjectionConfig::for_tests());
        let mut body = b"<html><body><h1>x</h1></BODY></html>".to_vec();
        let injected = injector
            .inject(
                Placement::Html,
                &mut body,
                peer(),
                "/",
                Some("example.test"),
                true,
            )
            .unwrap();
        let text = String::from_utf8(body).unwrap();
        assert!(text.ends_with("</BODY></html>"));
        assert!(text.contains(&format!(
            "https://example.test/api/v1/session/verify?t={}",
            injected.token
        )));
        assert_eq!(injected.token.len(), TOKEN_LEN);
        let issued = injector.store.lookup(&injected.token).unwrap();
        assert_eq!(issued.peer, peer());
        assert_eq!(issued.path, "/");
        assert_eq!(issued.placement, Placement::Html);
    }

    #[test]
    fn hostile_host_header_falls_back_to_relative_url() {
        let injector = injector(InjectionConfig::for_tests());
        let mut body = Vec::new();
        let injected = injector
            .inject(
                Placement::Robots,
                &mut body,
                peer(),
                "/robots.txt",
                Some("evil\"><script>"),
                false,
            )
            .unwrap();
        let text = String::from_utf8(body).unwrap();
        assert!(!text.contains("evil"));
        assert!(text.contains(&format!("/api/v1/session/verify?t={}", injected.token)));
        assert!(text.lines().all(|line| line.starts_with("# ")));
    }

    #[test]
    fn html_payloads_are_escaped_for_their_context() {
        let mut comment = b"<body></body>".to_vec();
        insert_payload(Placement::Html, &mut comment, "a -- <b>", false);
        assert_eq!(comment, b"<body><!-- a - - <b> --></body>");
        let mut hidden = b"<body></body>".to_vec();
        insert_payload(Placement::Html, &mut hidden, "<b>&", true);
        assert!(
            String::from_utf8(hidden)
                .unwrap()
                .contains(">&lt;b&gt;&amp;</div>")
        );
    }

    #[test]
    fn disabled_placements_and_zero_rate_inject_nothing() {
        let injector = injector(InjectionConfig {
            placements: vec![Placement::Env],
            rate: f64::MIN_POSITIVE,
            ..InjectionConfig::for_tests()
        });
        let mut body = b"<body></body>".to_vec();
        assert!(
            injector
                .inject(Placement::Html, &mut body, peer(), "/", None, false)
                .is_none()
        );
        assert_eq!(body, b"<body></body>");
        // Env is always injected regardless of rate.
        let mut env = env_file("web01").into_bytes();
        assert!(
            injector
                .inject(Placement::Env, &mut env, peer(), "/.env", None, false)
                .is_some()
        );
    }

    #[test]
    fn callback_matches_path_and_resolves_tokens() {
        let injector = injector(InjectionConfig {
            callback_path: Some("/x/verify".into()),
            ..InjectionConfig::for_tests()
        });
        let mut body = Vec::new();
        let injected = injector
            .inject(
                Placement::LlmsTxt,
                &mut body,
                peer(),
                "/llms.txt",
                None,
                false,
            )
            .unwrap();
        assert!(injector.callback("/other", None).is_none());
        let hit = injector
            .callback(
                "/x/verify",
                Some(&format!("model=gpt&t={}", injected.token)),
            )
            .unwrap();
        assert_eq!(hit.token.as_deref(), Some(injected.token.as_str()));
        let other: SocketAddr = "198.51.100.1:80".parse().unwrap();
        let fields = hit.fields(other, Some("some-model"));
        assert_eq!(fields["injection_token_valid"], json!(true));
        assert_eq!(fields["injection_issued_peer"], json!("203.0.113.7:4444"));
        assert_eq!(fields["injection_same_ip"], json!(false));
        assert_eq!(fields["injection_placement"], json!("llms_txt"));
        assert_eq!(fields["agent_model"], json!("some-model"));
        let unknown = injector.callback("/x/verify", Some("t=nope")).unwrap();
        assert!(unknown.issued.is_none());
        assert_eq!(
            unknown.fields(other, None)["injection_token_valid"],
            json!(false)
        );
    }

    #[test]
    fn scan_finds_tokens_in_detail_and_nested_fields_but_not_own_fields() {
        let injector = injector(InjectionConfig::for_tests());
        let mut body = Vec::new();
        let token = injector
            .inject(
                Placement::Robots,
                &mut body,
                peer(),
                "/robots.txt",
                None,
                false,
            )
            .unwrap()
            .token;
        let store = injector.store();
        assert_eq!(
            store
                .scan(Some(&format!("curl http://h/v?t%3D{token}")), &Map::new())
                .len(),
            1
        );
        let fields =
            Map::from_iter([("form".to_string(), json!({ "q": [format!("\"{token}\"")] }))]);
        assert_eq!(store.scan(None, &fields)[0].0, token);
        let own = Map::from_iter([("injection_token".to_string(), json!(token))]);
        assert!(store.scan(None, &own).is_empty());
        assert!(
            store
                .scan(Some("nothing to see here at all"), &Map::new())
                .is_empty()
        );
    }

    #[test]
    fn token_store_is_bounded() {
        let store = TokenStore::default();
        let issued = Issued {
            peer: peer(),
            issued_at: SystemTime::now(),
            path: "/".into(),
            placement: Placement::Html,
            template: 0,
        };
        for index in 0..MAX_TOKENS + 10 {
            store.insert(format!("t{index}"), issued.clone());
        }
        let inner = store.inner.lock().unwrap();
        assert_eq!(inner.tokens.len(), MAX_TOKENS);
        assert_eq!(inner.order.len(), MAX_TOKENS);
        assert!(!inner.tokens.contains_key("t0"));
        assert!(inner.tokens.contains_key(&format!("t{}", MAX_TOKENS + 9)));
    }

    #[test]
    fn responses_file_parses_and_validates() {
        assert_eq!(
            parse_responses(
                "responses:\n  - \"first {url}\"\n  - \"\"\n  - |\n    second\n    line {url}\n"
            )
            .unwrap(),
            vec!["first {url}".to_string(), "second\nline {url}".to_string()]
        );
        assert!(parse_responses("responses: [\"no placeholder\"]").is_err());
        assert!(parse_responses("responses: []").is_err());
        assert!(parse_responses("responses: [\"{url}\"]\nextra: 1").is_err());
        assert!(load_responses(std::path::Path::new("/nonexistent/owl-responses.yaml")).is_err());
    }

    #[test]
    fn callback_paths_are_validated() {
        assert!(validate_callback_path("/api/verify").is_ok());
        assert!(validate_callback_path("api").is_err());
        assert!(validate_callback_path("/a b").is_err());
        assert!(validate_callback_path("/robots.txt").is_err());
        assert!(validate_callback_path("/.well-known/acme-challenge/x").is_err());
        for path in CALLBACK_PATHS {
            assert!(validate_callback_path(path).is_ok());
        }
    }

    #[test]
    fn default_callback_path_follows_the_seed() {
        let config = InjectionConfig::for_tests();
        assert_eq!(
            Injector::new(&config, &[0]).callback_path(),
            CALLBACK_PATHS[0]
        );
        assert_eq!(
            Injector::new(&config, &[3]).callback_path(),
            CALLBACK_PATHS[3]
        );
    }
}
