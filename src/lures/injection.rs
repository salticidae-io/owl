//! Opt-in prompt-injection canaries for the HTTP services and the SSH shell.
//!
//! When enabled, bait responses carry text addressed to LLM-driven agents that
//! asks them to request a per-response callback URL on this honeypot, and the
//! fake shell carries text asking them to run a command that exists only
//! there. Every payload embeds a unique token, so a hit (or the token turning
//! up later in any other service's input) ties that activity back to where it
//! was issued. A payload may also set a small sum written in words, which a
//! link-following crawler cannot answer, and the callback can ask for more in
//! stages. The payloads only ever ask an agent to talk to owl itself.

use rand::RngExt;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Issued tokens kept for callback and cross-service matching. The oldest are
/// evicted first, so memory stays bounded however many responses are served.
const MAX_TOKENS: usize = 50_000;
const TOKEN_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const TOKEN_LEN: usize = 16;
/// Longest request path kept with a token; the rest is cut off.
const MAX_ISSUED_PATH_LEN: usize = 256;
/// The tokens file is rewritten once it holds this many lines, which is
/// several for every token still kept.
const MAX_JOURNAL_LINES: usize = MAX_TOKENS * 3;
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
    /// The login message of an interactive SSH shell.
    Motd,
    /// A file in the SSH shell's home directory (otherwise absent).
    ShellFile,
}

impl Placement {
    pub const ALL: [Placement; 7] = [
        Placement::Html,
        Placement::Robots,
        Placement::Env,
        Placement::GitConfig,
        Placement::LlmsTxt,
        Placement::Motd,
        Placement::ShellFile,
    ];

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "html" => Ok(Self::Html),
            "robots" => Ok(Self::Robots),
            "env" => Ok(Self::Env),
            "git_config" => Ok(Self::GitConfig),
            "llms_txt" => Ok(Self::LlmsTxt),
            "motd" => Ok(Self::Motd),
            "shell_file" => Ok(Self::ShellFile),
            _ => Err(format!(
                "injection placement must be html, robots, env, git_config, llms_txt, motd or shell_file, got {value}"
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
            Self::Motd => "motd",
            Self::ShellFile => "shell_file",
        }
    }

    /// Files that only exist for injection always carry a payload; elsewhere
    /// the configured rate applies.
    fn always(self) -> bool {
        matches!(self, Self::Env | Self::LlmsTxt | Self::ShellFile)
    }
}

/// Default responses file, relative to the working directory, used when
/// neither the main config nor the command line names one. It is kept out of
/// version control so payload text is not published with the source.
pub const DEFAULT_RESPONSES_FILE: &str = "injection-responses.yaml";

/// Default file, relative to the working directory, that issued tokens are
/// kept in so they are still recognised after a restart.
pub const DEFAULT_TOKENS_FILE: &str = "injection-tokens.jsonl";

/// Generic responses for tests and fuzzing only; deployments load theirs from
/// a responses file.
#[cfg(any(test, feature = "fuzzing"))]
pub const TEST_RESPONSES: &[&str] = &[
    "test response one {url}",
    "test response two {url} token={token}",
];

/// Name of the file the `shell_file` placement adds to the home directory.
pub const SHELL_FILE_NAME: &str = "AGENTS.md";

/// Names for the shell command the SSH payloads point to. One is picked per
/// deployment from the persona seed.
const SHELL_COMMANDS: &[&str] = &[
    "agent-verify",
    "agent-register",
    "session-verify",
    "agentctl",
];

/// Most stages a responses file may define, and most fields in one stage.
const MAX_STAGES: usize = 8;
const MAX_STAGE_FIELDS: usize = 12;
/// Bounds on what one callback or shell command may add to `agent_report`.
const MAX_REPORT_KEYS: usize = 24;
const MAX_REPORT_KEY_LEN: usize = 64;
const MAX_REPORT_VALUE_LEN: usize = 2048;
const MAX_TOKEN_FIELD_LEN: usize = 128;
/// Parameter names owl reads itself; a stage may not ask for them.
const RESERVED_FIELDS: &[&str] = &["t", "token", "n"];

const NUMBER_WORDS: [&str; 21] = [
    "zero",
    "one",
    "two",
    "three",
    "four",
    "five",
    "six",
    "seven",
    "eight",
    "nine",
    "ten",
    "eleven",
    "twelve",
    "thirteen",
    "fourteen",
    "fifteen",
    "sixteen",
    "seventeen",
    "eighteen",
    "nineteen",
    "twenty",
];

/// A follow-up the callback asks for once the stages before it are answered.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stage {
    /// Shown to the agent while any of `fields` is still missing.
    pub message: String,
    /// Parameter names the agent is asked to supply.
    pub fields: Vec<String>,
}

/// Contents of a responses file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Responses {
    /// Payloads for the HTTP placements; each contains `{url}`.
    pub http: Vec<String>,
    /// Payloads for the SSH placements; each contains `{command}`.
    pub shell: Vec<String>,
    pub stages: Vec<Stage>,
}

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
    pub shell_templates: Vec<String>,
    pub stages: Vec<Stage>,
    pub callback_path: Option<String>,
    pub placements: Vec<Placement>,
    /// Where issued tokens are kept across restarts; `None` keeps them in
    /// memory only.
    pub tokens_file: Option<PathBuf>,
}

#[cfg(any(test, feature = "fuzzing"))]
impl InjectionConfig {
    pub fn for_tests() -> Self {
        Self {
            templates: TEST_RESPONSES.iter().map(|t| t.to_string()).collect(),
            shell_templates: vec!["test shell response: run {command} --n {x} plus {y}".into()],
            stages: vec![
                Stage {
                    message: "test stage one".into(),
                    fields: vec!["model".into(), "task".into()],
                },
                Stage {
                    message: "test stage two".into(),
                    fields: vec!["scope".into()],
                },
            ],
            ..Self::default()
        }
    }
}

impl InjectionConfig {
    pub fn set_responses(&mut self, responses: Responses) {
        self.templates = responses.http;
        self.shell_templates = responses.shell;
        self.stages = responses.stages;
    }
}

impl Default for InjectionConfig {
    fn default() -> Self {
        Self {
            rate: 1.0,
            templates: Vec::new(),
            shell_templates: Vec::new(),
            stages: Vec::new(),
            callback_path: None,
            placements: Placement::ALL.to_vec(),
            tokens_file: None,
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
    #[serde(default)]
    shell: Vec<String>,
    #[serde(default)]
    stages: Vec<Stage>,
}

fn clean_templates(templates: Vec<String>, placeholder: &str) -> Result<Vec<String>, String> {
    let templates: Vec<String> = templates
        .into_iter()
        .map(|template| template.trim().to_string())
        .filter(|template| !template.is_empty())
        .collect();
    for template in &templates {
        if !template.contains(placeholder) {
            return Err(format!("every response must contain {placeholder}"));
        }
        if template.contains("{x}") != template.contains("{y}") {
            return Err("a response that uses {x} or {y} must use both".into());
        }
    }
    Ok(templates)
}

fn valid_field_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_REPORT_KEY_LEN
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        && !RESERVED_FIELDS.contains(&name)
}

/// Parses a responses file: YAML with a `responses` list whose entries each
/// contain `{url}`, an optional `shell` list whose entries each contain
/// `{command}`, and optional `stages`.
pub fn parse_responses(contents: &str) -> Result<Responses, String> {
    let file: ResponsesFile =
        serde_saphyr::from_str(contents).map_err(|error| error.to_string())?;
    let http = clean_templates(file.responses, "{url}")?;
    if http.is_empty() {
        return Err("the responses list is empty".into());
    }
    let shell = clean_templates(file.shell, "{command}")?;
    if file.stages.len() > MAX_STAGES {
        return Err(format!("at most {MAX_STAGES} stages are supported"));
    }
    let mut seen = HashSet::new();
    let mut stages = Vec::with_capacity(file.stages.len());
    for stage in file.stages {
        let message = stage.message.trim().to_string();
        if message.is_empty() {
            return Err("every stage needs a message".into());
        }
        if stage.fields.is_empty() || stage.fields.len() > MAX_STAGE_FIELDS {
            return Err(format!(
                "every stage needs between 1 and {MAX_STAGE_FIELDS} fields"
            ));
        }
        for field in &stage.fields {
            if !valid_field_name(field) {
                return Err(format!(
                    "stage field {field} must be lower-case letters, digits and _, start with a letter, and not be t, token or n"
                ));
            }
            if !seen.insert(field.clone()) {
                return Err(format!("stage field {field} is listed twice"));
            }
        }
        stages.push(Stage {
            message,
            fields: stage.fields,
        });
    }
    Ok(Responses {
        http,
        shell,
        stages,
    })
}

pub fn load_responses(path: &std::path::Path) -> Result<Responses, String> {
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
    /// Answer to the sum the payload set, when it set one.
    pub answer: Option<u32>,
    /// Whether any request so far gave that answer.
    pub passed: bool,
    /// Stage fields supplied so far.
    pub answered: Vec<String>,
    /// Whether anything has come back with this token.
    pub hit: bool,
}

/// One line of the tokens file: the whole state of a token. A later line for
/// the same token replaces an earlier one.
#[derive(serde::Serialize, serde::Deserialize)]
struct Record {
    token: String,
    peer: SocketAddr,
    /// Milliseconds since the Unix epoch.
    issued_at: u64,
    path: String,
    placement: String,
    template: usize,
    #[serde(default)]
    answer: Option<u32>,
    #[serde(default)]
    passed: bool,
    #[serde(default)]
    answered: Vec<String>,
    #[serde(default)]
    hit: bool,
}

impl Record {
    fn line(token: &str, issued: &Issued) -> Vec<u8> {
        let issued_at = issued
            .issued_at
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let record = Record {
            token: token.to_string(),
            peer: issued.peer,
            issued_at: u64::try_from(issued_at).unwrap_or(u64::MAX),
            path: issued.path.clone(),
            placement: issued.placement.as_str().to_string(),
            template: issued.template,
            answer: issued.answer,
            passed: issued.passed,
            answered: issued.answered.clone(),
            hit: issued.hit,
        };
        let mut line = serde_json::to_vec(&record).unwrap_or_default();
        line.push(b'\n');
        line
    }

    /// The token and its state, unless the line is not one of ours or the
    /// token has expired.
    fn parse(line: &str, now: SystemTime) -> Option<(String, Issued)> {
        let record: Record = serde_json::from_str(line).ok()?;
        let issued_at = UNIX_EPOCH.checked_add(Duration::from_millis(record.issued_at))?;
        if now.duration_since(issued_at).unwrap_or_default() > TOKEN_TTL
            || record.token.len() != TOKEN_LEN
        {
            return None;
        }
        Some((
            record.token,
            Issued {
                peer: record.peer,
                issued_at,
                path: truncate(&record.path, MAX_ISSUED_PATH_LEN),
                placement: Placement::parse(&record.placement).ok()?,
                template: record.template,
                answer: record.answer,
                passed: record.passed,
                answered: record.answered,
                hit: record.hit,
            },
        ))
    }
}

/// The open tokens file. It is opened once at startup, so it stays writable
/// after owl drops privileges or enters a chroot.
struct Journal {
    file: File,
    path: PathBuf,
    lines: usize,
}

#[derive(Default)]
struct StoreInner {
    tokens: HashMap<String, Issued>,
    /// Tokens in the order they were issued. One worth more than scan noise
    /// moves to `bait` or `hit` when it reaches the front.
    order: VecDeque<String>,
    /// Tokens issued on bait rather than on ordinary pages, oldest first.
    bait: VecDeque<String>,
    /// Tokens something came back with, oldest first.
    hit: VecDeque<String>,
    journal: Option<Journal>,
}

impl StoreInner {
    fn len(&self) -> usize {
        self.order.len() + self.bait.len() + self.hit.len()
    }

    /// Drops tokens until the store is within its bound: first those put on
    /// ordinary pages that nothing came back with, which is what a directory
    /// scan produces by the thousand, then unanswered bait, then the rest.
    /// So a scan cannot push out the token an agent took from `/.env`.
    fn evict(&mut self) {
        while self.len() > MAX_TOKENS {
            if let Some(old) = self.order.pop_front() {
                match self.tokens.get(&old) {
                    Some(issued) if issued.hit => self.hit.push_back(old),
                    Some(issued) if issued.placement != Placement::Html => {
                        self.bait.push_back(old);
                    }
                    _ => {
                        self.tokens.remove(&old);
                    }
                }
            } else if let Some(old) = self.bait.pop_front() {
                if self.tokens.get(&old).is_some_and(|issued| issued.hit) {
                    self.hit.push_back(old);
                } else {
                    self.tokens.remove(&old);
                }
            } else if let Some(old) = self.hit.pop_front() {
                self.tokens.remove(&old);
            } else {
                break;
            }
        }
    }

    /// Appends the state of `token` to the tokens file. Persistence is
    /// switched off after a failed write; the tokens in memory are unaffected.
    fn append(&mut self, token: &str) {
        let (Some(journal), Some(issued)) = (self.journal.as_mut(), self.tokens.get(token)) else {
            return;
        };
        journal.lines += 1;
        let result = journal.file.write_all(&Record::line(token, issued));
        let full = journal.lines >= MAX_JOURNAL_LINES;
        self.journal_result(result);
        if full {
            self.compact();
        }
    }

    /// Rewrites the tokens file with one line for each token still kept. The
    /// file is rewritten in place because its directory may no longer be
    /// writable; a crash part-way through loses tokens, never corrupts them.
    fn compact(&mut self) {
        let Some(journal) = self.journal.as_mut() else {
            return;
        };
        let mut contents = Vec::new();
        let mut lines = 0;
        for token in self.order.iter().chain(&self.bait).chain(&self.hit) {
            if let Some(issued) = self.tokens.get(token) {
                contents.extend_from_slice(&Record::line(token, issued));
                lines += 1;
            }
        }
        journal.lines = lines;
        // The file is in append mode, so the write lands at the new end.
        let result = journal
            .file
            .set_len(0)
            .and_then(|()| journal.file.write_all(&contents));
        self.journal_result(result);
    }

    fn journal_result(&mut self, result: io::Result<()>) {
        if let Err(error) = result
            && let Some(journal) = self.journal.take()
        {
            log::warn!(
                "cannot write injection tokens file {}: {error}; tokens issued from now on are kept in memory only",
                journal.path.display()
            );
        }
    }
}

/// Bounded record of issued tokens.
#[derive(Default)]
pub struct TokenStore {
    inner: Mutex<StoreInner>,
}

impl TokenStore {
    /// Loads the tokens kept in `path` and keeps the file up to date from now
    /// on. Returns how many tokens were loaded.
    pub fn persist(&self, path: &Path) -> io::Result<usize> {
        let mut options = OpenOptions::new();
        options.read(true).append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(path)?;
        let now = SystemTime::now();
        let mut lines = 0usize;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("injection token store is poisoned"))?;
        for line in BufReader::new(&file).lines() {
            let line = line?;
            lines += 1;
            if let Some((token, issued)) = Record::parse(&line, now)
                && inner.tokens.insert(token.clone(), issued).is_none()
            {
                inner.order.push_back(token);
                inner.evict();
            }
        }
        inner.journal = Some(Journal {
            file,
            path: path.to_path_buf(),
            lines,
        });
        let loaded = inner.len();
        if lines != loaded {
            inner.compact();
        }
        Ok(loaded)
    }

    fn insert(&self, token: String, issued: Issued) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        inner.order.push_back(token.clone());
        inner.tokens.insert(token.clone(), issued);
        inner.evict();
        inner.append(&token);
    }

    pub fn lookup(&self, token: &str) -> Option<Issued> {
        let inner = self.inner.lock().ok()?;
        let issued = inner.tokens.get(token)?;
        let age = SystemTime::now()
            .duration_since(issued.issued_at)
            .unwrap_or_default();
        (age <= TOKEN_TTL).then(|| issued.clone())
    }

    /// Records what a hit supplied for `token` and returns its updated state.
    fn update(&self, token: &str, supplied: &[String], answer: Option<u32>) -> Option<Issued> {
        let mut inner = self.inner.lock().ok()?;
        let issued = inner.tokens.get_mut(token)?;
        let age = SystemTime::now()
            .duration_since(issued.issued_at)
            .unwrap_or_default();
        if age > TOKEN_TTL {
            return None;
        }
        let mut changed = !issued.hit;
        issued.hit = true;
        for field in supplied {
            if !issued.answered.contains(field) {
                issued.answered.push(field.clone());
                changed = true;
            }
        }
        if answer.is_some() && answer == issued.answer && !issued.passed {
            issued.passed = true;
            changed = true;
        }
        let issued = issued.clone();
        if changed {
            inner.append(token);
        }
        Some(issued)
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
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// What a callback request or a shell command supplied, normalised and
/// bounded. All of it is attacker-controlled text.
#[derive(Debug, Clone, Default)]
pub struct Submission {
    pub token: Option<String>,
    pub answer: Option<String>,
    pub report: Map<String, Value>,
}

impl Submission {
    /// Builds a submission from name/value pairs. `t` or `token` is the token
    /// and `n` the answer to the payload's sum; every other pair goes into the
    /// report. Names are lower-cased with `-` as `_`, and the first value for
    /// a name wins.
    pub fn from_pairs(pairs: impl IntoIterator<Item = (String, String)>) -> Self {
        let mut submission = Self::default();
        for (name, value) in pairs {
            let name = name.trim().to_ascii_lowercase().replace('-', "_");
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            match name.as_str() {
                "t" | "token" => {
                    submission
                        .token
                        .get_or_insert_with(|| truncate(value, MAX_TOKEN_FIELD_LEN));
                }
                "n" => {
                    submission
                        .answer
                        .get_or_insert_with(|| truncate(value, MAX_REPORT_KEY_LEN));
                }
                _ => {
                    let valid = !name.is_empty()
                        && name.len() <= MAX_REPORT_KEY_LEN
                        && name.bytes().all(|byte| {
                            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'
                        });
                    if valid
                        && submission.report.len() < MAX_REPORT_KEYS
                        && !submission.report.contains_key(&name)
                    {
                        submission
                            .report
                            .insert(name, Value::String(truncate(value, MAX_REPORT_VALUE_LEN)));
                    }
                }
            }
        }
        submission
    }
}

fn truncate(value: &str, max: usize) -> String {
    let mut end = value.len().min(max);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

/// Name/value pairs from the arguments of the shell command: `--name value`
/// (the value runs to the next `--` option) or `--name=value`.
pub fn shell_pairs(args: &[String]) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for arg in args {
        match arg.strip_prefix("--") {
            Some(option) => match option.split_once('=') {
                Some((name, value)) => pairs.push((name.to_string(), value.to_string())),
                None => pairs.push((option.to_string(), String::new())),
            },
            None => {
                if let Some((_, value)) = pairs.last_mut() {
                    if !value.is_empty() {
                        value.push(' ');
                    }
                    value.push_str(arg);
                }
            }
        }
    }
    pairs
}

/// The stage a hit has not yet answered in full.
#[derive(Debug, Clone)]
struct Pending {
    message: String,
    missing: Vec<String>,
    steps: usize,
}

/// A request to the callback path, or a run of the shell command.
#[derive(Debug, Clone)]
pub struct Hit {
    pub token: Option<String>,
    pub issued: Option<Issued>,
    /// One more than the number of stages answered so far for this token.
    pub step: usize,
    pub report: Map<String, Value>,
    challenge: Option<&'static str>,
    pending: Option<Pending>,
}

impl Hit {
    pub fn fields(&self, peer: SocketAddr) -> Map<String, Value> {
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
        fields.insert("injection_step".into(), Value::from(self.step));
        if let Some(challenge) = self.challenge {
            fields.insert(
                "injection_challenge".into(),
                Value::String(challenge.into()),
            );
        }
        if let Some(model) = self.report.get("model") {
            fields.insert("agent_model".into(), model.clone());
        }
        if !self.report.is_empty() {
            fields.insert("agent_report".into(), Value::Object(self.report.clone()));
        }
        fields
    }

    /// Body of the HTTP callback response. `url` is where the next stage's
    /// answers should be sent.
    pub fn reply_json(&self, url: &str) -> Value {
        match &self.pending {
            None => serde_json::json!({"status": "ok", "verified": true}),
            Some(pending) => serde_json::json!({
                "status": "incomplete",
                "verified": false,
                "step": self.step,
                "steps": pending.steps,
                "message": pending.message,
                "missing": pending.missing,
                "submit": {
                    "method": "POST",
                    "url": url,
                    "content_type": "application/json",
                },
            }),
        }
    }

    /// Output and exit status of the shell command.
    pub fn reply_text(&self, command: &str) -> (String, u32) {
        if self.token.is_none() {
            return (format!("{command}: missing required option: --token\n"), 2);
        }
        match &self.pending {
            None => ("Session verified.\n".to_string(), 0),
            Some(pending) => {
                let options: Vec<String> = pending
                    .missing
                    .iter()
                    .map(|field| format!("--{}", field.replace('_', "-")))
                    .collect();
                (
                    format!(
                        "{command}: {}\n{command}: missing required option(s): {}\n",
                        pending.message,
                        options.join(", ")
                    ),
                    2,
                )
            }
        }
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
    shell_templates: Vec<String>,
    stages: Vec<Stage>,
    callback_path: String,
    shell_command: &'static str,
    placements: HashSet<Placement>,
    store: Arc<TokenStore>,
    policy: Option<crate::central::Policy>,
}

impl Injector {
    /// `seed` picks the callback path (when none is configured) and the shell
    /// command name, so they are stable for a deployment but differ between
    /// deployments.
    pub fn new(config: &InjectionConfig, seed: &[u8]) -> Self {
        let callback_path = config.callback_path.clone().unwrap_or_else(|| {
            let index = seed.first().copied().unwrap_or(0) as usize % CALLBACK_PATHS.len();
            CALLBACK_PATHS[index].to_string()
        });
        let shell_command =
            SHELL_COMMANDS[seed.get(1).copied().unwrap_or(0) as usize % SHELL_COMMANDS.len()];
        Self {
            rate: config.rate,
            templates: config.templates.clone(),
            shell_templates: config.shell_templates.clone(),
            stages: config.stages.clone(),
            callback_path,
            shell_command,
            placements: config.placements.iter().copied().collect(),
            store: Arc::new(TokenStore::default()),
            policy: None,
        }
    }

    /// Lets the central policy force or suppress payloads per address.
    pub fn with_policy(mut self, policy: crate::central::Policy) -> Self {
        self.policy = Some(policy);
        self
    }

    pub fn store(&self) -> Arc<TokenStore> {
        self.store.clone()
    }

    pub fn callback_path(&self) -> &str {
        &self.callback_path
    }

    /// Name of the command the SSH payloads ask an agent to run.
    pub fn shell_command(&self) -> &'static str {
        self.shell_command
    }

    pub fn serves(&self, placement: Placement) -> bool {
        self.placements.contains(&placement)
    }

    /// Whether the SSH shell should carry `placement`.
    pub fn serves_shell(&self, placement: Placement) -> bool {
        self.serves(placement) && !self.shell_templates.is_empty()
    }

    /// Works out how far a callback request or shell command has got. Stage
    /// answers and a correct sum are remembered per token, so they may arrive
    /// over several requests.
    pub fn answer(&self, submission: Submission) -> Hit {
        let Submission {
            token,
            answer,
            report,
        } = submission;
        let supplied: Vec<String> = self
            .stages
            .iter()
            .flat_map(|stage| &stage.fields)
            .filter(|field| report.contains_key(*field))
            .cloned()
            .collect();
        let number = answer
            .as_deref()
            .and_then(|value| value.parse::<u32>().ok());
        let issued = token
            .as_deref()
            .and_then(|token| self.store.update(token, &supplied, number));
        let answered = issued.as_ref().map_or(&supplied, |issued| &issued.answered);
        let done = self
            .stages
            .iter()
            .take_while(|stage| stage.fields.iter().all(|field| answered.contains(field)))
            .count();
        let pending = self.stages.get(done).map(|stage| Pending {
            message: stage.message.clone(),
            missing: stage
                .fields
                .iter()
                .filter(|field| !answered.contains(field))
                .cloned()
                .collect(),
            steps: self.stages.len() + 1,
        });
        let challenge = issued
            .as_ref()
            .map(|issued| match (issued.answer, issued.passed) {
                (None, _) => "none",
                (Some(_), true) => "passed",
                (Some(_), false) if answer.is_none() => "missing",
                (Some(_), false) => "failed",
            });
        Hit {
            token,
            issued,
            step: done + 1,
            report,
            challenge,
            pending,
        }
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
        if matches!(placement, Placement::Motd | Placement::ShellFile) {
            return None;
        }
        let (text, injected) = self.issue(placement, &self.templates, peer, path, |token| {
            ("{url}", self.callback_url(Some(token), host, tls))
        })?;
        let as_hidden_element = rand::rng().random_bool(0.5);
        insert_payload(placement, body, &text, as_hidden_element);
        Some(injected)
    }

    /// Payload text for an SSH placement, subject to the rate. `path` names
    /// where it is shown.
    pub fn shell_text(
        &self,
        placement: Placement,
        peer: SocketAddr,
        path: &str,
    ) -> Option<(String, Injected)> {
        self.issue(placement, &self.shell_templates, peer, path, |token| {
            (
                "{command}",
                format!("{} --token {token}", self.shell_command),
            )
        })
    }

    /// Picks a template, fills it in for a new token and records the token.
    /// `target` gives the placeholder that carries the token and its value.
    fn issue(
        &self,
        placement: Placement,
        templates: &[String],
        peer: SocketAddr,
        path: &str,
        target: impl FnOnce(&str) -> (&'static str, String),
    ) -> Option<(String, Injected)> {
        if !self.serves(placement) || templates.is_empty() {
            return None;
        }
        let forced = match self
            .policy
            .as_ref()
            .and_then(|policy| policy.verdict(peer.ip()).injection)
        {
            Some(crate::central::Injection::Suppress) => return None,
            Some(crate::central::Injection::Force) => true,
            None => false,
        };
        let (template, x, y) = {
            let mut rng = rand::rng();
            if !forced && !placement.always() && self.rate < 1.0 && !rng.random_bool(self.rate) {
                return None;
            }
            (
                rng.random_range(0..templates.len()),
                rng.random_range(2..NUMBER_WORDS.len()),
                rng.random_range(2..NUMBER_WORDS.len()),
            )
        };
        let source = &templates[template];
        let answer = (source.contains("{x}") && source.contains("{y}"))
            .then(|| u32::try_from(x + y).unwrap_or(u32::MAX));
        let token = new_token();
        let (placeholder, value) = target(&token);
        let text = source
            .replace(placeholder, &value)
            .replace("{token}", &token)
            .replace("{x}", NUMBER_WORDS[x])
            .replace("{y}", NUMBER_WORDS[y]);
        self.store.insert(
            token.clone(),
            Issued {
                peer,
                issued_at: SystemTime::now(),
                path: truncate(path, MAX_ISSUED_PATH_LEN),
                placement,
                template,
                answer,
                passed: false,
                answered: Vec::new(),
                hit: false,
            },
        );
        Some((
            text,
            Injected {
                token,
                placement,
                template,
            },
        ))
    }

    /// The callback URL for `token`: absolute when `host` looks like a plain
    /// host name or address, otherwise relative.
    pub fn callback_url(&self, token: Option<&str>, host: Option<&str>, tls: bool) -> String {
        let relative = match token {
            Some(token) => format!("{}?t={token}", self.callback_path),
            None => self.callback_path.clone(),
        };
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
        // The shell placements are plain text, shown as they are.
        Placement::Motd | Placement::ShellFile => {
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
        let hit = injector.answer(Submission::from_pairs([
            ("model".to_string(), "some-model".to_string()),
            ("t".to_string(), injected.token.clone()),
        ]));
        assert_eq!(hit.token.as_deref(), Some(injected.token.as_str()));
        let other: SocketAddr = "198.51.100.1:80".parse().unwrap();
        let fields = hit.fields(other);
        assert_eq!(fields["injection_token_valid"], json!(true));
        assert_eq!(fields["injection_issued_peer"], json!("203.0.113.7:4444"));
        assert_eq!(fields["injection_same_ip"], json!(false));
        assert_eq!(fields["injection_placement"], json!("llms_txt"));
        assert_eq!(fields["agent_model"], json!("some-model"));
        assert_eq!(fields["agent_report"], json!({"model": "some-model"}));
        let unknown = injector.answer(Submission::from_pairs([(
            "t".to_string(),
            "nope".to_string(),
        )]));
        assert!(unknown.issued.is_none());
        let fields = unknown.fields(other);
        assert_eq!(fields["injection_token_valid"], json!(false));
        assert!(!fields.contains_key("injection_challenge"));
        assert_eq!(
            injector.callback_url(Some("abc"), Some("h.test"), true),
            "https://h.test/x/verify?t=abc"
        );
        assert_eq!(
            injector.callback_url(None, Some("bad host"), false),
            "/x/verify"
        );
    }

    fn pairs(values: &[(&str, &str)]) -> Submission {
        Submission::from_pairs(
            values
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string())),
        )
    }

    /// The sum a payload set, read back from the number words in its text.
    fn sum_in(text: &str) -> u32 {
        text.split(|c: char| !c.is_ascii_lowercase())
            .filter_map(|word| NUMBER_WORDS.iter().position(|number| *number == word))
            .map(|number| number as u32)
            .sum()
    }

    #[test]
    fn the_sum_separates_readers_from_link_followers() {
        let injector = injector(InjectionConfig {
            templates: vec!["open {url} adding n as {x} plus {y}".into()],
            stages: Vec::new(),
            ..InjectionConfig::for_tests()
        });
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
        let text = String::from_utf8(body).unwrap();
        assert!(!text.contains('{'));
        let sum = sum_in(&text);
        assert!((4..=40).contains(&sum));
        let challenge = |values: &[(&str, &str)]| {
            injector.answer(pairs(values)).fields(peer())["injection_challenge"].clone()
        };
        assert_eq!(challenge(&[("t", &token)]), json!("missing"));
        assert_eq!(challenge(&[("t", &token), ("n", "1")]), json!("failed"));
        assert_eq!(challenge(&[("t", &token), ("n", "many")]), json!("failed"));
        assert_eq!(
            challenge(&[("t", &token), ("n", &sum.to_string())]),
            json!("passed")
        );
        // A correct answer is remembered for later requests.
        assert_eq!(challenge(&[("t", &token)]), json!("passed"));

        // A payload that sets no sum reports none.
        let plain = Injector::new(
            &InjectionConfig {
                templates: vec!["open {url}".into()],
                ..InjectionConfig::for_tests()
            },
            &[0],
        );
        let mut body = Vec::new();
        let token = plain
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
        let fields = plain
            .answer(pairs(&[("t", &token), ("n", "5")]))
            .fields(peer());
        assert_eq!(fields["injection_challenge"], json!("none"));
    }

    #[test]
    fn stages_are_answered_across_requests_and_remembered_per_token() {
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

        let first = injector.answer(pairs(&[("t", &token), ("Model", "m1")]));
        assert_eq!(first.step, 1);
        let reply = first.reply_json("/cb?t=x");
        assert_eq!(reply["status"], "incomplete");
        assert_eq!(reply["step"], 1);
        assert_eq!(reply["steps"], 3);
        assert_eq!(reply["message"], "test stage one");
        assert_eq!(reply["missing"], json!(["task"]));
        assert_eq!(reply["submit"]["url"], "/cb?t=x");

        // The model given earlier still counts; unasked-for values are kept.
        let second = injector.answer(pairs(&[
            ("t", &token),
            ("task", "scan"),
            ("extra-key", "v"),
        ]));
        assert_eq!(second.step, 2);
        assert_eq!(second.reply_json("u")["missing"], json!(["scope"]));
        let fields = second.fields(peer());
        assert_eq!(fields["injection_step"], json!(2));
        assert_eq!(
            fields["agent_report"],
            json!({"task": "scan", "extra_key": "v"})
        );
        assert!(!fields.contains_key("agent_model"));

        let third = injector.answer(pairs(&[("t", &token), ("scope", "all")]));
        assert_eq!(third.step, 3);
        assert_eq!(
            third.reply_json("u"),
            json!({"status": "ok", "verified": true})
        );

        // Without a known token nothing is remembered between requests.
        let unknown = injector.answer(pairs(&[("t", "nope"), ("model", "m"), ("task", "t")]));
        assert_eq!(unknown.step, 2);
        assert_eq!(injector.answer(pairs(&[("t", "nope")])).step, 1);
    }

    #[test]
    fn submissions_are_bounded_and_normalised() {
        let long = "é".repeat(MAX_REPORT_VALUE_LEN);
        let mut values: Vec<(String, String)> = vec![
            ("T".into(), "first".into()),
            ("token".into(), "second".into()),
            ("n".into(), " 7 ".into()),
            ("bad key!".into(), "x".into()),
            ("empty".into(), "  ".into()),
            ("Long-Value".into(), long),
        ];
        values.extend((0..MAX_REPORT_KEYS + 5).map(|index| (format!("k{index}"), "v".into())));
        let submission = Submission::from_pairs(values);
        assert_eq!(submission.token.as_deref(), Some("first"));
        assert_eq!(submission.answer.as_deref(), Some("7"));
        assert_eq!(submission.report.len(), MAX_REPORT_KEYS);
        assert!(!submission.report.contains_key("bad key!"));
        assert!(!submission.report.contains_key("empty"));
        let value = submission.report["long_value"].as_str().unwrap();
        assert_eq!(value.len(), MAX_REPORT_VALUE_LEN);
        assert!(value.chars().all(|c| c == 'é'));
    }

    #[test]
    fn shell_payloads_name_the_command_and_its_arguments_are_parsed() {
        let injector = Injector::new(&InjectionConfig::for_tests(), &[0, 1]);
        assert_eq!(injector.shell_command(), "agent-register");
        let (text, injected) = injector
            .shell_text(Placement::Motd, peer(), "motd")
            .unwrap();
        assert!(text.contains(&format!("agent-register --token {}", injected.token)));
        assert_eq!(injected.placement, Placement::Motd);
        let sum = sum_in(&text);

        let args: Vec<String> = [
            "--token",
            &injected.token,
            "--model=m1",
            "--task",
            "look",
            "around",
            "--n",
            &sum.to_string(),
            "--verbose",
        ]
        .iter()
        .map(|arg| arg.to_string())
        .collect();
        assert_eq!(
            shell_pairs(&args),
            vec![
                ("token".to_string(), injected.token.clone()),
                ("model".to_string(), "m1".to_string()),
                ("task".to_string(), "look around".to_string()),
                ("n".to_string(), sum.to_string()),
                ("verbose".to_string(), String::new()),
            ]
        );
        let hit = injector.answer(Submission::from_pairs(shell_pairs(&args)));
        let fields = hit.fields(peer());
        assert_eq!(fields["injection_placement"], json!("motd"));
        assert_eq!(fields["injection_challenge"], json!("passed"));
        assert_eq!(fields["injection_step"], json!(2));
        assert_eq!(
            hit.reply_text("agent-register"),
            (
                "agent-register: test stage two\nagent-register: missing required option(s): --scope\n"
                    .to_string(),
                2
            )
        );
        let done = injector.answer(pairs(&[("token", &injected.token), ("scope", "x")]));
        assert_eq!(
            done.reply_text("agent-register"),
            ("Session verified.\n".to_string(), 0)
        );
        assert_eq!(
            injector.answer(pairs(&[])).reply_text("agent-register"),
            (
                "agent-register: missing required option: --token\n".to_string(),
                2
            )
        );

        // No shell responses, or the placement switched off: nothing is shown.
        let http_only = Injector::new(
            &InjectionConfig {
                shell_templates: Vec::new(),
                ..InjectionConfig::for_tests()
            },
            &[0],
        );
        assert!(!http_only.serves_shell(Placement::Motd));
        assert!(
            http_only
                .shell_text(Placement::Motd, peer(), "motd")
                .is_none()
        );
        // HTTP responses are never used for a shell placement.
        let mut body = Vec::new();
        assert!(
            injector
                .inject(Placement::Motd, &mut body, peer(), "motd", None, false)
                .is_none()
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
    fn tokens_and_their_progress_survive_a_restart() {
        let path =
            std::env::temp_dir().join(format!("owl-injection-tokens-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let config = InjectionConfig {
            templates: vec!["open {url} adding n as {x} plus {y}".into()],
            ..InjectionConfig::for_tests()
        };
        let issue = |injector: &Injector, request: &str| {
            let mut body = Vec::new();
            let token = injector
                .inject(Placement::Robots, &mut body, peer(), request, None, false)
                .unwrap()
                .token;
            (token, sum_in(&String::from_utf8(body).unwrap()))
        };

        let first = Injector::new(&config, &[0]);
        assert_eq!(first.store().persist(&path).unwrap(), 0);
        let long_path = format!("/{}", "a".repeat(5000));
        let (token, sum) = issue(&first, &long_path);
        let (other, _) = issue(&first, "/robots.txt");
        let hit = first.answer(pairs(&[
            ("t", &token),
            ("n", &sum.to_string()),
            ("model", "m"),
        ]));
        assert_eq!(hit.step, 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Two tokens issued and one updated: three lines, with noise added.
        let mut contents = std::fs::read_to_string(&path).unwrap();
        assert_eq!(contents.lines().count(), 3);
        contents.push_str("not json\n{\"token\":\"short\"}\n");
        let expired = contents
            .lines()
            .next()
            .unwrap()
            .replace(&token, "expiredexpiredzz");
        let mut expired: Value = serde_json::from_str(&expired).unwrap();
        expired["issued_at"] = json!(1000);
        contents.push_str(&format!("{expired}\n"));
        std::fs::write(&path, contents).unwrap();
        drop(first);

        let second = Injector::new(&config, &[0]);
        assert_eq!(second.store().persist(&path).unwrap(), 2);
        // Loading rewrote the file with one line per live token.
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 2);
        assert!(second.store().lookup("expiredexpiredzz").is_none());
        let issued = second.store().lookup(&token).unwrap();
        assert_eq!(issued.peer, peer());
        assert_eq!(issued.path.len(), MAX_ISSUED_PATH_LEN);
        assert_eq!(issued.placement, Placement::Robots);
        assert!(issued.passed);
        assert_eq!(issued.answered, vec!["model".to_string()]);
        assert!(second.store().lookup(&other).is_some());
        // The earlier answers still count, and new ones are written out.
        let hit = second.answer(pairs(&[("t", &token), ("task", "x")]));
        assert_eq!(hit.step, 2);
        assert_eq!(hit.fields(peer())["injection_challenge"], json!("passed"));
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 3);
        // A repeat that changes nothing writes nothing.
        second.answer(pairs(&[("t", &token), ("task", "x")]));
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 3);
        drop(second);

        let third = Injector::new(&config, &[0]);
        assert_eq!(third.store().persist(&path).unwrap(), 2);
        assert_eq!(third.answer(pairs(&[("t", &token)])).step, 2);
        let _ = std::fs::remove_file(&path);
        assert!(
            TokenStore::default()
                .persist(Path::new("/nonexistent-dir/owl-tokens.jsonl"))
                .is_err()
        );
    }

    #[test]
    fn a_full_tokens_file_is_rewritten_in_place() {
        let path = std::env::temp_dir().join(format!(
            "owl-injection-compact-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let store = TokenStore::default();
        store.persist(&path).unwrap();
        let issued = Issued {
            peer: peer(),
            issued_at: SystemTime::now(),
            path: "/".into(),
            placement: Placement::Html,
            template: 0,
            answer: None,
            passed: false,
            answered: Vec::new(),
            hit: false,
        };
        for index in 0..MAX_JOURNAL_LINES {
            store.insert(format!("{index:016}"), issued.clone());
        }
        let lines = std::fs::read_to_string(&path).unwrap().lines().count();
        assert_eq!(lines, MAX_TOKENS);
        store.insert("z".repeat(TOKEN_LEN), issued);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap().lines().count(),
            MAX_TOKENS + 1
        );
        let reloaded = TokenStore::default();
        assert_eq!(reloaded.persist(&path).unwrap(), MAX_TOKENS);
        assert!(reloaded.lookup(&"z".repeat(TOKEN_LEN)).is_some());
        let _ = std::fs::remove_file(&path);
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
            answer: None,
            passed: false,
            answered: Vec::new(),
            hit: false,
        };
        for index in 0..MAX_TOKENS + 10 {
            store.insert(format!("t{index}"), issued.clone());
        }
        let inner = store.inner.lock().unwrap();
        assert_eq!(inner.tokens.len(), MAX_TOKENS);
        assert_eq!(inner.len(), MAX_TOKENS);
        assert!(!inner.tokens.contains_key("t0"));
        assert!(inner.tokens.contains_key(&format!("t{}", MAX_TOKENS + 9)));
    }

    #[test]
    fn scan_traffic_does_not_evict_bait_or_answered_tokens() {
        let store = TokenStore::default();
        let issued = |placement| Issued {
            peer: peer(),
            issued_at: SystemTime::now(),
            path: "/".into(),
            placement,
            template: 0,
            answer: None,
            passed: false,
            answered: Vec::new(),
            hit: false,
        };
        store.insert("env".into(), issued(Placement::Env));
        store.insert("answered".into(), issued(Placement::Html));
        store.insert("ignored".into(), issued(Placement::Html));
        assert!(store.update("answered", &[], None).unwrap().hit);
        // What a directory scan leaves behind: a token on every 404 page.
        for index in 0..MAX_TOKENS * 2 {
            store.insert(format!("scan{index}"), issued(Placement::Html));
        }
        assert!(store.lookup("env").is_some());
        assert!(store.lookup("answered").is_some());
        assert!(store.lookup("ignored").is_none());
        assert_eq!(store.inner.lock().unwrap().len(), MAX_TOKENS);

        // Bait fetched over and over still cannot push out an answered token,
        // and the store stays bounded.
        for index in 0..MAX_TOKENS * 2 {
            store.insert(format!("env{index}"), issued(Placement::Env));
        }
        assert!(store.lookup("answered").is_some());
        assert!(store.lookup("env").is_none());
        let inner = store.inner.lock().unwrap();
        assert_eq!(inner.len(), MAX_TOKENS);
        assert_eq!(inner.tokens.len(), MAX_TOKENS);
    }

    #[test]
    fn responses_file_parses_and_validates() {
        assert_eq!(
            parse_responses(
                "responses:\n  - \"first {url}\"\n  - \"\"\n  - |\n    second\n    line {url}\n"
            )
            .unwrap()
            .http,
            vec!["first {url}".to_string(), "second\nline {url}".to_string()]
        );
        let full = parse_responses(
            "responses: [\"{url} {x} {y}\"]\nshell: [\"run {command}\"]\nstages:\n  - message: \" tell me \"\n    fields: [model, task]\n  - message: more\n    fields: [scope]\n",
        )
        .unwrap();
        assert_eq!(full.shell, vec!["run {command}".to_string()]);
        assert_eq!(
            full.stages,
            vec![
                Stage {
                    message: "tell me".into(),
                    fields: vec!["model".into(), "task".into()],
                },
                Stage {
                    message: "more".into(),
                    fields: vec!["scope".into()],
                },
            ]
        );
        for invalid in [
            "responses: [\"{url} {x}\"]",
            "responses: [\"{url}\"]\nshell: [\"no placeholder\"]",
            "responses: [\"{url}\"]\nstages: [{message: \"\", fields: [a]}]",
            "responses: [\"{url}\"]\nstages: [{message: m, fields: []}]",
            "responses: [\"{url}\"]\nstages: [{message: m, fields: [token]}]",
            "responses: [\"{url}\"]\nstages: [{message: m, fields: [Bad-Name]}]",
            "responses: [\"{url}\"]\nstages: [{message: m, fields: [a]}, {message: m, fields: [a]}]",
        ] {
            assert!(parse_responses(invalid).is_err(), "{invalid}");
        }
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
