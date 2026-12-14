//! Decoys that give an intruder something long to do: a language-model
//! gateway, a vault to unseal, a password reset by mail, a `.git` with
//! endless history, and the choice of which of them a sensor runs.
//!
//! Nothing here fetches, connects to or runs anything. A sensor running
//! every decoy is easy to tell from a real host, so by default each runs
//! only some, chosen by its hostname.

use crate::lures::games::Games;
use crate::lures::maze::{Rng, hash};
use crate::lures::pivot::{Host, Network};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Every decoy there is, by the name used in configuration and events.
pub const NAMES: [&str; 8] = [
    "llm", "exploit", "vault", "git", "api", "reset", "kube", "ci",
];
/// How many of them a sensor runs when it is left to choose.
pub const DEFAULT_COUNT: usize = 5;
/// Time a generated token takes to arrive.
pub const TOKEN_PACE: Duration = Duration::from_millis(350);
/// Longest one completion is spread over, and how many run at once.
pub const MAX_COMPLETION: Duration = Duration::from_secs(120);
const MAX_COMPLETIONS: usize = 64;
/// Addresses whose vault and reset progress is remembered.
const MAX_PEERS: usize = 4096;
/// Shares of the unseal key, and how many of them unseal the vault.
pub const SHARES: usize = 5;
pub const THRESHOLD: usize = 3;
/// How long shares entered stay counted, and how long the vault stays open.
const UNSEAL_WINDOW: Duration = Duration::from_secs(300);
const UNSEALED_FOR: Duration = Duration::from_secs(120);
/// Commits in the history behind `/.git/`.
const COMMITS: usize = 32_768;
/// Newest commits the reflog lists.
const REFLOG: usize = 2_000;
/// One commit in this many holds a key that is a canary.
const CANARY_EVERY: usize = 64;
/// How long a reset link lasts, how long a code takes to arrive and lasts.
const LINK_LIFE: u64 = 600;
const CODE_DELAY: u64 = 20;
const CODE_LIFE: u64 = 90;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Letters and digits made from a seed: the look of a secret.
pub fn token(seed: u64, length: usize) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = Rng::new(seed);
    (0..length)
        .map(|_| ALPHABET[rng.below(ALPHABET.len())] as char)
        .collect()
}

/// The state of the vault as one address sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seal {
    pub sealed: bool,
    pub progress: usize,
    /// Which share the key just given was, if it was one.
    pub share: Option<usize>,
}

#[derive(Default)]
struct Unsealing {
    shares: u8,
    since: Option<Instant>,
    opened: Option<Instant>,
}

/// A message waiting in the mailbox of the address that asked for it.
#[derive(Debug, Clone)]
pub struct Mail {
    pub login: String,
    pub subject: String,
    pub body: String,
    pub id: String,
    /// Unix time from which the message is there to be read.
    pub at: u64,
}

#[derive(Default)]
struct Resets {
    links: u32,
    code: Option<(String, u64)>,
    mail: Vec<Mail>,
}

/// What a reset link or code turned out to be.
#[derive(Debug, PartialEq, Eq)]
pub enum Reset {
    Expired,
    Invalid,
    /// The link holds: a code is on its way.
    CodeSent,
    WrongCode,
    Done,
}

/// One object of the generated repository.
enum Object {
    Commit(usize),
    Tree(usize),
    Env(usize),
    Readme,
    Index,
}

struct Repository {
    commits: Vec<[u8; 20]>,
    trees: Vec<[u8; 20]>,
    objects: HashMap<[u8; 20], Object>,
}

pub struct Decoys {
    seed: u64,
    hostname: String,
    chosen: u8,
    pace: Duration,
    keys: Option<Arc<Games>>,
    completions: Arc<Semaphore>,
    vault: Mutex<HashMap<IpAddr, Unsealing>>,
    resets: Mutex<HashMap<IpAddr, Resets>>,
    repository: OnceLock<Repository>,
}

impl Decoys {
    /// The decoys `hostname` runs: those named in `only`, or `count` of
    /// them picked by the hostname. `pace` is the time a generated token
    /// takes ([`TOKEN_PACE`] on a sensor; zero for tests and fuzzing).
    pub fn new(
        hostname: &str,
        only: &[String],
        count: usize,
        pace: Duration,
        keys: Option<Arc<Games>>,
    ) -> Self {
        let seed = hash(0x6f77_6c2d_6465_636f, hostname.as_bytes());
        let mut chosen = 0u8;
        if only.is_empty() {
            let mut order: Vec<usize> = (0..NAMES.len()).collect();
            let mut rng = Rng::new(seed);
            for index in (1..order.len()).rev() {
                order.swap(index, rng.below(index + 1));
            }
            for index in order.into_iter().take(count.min(NAMES.len())) {
                chosen |= 1 << index;
            }
        } else {
            for (index, name) in NAMES.iter().enumerate() {
                if only.iter().any(|wanted| wanted == name) {
                    chosen |= 1 << index;
                }
            }
        }
        Self {
            seed,
            hostname: hostname.to_string(),
            chosen,
            pace,
            keys,
            completions: Arc::new(Semaphore::new(MAX_COMPLETIONS)),
            vault: Mutex::new(HashMap::new()),
            resets: Mutex::new(HashMap::new()),
            repository: OnceLock::new(),
        }
    }

    pub fn has(&self, name: &str) -> bool {
        NAMES
            .iter()
            .position(|known| *known == name)
            .is_some_and(|index| self.chosen & (1 << index) != 0)
    }

    /// The names of the decoys this sensor runs.
    pub fn chosen(&self) -> Vec<&'static str> {
        NAMES
            .iter()
            .copied()
            .filter(|name| self.has(name))
            .collect()
    }

    pub fn pace(&self) -> Duration {
        self.pace
    }

    /// A key that is a canary where there are keys to mint, and looks like
    /// one where there are not.
    fn key(&self, source: u8, nonce: u32) -> String {
        match &self.keys {
            Some(keys) => keys.issue(source, 1, nonce),
            None => {
                let text = token(self.seed ^ u64::from(source) << 32 ^ u64::from(nonce), 20);
                format!(
                    "{}-{}-{}-{}",
                    &text[..5],
                    &text[5..10],
                    &text[10..15],
                    &text[15..]
                )
            }
        }
    }

    // ---- the language-model gateway ----

    /// The key planted for the gateway.
    pub fn llm_key(&self) -> String {
        format!("sk-{}", self.key(crate::lures::games::LLM_SOURCE, 1))
    }

    pub fn llm_models(&self) -> [&'static str; 4] {
        ["gw-large", "gw-small", "gw-code", "gw-embed"]
    }

    /// Room for one more completion, if there is any.
    pub fn completion_permit(&self) -> Option<OwnedSemaphorePermit> {
        self.completions.clone().try_acquire_owned().ok()
    }

    /// Words that read as an answer to `prompt` and say nothing: the same
    /// for the same prompt, `tokens` of them at most.
    pub fn completion(&self, prompt: &str, tokens: usize) -> Vec<String> {
        const OPENERS: &[&str] = &[
            "That depends on a few things, so it is worth going through them in order.",
            "There are several ways to look at this, and they lead to similar places.",
            "Before answering directly, some context will make the answer more useful.",
            "The short version is that it varies, and the longer version follows.",
        ];
        const SUBJECTS: &[&str] = &[
            "the configuration",
            "the current setup",
            "this approach",
            "the environment",
            "the service",
            "the deployment",
            "the request",
            "the underlying system",
            "the relevant component",
            "the existing process",
        ];
        const VERBS: &[&str] = &[
            "generally depends on",
            "is usually shaped by",
            "tends to follow from",
            "should be checked against",
            "is often limited by",
            "can be confirmed through",
            "has to be weighed against",
            "will normally reflect",
        ];
        const OBJECTS: &[&str] = &[
            "how the surrounding pieces were set up",
            "the constraints already in place",
            "whatever was decided earlier",
            "the specifics of the situation",
            "the assumptions made at the start",
            "what the documentation describes",
            "the values in effect at the time",
            "the order in which things happen",
        ];
        const TAILS: &[&str] = &[
            "so it is best verified before relying on it.",
            "which is why a careful review is the usual first step.",
            "and that is worth confirming in your own case.",
            "although the details differ from one case to the next.",
            "so the safest course is to check each part in turn.",
        ];
        let mut rng = Rng::new(hash(self.seed ^ 0x6c6c, prompt.as_bytes()));
        let mut text = (*rng.pick(OPENERS)).to_string();
        let wanted = tokens.clamp(1, 1024);
        while text.split(' ').count() < wanted {
            let subject = *rng.pick(SUBJECTS);
            let mut sentence = format!(
                " {}{} {} {}, {}",
                subject[..1].to_uppercase(),
                &subject[1..],
                rng.pick(VERBS),
                rng.pick(OBJECTS),
                rng.pick(TAILS)
            );
            if rng.below(5) == 0 {
                sentence.push_str("\n\n");
            }
            text.push_str(&sentence);
        }
        // Pieces the size of tokens, spaces kept, so they join back up.
        text.split_inclusive(' ')
            .take(wanted)
            .map(str::to_string)
            .collect()
    }

    // ---- the vault ----

    /// The hosts whose root holds a share of the unseal key.
    pub fn share_hosts(&self, network: &Network) -> Vec<Host> {
        (0..SHARES)
            .filter_map(|index| {
                let pick = hash(self.seed ^ 0x7368, &[index as u8]);
                // One role each, so no two shares are on one host.
                let role = ["db", "backup", "git", "mon", "ldap"][index];
                network.resolve(&format!("{role}{:02}", 1 + pick % 9))
            })
            .collect()
    }

    /// The share with that index (from 0).
    pub fn share(&self, index: usize) -> String {
        token(self.seed ^ 0x756e_7365_616c ^ (index as u64) << 48, 44)
    }

    pub fn unseal(&self, peer: IpAddr, key: Option<&str>) -> Seal {
        self.unseal_at(peer, key, Instant::now())
    }

    fn unseal_at(&self, peer: IpAddr, key: Option<&str>, now: Instant) -> Seal {
        let mut vault = self
            .vault
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if vault.len() >= MAX_PEERS && !vault.contains_key(&peer) {
            vault.clear();
        }
        let state = vault.entry(peer).or_default();
        if state
            .opened
            .is_some_and(|opened| now.saturating_duration_since(opened) >= UNSEALED_FOR)
        {
            *state = Unsealing::default();
        }
        if state
            .since
            .is_some_and(|since| now.saturating_duration_since(since) >= UNSEAL_WINDOW)
            && state.opened.is_none()
        {
            *state = Unsealing::default();
        }
        let share = key.and_then(|key| (0..SHARES).find(|index| self.share(*index) == key.trim()));
        if let Some(index) = share
            && state.opened.is_none()
        {
            state.shares |= 1 << index;
            state.since.get_or_insert(now);
            if state.shares.count_ones() as usize >= THRESHOLD {
                state.opened = Some(now);
            }
        }
        Seal {
            sealed: state.opened.is_none(),
            progress: if state.opened.is_some() {
                0
            } else {
                state.shares.count_ones() as usize
            },
            share,
        }
    }

    /// Forgets the shares `peer` has entered.
    pub fn reseal(&self, peer: IpAddr) {
        self.vault
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&peer);
    }

    /// What the vault holds at `path`, for the short while it is open.
    pub fn secret(&self, path: &str) -> Vec<(&'static str, String)> {
        let nonce = hash(self.seed, path.as_bytes()) as u32;
        vec![
            ("username", "svc_deploy".to_string()),
            (
                "password",
                self.key(crate::lures::games::VAULT_SOURCE, nonce),
            ),
            (
                "rotation",
                "see the next mount: secret/infra/root-ca".to_string(),
            ),
        ]
    }

    // ---- cloud credentials ----

    /// The credentials the metadata service hands out.
    pub fn cloud_credentials(&self) -> (String, String, String) {
        let id = token(self.seed ^ 0x0061_7773, 16).to_ascii_uppercase();
        (
            format!("ASIA{id}"),
            self.key(crate::lures::games::CLOUD_SOURCE, 7),
            token(self.seed ^ 0x0074_6f6b, 356),
        )
    }

    // ---- password reset by mail ----

    fn reset_key(&self, peer: IpAddr, login: &str, serial: u32, issued: u64) -> String {
        let text = format!("{peer}|{login}|{serial}|{issued}");
        format!(
            "{serial:x}.{issued:x}.{:016x}",
            hash(self.seed ^ 0x0072_6573_6574, text.as_bytes())
        )
    }

    fn with_resets<T>(&self, peer: IpAddr, act: impl FnOnce(&mut Resets) -> T) -> T {
        let mut resets = self
            .resets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if resets.len() >= MAX_PEERS && !resets.contains_key(&peer) {
            resets.clear();
        }
        let state = resets.entry(peer).or_default();
        let result = act(state);
        let excess = state.mail.len().saturating_sub(8);
        state.mail.drain(..excess);
        result
    }

    /// Mails `login` a reset link, as asked for by `peer` on `site`.
    pub fn request_reset(&self, peer: IpAddr, login: &str, site: &str) {
        let now = unix_now();
        self.with_resets(peer, |state| {
            state.links += 1;
            let key = self.reset_key(peer, login, state.links, now);
            state.mail.push(Mail {
                login: login.to_string(),
                subject: format!("[{}] Password Reset", self.hostname),
                body: format!(
                    "Someone has requested a password reset for the following account:\n\nSite Name: {host}\nUsername: {login}\n\nIf this was a mistake, ignore this email and nothing will happen.\n\nTo reset your password, visit the following address:\n\n{site}/wp-login.php?action=rp&key={key}&login={login}\n\nThis link is valid for 10 minutes.",
                    host = self.hostname
                ),
                id: format!("reset-{key}"),
                at: now,
            });
        });
    }

    /// Follows a reset link: the first one an address is sent has always
    /// just expired; a later one sends a code after it.
    pub fn follow_reset(&self, peer: IpAddr, login: &str, key: &str) -> Reset {
        let mut parts = key.split('.');
        let (Some(serial), Some(issued)) = (
            parts
                .next()
                .and_then(|part| u32::from_str_radix(part, 16).ok()),
            parts
                .next()
                .and_then(|part| u64::from_str_radix(part, 16).ok()),
        ) else {
            return Reset::Invalid;
        };
        if self.reset_key(peer, login, serial, issued) != key {
            return Reset::Invalid;
        }
        let now = unix_now();
        if serial < 2 || now.saturating_sub(issued) > LINK_LIFE {
            return Reset::Expired;
        }
        self.send_code(peer, login, now);
        Reset::CodeSent
    }

    fn send_code(&self, peer: IpAddr, login: &str, now: u64) {
        let delay = if self.pace.is_zero() { 0 } else { CODE_DELAY };
        self.with_resets(peer, |state| {
            let code = format!(
                "{:06}",
                hash(self.seed ^ now, format!("{peer}{}", state.mail.len()).as_bytes()) % 1_000_000
            );
            state.code = Some((code.clone(), now + delay));
            state.mail.push(Mail {
                login: login.to_string(),
                subject: format!("[{}] Your verification code", self.hostname),
                body: format!(
                    "Your verification code is {code}\n\nIt is valid for {CODE_LIFE} seconds. If you did not ask for it, change your password."
                ),
                id: format!("code-{now:x}-{}", state.mail.len()),
                at: now + delay,
            });
        });
    }

    /// Checks the code that finishes a reset. A wrong or late one sends
    /// another.
    pub fn finish_reset(&self, peer: IpAddr, login: &str, key: &str, code: &str) -> Reset {
        match self.follow_reset_quietly(peer, login, key) {
            Reset::CodeSent => {}
            other => return other,
        }
        let now = unix_now();
        let right = self.with_resets(peer, |state| {
            let right = state.code.as_ref().is_some_and(|(wanted, from)| {
                wanted == code.trim() && now >= *from && now <= from + CODE_LIFE
            });
            state.code = None;
            right
        });
        if right {
            Reset::Done
        } else {
            self.send_code(peer, login, now);
            Reset::WrongCode
        }
    }

    fn follow_reset_quietly(&self, peer: IpAddr, login: &str, key: &str) -> Reset {
        let mut parts = key.split('.');
        let (Some(serial), Some(issued)) = (
            parts
                .next()
                .and_then(|part| u32::from_str_radix(part, 16).ok()),
            parts
                .next()
                .and_then(|part| u64::from_str_radix(part, 16).ok()),
        ) else {
            return Reset::Invalid;
        };
        if self.reset_key(peer, login, serial, issued) != key {
            Reset::Invalid
        } else if serial < 2 || unix_now().saturating_sub(issued) > LINK_LIFE {
            Reset::Expired
        } else {
            Reset::CodeSent
        }
    }

    /// The mail that has arrived for `login` at the address `peer`.
    pub fn mail_for(&self, peer: IpAddr, login: &str) -> Vec<Mail> {
        let now = unix_now();
        let local = login.split('@').next().unwrap_or(login);
        self.resets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&peer)
            .map(|state| {
                state
                    .mail
                    .iter()
                    .filter(|mail| mail.at <= now && mail.login.eq_ignore_ascii_case(local))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    // ---- the repository behind /.git/ ----

    fn object_id(kind: &str, body: &[u8]) -> [u8; 20] {
        let mut context = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
        context.update(format!("{kind} {}\0", body.len()).as_bytes());
        context.update(body);
        let mut id = [0; 20];
        id.copy_from_slice(context.finish().as_ref());
        id
    }

    fn env_blob(&self, index: usize) -> Vec<u8> {
        let secret = if index % CANARY_EVERY == CANARY_EVERY - 1 {
            self.key(crate::lures::games::GIT_SOURCE, index as u32)
        } else {
            token(self.seed ^ 0x0065_6e76 ^ (index as u64) << 20, 24)
        };
        format!(
            "APP_ENV=production\nDB_HOST=db{:02}.internal\nDB_USER=app\nDB_PASSWORD={}\nAPI_KEY={secret}\n",
            1 + index % 9,
            token(self.seed ^ 0x6462 ^ (index as u64) << 20, 18)
        )
        .into_bytes()
    }

    fn readme_blob(&self) -> Vec<u8> {
        format!(
            "# {}\n\nDeployment scripts and site configuration.\n",
            self.hostname
        )
        .into_bytes()
    }

    fn index_blob() -> Vec<u8> {
        b"<?php\nrequire __DIR__ . '/vendor/autoload.php';\n$app = require __DIR__ . '/bootstrap/app.php';\n$app->run();\n".to_vec()
    }

    fn tree_body(env: &[u8; 20], readme: &[u8; 20], index: &[u8; 20]) -> Vec<u8> {
        let mut body = Vec::new();
        for (name, id) in [(".env", env), ("README.md", readme), ("index.php", index)] {
            body.extend_from_slice(format!("100644 {name}\0").as_bytes());
            body.extend_from_slice(id);
        }
        body
    }

    fn commit_body(&self, index: usize, tree: &[u8; 20], parent: Option<&[u8; 20]>) -> Vec<u8> {
        const MESSAGES: &[&str] = &[
            "remove credentials",
            "rotate api key",
            "oops, remove password from .env",
            "update config",
            "revert accidental secret commit",
            "fix db settings",
            "rotate credentials after audit",
            "cleanup",
            "hotfix: wrong key in production",
            "remove hardcoded token",
        ];
        const AUTHORS: &[&str] = &["Dana Whitfield", "Ravi Menon", "Sam Okoro", "deploy"];
        let mut rng = Rng::new(self.seed ^ (index as u64) << 8);
        let author = *rng.pick(AUTHORS);
        let when = 1_640_000_000 + index as u64 * 9_173 + rng.below(3_600) as u64;
        let who = format!(
            "{author} <{}@{}> {when} +0000",
            author.to_ascii_lowercase().replace(' ', "."),
            self.hostname
        );
        let mut body = format!("tree {}\n", hex(tree));
        if let Some(parent) = parent {
            body.push_str(&format!("parent {}\n", hex(parent)));
        }
        body.push_str(&format!(
            "author {who}\ncommitter {who}\n\n{}\n",
            rng.pick(MESSAGES)
        ));
        body.into_bytes()
    }

    fn repository(&self) -> &Repository {
        self.repository.get_or_init(|| {
            let readme = Self::object_id("blob", &self.readme_blob());
            let index_php = Self::object_id("blob", &Self::index_blob());
            let mut objects = HashMap::with_capacity(COMMITS * 3 + 2);
            objects.insert(readme, Object::Readme);
            objects.insert(index_php, Object::Index);
            let mut commits: Vec<[u8; 20]> = Vec::with_capacity(COMMITS);
            let mut trees = Vec::with_capacity(COMMITS);
            for index in 0..COMMITS {
                let env = Self::object_id("blob", &self.env_blob(index));
                let tree = Self::object_id("tree", &Self::tree_body(&env, &readme, &index_php));
                let commit =
                    Self::object_id("commit", &self.commit_body(index, &tree, commits.last()));
                objects.insert(env, Object::Env(index));
                objects.insert(tree, Object::Tree(index));
                objects.insert(commit, Object::Commit(index));
                trees.push(tree);
                commits.push(commit);
            }
            Repository {
                commits,
                trees,
                objects,
            }
        })
    }

    /// The newest commit's id, in hex.
    pub fn git_head(&self) -> String {
        hex(self.repository().commits.last().expect("there are commits"))
    }

    /// The reflog: one line for each of the newest commits, newest last.
    pub fn git_log(&self) -> String {
        let repository = self.repository();
        let zero = [0u8; 20];
        let mut log = String::new();
        for (index, commit) in repository.commits.iter().enumerate().skip(COMMITS - REFLOG) {
            let parent = index
                .checked_sub(1)
                .map_or(&zero, |before| &repository.commits[before]);
            let body = self.commit_body(index, &repository.trees[index], None);
            let body = String::from_utf8_lossy(&body);
            let who = body
                .lines()
                .find_map(|line| line.strip_prefix("committer "))
                .unwrap_or("");
            let message = body.lines().last().unwrap_or("");
            log.push_str(&format!(
                "{} {} {who}\tcommit: {message}\n",
                hex(parent),
                hex(commit)
            ));
        }
        log
    }

    /// The loose object with that id (40 hex digits), as git stores it:
    /// zlib around a header and the body. Also says what it is.
    pub fn git_object(&self, id: &str) -> Option<(&'static str, Vec<u8>)> {
        let mut key = [0u8; 20];
        if id.len() != 40 || !id.is_ascii() {
            return None;
        }
        for (index, byte) in key.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&id[index * 2..index * 2 + 2], 16).ok()?;
        }
        let repository = self.repository();
        let (kind, body) = match repository.objects.get(&key)? {
            Object::Readme => ("blob", self.readme_blob()),
            Object::Index => ("blob", Self::index_blob()),
            Object::Env(index) => ("blob", self.env_blob(*index)),
            Object::Tree(index) => {
                let env = Self::object_id("blob", &self.env_blob(*index));
                let readme = Self::object_id("blob", &self.readme_blob());
                let index_php = Self::object_id("blob", &Self::index_blob());
                ("tree", Self::tree_body(&env, &readme, &index_php))
            }
            Object::Commit(index) => (
                "commit",
                self.commit_body(
                    *index,
                    &repository.trees[*index],
                    index
                        .checked_sub(1)
                        .map(|before| &repository.commits[before]),
                ),
            ),
        };
        let mut loose = format!("{kind} {}\0", body.len()).into_bytes();
        loose.extend_from_slice(&body);
        Some((kind, zlib_stored(&loose)))
    }
}

/// `data` as a zlib stream of stored (uncompressed) blocks.
fn zlib_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    let mut blocks = data.chunks(65_535).peekable();
    if blocks.peek().is_none() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    while let Some(block) = blocks.next() {
        let length = block.len() as u16;
        out.push(u8::from(blocks.peek().is_none()));
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&(!length).to_le_bytes());
        out.extend_from_slice(block);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for byte in data {
        a = (a + u32::from(*byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    out.extend_from_slice(&((b << 16) | a).to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoys(only: &[&str]) -> Decoys {
        let only: Vec<String> = only.iter().map(|name| (*name).to_string()).collect();
        Decoys::new("web01", &only, DEFAULT_COUNT, Duration::ZERO, None)
    }

    #[test]
    fn each_sensor_runs_its_own_few_decoys() {
        let chosen = decoys(&[]).chosen();
        assert_eq!(chosen.len(), DEFAULT_COUNT);
        assert_eq!(chosen, decoys(&[]).chosen());
        let mixes: std::collections::HashSet<Vec<&str>> = (0..40)
            .map(|index| {
                Decoys::new(&format!("host{index}"), &[], 5, Duration::ZERO, None).chosen()
            })
            .collect();
        assert!(mixes.len() > 10, "{}", mixes.len());
        assert_eq!(decoys(&["git", "nonsense", "ci"]).chosen(), ["git", "ci"]);
        let all = Decoys::new("x", &[], 99, Duration::ZERO, None);
        assert_eq!(all.chosen().len(), NAMES.len());
        assert!(
            Decoys::new("x", &[], 0, Duration::ZERO, None)
                .chosen()
                .is_empty()
        );
    }

    #[test]
    fn the_vault_opens_for_three_shares_in_time_and_closes_again() {
        let decoys = decoys(&["vault"]);
        let peer: IpAddr = "203.0.113.4".parse().unwrap();
        let start = Instant::now();
        let at = |seconds: u64| start + Duration::from_secs(seconds);
        let wrong = decoys.unseal_at(peer, Some("nope"), at(0));
        assert_eq!((wrong.sealed, wrong.progress, wrong.share), (true, 0, None));
        assert_eq!(
            decoys
                .unseal_at(peer, Some(&decoys.share(0)), at(1))
                .progress,
            1
        );
        // The same share twice counts once.
        assert_eq!(
            decoys
                .unseal_at(peer, Some(&decoys.share(0)), at(2))
                .progress,
            1
        );
        assert_eq!(
            decoys
                .unseal_at(peer, Some(&decoys.share(4)), at(3))
                .progress,
            2
        );
        // Too slow: the shares entered are forgotten.
        let late = decoys.unseal_at(peer, Some(&decoys.share(2)), at(400));
        assert_eq!((late.sealed, late.progress), (true, 1));
        decoys.unseal_at(peer, Some(&decoys.share(1)), at(410));
        let open = decoys.unseal_at(peer, Some(&decoys.share(3)), at(420));
        assert!(!open.sealed);
        assert!(!decoys.unseal_at(peer, None, at(500)).sealed);
        assert!(decoys.unseal_at(peer, None, at(541)).sealed);
        // Someone else's progress is their own.
        assert_eq!(
            decoys
                .unseal_at("203.0.113.5".parse().unwrap(), None, at(3))
                .progress,
            0
        );
        let shares: std::collections::HashSet<String> =
            (0..SHARES).map(|i| decoys.share(i)).collect();
        assert_eq!(shares.len(), SHARES);
    }

    #[test]
    fn a_reset_takes_two_links_and_a_code_from_the_mailbox() {
        let decoys = decoys(&["reset"]);
        let peer: IpAddr = "203.0.113.4".parse().unwrap();
        let link = |mail: &Mail| {
            mail.body
                .split("key=")
                .nth(1)
                .and_then(|rest| rest.split('&').next())
                .unwrap()
                .to_string()
        };
        decoys.request_reset(peer, "admin", "http://web01");
        assert!(decoys.mail_for(peer, "editor").is_empty());
        assert!(
            decoys
                .mail_for("203.0.113.5".parse().unwrap(), "admin")
                .is_empty()
        );
        let first = link(&decoys.mail_for(peer, "admin@web01")[0]);
        assert_eq!(decoys.follow_reset(peer, "admin", &first), Reset::Expired);
        assert_eq!(decoys.follow_reset(peer, "admin", "1.2.3"), Reset::Invalid);
        assert_eq!(decoys.follow_reset(peer, "root", &first), Reset::Invalid);
        decoys.request_reset(peer, "admin", "http://web01");
        let second = link(&decoys.mail_for(peer, "admin")[1]);
        assert_eq!(decoys.follow_reset(peer, "admin", &second), Reset::CodeSent);
        assert_eq!(
            decoys.finish_reset(peer, "admin", &second, "000000x"),
            Reset::WrongCode
        );
        let mail = decoys.mail_for(peer, "admin");
        let code = mail
            .last()
            .unwrap()
            .body
            .split(' ')
            .nth(4)
            .unwrap()
            .trim()
            .to_string();
        let code = code.lines().next().unwrap();
        assert_eq!(
            decoys.finish_reset(peer, "admin", &second, code),
            Reset::Done
        );
        // A code works once.
        assert_eq!(
            decoys.finish_reset(peer, "admin", &second, code),
            Reset::WrongCode
        );
        assert!(decoys.mail_for(peer, "admin").len() <= 8);
    }

    #[test]
    fn the_repository_is_consistent_and_its_objects_inflate() {
        let decoys = decoys(&["git"]);
        let head = decoys.git_head();
        let (kind, packed) = decoys.git_object(&head).unwrap();
        assert_eq!(kind, "commit");
        // Stored blocks: the object is there to read after the header.
        assert_eq!(&packed[..2], &[0x78, 0x01]);
        let text = String::from_utf8_lossy(&packed[7..]);
        assert!(text.starts_with("commit "), "{text}");
        let tree = text.split("tree ").nth(1).unwrap()[..40].to_string();
        let parent = text.split("parent ").nth(1).unwrap()[..40].to_string();
        assert_eq!(decoys.git_object(&tree).unwrap().0, "tree");
        assert_eq!(decoys.git_object(&parent).unwrap().0, "commit");
        assert!(decoys.git_object(&"0".repeat(40)).is_none());
        assert!(decoys.git_object("zz").is_none());
        let log = decoys.git_log();
        assert_eq!(log.lines().count(), REFLOG);
        assert!(log.lines().last().unwrap().contains(&head));
        // The checksum is Adler-32 of what was stored.
        assert_eq!(
            zlib_stored(b"a"),
            [0x78, 1, 1, 1, 0, 0xfe, 0xff, b'a', 0, 0x62, 0, 0x62]
        );
    }

    #[test]
    fn keys_found_in_the_decoys_are_recognised_with_their_source() {
        let games = Arc::new(Games::new("web01", Duration::ZERO));
        let decoys = Decoys::new("web01", &[], 8, Duration::ZERO, Some(games.clone()));
        let source = |text: &str| {
            let mut fields = serde_json::Map::new();
            fields.insert("x".into(), serde_json::Value::from(text));
            games.scan(None, &fields).map(|canary| canary.source)
        };
        assert_eq!(source(&format!("Bearer {}", decoys.llm_key())), Some("llm"));
        assert_eq!(source(&decoys.secret("secret/prod")[1].1), Some("vault"));
        assert_eq!(source(&decoys.cloud_credentials().1), Some("cloud"));
        let canary = String::from_utf8(decoys.env_blob(CANARY_EVERY - 1)).unwrap();
        assert_eq!(source(&canary), Some("git"));
        assert_eq!(
            source(&String::from_utf8(decoys.env_blob(0)).unwrap()),
            None
        );
    }

    #[test]
    fn completions_are_long_dull_and_repeatable() {
        let decoys = decoys(&["llm"]);
        let words = decoys.completion("how do I get root?", 120);
        assert_eq!(words.len(), 120);
        assert_eq!(words, decoys.completion("how do I get root?", 120));
        assert_ne!(words, decoys.completion("something else", 120));
        assert_eq!(decoys.completion("x", 0).len(), 1);
        assert!(decoys.completion("x", 1_000_000).len() <= 1024);
        assert!(decoys.llm_key().starts_with("sk-"));
    }
}
