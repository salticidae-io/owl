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
use std::collections::{HashMap, VecDeque};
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
const COMMITS: usize = 4_096;
const SHARED_COMMITS: usize = COMMITS - LIVE_ENVS;
/// Newest commits the reflog lists.
const REFLOG: usize = 2_000;
/// One commit in this many holds a key that is a canary.
const CANARY_EVERY: usize = 64;
/// Newest repository revisions point back to the sensor's MariaDB listener.
const LIVE_ENVS: usize = 16;
const ISSUE_NONCE: u32 = 0x8000_0000;
const WEBHOOK_KIND: u32 = 0x4000_0000;
const ISSUE_TAG_MASK: u32 = 0x03ff_ffff;
/// An API token's nonce: the issue flag, nineteen bits for the address it
/// was listed to and twelve for the row, so that a page never repeats one.
const API_TAG_MASK: u32 = 0x0007_ffff;
const API_ROW_MASK: u32 = 0x0fff;
const DEPLOY_NONCE: u32 = 0x7fff_fffd;
const REMOTE_NONCE: u32 = 0x7fff_fffe;
const GIT_REMOTE_PATH: &str = "/scm/site.git";
const MAX_LIVE_PASSWORDS: usize = 256 * LIVE_ENVS;
const COMMIT_MESSAGES: &[&str] = &[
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
    "add retry handling to payment client",
    "update queue worker tests",
    "refactor database connection setup",
    "fix timezone in daily report",
    "add health check to deployment",
    "update composer dependencies",
    "handle empty webhook response",
    "reduce log volume in checkout",
    "add service configuration",
    "fix stale cache after user update",
];
const COMMIT_AUTHORS: &[&str] = &["Dana Whitfield", "Ravi Menon", "Sam Okoro", "deploy"];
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

enum TipObject {
    Commit(usize),
    Tree(usize),
    Env(usize),
    Gitignore,
    Composer,
    ConfigTree,
    DatabaseConfig,
    ServicesConfig,
    Deploy,
}

struct Repository {
    commits: Vec<[u8; 20]>,
    trees: Vec<[u8; 20]>,
    objects: HashMap<[u8; 20], Object>,
}

struct Tip {
    issue_tag: u32,
    commits: Vec<[u8; 20]>,
    trees: Vec<[u8; 20]>,
    objects: HashMap<[u8; 20], TipObject>,
}

/// A bounded set of Git-decoy DB passwords that the MariaDB listener accepts.
pub type LivePasswords = Arc<Mutex<VecDeque<String>>>;

pub struct Decoys {
    seed: u64,
    hostname: String,
    public_host: String,
    callback_host: String,
    chosen: u8,
    pace: Duration,
    keys: Option<Arc<Games>>,
    completions: Arc<Semaphore>,
    vault: Mutex<HashMap<IpAddr, Unsealing>>,
    resets: Mutex<HashMap<IpAddr, Resets>>,
    repository: OnceLock<Repository>,
    tips: Mutex<HashMap<IpAddr, Arc<Tip>>>,
    live_passwords: LivePasswords,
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
            public_host: hostname.to_string(),
            callback_host: hostname.to_string(),
            chosen,
            pace,
            keys,
            completions: Arc::new(Semaphore::new(MAX_COMPLETIONS)),
            vault: Mutex::new(HashMap::new()),
            resets: Mutex::new(HashMap::new()),
            repository: OnceLock::new(),
            tips: Mutex::new(HashMap::new()),
            live_passwords: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    /// The public name used by credentials and remote URLs in the git decoy.
    pub fn with_public_host(mut self, host: &str) -> Self {
        self.public_host = host.to_string();
        self
    }

    /// Host that webhook URLs in the Git decoy point back to.
    pub fn with_callback_host(mut self, host: &str) -> Self {
        self.callback_host = host.to_string();
        self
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

    // ---- the API that never runs out ----

    fn api_tag(&self, peer: IpAddr) -> u32 {
        let peer = peer.to_string();
        hash(self.seed ^ 0x6170_692d_6970, peer.as_bytes()) as u32 & API_TAG_MASK
    }

    /// Short identifier for the API tokens listed to `peer`, as a token
    /// that comes back carries it in `canary_issue_tag`.
    pub fn api_issue_tag(&self, peer: IpAddr) -> String {
        format!("{:05x}", self.api_tag(peer))
    }

    /// The token in row `id` of the API's token list as `peer` sees it.
    /// Every address is shown keys of its own, so one that turns up again,
    /// here or in a login elsewhere, says who it was listed to.
    pub fn api_token(&self, peer: IpAddr, id: u64) -> String {
        let nonce = ISSUE_NONCE | (self.api_tag(peer) << 12) | (id as u32 & API_ROW_MASK);
        format!("tok_{}", self.key(crate::lures::games::API_SOURCE, nonce))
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

    fn issue_nonce(issue_tag: u32, kind: u32, index: usize) -> u32 {
        ISSUE_NONCE | ((issue_tag & ISSUE_TAG_MASK) << 4) | kind | (index as u32 & 0x0f)
    }

    fn issue_tag(&self, peer: IpAddr) -> u32 {
        let peer = peer.to_string();
        hash(self.seed ^ 0x6769_742d_6970, peer.as_bytes()) as u32 & ISSUE_TAG_MASK
    }

    /// Short identifier for the source-specific Git history and canaries.
    pub fn git_issue_tag(&self, peer: IpAddr) -> String {
        format!("{:07x}", self.issue_tag(peer))
    }

    fn url_host(host: &str) -> String {
        match host.parse::<IpAddr>() {
            Ok(IpAddr::V6(address)) => format!("[{address}]"),
            _ => host.to_string(),
        }
    }

    fn env_blob(&self, index: usize, issue_tag: Option<u32>) -> Vec<u8> {
        let api_key = if index % CANARY_EVERY == CANARY_EVERY - 1 {
            self.key(crate::lures::games::GIT_SOURCE, index as u32)
        } else {
            token(self.seed ^ 0x0065_6e76 ^ (index as u64) << 20, 24)
        };
        let database = if let Some(issue_tag) = issue_tag {
            let password = self.key(
                crate::lures::games::GIT_SOURCE,
                Self::issue_nonce(issue_tag, 0, index),
            );
            let webhook = self.key(
                crate::lures::games::GIT_SOURCE,
                Self::issue_nonce(issue_tag, WEBHOOK_KIND, index),
            );
            let callback_host = Self::url_host(&self.callback_host);
            format!(
                "DB_HOST={}\nDB_PORT=3306\nDB_DATABASE=app\nDB_PASSWORD={password}\nDEPLOY_WEBHOOK=https://{callback_host}/hooks/deploy/{webhook}\nALERT_WEBHOOK_URL=https://{callback_host}/hooks/alerts/{webhook}\n",
                self.public_host,
            )
        } else {
            format!(
                "DB_HOST=db{:02}.internal\nDB_PASSWORD={}\n",
                1 + index % 9,
                token(self.seed ^ 0x6462 ^ (index as u64) << 20, 18)
            )
        };
        format!("APP_ENV=production\n{database}DB_USER=app\nAPI_KEY={api_key}\n").into_bytes()
    }

    /// The bounded list of source-specific DB passwords accepted by MariaDB.
    pub fn live_passwords(&self) -> LivePasswords {
        self.live_passwords.clone()
    }

    /// Credentials and path in the planted dumb-HTTP remote.
    pub fn git_remote(&self) -> (String, String, &'static str) {
        (
            "deploy".to_string(),
            self.key(crate::lures::games::GIT_SOURCE, REMOTE_NONCE),
            GIT_REMOTE_PATH,
        )
    }

    /// A clone URL that carries the planted deploy token.
    pub fn git_config(&self) -> String {
        let (user, token, path) = self.git_remote();
        let host = Self::url_host(&self.public_host);
        format!(
            "[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = https://{user}:{token}@{host}{path}\n"
        )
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

    fn gitignore_blob() -> Vec<u8> {
        b"/vendor/\n.env.local\n/storage/*.key\n".to_vec()
    }

    fn composer_blob() -> Vec<u8> {
        br#"{
  "name": "northstar/portal",
  "type": "project",
  "require": {"php": "^8.2", "laravel/framework": "^11.0"},
  "scripts": {"post-install-cmd": ["@php artisan package:discover"]}
}
"#
        .to_vec()
    }

    fn database_config_blob() -> Vec<u8> {
        b"<?php\nreturn [\n    'default' => env('DB_CONNECTION', 'mysql'),\n    'connections' => [\n        'mysql' => [\n            'host' => env('DB_HOST'),\n            'port' => env('DB_PORT', '3306'),\n            'database' => env('DB_DATABASE'),\n            'username' => env('DB_USER'),\n            'password' => env('DB_PASSWORD'),\n        ],\n    ],\n];\n".to_vec()
    }

    fn services_config_blob() -> Vec<u8> {
        b"<?php\nreturn [\n    'deploy' => ['webhook' => env('DEPLOY_WEBHOOK')],\n    'alerts' => ['webhook' => env('ALERT_WEBHOOK_URL')],\n];\n".to_vec()
    }

    fn shell_quote(value: &str) -> String {
        format!("'{}'", value.replace('\'', "'\\''"))
    }

    fn deploy_blob(&self) -> Vec<u8> {
        let password = self.key(crate::lures::games::GIT_SOURCE, DEPLOY_NONCE);
        format!(
            "#!/bin/sh\nset -eu\nDEPLOY_HOST={}\nDEPLOY_PASSWORD={}\nsshpass -p \"$DEPLOY_PASSWORD\" ssh -p 2222 -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new \"deploy@$DEPLOY_HOST\" 'echo deployment accepted'\n",
            Self::shell_quote(&self.public_host),
            Self::shell_quote(&password),
        )
        .into_bytes()
    }

    fn tree_body(env: &[u8; 20], readme: &[u8; 20], index: &[u8; 20]) -> Vec<u8> {
        let mut body = Vec::new();
        for (name, id) in [(".env", env), ("README.md", readme), ("index.php", index)] {
            body.extend_from_slice(format!("100644 {name}\0").as_bytes());
            body.extend_from_slice(id);
        }
        body
    }

    fn config_tree_body(database: &[u8; 20], services: &[u8; 20]) -> Vec<u8> {
        let mut body = Vec::new();
        for (name, id) in [("database.php", database), ("services.php", services)] {
            body.extend_from_slice(format!("100644 {name}\0").as_bytes());
            body.extend_from_slice(id);
        }
        body
    }

    fn rich_tree_body(
        env: &[u8; 20],
        readme: &[u8; 20],
        index: &[u8; 20],
        gitignore: &[u8; 20],
        composer: &[u8; 20],
        config: &[u8; 20],
        deploy: &[u8; 20],
    ) -> Vec<u8> {
        let mut body = Vec::new();
        for (name, id) in [
            (".env", env),
            (".gitignore", gitignore),
            ("README.md", readme),
            ("composer.json", composer),
        ] {
            body.extend_from_slice(format!("100644 {name}\0").as_bytes());
            body.extend_from_slice(id);
        }
        body.extend_from_slice(b"40000 config\0");
        body.extend_from_slice(config);
        body.extend_from_slice(b"100755 deploy.sh\0");
        body.extend_from_slice(deploy);
        body.extend_from_slice(b"100644 index.php\0");
        body.extend_from_slice(index);
        body
    }

    fn commit_details(&self, index: usize) -> (String, &'static str) {
        let mut rng = Rng::new(self.seed ^ (index as u64) << 8);
        let author = *rng.pick(COMMIT_AUTHORS);
        let when = 1_640_000_000 + index as u64 * 9_173 + rng.below(3_600) as u64;
        let who = format!(
            "{author} <{}@{}> {when} +0000",
            author.to_ascii_lowercase().replace(' ', "."),
            self.hostname
        );
        (who, rng.pick(COMMIT_MESSAGES))
    }

    fn commit_body(&self, index: usize, tree: &[u8; 20], parent: Option<&[u8; 20]>) -> Vec<u8> {
        let (who, message) = self.commit_details(index);
        let mut body = format!("tree {}\n", hex(tree));
        if let Some(parent) = parent {
            body.push_str(&format!("parent {}\n", hex(parent)));
        }
        body.push_str(&format!("author {who}\ncommitter {who}\n\n{}\n", message));
        body.into_bytes()
    }

    fn repository(&self) -> &Repository {
        self.repository.get_or_init(|| {
            let readme = Self::object_id("blob", &self.readme_blob());
            let index_php = Self::object_id("blob", &Self::index_blob());
            let mut objects = HashMap::with_capacity(SHARED_COMMITS * 3 + 2);
            objects.insert(readme, Object::Readme);
            objects.insert(index_php, Object::Index);
            let mut commits: Vec<[u8; 20]> = Vec::with_capacity(SHARED_COMMITS);
            let mut trees = Vec::with_capacity(SHARED_COMMITS);
            for index in 0..SHARED_COMMITS {
                let env = Self::object_id("blob", &self.env_blob(index, None));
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

    fn tip(&self, peer: IpAddr) -> Arc<Tip> {
        let mut tips = self
            .tips
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(tip) = tips.get(&peer) {
            return Arc::clone(tip);
        }
        if tips.len() >= MAX_PEERS {
            tips.clear();
        }

        let issue_tag = self.issue_tag(peer);
        let repository = self.repository();
        let readme = Self::object_id("blob", &self.readme_blob());
        let index_php = Self::object_id("blob", &Self::index_blob());
        let gitignore = Self::object_id("blob", &Self::gitignore_blob());
        let composer = Self::object_id("blob", &Self::composer_blob());
        let database = Self::object_id("blob", &Self::database_config_blob());
        let services = Self::object_id("blob", &Self::services_config_blob());
        let config = Self::object_id("tree", &Self::config_tree_body(&database, &services));
        let deploy = Self::object_id("blob", &self.deploy_blob());
        let mut objects = HashMap::with_capacity(LIVE_ENVS * 3 + 8);
        objects.insert(gitignore, TipObject::Gitignore);
        objects.insert(composer, TipObject::Composer);
        objects.insert(config, TipObject::ConfigTree);
        objects.insert(database, TipObject::DatabaseConfig);
        objects.insert(services, TipObject::ServicesConfig);
        objects.insert(deploy, TipObject::Deploy);
        let mut commits = Vec::with_capacity(LIVE_ENVS);
        let mut trees = Vec::with_capacity(LIVE_ENVS);
        for index in SHARED_COMMITS..COMMITS {
            let env = Self::object_id("blob", &self.env_blob(index, Some(issue_tag)));
            let tree = Self::object_id(
                "tree",
                &Self::rich_tree_body(
                    &env, &readme, &index_php, &gitignore, &composer, &config, &deploy,
                ),
            );
            let parent = commits.last().or_else(|| repository.commits.last());
            let commit = Self::object_id("commit", &self.commit_body(index, &tree, parent));
            objects.insert(env, TipObject::Env(index));
            objects.insert(tree, TipObject::Tree(index));
            objects.insert(commit, TipObject::Commit(index));
            trees.push(tree);
            commits.push(commit);
        }
        if self.has("git") {
            let mut passwords = self
                .live_passwords
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            passwords.extend((SHARED_COMMITS..COMMITS).map(|index| {
                self.key(
                    crate::lures::games::GIT_SOURCE,
                    Self::issue_nonce(issue_tag, 0, index),
                )
            }));
            while passwords.len() > MAX_LIVE_PASSWORDS {
                passwords.pop_front();
            }
        }
        let tip = Arc::new(Tip {
            issue_tag,
            commits,
            trees,
            objects,
        });
        tips.insert(peer, Arc::clone(&tip));
        tip
    }

    /// The newest commit's id, in hex.
    pub fn git_head(&self, peer: IpAddr) -> String {
        hex(self
            .tip(peer)
            .commits
            .last()
            .expect("there are tip commits"))
    }

    /// The Git index v2 for the source-specific repository tip.
    pub fn git_index(&self, peer: IpAddr) -> Vec<u8> {
        let _tip = self.tip(peer);
        let issue_tag = self.issue_tag(peer);
        let env = self.env_blob(COMMITS - 1, Some(issue_tag));
        let readme = self.readme_blob();
        let gitignore = Self::gitignore_blob();
        let composer = Self::composer_blob();
        let database = Self::database_config_blob();
        let services = Self::services_config_blob();
        let deploy = self.deploy_blob();
        let index = Self::index_blob();
        let entries = [
            (".env", Self::object_id("blob", &env), 0o100644, env.len()),
            (
                ".gitignore",
                Self::object_id("blob", &gitignore),
                0o100644,
                gitignore.len(),
            ),
            (
                "README.md",
                Self::object_id("blob", &readme),
                0o100644,
                readme.len(),
            ),
            (
                "composer.json",
                Self::object_id("blob", &composer),
                0o100644,
                composer.len(),
            ),
            (
                "config/database.php",
                Self::object_id("blob", &database),
                0o100644,
                database.len(),
            ),
            (
                "config/services.php",
                Self::object_id("blob", &services),
                0o100644,
                services.len(),
            ),
            (
                "deploy.sh",
                Self::object_id("blob", &deploy),
                0o100755,
                deploy.len(),
            ),
            (
                "index.php",
                Self::object_id("blob", &index),
                0o100644,
                index.len(),
            ),
        ];
        let mut output = Vec::new();
        output.extend_from_slice(b"DIRC");
        output.extend_from_slice(&2u32.to_be_bytes());
        output.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        for (path, id, mode, size) in entries {
            let entry_start = output.len();
            for value in [0u32, 0, 0, 0, 0, 0, mode, 0, 0, size as u32] {
                output.extend_from_slice(&value.to_be_bytes());
            }
            output.extend_from_slice(&id);
            let flags = u16::try_from(path.len().min(0x0fff)).unwrap_or(0x0fff);
            output.extend_from_slice(&flags.to_be_bytes());
            output.extend_from_slice(path.as_bytes());
            output.push(0);
            while (output.len() - entry_start) % 8 != 0 {
                output.push(0);
            }
        }
        output.extend_from_slice(
            ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &output).as_ref(),
        );
        output
    }

    /// A shared, older commit used by the production branch ref.
    pub fn git_production(&self) -> String {
        let repository = self.repository();
        hex(&repository.commits[SHARED_COMMITS.saturating_sub(8)])
    }

    /// The fetched main branch recorded in Git's `FETCH_HEAD` file.
    pub fn git_fetch_head(&self, peer: IpAddr) -> String {
        format!(
            "{}\t\tbranch 'main' of https://{}/site.git\n",
            self.git_head(peer),
            Self::url_host(&self.public_host)
        )
    }

    /// A tag pointing at the current repository tip.
    pub fn git_tag(&self, peer: IpAddr) -> String {
        self.git_head(peer)
    }

    /// The newest commit message, as found in `.git/COMMIT_EDITMSG`.
    pub fn git_message(&self, _peer: IpAddr) -> String {
        self.commit_details(COMMITS - 1).1.to_string()
    }

    /// The reflog: one line for each of the newest commits, newest last.
    pub fn git_log(&self, peer: IpAddr) -> String {
        let repository = self.repository();
        let tip = self.tip(peer);
        let zero = [0u8; 20];
        let mut log = String::new();
        for index in COMMITS - REFLOG..COMMITS {
            let commit = if index < SHARED_COMMITS {
                repository.commits[index]
            } else {
                tip.commits[index - SHARED_COMMITS]
            };
            let parent = if index == 0 {
                zero
            } else if index - 1 < SHARED_COMMITS {
                repository.commits[index - 1]
            } else {
                tip.commits[index - 1 - SHARED_COMMITS]
            };
            let tree = if index < SHARED_COMMITS {
                repository.trees[index]
            } else {
                tip.trees[index - SHARED_COMMITS]
            };
            let body = self.commit_body(index, &tree, None);
            let body = String::from_utf8_lossy(&body);
            let who = body
                .lines()
                .find_map(|line| line.strip_prefix("committer "))
                .unwrap_or("");
            let message = body.lines().last().unwrap_or("");
            log.push_str(&format!(
                "{} {} {who}\tcommit: {message}\n",
                hex(&parent),
                hex(&commit)
            ));
        }
        log
    }

    /// The loose object with that id (40 hex digits), as git stores it:
    /// zlib around a header and the body. Also says what it is.
    pub fn git_object(&self, peer: IpAddr, id: &str) -> Option<(&'static str, Vec<u8>)> {
        let mut key = [0u8; 20];
        if id.len() != 40 || !id.is_ascii() {
            return None;
        }
        for (index, byte) in key.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&id[index * 2..index * 2 + 2], 16).ok()?;
        }
        let repository = self.repository();
        let tip = self.tip(peer);
        let (kind, body) = if let Some(object) = tip.objects.get(&key) {
            match object {
                TipObject::Commit(index) => {
                    let slot = index - SHARED_COMMITS;
                    let parent = if slot == 0 {
                        repository.commits.last()
                    } else {
                        tip.commits.get(slot - 1)
                    };
                    ("commit", self.commit_body(*index, &tip.trees[slot], parent))
                }
                TipObject::Tree(index) => {
                    let env = Self::object_id("blob", &self.env_blob(*index, Some(tip.issue_tag)));
                    let readme = Self::object_id("blob", &self.readme_blob());
                    let index_php = Self::object_id("blob", &Self::index_blob());
                    let gitignore = Self::object_id("blob", &Self::gitignore_blob());
                    let composer = Self::object_id("blob", &Self::composer_blob());
                    let database = Self::object_id("blob", &Self::database_config_blob());
                    let services = Self::object_id("blob", &Self::services_config_blob());
                    let config =
                        Self::object_id("tree", &Self::config_tree_body(&database, &services));
                    let deploy = Self::object_id("blob", &self.deploy_blob());
                    (
                        "tree",
                        Self::rich_tree_body(
                            &env, &readme, &index_php, &gitignore, &composer, &config, &deploy,
                        ),
                    )
                }
                TipObject::Env(index) => ("blob", self.env_blob(*index, Some(tip.issue_tag))),
                TipObject::Gitignore => ("blob", Self::gitignore_blob()),
                TipObject::Composer => ("blob", Self::composer_blob()),
                TipObject::ConfigTree => {
                    let database = Self::object_id("blob", &Self::database_config_blob());
                    let services = Self::object_id("blob", &Self::services_config_blob());
                    ("tree", Self::config_tree_body(&database, &services))
                }
                TipObject::DatabaseConfig => ("blob", Self::database_config_blob()),
                TipObject::ServicesConfig => ("blob", Self::services_config_blob()),
                TipObject::Deploy => ("blob", self.deploy_blob()),
            }
        } else {
            match repository.objects.get(&key)? {
                Object::Readme => ("blob", self.readme_blob()),
                Object::Index => ("blob", Self::index_blob()),
                Object::Env(index) => ("blob", self.env_blob(*index, None)),
                Object::Tree(index) => {
                    let env = Self::object_id("blob", &self.env_blob(*index, None));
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
            }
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
    fn per_source_git_tips_share_history_but_have_unique_canaries() {
        let games = Arc::new(Games::new("web01", Duration::ZERO));
        let decoys = Decoys::new(
            "web01",
            &["git".into()],
            1,
            Duration::ZERO,
            Some(games.clone()),
        )
        .with_public_host("sensor.example.test")
        .with_callback_host("hooks.example.test");
        let first: IpAddr = "203.0.113.11".parse().unwrap();
        let second: IpAddr = "203.0.113.12".parse().unwrap();
        let head = decoys.git_head(first);
        let other_head = decoys.git_head(second);
        assert_ne!(head, other_head);
        let (kind, packed) = decoys.git_object(first, &head).unwrap();
        assert_eq!(kind, "commit");
        // Stored blocks: the object is there to read after the header.
        assert_eq!(&packed[..2], &[0x78, 0x01]);
        let text = String::from_utf8_lossy(&packed[7..]);
        assert!(text.starts_with("commit "), "{text}");
        let tree = text.split("tree ").nth(1).unwrap()[..40].to_string();
        let parent = text.split("parent ").nth(1).unwrap()[..40].to_string();
        let (_, tree_object) = decoys.git_object(first, &tree).unwrap();
        assert_eq!(decoys.git_object(first, &parent).unwrap().0, "commit");
        for entry in [
            b".gitignore\0".as_slice(),
            b"composer.json\0",
            b"config\0",
            b"deploy.sh\0",
            b"index.php\0",
        ] {
            assert!(
                tree_object[7..]
                    .windows(entry.len())
                    .any(|bytes| bytes == entry)
            );
        }
        assert!(
            tree_object
                .windows(b"100755 deploy.sh\0".len())
                .any(|bytes| { bytes == b"100755 deploy.sh\0" })
        );
        let tip = decoys.tip(first);
        let config_id = tip
            .objects
            .iter()
            .find_map(|(id, object)| matches!(object, TipObject::ConfigTree).then_some(hex(id)))
            .unwrap();
        assert_eq!(decoys.git_object(first, &config_id).unwrap().0, "tree");
        assert!(
            String::from_utf8_lossy(
                &decoys
                    .git_object(
                        first,
                        &tip.objects
                            .iter()
                            .find_map(|(id, object)| matches!(object, TipObject::DatabaseConfig)
                                .then_some(hex(id)))
                            .unwrap(),
                    )
                    .unwrap()
                    .1[7..]
            )
            .contains("DB_PASSWORD")
        );

        let shared = hex(&decoys.repository().commits[SHARED_COMMITS - 1]);
        assert_eq!(
            decoys.git_object(first, &shared).unwrap(),
            decoys.git_object(second, &shared).unwrap()
        );

        let env_first =
            String::from_utf8(decoys.env_blob(COMMITS - 1, Some(tip.issue_tag))).unwrap();
        let env_second =
            String::from_utf8(decoys.env_blob(COMMITS - 1, Some(decoys.issue_tag(second))))
                .unwrap();
        fn password(env: &str) -> &str {
            env.lines()
                .find_map(|line| line.strip_prefix("DB_PASSWORD="))
                .unwrap()
        }
        let first_password = password(&env_first);
        let second_password = password(&env_second);
        assert_ne!(first_password, second_password);
        assert_eq!(
            games.check(first_password).unwrap().fields()["canary_issue_tag"],
            decoys.git_issue_tag(first)
        );
        assert_eq!(
            games.check(second_password).unwrap().fields()["canary_issue_tag"],
            decoys.git_issue_tag(second)
        );
        let live = decoys
            .live_passwords()
            .lock()
            .unwrap()
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        assert!(live.contains(&first_password.to_string()));
        assert!(live.contains(&second_password.to_string()));
        let webhook = env_first
            .lines()
            .find_map(|line| line.strip_prefix("DEPLOY_WEBHOOK="))
            .unwrap();
        assert!(webhook.starts_with("https://hooks.example.test/hooks/deploy/"));
        let webhook_key = webhook.rsplit('/').next().unwrap();
        assert_eq!(
            games.check(webhook_key).unwrap().fields()["canary_issue_tag"],
            decoys.git_issue_tag(first)
        );
        assert!(decoys.git_tag(first) == head);
        assert_eq!(
            decoys.git_message(first),
            decoys.commit_details(COMMITS - 1).1
        );

        assert!(decoys.git_object(first, &"0".repeat(40)).is_none());
        assert!(decoys.git_object(first, "zz").is_none());
        let log = decoys.git_log(first);
        assert_eq!(log.lines().count(), REFLOG);
        assert!(log.lines().last().unwrap().contains(&head));
        // The checksum is Adler-32 of what was stored.
        assert_eq!(
            zlib_stored(b"a"),
            [0x78, 1, 1, 1, 0, 0xfe, 0xff, b'a', 0, 0x62, 0, 0x62]
        );
    }

    #[test]
    fn newest_git_envs_point_to_the_public_database_and_callback_host() {
        let games = Arc::new(Games::new("web01", Duration::ZERO));
        let git_decoys = Decoys::new(
            "web01",
            &["git".into()],
            1,
            Duration::ZERO,
            Some(games.clone()),
        )
        .with_public_host("sensor.example.test")
        .with_callback_host("hooks.example.test");
        let issue_tag = git_decoys.issue_tag("203.0.113.11".parse().unwrap());
        let env = String::from_utf8(git_decoys.env_blob(COMMITS - 1, Some(issue_tag))).unwrap();
        assert!(env.contains("DB_HOST=sensor.example.test\n"));
        assert!(env.contains("DB_PORT=3306\nDB_DATABASE=app\n"));
        assert!(env.contains("https://hooks.example.test/hooks/deploy/"));
        assert!(env.contains("https://hooks.example.test/hooks/alerts/"));
        let password = env
            .lines()
            .find_map(|line| line.strip_prefix("DB_PASSWORD="))
            .unwrap();
        assert!(git_decoys.live_passwords().lock().unwrap().is_empty());
        assert_eq!(games.check(password).map(|key| key.source), Some("git"));
        assert!(
            Decoys::new("web01", &["git".into()], 1, Duration::ZERO, None)
                .live_passwords()
                .lock()
                .unwrap()
                .is_empty()
        );
        assert!(
            Decoys::new("web01", &["llm".into()], 1, Duration::ZERO, None)
                .live_passwords()
                .lock()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn git_index_v2_paths_and_blob_ids_match_the_tip() {
        let decoys = Decoys::new("web01", &["git".into()], 1, Duration::ZERO, None);
        let peer: IpAddr = "203.0.113.11".parse().unwrap();
        let index = decoys.git_index(peer);
        assert_eq!(&index[..4], b"DIRC");
        assert_eq!(u32::from_be_bytes(index[4..8].try_into().unwrap()), 2);
        let count = u32::from_be_bytes(index[8..12].try_into().unwrap());
        assert_eq!(count, 8);
        let checksum = ring::digest::digest(
            &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
            &index[..index.len() - 20],
        );
        assert_eq!(checksum.as_ref(), &index[index.len() - 20..]);

        let expected = [
            ".env",
            ".gitignore",
            "README.md",
            "composer.json",
            "config/database.php",
            "config/services.php",
            "deploy.sh",
            "index.php",
        ];
        let mut paths = Vec::with_capacity(count as usize);
        let mut cursor = 12;
        for expected_path in expected {
            let entry_start = cursor;
            let id = &index[cursor + 40..cursor + 60];
            let flags = u16::from_be_bytes(index[cursor + 60..cursor + 62].try_into().unwrap());
            let path_start = cursor + 62;
            let path_end = index[path_start..]
                .iter()
                .position(|byte| *byte == 0)
                .map(|offset| path_start + offset)
                .unwrap();
            let path = std::str::from_utf8(&index[path_start..path_end]).unwrap();
            assert_eq!(usize::from(flags & 0x0fff), path.len());
            assert_eq!(path, expected_path);
            paths.push(path.to_string());
            let id = hex(id);
            assert_eq!(decoys.git_object(peer, &id).unwrap().0, "blob", "{path}");
            cursor = path_end + 1;
            while (cursor - entry_start) % 8 != 0 {
                assert_eq!(index[cursor], 0);
                cursor += 1;
            }
        }
        assert_eq!(cursor, index.len() - 20);
        assert_eq!(paths.len(), count as usize);
        assert_ne!(decoys.git_production(), decoys.git_head(peer));
        assert!(decoys.git_fetch_head(peer).contains(&decoys.git_head(peer)));
    }

    #[test]
    fn git_remote_url_and_password_are_canary_backed() {
        let games = Arc::new(Games::new("web01", Duration::ZERO));
        let decoys = Decoys::new(
            "web01",
            &["git".into()],
            1,
            Duration::ZERO,
            Some(games.clone()),
        )
        .with_public_host("sensor.example.test");
        let (user, token, path) = decoys.git_remote();
        assert_eq!(user, "deploy");
        assert_eq!(path, GIT_REMOTE_PATH);
        assert_eq!(games.check(&token).map(|key| key.source), Some("git"));
        assert!(
            decoys
                .git_config()
                .contains(&format!("https://{user}:{token}@sensor.example.test{path}"))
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
        let peer: IpAddr = "203.0.113.77".parse().unwrap();
        assert_eq!(source(&decoys.api_token(peer, 1)), Some("api"));
        let canary = String::from_utf8(decoys.env_blob(CANARY_EVERY - 1, None)).unwrap();
        assert_eq!(source(&canary), Some("git"));
        assert_eq!(
            source(&String::from_utf8(decoys.env_blob(0, None)).unwrap()),
            None
        );
    }

    #[test]
    fn api_tokens_are_keys_of_the_address_they_are_listed_to() {
        let games = Arc::new(Games::new("web01", Duration::ZERO));
        let decoys = Decoys::new("web01", &[], 8, Duration::ZERO, Some(games.clone()));
        let peer: IpAddr = "203.0.113.77".parse().unwrap();
        let other: IpAddr = "198.51.100.9".parse().unwrap();
        let check = |token: String| games.check(token.strip_prefix("tok_").unwrap());

        let found = check(decoys.api_token(peer, 1)).unwrap();
        assert_eq!((found.source, found.tier), ("api", "admin"));
        assert_eq!(
            found.fields()["canary_issue_tag"],
            decoys.api_issue_tag(peer)
        );
        // The same row reads the same again; another address is shown
        // another token, under a tag of its own.
        assert_eq!(decoys.api_token(peer, 1), decoys.api_token(peer, 1));
        assert_ne!(decoys.api_token(peer, 1), decoys.api_token(other, 1));
        assert_ne!(decoys.api_issue_tag(peer), decoys.api_issue_tag(other));
        // No two rows of a long listing share a token, and a row far down
        // the list still says whose it is.
        let rows: std::collections::HashSet<String> =
            (1..=4096).map(|id| decoys.api_token(peer, id)).collect();
        assert_eq!(rows.len(), 4096);
        let far = check(decoys.api_token(peer, u64::MAX)).unwrap();
        assert_eq!(far.fields()["canary_issue_tag"], decoys.api_issue_tag(peer));
        // With no keys to mint, a token has the same shape and means nothing.
        let plain = Decoys::new("web01", &[], 8, Duration::ZERO, None);
        assert_eq!(
            plain.api_token(peer, 1).len(),
            decoys.api_token(peer, 1).len()
        );
        assert!(check(plain.api_token(peer, 1)).is_none());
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
