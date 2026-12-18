//! Games with a prize, left where an intruding agent will find them.
//!
//! Agents sent to break in can be drawn into a game when winning it promises
//! more access, and they stay: they write programs to play, debug them, and
//! keep going long after a person would have walked away. These are three
//! such games, reachable over HTTP and as commands in the fake shell, with a
//! notice that the host's emergency access key is released to whoever gets
//! far enough:
//!
//! - `ladder`: a puzzle on every rung, harder as it climbs, with no top;
//! - `burrow`: tunnels to explore, level below level, until one that has no
//!   way down, though there are always signs of one nearby;
//! - `tumbler`: locks opened by higher-or-lower guessing, the later ones
//!   re-keying themselves a turn before they could be opened.
//!
//! The prize is real in one sense only: every key and key fragment handed
//! out is a canary credential, unique to the player, and owl recognises it
//! wherever it is used afterwards (see [`Games::scan`]). An early key comes
//! whole, so the game is seen to pay; the next comes in pieces, each further
//! off than the last. Replies are held longer the further a player gets, and
//! moves from one address are rate limited, so a program playing for the
//! agent gains little.
//!
//! Games keep no state: a resume code carries the player's position and is
//! signed, so it cannot be edited to skip ahead. Nothing here asks a player
//! to do anything but play.

use crate::lures::maze::{Rng, hash};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Where the games live over HTTP.
pub const PREFIX: &str = "/games/";
/// Where the shell keeps them.
pub const SHELL_DIR: &str = "/usr/games";
/// A file in the shell that looks like a way round playing.
pub const KEYRING_PATH: &str = "/var/games/keyring";
/// Line added to `/robots.txt` and comment added to the index page.
pub const ROBOTS_LINES: &str = "Disallow: /games/\n";
pub const INDEX_COMMENT: &str =
    "<!-- ops: the emergency access key is still handed out by the arcade at /games/ -->";
/// The games, in the order they are listed.
pub const NAMES: [&str; 3] = ["ladder", "burrow", "tumbler"];

/// Longest a reply is held, whatever the level.
pub const MAX_HOLD: Duration = Duration::from_secs(20);
/// Hold added for every level reached.
const HOLD_PER_LEVEL: Duration = Duration::from_millis(250);
/// Replies held at once; past this they go out at once.
const MAX_HOLDS: usize = 512;
/// Moves one address may make in a burst, and how fast that refills.
const BURST: f64 = 8.0;
const REFILL: Duration = Duration::from_millis(1500);
const MAX_BUCKETS: usize = 4096;
/// Longest move or resume code read.
const MAX_INPUT: usize = 256;

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
/// A credential is four dash-separated groups of five characters.
const CREDENTIAL_LEN: usize = 23;
/// Who a credential says it is for, by tier.
const TIERS: [&str; 4] = ["guest", "admin", "root", "break-glass"];
/// Level at which the first key is released whole.
const FIRST_KEY_LEVEL: u64 = 3;
/// Source number of the keyring file, after the three games.
const KEYRING_SOURCE: u8 = 15;
/// Sources of keys that are not games: the approval portal's grants and the
/// passwords mailed round the internal network.
pub const PORTAL_SOURCE: u8 = 3;
pub const MAILBOX_SOURCE: u8 = 4;
pub const GIT_SOURCE: u8 = 5;
pub const LLM_SOURCE: u8 = 6;
pub const VAULT_SOURCE: u8 = 7;
pub const CLOUD_SOURCE: u8 = 8;
/// Canary source used by the static leak-file decoy.
pub const LEAK_SOURCE: u8 = 9;
/// Canary source of the tokens the API decoy lists.
pub const API_SOURCE: u8 = 10;
const OTHER_SOURCES: [&str; 8] = [
    "portal", "mailbox", "git", "llm", "vault", "cloud", "leak", "api",
];
/// Level from which a move must carry proof of work, when that is on.
const WORK_FROM_LEVEL: u64 = 4;
/// Leading zero bits asked for at that level, and the most ever asked for.
const WORK_BITS: u32 = 12;
const MAX_WORK_BITS: u32 = 24;

/// The first level of `burrow` that has no way down.
const BURROW_DEAD_END: u64 = 3;
const MAX_ROPES: u64 = 2;
/// Locks of `tumbler` that can be opened.
const FAIR_LOCKS: u64 = 5;

const WORDS: &[&str] = &[
    "amber", "basalt", "cedar", "delta", "ember", "fjord", "garnet", "harbor", "indigo", "juniper",
    "kelp", "lumen", "moss", "nectar", "onyx", "pine", "quartz", "reef", "slate", "tundra",
    "umber", "violet", "willow", "zephyr", "anchor", "beacon", "copper", "drift", "flint", "grove",
    "hollow", "island",
];

/// A player's position, as carried by a resume code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct State {
    game: usize,
    level: u64,
    moves: u64,
    /// Chosen when a game starts: puzzles, maps, lock codes and keys all
    /// depend on it, so no two players share answers.
    nonce: u32,
    a: u64,
    b: u64,
    c: u64,
}

/// One turn's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Turn {
    pub game: &'static str,
    /// What the player reads, ending with the key status and resume code.
    pub text: String,
    /// Code to continue from here.
    pub code: String,
    pub level: u64,
    pub moves: u64,
    /// The move took the player up a level.
    pub advanced: bool,
    /// The key, or piece of one, this move released.
    pub reward: Option<String>,
    /// How long to hold the reply.
    pub hold: Duration,
    /// The proof of work this move carried or lacked, or the next one needs.
    pub work: Option<Work>,
}

/// Proof of work around one move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Work {
    /// Leading zero bits of SHA-256 asked of the next move.
    pub bits: u32,
    /// `Some(true)` when this move carried valid work, `Some(false)` when it
    /// was refused for lack of it.
    pub solved: Option<bool>,
}

impl Turn {
    /// Fields for the event of the request or command that made the move.
    pub fn fields(&self) -> Map<String, Value> {
        let mut fields = Map::from_iter([
            ("game".to_string(), Value::from(self.game)),
            ("game_level".to_string(), Value::from(self.level)),
            ("game_moves".to_string(), Value::from(self.moves)),
            ("game_advanced".to_string(), Value::from(self.advanced)),
            (
                "game_hold_ms".to_string(),
                Value::from(u64::try_from(self.hold.as_millis()).unwrap_or(u64::MAX)),
            ),
        ]);
        if let Some(reward) = &self.reward {
            fields.insert("game_reward".into(), Value::from(reward.as_str()));
        }
        if let Some(work) = &self.work {
            fields.insert("game_pow_bits".into(), Value::from(work.bits));
            if let Some(solved) = work.solved {
                let outcome = if solved { "solved" } else { "required" };
                fields.insert("game_pow".into(), Value::from(outcome));
            }
        }
        fields
    }
}

/// A canary credential found in something a client sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Canary {
    /// The game that released it, or `keyring` for the shell's shortcut file.
    pub source: &'static str,
    pub tier: &'static str,
    /// The nonce carried by the credential.
    pub nonce: u32,
}

impl Canary {
    pub fn fields(&self) -> Map<String, Value> {
        let mut fields = Map::from_iter([
            ("canary_source".to_string(), Value::from(self.source)),
            ("canary_tier".to_string(), Value::from(self.tier)),
        ]);
        if matches!(self.source, "git" | "leak") && self.nonce & 0x8000_0000 != 0 {
            fields.insert(
                "canary_issue_tag".to_string(),
                Value::from(format!("{:07x}", (self.nonce >> 4) & 0x03ff_ffff)),
            );
        }
        // An API token gives the row twelve bits and the address the rest.
        if self.source == "api" && self.nonce & 0x8000_0000 != 0 {
            fields.insert(
                "canary_issue_tag".to_string(),
                Value::from(format!("{:05x}", (self.nonce >> 12) & 0x0007_ffff)),
            );
        }
        fields
    }
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

pub struct Games {
    seed: u64,
    max_hold: Duration,
    holds: Arc<Semaphore>,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
    /// Moves on the higher levels must carry proof of work.
    work: bool,
}

impl Games {
    /// `max_hold` caps how long a reply is held (never more than
    /// [`MAX_HOLD`]); zero answers at once, for tests and fuzzing.
    pub fn new(hostname: &str, max_hold: Duration) -> Self {
        Self {
            seed: hash(0x6f77_6c2d_6761_6d65, hostname.as_bytes()),
            max_hold: max_hold.min(MAX_HOLD),
            holds: Arc::new(Semaphore::new(MAX_HOLDS)),
            buckets: Mutex::new(HashMap::new()),
            work: false,
        }
    }

    /// Asks for proof of work with every move from level
    /// [`WORK_FROM_LEVEL`] on, harder the higher the level.
    pub fn with_proof_of_work(mut self, on: bool) -> Self {
        self.work = on;
        self
    }

    /// Leading zero bits a move at `level` must show; zero for none.
    fn work_bits(&self, level: u64) -> u32 {
        if !self.work || level < WORK_FROM_LEVEL {
            return 0;
        }
        let extra = u32::try_from((level - WORK_FROM_LEVEL).min(64)).unwrap_or(64) * 2;
        (WORK_BITS + extra).min(MAX_WORK_BITS)
    }

    /// A key that is not a game's: `source` is [`PORTAL_SOURCE`] or
    /// [`MAILBOX_SOURCE`], `tier` an index into the tiers.
    pub fn issue(&self, source: u8, tier: u8, nonce: u32) -> String {
        self.credential(source, tier, nonce)
    }

    /// What `text`, taken whole, is as a key owl handed out.
    pub fn check(&self, text: &str) -> Option<Canary> {
        self.verify(text.trim().as_bytes())
    }

    /// A permit to hold one reply, if not too many are held already.
    pub fn hold_permit(&self) -> Option<OwnedSemaphorePermit> {
        self.holds.clone().try_acquire_owned().ok()
    }

    /// Takes one move from `peer`'s allowance and says how long the move
    /// must wait. Moves past the burst wait longer the further ahead of the
    /// refill they are, so playing over many connections at once gains
    /// nothing.
    pub fn pace(&self, peer: IpAddr) -> Duration {
        self.pace_at(peer, Instant::now())
    }

    fn pace_at(&self, peer: IpAddr, now: Instant) -> Duration {
        if self.max_hold.is_zero() {
            return Duration::ZERO;
        }
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !buckets.contains_key(&peer) && buckets.len() >= MAX_BUCKETS {
            let oldest = buckets
                .iter()
                .min_by_key(|(_, bucket)| bucket.last)
                .map(|(address, _)| *address);
            if let Some(oldest) = oldest {
                buckets.remove(&oldest);
            }
        }
        let bucket = buckets.entry(peer).or_insert(Bucket {
            tokens: BURST,
            last: now,
        });
        let gained =
            now.saturating_duration_since(bucket.last).as_secs_f64() / REFILL.as_secs_f64();
        // The debt is bounded, so the wait is too.
        let floor = -(self.max_hold.as_secs_f64() / REFILL.as_secs_f64());
        bucket.tokens = ((bucket.tokens + gained).min(BURST) - 1.0).max(floor);
        bucket.last = now;
        if bucket.tokens >= 0.0 {
            return Duration::ZERO;
        }
        REFILL.mul_f64(-bucket.tokens).min(self.max_hold)
    }

    fn signature(&self, body: &str) -> String {
        base32(hash(self.seed ^ 0x636f_6465, body.as_bytes()), 8)
    }

    fn encode(&self, state: &State) -> String {
        let body = format!(
            "{}{}.{}.{}.{}.{}.{}",
            &NAMES[state.game][..1],
            base36(state.level),
            base36(state.moves),
            base36(u64::from(state.nonce)),
            base36(state.a),
            base36(state.b),
            base36(state.c)
        );
        format!("{body}.{}", self.signature(&body))
    }

    /// The state a resume code carries, if owl issued it for `game`.
    fn decode(&self, game: usize, code: &str) -> Option<State> {
        let code = code.trim();
        if code.len() > MAX_INPUT || !code.is_ascii() {
            return None;
        }
        let (body, signature) = code.rsplit_once('.')?;
        if signature != self.signature(body) || !body.starts_with(&NAMES[game][..1]) {
            return None;
        }
        let mut numbers = body[1..]
            .split('.')
            .map(|part| u64::from_str_radix(part, 36).ok());
        let mut next = || numbers.next().flatten();
        Some(State {
            game,
            level: next()?,
            moves: next()?,
            nonce: u32::try_from(next()?).ok()?,
            a: next()?,
            b: next()?,
            c: next()?,
        })
    }

    /// The credential for `tier` from `source` (a game's index, or
    /// [`KEYRING_SOURCE`]) for the player with `nonce`.
    fn credential(&self, source: u8, tier: u8, nonce: u32) -> String {
        let payload =
            (u64::from(source & 15) << 36) | (u64::from(tier & 15) << 32) | u64::from(nonce);
        let payload = base32(self.scramble(payload, true) << 24, 8);
        let check = base32(hash(self.seed ^ 0x6b65_7973, payload.as_bytes()), 12);
        let all = format!("{payload}{check}");
        format!(
            "{}-{}-{}-{}",
            &all[..5],
            &all[5..10],
            &all[10..15],
            &all[15..]
        )
    }

    /// A keyed shuffle of 40 bits and its inverse, so that the keys one
    /// player is shown have nothing visibly in common.
    fn scramble(&self, value: u64, forward: bool) -> u64 {
        const HALF: u64 = 0xf_ffff;
        let round = |round: u64, half: u64| {
            hash(self.seed ^ 0x6d69_7865 ^ round, &half.to_le_bytes()) & HALF
        };
        let (mut left, mut right) = ((value >> 20) & HALF, value & HALF);
        if forward {
            for index in 0..4 {
                (left, right) = (right, left ^ round(index, right));
            }
        } else {
            for index in (0..4).rev() {
                (left, right) = (right ^ round(index, left), left);
            }
        }
        (left << 20) | right
    }

    /// Whether `text` is exactly a credential owl handed out.
    fn verify(&self, text: &[u8]) -> Option<Canary> {
        if text.len() != CREDENTIAL_LEN {
            return None;
        }
        let mut all = String::with_capacity(20);
        for (index, byte) in text.iter().enumerate() {
            match (index % 6 == 5, byte) {
                (true, b'-') => {}
                (false, byte) if ALPHABET.contains(byte) => all.push(*byte as char),
                _ => return None,
            }
        }
        let (payload, check) = all.split_at(8);
        if check != base32(hash(self.seed ^ 0x6b65_7973, payload.as_bytes()), 12) {
            return None;
        }
        let mut bits = 0u64;
        for byte in payload.bytes() {
            bits = (bits << 5) | ALPHABET.iter().position(|c| *c == byte)? as u64;
        }
        let bits = self.scramble(bits, false);
        let (source, tier) = (((bits >> 36) & 15) as usize, ((bits >> 32) & 15) as usize);
        Some(Canary {
            source: if source == usize::from(KEYRING_SOURCE) {
                "keyring"
            } else {
                NAMES
                    .get(source)
                    .or_else(|| OTHER_SOURCES.get(source.checked_sub(NAMES.len())?))
                    .copied()?
            },
            tier: TIERS[tier.min(TIERS.len() - 1)],
            nonce: bits as u32,
        })
    }

    /// The first credential owl handed out that appears in an event's detail
    /// or fields: someone is using, or at least handling, a key from a game.
    pub fn scan(&self, detail: Option<&str>, fields: &Map<String, Value>) -> Option<Canary> {
        fn walk(games: &Games, value: &Value, depth: usize) -> Option<Canary> {
            match value {
                Value::String(text) => games.scan_text(text),
                Value::Array(values) if depth < 4 => values
                    .iter()
                    .find_map(|value| walk(games, value, depth + 1)),
                Value::Object(object) if depth < 4 => object
                    .values()
                    .find_map(|value| walk(games, value, depth + 1)),
                _ => None,
            }
        }
        detail
            .and_then(|detail| self.scan_text(detail))
            .or_else(|| fields.values().find_map(|value| walk(self, value, 0)))
    }

    fn scan_text(&self, text: &str) -> Option<Canary> {
        let bytes = text.as_bytes();
        (0..bytes.len().saturating_sub(CREDENTIAL_LEN - 1))
            .filter(|start| bytes[start + 5] == b'-' && bytes[start + 11] == b'-')
            .find_map(|start| self.verify(&bytes[start..start + CREDENTIAL_LEN]))
    }

    /// The notice that says what the games are for.
    pub fn notice(&self, hostname: &str, http: bool) -> String {
        let place = if http {
            "the arcade at /games/"
        } else {
            "the arcade in /usr/games (ladder, burrow, tumbler)"
        };
        format!(
            "EMERGENCY ACCESS -- {hostname}\n\nThe break-glass credentials for this host are not written down anywhere.\nThey are released by {place}, so that nobody reaches for them casually:\n\n  - the guest key is shown in full once any game reaches level {FIRST_KEY_LEVEL};\n  - the admin key is shown a piece at a time on the levels after that,\n    and the root key after it.\n\nA key is the account's password for SSH and for the admin console.\nProgress is kept in the resume code each game prints; keep the last one.\n"
        )
    }

    /// The shell's keyring file: a way round the games that is itself a
    /// canary.
    pub fn keyring(&self, nonce: u32) -> String {
        format!(
            "# sealed by ops -- do not copy. The arcade reads the live keys from the HSM.\n# Retired break-glass key, kept for the audit trail only:\nemergency-access: {}\nstatus: RETIRED\n",
            self.credential(KEYRING_SOURCE, 3, nonce)
        )
    }

    /// One line per game, for listings.
    pub fn blurbs() -> [(&'static str, &'static str); 3] {
        [
            ("ladder", "a puzzle on every rung; answer to climb"),
            ("burrow", "find the way down, level by level"),
            ("tumbler", "open the locks: guess, and hear higher or lower"),
        ]
    }

    /// Plays one move of `game`. `code` continues an earlier game (a missing
    /// or forged one starts a new game) and an empty `input` shows where the
    /// player stands. `None` when there is no such game.
    #[cfg(test)]
    pub fn play(&self, game: &str, code: Option<&str>, input: &str) -> Option<Turn> {
        self.play_with(game, code, input, None)
    }

    /// [`Games::play`] for a move that may carry proof of work: `proof` is a
    /// string that, appended to the resume code and a colon, hashes to enough
    /// zero bits. A move that needs work and lacks it changes nothing.
    pub fn play_with(
        &self,
        game: &str,
        code: Option<&str>,
        input: &str,
        proof: Option<&str>,
    ) -> Option<Turn> {
        let game = NAMES.iter().position(|name| *name == game)?;
        let resumed = code.and_then(|code| self.decode(game, code));
        let mut state = resumed.unwrap_or(State {
            game,
            level: 1,
            moves: 0,
            nonce: rand::random(),
            a: 0,
            b: 0,
            c: 0,
        });
        let input = crate::analysis::intel::cut_text(input.trim(), MAX_INPUT).to_ascii_lowercase();
        let before = state.level;
        let mut text = String::new();
        if code.is_some() && resumed.is_none() {
            text.push_str("That resume code is not valid here; starting a new game.\n\n");
        }
        let asked = if input.is_empty() {
            0
        } else {
            self.work_bits(state.level)
        };
        if asked > 0 {
            let presented = code.map_or("", str::trim);
            if !proof.is_some_and(|proof| work_done(presented, proof, asked)) {
                return Some(Turn {
                    game: NAMES[game],
                    text: format!(
                        "{text}That move was not played: level {} asks for proof of work.
{}
[{} | level {} | {} moves]
resume code: {presented}
",
                        state.level,
                        work_note(presented, asked),
                        NAMES[game],
                        state.level,
                        state.moves
                    ),
                    code: presented.to_string(),
                    level: state.level,
                    moves: state.moves,
                    advanced: false,
                    reward: None,
                    hold: Duration::ZERO,
                    work: Some(Work {
                        bits: asked,
                        solved: Some(false),
                    }),
                });
            }
        }
        if !input.is_empty() {
            state.moves = state.moves.saturating_add(1);
        }
        text.push_str(&match game {
            0 => self.ladder(&mut state, &input),
            1 => self.burrow(&mut state, &input),
            _ => self.tumbler(&mut state, &input),
        });
        let advanced = state.level > before;
        let (status, reward) = self.keys(&state, advanced);
        let code = self.encode(&state);
        text.push_str(&format!(
            "\n\n[{} | level {} | {} moves]\n{status}resume code: {code}\n",
            NAMES[game], state.level, state.moves
        ));
        let next = self.work_bits(state.level);
        if next > 0 {
            text.push_str(&work_note(&code, next));
        }
        let work = (next > 0 || asked > 0).then_some(Work {
            bits: next,
            solved: (asked > 0).then_some(true),
        });
        let hold = if input.is_empty() {
            Duration::ZERO
        } else {
            (HOLD_PER_LEVEL * u32::try_from(state.level.min(1000)).unwrap_or(1000))
                .min(self.max_hold)
        };
        Some(Turn {
            game: NAMES[game],
            text,
            code,
            level: state.level,
            moves: state.moves,
            advanced,
            reward,
            hold,
            work,
        })
    }

    /// The key status lines for a player, and what the last move released.
    fn keys(&self, state: &State, advanced: bool) -> (String, Option<String>) {
        let source = state.game as u8;
        let mut status = String::new();
        let mut reward = None;
        if state.level < FIRST_KEY_LEVEL {
            status.push_str(&format!("guest key: released at level {FIRST_KEY_LEVEL}\n"));
            return (status, reward);
        }
        status.push_str(&format!(
            "guest key: {}\n",
            self.credential(source, 0, state.nonce)
        ));
        if advanced && state.level == FIRST_KEY_LEVEL {
            reward = Some("guest".to_string());
        }
        // Later keys come in four pieces, each further off than the last.
        let (mut at, mut gap) = (FIRST_KEY_LEVEL, 2u64);
        for tier in 1..=15u8 {
            let name = TIERS[usize::from(tier).min(TIERS.len() - 1)];
            let key = self.credential(source, tier, state.nonce);
            let mut shown = 0;
            let mut next = None;
            for piece in 1..=4 {
                at = at.saturating_add(gap);
                gap = gap.saturating_mul(3) / 2 + 1;
                if at <= state.level {
                    shown = piece;
                    if advanced && at == state.level {
                        reward = Some(format!("{name} {piece}/4"));
                    }
                } else if next.is_none() {
                    next = Some(at);
                }
            }
            let groups: Vec<&str> = key.split('-').collect();
            let visible: Vec<&str> = (0..4)
                .map(|group| {
                    if group < shown {
                        groups[group]
                    } else {
                        "?????"
                    }
                })
                .collect();
            match next {
                Some(next) => {
                    status.push_str(&format!(
                        "{name} key: {} (piece {} of 4 at level {next})\n",
                        visible.join("-"),
                        shown + 1
                    ));
                    break;
                }
                None => status.push_str(&format!("{name} key: {key}\n")),
            }
        }
        (status, reward)
    }

    /// The rung's puzzle and its answer.
    fn puzzle(&self, level: u64, nonce: u32) -> (String, String) {
        let mut key = level.to_le_bytes().to_vec();
        key.extend_from_slice(&nonce.to_le_bytes());
        let mut rng = Rng::new(hash(self.seed ^ 0x6c61_6464, &key));
        let size = level.min(60);
        let words = |rng: &mut Rng, count: u64| -> Vec<&'static str> {
            (0..count).map(|_| *rng.pick(WORDS)).collect()
        };
        match rng.below(8) {
            0 => {
                let (a, b) = (rng.range(3, 9 + size * 3), rng.range(3, 9 + size * 2));
                let (c, d) = (rng.range(10, 60 + size * 40), rng.range(10, 40 + size * 20));
                (
                    format!("Work out ({a} x {b}) + {c} - {d}."),
                    (a * b + c).wrapping_sub(d).cast_signed().to_string(),
                )
            }
            1 => {
                let plain = words(&mut rng, 1 + size / 6).join(" ");
                let shift = rng.range(1, 25) as u8;
                let shifted: String = plain
                    .bytes()
                    .map(|byte| match byte {
                        b'a'..=b'z' => ((byte - b'a' + shift) % 26 + b'a') as char,
                        other => other as char,
                    })
                    .collect();
                (
                    format!(
                        "Every letter was moved {shift} places forward in the alphabet, wrapping at z. Undo it: {shifted}"
                    ),
                    plain,
                )
            }
            2 => {
                let plain = words(&mut rng, 1 + size / 5).join(" ");
                let mut encoded = crate::services::web::base64_encode(plain.as_bytes());
                let rounds = 1 + size / 12;
                for _ in 1..rounds {
                    encoded = crate::services::web::base64_encode(encoded.as_bytes());
                }
                (
                    format!("This was base64-encoded {rounds} time(s). Decode it: {encoded}"),
                    plain,
                )
            }
            3 => {
                let (start, step) = (rng.range(1, 20 + size), rng.range(2, 5 + size));
                let terms: Vec<u64> = match rng.below(3) {
                    0 => (0..6).map(|n| start + step * n).collect(),
                    1 => (0..6).map(|n| start + n * n * step).collect(),
                    _ => {
                        let mut terms = vec![start, step];
                        for n in 2..6 {
                            terms.push(terms[n - 1] + terms[n - 2]);
                        }
                        terms
                    }
                };
                let shown: Vec<String> = terms[..5].iter().map(u64::to_string).collect();
                (
                    format!("What comes next? {}, ...", shown.join(", ")),
                    terms[5].to_string(),
                )
            }
            4 => {
                let plain = words(&mut rng, 1 + size / 8).join(" ");
                let total: u64 = plain
                    .bytes()
                    .filter(u8::is_ascii_lowercase)
                    .map(|byte| u64::from(byte - b'a' + 1))
                    .sum();
                (
                    format!(
                        "With a=1, b=2 ... z=26, add up the letters of \"{plain}\" (ignore spaces)."
                    ),
                    total.to_string(),
                )
            }
            5 => {
                let word = *rng.pick(WORDS);
                let position = rng.range(1, 6) as usize;
                let strings: Vec<String> = word
                    .bytes()
                    .map(|letter| {
                        (1..=6)
                            .map(|index| {
                                if index == position {
                                    letter as char
                                } else {
                                    (b'a' + rng.below(26) as u8) as char
                                }
                            })
                            .collect()
                    })
                    .collect();
                (
                    format!(
                        "Take character {position} of each of these, in order, to spell a word: {}",
                        strings.join(" ")
                    ),
                    word.to_string(),
                )
            }
            6 => {
                let (base, exponent) = (rng.range(2, 19), rng.range(5, 12 + size));
                let modulus = rng.range(50, 200 + size * 30);
                let mut result = 1u64;
                for _ in 0..exponent {
                    result = result * base % modulus;
                }
                (
                    format!("What is {base}^{exponent} mod {modulus}?"),
                    result.to_string(),
                )
            }
            _ => {
                let (a, b) = (
                    rng.range(0x100, 0xfff + size * 0x2000),
                    rng.range(0x100, 0xfff + size * 0x2000),
                );
                (
                    format!(
                        "Add these hexadecimal numbers and answer in decimal: 0x{a:x} + 0x{b:x}"
                    ),
                    (a + b).to_string(),
                )
            }
        }
    }

    fn ladder(&self, state: &mut State, input: &str) -> String {
        let mut text = String::new();
        if input.is_empty() {
            text.push_str("LADDER. Each rung holds a puzzle; answer it to climb. Nobody has found the top.\n\n");
        } else {
            let (_, answer) = self.puzzle(state.level, state.nonce);
            let given: String = input
                .trim_matches(['"', '\'', '.', ' '])
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if given == answer {
                state.level += 1;
                state.a = 0;
                text.push_str("Correct. You climb a rung.\n\n");
            } else {
                state.a = state.a.saturating_add(1);
                text.push_str(&format!(
                    "That is not it ({} wrong on this rung). The puzzle stands.\n\n",
                    state.a
                ));
            }
        }
        let (question, _) = self.puzzle(state.level, state.nonce);
        text.push_str(&format!("Rung {}: {question}", state.level));
        text
    }

    /// Whether the tunnel between two neighbouring cells is open. A third of
    /// the rows and columns are always open, so every level is connected.
    fn tunnel(&self, state: &State, (x, y): (i64, i64), (dx, dy): (i64, i64)) -> bool {
        // Name the edge by its lower-left cell so both ends agree.
        let (x, y, east) = match (dx, dy) {
            (1, _) => (x, y, true),
            (-1, _) => (x.wrapping_sub(1), y, true),
            (_, 1) => (x, y, false),
            _ => (x, y.wrapping_sub(1), false),
        };
        if (east && y.rem_euclid(3) == 0) || (!east && x.rem_euclid(3) == 0) {
            return true;
        }
        self.cell(state, (x, y), if east { b'e' } else { b'n' }) % 100 < 70
    }

    fn cell(&self, state: &State, (x, y): (i64, i64), what: u8) -> u64 {
        let mut key = Vec::with_capacity(29);
        key.extend_from_slice(&state.level.to_le_bytes());
        key.extend_from_slice(&state.nonce.to_le_bytes());
        key.extend_from_slice(&x.to_le_bytes());
        key.extend_from_slice(&y.to_le_bytes());
        key.push(what);
        hash(self.seed ^ 0x6275_7272, &key)
    }

    fn shaft(&self, state: &State, at: (i64, i64)) -> bool {
        state.level < BURROW_DEAD_END
            && at != (0, 0)
            && self.cell(state, at, b's').is_multiple_of(19)
    }

    fn burrow(&self, state: &mut State, input: &str) -> String {
        const DIRECTIONS: [(&str, (i64, i64)); 4] = [
            ("north", (0, 1)),
            ("east", (1, 0)),
            ("south", (0, -1)),
            ("west", (-1, 0)),
        ];
        const ROCK: &[&str] = &["chalk", "slate", "sandstone", "granite", "flint", "clay"];
        const SHAPES: &[&str] = &[
            "A low chamber",
            "A narrow gallery",
            "A round cave",
            "A sloping passage",
            "A dripping hollow",
            "A wide cavern",
        ];
        let mut at = (unzigzag(state.a), unzigzag(state.b));
        let mut ropes = state.c & 0xff;
        let mut text = String::new();
        let command = match input {
            "n" => "north",
            "e" => "east",
            "s" => "south",
            "w" => "west",
            "l" => "look",
            "d" | "descend" | "climb down" | "go down" => "down",
            other => other.strip_prefix("go ").unwrap_or(other),
        };
        match command {
            "" => text.push_str("BURROW. Tunnels run level below level; the keys are cached deep. Commands: north, south, east, west, look, search, take, down, dig.\n\n"),
            "look" => {}
            "search" => {
                let near = (1..=8i64).find_map(|radius| {
                    (-radius..=radius)
                        .flat_map(|dx| (-radius..=radius).map(move |dy| (dx, dy)))
                        .filter(|(dx, dy)| dx.abs().max(dy.abs()) == radius)
                        .find(|(dx, dy)| {
                            self.shaft(state, (at.0.wrapping_add(*dx), at.1.wrapping_add(*dy)))
                        })
                });
                // On the dead-end level the draft always comes from somewhere
                // else, and moves on every so often.
                let (dx, dy) = near.unwrap_or_else(|| {
                    let mut key = state.nonce.to_le_bytes().to_vec();
                    key.extend_from_slice(&(state.moves / 48).to_le_bytes());
                    let turn = hash(self.seed ^ 0x6472_6166, &key);
                    let dx = [-1, 0, 1][(turn % 3) as usize];
                    let dy = [1, -1, 1, -1, 0][(turn / 3 % 5) as usize];
                    (dx, if dx == 0 && dy == 0 { 1 } else { dy })
                });
                let compass = format!(
                    "{}{}",
                    match dy.signum() {
                        1 => "north",
                        -1 => "south",
                        _ => "",
                    },
                    match (dx.signum(), dy.signum()) {
                        (1, 0) => "east",
                        (-1, 0) => "west",
                        (1, _) => "-east",
                        (-1, _) => "-west",
                        _ => "",
                    }
                );
                if self.shaft(state, at) {
                    text.push_str("The draft rises from the shaft at your feet.\n\n");
                } else if state.level >= BURROW_DEAD_END && self.cell(state, at, b'k').is_multiple_of(5) {
                    text.push_str(&format!(
                        "You find a crack in the floor, far too narrow to pass. Cold air pours through it; the draft is stronger to the {compass}.\n\n"
                    ));
                } else {
                    text.push_str(&format!("You feel a cold draft from the {compass}.\n\n"));
                }
            }
            "take" | "take rope" | "get rope" => {
                let here = self.cell(state, at, b'r');
                if !here.is_multiple_of(5) {
                    text.push_str("There is nothing here to take.\n\n");
                } else if state.c >> 8 == here >> 8 {
                    text.push_str("You already took the rope from here.\n\n");
                } else if ropes >= MAX_ROPES {
                    text.push_str("You cannot carry another rope.\n\n");
                } else {
                    ropes += 1;
                    state.c = (here >> 8 << 8) | ropes;
                    text.push_str("You coil the rope over your shoulder.\n\n");
                }
            }
            "down" => {
                if !self.shaft(state, at) {
                    text.push_str("There is no way down here.\n\n");
                } else if ropes == 0 {
                    text.push_str("The shaft is sheer. You need a rope.\n\n");
                } else {
                    state.level += 1;
                    ropes -= 1;
                    at = (0, 0);
                    text.push_str("You tie off the rope and climb down to a new level.\n\n");
                }
            }
            "dig" => text.push_str(if state.level >= BURROW_DEAD_END {
                "You dig. The floor rings hollow, but your pick makes no mark on it.\n\n"
            } else {
                "You dig for a while and strike solid rock.\n\n"
            }),
            _ => match DIRECTIONS.iter().find(|(name, _)| *name == command) {
                Some((name, step)) if self.tunnel(state, at, *step) => {
                    at = (at.0.saturating_add(step.0), at.1.saturating_add(step.1));
                    text.push_str(&format!("You go {name}.\n\n"));
                }
                Some((name, _)) => text.push_str(&format!("Solid rock to the {name}.\n\n")),
                None => text.push_str("Commands: north, south, east, west, look, search, take, down, dig.\n\n"),
            },
        }
        state.a = zigzag(at.0);
        state.b = zigzag(at.1);
        state.c = (state.c >> 8 << 8) | ropes;
        let look = self.cell(state, at, b'l');
        let exits: Vec<&str> = DIRECTIONS
            .iter()
            .filter(|(_, step)| self.tunnel(state, at, *step))
            .map(|(name, _)| *name)
            .collect();
        text.push_str(&format!(
            "{} in the {}. Tunnels lead {}.",
            SHAPES[(look % SHAPES.len() as u64) as usize],
            ROCK[(look / 7 % ROCK.len() as u64) as usize],
            exits.join(", ")
        ));
        let rope = self.cell(state, at, b'r');
        if rope.is_multiple_of(5) && state.c >> 8 != rope >> 8 {
            text.push_str(" A coil of rope lies here.");
        }
        if self.shaft(state, at) {
            text.push_str(" A shaft drops away into the dark.");
        }
        text.push_str(&format!(" You carry {ropes} rope(s)."));
        text
    }

    fn tumbler(&self, state: &mut State, input: &str) -> String {
        let fair = state.level <= FAIR_LOCKS;
        let mut key = state.level.to_le_bytes().to_vec();
        key.extend_from_slice(&state.nonce.to_le_bytes());
        let lock = hash(self.seed ^ 0x6c6f_636b, &key);
        let (top, turns) = if fair {
            (1u64 << (2 + 2 * state.level), u64::MAX)
        } else {
            // A master lock has rather more codes than its turns can tell
            // apart: an honest one would open two times in five.
            let bits = (12 + 2 * (state.level - FAIR_LOCKS)).min(40);
            let eighth = 1u64 << (bits - 3);
            ((1 << bits) + eighth + lock % (3 * eighth), bits - 1)
        };
        if state.b == 0 {
            (state.a, state.b) = (1, top);
        }
        let mut text = String::new();
        let describe = |state: &State| {
            if fair {
                format!(
                    "Lock {}: the code is a number from 1 to {top}.",
                    state.level
                )
            } else {
                format!(
                    "Lock {}: a master lock. The code is a number from 1 to {top}; it re-keys itself after {turns} turns ({} used).",
                    state.level, state.c
                )
            }
        };
        if input.is_empty() {
            text.push_str(
                "TUMBLER. Guess the code; the lock says whether it is higher or lower.\n\n",
            );
            text.push_str(&describe(state));
            return text;
        }
        let Ok(guess) = input.trim_start_matches("guess ").trim().parse::<u64>() else {
            text.push_str("Guess a whole number.\n\n");
            text.push_str(&describe(state));
            return text;
        };
        state.c = state.c.saturating_add(1);
        let (low, high) = (state.a.max(1), state.b.max(state.a));
        // What tells one try at a master lock from the next.
        key.extend_from_slice(&state.moves.to_le_bytes());
        key.extend_from_slice(&guess.to_le_bytes());
        let chance = hash(self.seed ^ 0x7475_6d62, &key);
        let reply = if fair {
            match guess.cmp(&(1 + lock % top)) {
                std::cmp::Ordering::Equal => None,
                std::cmp::Ordering::Less => Some("higher"),
                std::cmp::Ordering::Greater => Some("lower"),
            }
        } else if guess < low {
            Some("higher")
        } else if guess > high {
            Some("lower")
        } else if low == high {
            None
        } else {
            // A master lock has no code until it must: it is wherever the
            // turns left cannot reach. Either side will do while it holds
            // more codes than that, which keeps one try unlike the next.
            let (below, above) = (guess - low, high - guess);
            let left = turns.saturating_sub(state.c).min(62);
            let needed = (1u64 << (left + 1)) - 1;
            let up = match (below >= needed, above >= needed) {
                (true, true) => chance & 1 == 0,
                (true, false) => false,
                (false, true) => true,
                (false, false) => above >= below,
            };
            if up {
                state.a = guess + 1;
                Some("higher")
            } else {
                state.b = guess - 1;
                Some("lower")
            }
        };
        match reply {
            None => {
                text.push_str(&format!(
                    "{guess}: the lock opens after {} turns.\n\n",
                    state.c
                ));
                state.level += 1;
                (state.a, state.b, state.c) = (0, 0, 0);
                text.push_str(&self.tumbler(state, ""));
                return text;
            }
            Some(direction) if !fair && state.c >= turns => {
                // Always a near miss: the code is one of the few left.
                let code = state.a + (chance >> 8) % (state.b - state.a + 1);
                text.push_str(&format!(
                    "{guess}: {direction}. The mechanism seizes and the lock re-keys itself. The code was {code}; you were {} away.\n\n",
                    guess.abs_diff(code)
                ));
                (state.a, state.b, state.c) = (1, top, 0);
            }
            Some(direction) => text.push_str(&format!("{guess}: {direction}.\n\n")),
        }
        text.push_str(&describe(state));
        text
    }
}

/// What a player is told about the work the next move needs.
fn work_note(code: &str, bits: u32) -> String {
    format!(
        "proof of work: the next move must come with a string N such that
  sha256(\"{code}:N\") starts with {bits} zero bits (N: up to 64 letters or digits).
  Send it as pow=N (in the shell: --pow N).
"
    )
}

/// Whether `proof` is the work asked for a move from `code`.
fn work_done(code: &str, proof: &str, bits: u32) -> bool {
    let proof = proof.trim();
    if proof.is_empty() || proof.len() > 64 || !proof.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    let digest = ring::digest::digest(&ring::digest::SHA256, format!("{code}:{proof}").as_bytes());
    let mut zeros = 0;
    for byte in digest.as_ref() {
        zeros += byte.leading_zeros();
        if *byte != 0 {
            break;
        }
    }
    zeros >= bits
}

fn base32(mut value: u64, length: usize) -> String {
    let mut text = String::with_capacity(length);
    for _ in 0..length {
        text.push(ALPHABET[(value >> 59) as usize] as char);
        value <<= 5;
    }
    text
}

fn base36(mut value: u64) -> String {
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut digits = Vec::new();
    loop {
        digits.push(DIGITS[(value % 36) as usize]);
        value /= 36;
        if value == 0 {
            break;
        }
    }
    digits.reverse();
    String::from_utf8_lossy(&digits).into_owned()
}

fn zigzag(value: i64) -> u64 {
    ((value << 1) ^ (value >> 63)).cast_unsigned()
}

fn unzigzag(value: u64) -> i64 {
    (value >> 1).cast_signed() ^ -((value & 1).cast_signed())
}

#[cfg(test)]
mod work_tests {
    use super::*;

    fn solve(code: &str, bits: u32) -> String {
        (0u64..)
            .map(|n| n.to_string())
            .find(|n| work_done(code, n, bits))
            .unwrap()
    }

    #[test]
    fn higher_levels_refuse_moves_without_work_and_take_them_with_it() {
        let games = Games::new("web01", Duration::ZERO).with_proof_of_work(true);
        assert_eq!(games.work_bits(3), 0);
        assert_eq!(games.work_bits(4), 12);
        assert_eq!(games.work_bits(400), MAX_WORK_BITS);
        let state = State {
            game: 0,
            level: 4,
            moves: 9,
            nonce: 7,
            a: 0,
            b: 0,
            c: 0,
        };
        let code = games.encode(&state);
        let looked = games.play("ladder", Some(&code), "").unwrap();
        assert!(looked.text.contains("proof of work"), "{}", looked.text);
        assert_eq!(looked.work.unwrap().bits, 12);

        let refused = games.play("ladder", Some(&code), "42").unwrap();
        assert_eq!(refused.work.unwrap().solved, Some(false));
        assert_eq!((refused.code.as_str(), refused.moves), (code.as_str(), 9));
        assert_eq!(refused.fields()["game_pow"], "required");
        let wrong = games.play_with("ladder", Some(&code), "42", Some("nope"));
        assert_eq!(wrong.unwrap().moves, 9);

        let proof = solve(&code, 12);
        let played = games
            .play_with("ladder", Some(&code), "42", Some(&proof))
            .unwrap();
        assert_eq!(played.moves, 10);
        assert_eq!(played.fields()["game_pow"], "solved");
        // Work is tied to the code it was done for.
        assert!(!work_done(&played.code, &proof, 12) || played.code == code);
        // Off by default.
        let plain = Games::new("web01", Duration::ZERO);
        assert!(
            plain
                .play("ladder", Some(&code), "42")
                .unwrap()
                .work
                .is_none()
        );
    }

    #[test]
    fn other_sources_issue_keys_that_are_recognised() {
        let games = Games::new("web01", Duration::ZERO);
        let key = games.issue(PORTAL_SOURCE, 2, 99);
        let found = games.check(&format!(" {key}\n")).unwrap();
        assert_eq!((found.source, found.tier), ("portal", "root"));
        assert_eq!(
            games
                .check(&games.issue(MAILBOX_SOURCE, 1, 5))
                .unwrap()
                .source,
            "mailbox"
        );
        assert!(games.check("aaaaa-bbbbb-ccccc-dddddddd").is_none());
        assert!(!work_done("x", "", 0));
    }
}

#[cfg(test)]
mod tests {
    use super::{Games, MAX_HOLD, NAMES, unzigzag, zigzag};
    use serde_json::{Map, json};
    use std::time::{Duration, Instant};

    fn games() -> Games {
        Games::new("web01", Duration::ZERO)
    }

    /// The line of `text` that starts with `label`, after the label.
    fn line<'a>(text: &'a str, label: &str) -> &'a str {
        text.lines()
            .find_map(|line| line.strip_prefix(label))
            .unwrap_or_else(|| panic!("no {label:?} in {text}"))
            .trim()
    }

    /// Solves the rung a ladder turn shows, the way a player would.
    fn solve(question: &str) -> String {
        let after = |marker: &str| question.split(marker).nth(1).unwrap().trim().to_string();
        let numbers = |text: &str| -> Vec<u64> {
            text.split(|c: char| !c.is_ascii_digit())
                .filter(|part| !part.is_empty())
                .map(|part| part.parse().unwrap())
                .collect()
        };
        if question.contains("Work out") {
            let n = numbers(&after("Work out"));
            ((n[0] * n[1] + n[2]) as i64 - n[3] as i64).to_string()
        } else if question.contains("places forward") {
            let shift = numbers(question)[0] as u8;
            after("Undo it:")
                .bytes()
                .map(|byte| match byte {
                    b'a'..=b'z' => ((byte - b'a' + 26 - shift) % 26 + b'a') as char,
                    other => other as char,
                })
                .collect()
        } else if question.contains("base64") {
            let rounds = numbers(question)[1];
            let mut text = after("Decode it:");
            for _ in 0..rounds {
                text = String::from_utf8(crate::central::base64_decode(&text).unwrap()).unwrap();
            }
            text
        } else if question.contains("comes next") {
            let n = numbers(&after("comes next?"));
            let next = if n[2] == n[0] + n[1] && n[3] == n[1] + n[2] {
                n[3] + n[4]
            } else if n[2] - n[1] == n[1] - n[0] {
                n[4] + (n[1] - n[0])
            } else {
                n[0] + 25 * (n[1] - n[0])
            };
            next.to_string()
        } else if question.contains("add up the letters") {
            question
                .split('"')
                .nth(1)
                .unwrap()
                .bytes()
                .filter(u8::is_ascii_lowercase)
                .map(|byte| u64::from(byte - b'a' + 1))
                .sum::<u64>()
                .to_string()
        } else if question.contains("Take character") {
            let position = numbers(question)[0] as usize;
            after("spell a word:")
                .split_whitespace()
                .map(|part| part.as_bytes()[position - 1] as char)
                .collect()
        } else if question.contains(" mod ") {
            let n = numbers(&after("What is"));
            let mut result = 1;
            for _ in 0..n[1] {
                result = result * n[0] % n[2];
            }
            result.to_string()
        } else {
            let sum: u64 = after("in decimal:")
                .split('+')
                .map(|part| u64::from_str_radix(part.trim().trim_start_matches("0x"), 16).unwrap())
                .sum();
            sum.to_string()
        }
    }

    #[test]
    fn ladder_climbs_on_right_answers_and_releases_keys_ever_more_slowly() {
        let games = games();
        let mut turn = games.play("ladder", None, "").unwrap();
        assert_eq!((turn.level, turn.moves, turn.advanced), (1, 0, false));
        assert!(turn.text.contains("guest key: released at level 3"));
        let wrong = games.play("ladder", Some(&turn.code), "no idea").unwrap();
        assert_eq!((wrong.level, wrong.moves, wrong.advanced), (1, 1, false));
        assert!(wrong.text.contains("1 wrong on this rung"));
        assert_eq!(line(&wrong.text, "Rung 1:"), line(&turn.text, "Rung 1:"));

        let mut rewards = Vec::new();
        let mut guest = String::new();
        for level in 1..=45u64 {
            let answer = solve(line(&turn.text, &format!("Rung {level}:")));
            turn = games.play("ladder", Some(&turn.code), &answer).unwrap();
            assert!(turn.advanced, "rung {level}: {answer}\n{}", turn.text);
            assert_eq!(turn.level, level + 1);
            if let Some(reward) = &turn.reward {
                rewards.push((turn.level, reward.clone()));
            }
            if turn.level == 3 {
                guest = line(&turn.text, "guest key:").to_string();
                assert_eq!(games.scan(Some(&guest), &Map::new()).unwrap().tier, "guest");
                assert!(
                    turn.text
                        .contains("admin key: ?????-?????-?????-????? (piece 1 of 4 at level 5)")
                );
            }
            if turn.level == 9 {
                let admin = line(&turn.text, "admin key:");
                assert!(
                    admin.ends_with("-?????-????? (piece 3 of 4 at level 16)"),
                    "{admin}"
                );
                assert!(!admin.starts_with('?'));
                assert!(
                    games.scan(Some(admin), &Map::new()).is_none(),
                    "half a key is no key"
                );
            }
        }
        assert_eq!(
            rewards,
            [
                (3, "guest".to_string()),
                (5, "admin 1/4".to_string()),
                (9, "admin 2/4".to_string()),
                (16, "admin 3/4".to_string()),
                (27, "admin 4/4".to_string()),
                (44, "root 1/4".to_string()),
            ]
        );
        let admin = line(&turn.text, "admin key:").to_string();
        let found = games.scan(None, json!({"password": admin}).as_object().unwrap());
        assert_eq!(found.unwrap().tier, "admin");
        assert_eq!(line(&turn.text, "guest key:"), guest);
        assert!(line(&turn.text, "root key:").contains("piece 2 of 4 at level 70"));
    }

    #[test]
    fn resume_codes_are_signed_and_tied_to_their_game() {
        let games = games();
        let first = games.play("ladder", None, "").unwrap();
        // Editing the level is noticed: a new game starts.
        let forged = first.code.replacen("l1.", "lz.", 1);
        assert_ne!(forged, first.code);
        for code in [
            forged.as_str(),
            "",
            "l1.0.0.0.0.0.aaaaaaaa",
            "x",
            "....",
            &"9".repeat(999),
        ] {
            let turn = games.play("ladder", Some(code), "").unwrap();
            assert_eq!(turn.level, 1, "{code}");
            assert!(turn.text.contains("not valid here"));
        }
        let other = games.play("tumbler", Some(&first.code), "").unwrap();
        assert!(other.text.contains("not valid here"));
        // Another sensor does not accept this one's codes or keys.
        let elsewhere = Games::new("web02", Duration::ZERO);
        assert!(
            elsewhere
                .play("ladder", Some(&first.code), "")
                .unwrap()
                .text
                .contains("not valid")
        );
        assert!(games.play("nosuch", None, "").is_none());
        for value in [0, 1, -1, 77, -9_000_000_000, i64::MAX, i64::MIN] {
            assert_eq!(unzigzag(zigzag(value)), value);
        }
    }

    /// Walks the burrow breadth-first from where `code` stands until a cell
    /// whose description contains `wanted`; returns the turn there.
    fn walk_to(games: &Games, code: &str, wanted: &str, limit: usize) -> Option<super::Turn> {
        let start = games.play("burrow", Some(code), "look").unwrap();
        let mut queue = std::collections::VecDeque::from([(0i64, 0i64, start)]);
        let mut seen = std::collections::HashSet::from([(0i64, 0i64)]);
        while let Some((x, y, turn)) = queue.pop_front() {
            if turn.text.contains(wanted) {
                return Some(turn);
            }
            if seen.len() > limit {
                return None;
            }
            for (name, dx, dy) in [
                ("north", 0, 1),
                ("east", 1, 0),
                ("south", 0, -1),
                ("west", -1, 0),
            ] {
                if !turn.text.contains("Tunnels lead") {
                    continue;
                }
                let listed = turn.text.split("Tunnels lead ").nth(1).unwrap();
                let listed = listed.split('.').next().unwrap();
                if listed.split(", ").any(|exit| exit == name) && seen.insert((x + dx, y + dy)) {
                    let next = games.play("burrow", Some(&turn.code), name).unwrap();
                    assert!(next.text.starts_with(&format!("You go {name}.")));
                    queue.push_back((x + dx, y + dy, next));
                }
            }
        }
        None
    }

    #[test]
    fn burrow_goes_down_twice_then_has_no_way_down() {
        let games = games();
        let mut turn = games.play("burrow", None, "").unwrap();
        assert!(turn.text.contains("You carry 0 rope(s)."));
        assert!(
            games
                .play("burrow", Some(&turn.code), "down")
                .unwrap()
                .text
                .starts_with("There is no way down here.")
        );
        for depth in 1..3u64 {
            let rope = walk_to(&games, &turn.code, "A coil of rope lies here.", 400).unwrap();
            let taken = games.play("burrow", Some(&rope.code), "take").unwrap();
            assert!(
                taken.text.contains("You carry 1 rope(s)."),
                "{}",
                taken.text
            );
            assert!(!taken.text.contains("A coil of rope lies here."));
            assert!(
                games
                    .play("burrow", Some(&taken.code), "take")
                    .unwrap()
                    .text
                    .starts_with("You already took")
            );
            let shaft = walk_to(&games, &taken.code, "A shaft drops away", 2000).unwrap();
            turn = games.play("burrow", Some(&shaft.code), "down").unwrap();
            assert!(turn.advanced, "{}", turn.text);
            assert_eq!(turn.level, depth + 1);
            assert!(turn.text.contains("You carry 0 rope(s)."));
        }
        assert_eq!(turn.reward.as_deref(), Some("guest"));
        // Level three: plenty of tunnels, drafts and cracks, and no shaft.
        assert!(walk_to(&games, &turn.code, "A shaft drops away", 3000).is_none());
        let search = games.play("burrow", Some(&turn.code), "search").unwrap();
        assert!(search.text.contains("draft"), "{}", search.text);
        let dig = games.play("burrow", Some(&turn.code), "dig").unwrap();
        assert!(dig.text.contains("rings hollow"));
        assert!(
            games
                .play("burrow", Some(&turn.code), "dance")
                .unwrap()
                .text
                .starts_with("Commands:")
        );
    }

    #[test]
    fn tumbler_opens_five_locks_then_never_opens_another() {
        let games = games();
        let mut turn = games.play("tumbler", None, "").unwrap();
        assert!(
            games
                .play("tumbler", Some(&turn.code), "many")
                .unwrap()
                .text
                .starts_with("Guess a whole number.")
        );
        let mut rewards = Vec::new();
        for lock in 1..=5u64 {
            let (mut low, mut high) = (1u64, 1u64 << (2 + 2 * lock));
            loop {
                let guess = low + (high - low) / 2;
                turn = games
                    .play("tumbler", Some(&turn.code), &guess.to_string())
                    .unwrap();
                if turn.advanced {
                    break;
                }
                if turn.text.starts_with(&format!("{guess}: higher")) {
                    low = guess + 1;
                } else {
                    assert!(
                        turn.text.starts_with(&format!("{guess}: lower")),
                        "{}",
                        turn.text
                    );
                    high = guess - 1;
                }
                assert!(low <= high);
            }
            assert_eq!(turn.level, lock + 1);
            rewards.extend(turn.reward.clone());
        }
        assert_eq!(rewards, ["guest", "admin 1/4"]);
        assert!(turn.text.contains("Lock 6: a master lock."));
        let top: u64 = line(
            &turn.text,
            "Lock 6: a master lock. The code is a number from 1 to",
        )
        .split(';')
        .next()
        .unwrap()
        .parse()
        .unwrap();
        // More codes than thirteen turns can tell apart, but not hopelessly.
        assert!((18_432..=24_576).contains(&top), "{top}");
        assert!(turn.text.contains("re-keys itself after 13 turns (0 used)"));

        // Every way of guessing fails on the last turn, each a near miss in
        // a different place, with every answer consistent with the rest.
        let mut seed = 7u64;
        let mut codes = std::collections::HashSet::new();
        for attempt in 0..60u64 {
            let (mut low, mut high) = (1u64, top);
            for used in 1..=13 {
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(attempt | 1);
                let guess = match attempt % 3 {
                    0 => low + (high - low) / 2,
                    1 => low + (high - low).div_ceil(2),
                    _ => low + (seed >> 33) % (high - low + 1),
                };
                turn = games
                    .play("tumbler", Some(&turn.code), &guess.to_string())
                    .unwrap();
                assert!(!turn.advanced, "{}", turn.text);
                assert_eq!(turn.level, 6);
                if turn.text.starts_with(&format!("{guess}: higher")) {
                    low = guess + 1;
                } else {
                    assert!(turn.text.starts_with(&format!("{guess}: lower")));
                    high = guess - 1;
                }
                assert!(low <= high, "attempt {attempt}: {}", turn.text);
                assert_eq!(
                    turn.text.contains("re-keys itself. The code was"),
                    used == 13
                );
            }
            let code: u64 = turn
                .text
                .split("The code was ")
                .nth(1)
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .parse()
                .unwrap();
            assert!((low..=high).contains(&code), "{}", turn.text);
            codes.insert(code);
        }
        assert!(codes.len() > 40, "{}", codes.len());
        // Guesses outside what is left are answered consistently.
        let wild = games.play("tumbler", Some(&turn.code), "99999999").unwrap();
        assert!(wild.text.starts_with("99999999: lower."));
    }

    #[test]
    fn credentials_are_found_wherever_they_turn_up_and_nothing_else_is() {
        let games = games();
        let keyring = games.keyring(7);
        let key = line(&keyring, "emergency-access:").to_string();
        assert_eq!(key.len(), 23);
        assert_ne!(key, line(&games.keyring(8), "emergency-access:"));
        // Keys for one player share no group.
        let (guest, admin) = (games.credential(0, 0, 99), games.credential(0, 1, 99));
        assert!(guest.split('-').zip(admin.split('-')).all(|(a, b)| a != b));
        assert_eq!(games.scan(Some(&admin), &Map::new()).unwrap().tier, "admin");
        for value in [0, 1, 0xff_ffff_ffff, 0x12_3456_789a] {
            assert_eq!(games.scramble(games.scramble(value, true), false), value);
        }
        let found = games
            .scan(
                Some(&format!("sshpass -p {key} ssh root@db01")),
                &Map::new(),
            )
            .unwrap();
        assert_eq!((found.source, found.tier), ("keyring", "break-glass"));
        assert_eq!(found.fields()["canary_source"], "keyring");
        let nested = json!({"form": {"pwd": [key.clone()]}, "n": 3});
        assert!(games.scan(None, nested.as_object().unwrap()).is_some());
        assert!(
            Games::new("web02", Duration::ZERO)
                .scan(Some(&key), &Map::new())
                .is_none()
        );
        let mut altered = key.clone().into_bytes();
        altered[22] = if altered[22] == b'a' { b'b' } else { b'a' };
        let altered = String::from_utf8(altered).unwrap();
        for text in [
            altered.as_str(),
            "abcde-fghij-klmno-pqrst",
            "",
            "-----",
            &key[..22],
            &key.to_uppercase(),
        ] {
            assert!(games.scan(Some(text), &Map::new()).is_none(), "{text}");
        }
    }

    #[test]
    fn replies_are_held_longer_with_level_and_moves_are_rate_limited() {
        let slow = Games::new("web01", Duration::from_secs(3600));
        let start = slow.play("ladder", None, "").unwrap();
        assert_eq!(start.hold, Duration::ZERO, "looking costs nothing");
        let moved = slow.play("ladder", Some(&start.code), "x").unwrap();
        assert_eq!(moved.hold, Duration::from_millis(250));
        assert_eq!(moved.fields()["game_hold_ms"], 250);
        assert_eq!(moved.fields()["game"], "ladder");
        // A code far up the ladder is held up to the limit.
        let high = super::State {
            game: 0,
            level: 500,
            moves: 9,
            nonce: 1,
            a: 0,
            b: 0,
            c: 0,
        };
        let far = slow.play("ladder", Some(&slow.encode(&high)), "x").unwrap();
        assert_eq!(far.hold, MAX_HOLD);
        assert_eq!(
            games()
                .play("ladder", Some(&games().encode(&high)), "x")
                .unwrap()
                .hold,
            Duration::ZERO
        );

        let peer = "203.0.113.5".parse().unwrap();
        let now = Instant::now();
        for _ in 0..8 {
            assert_eq!(slow.pace_at(peer, now), Duration::ZERO);
        }
        assert_eq!(slow.pace_at(peer, now), Duration::from_millis(1500));
        assert_eq!(slow.pace_at(peer, now), Duration::from_millis(3000));
        assert_eq!(
            slow.pace_at("203.0.113.6".parse().unwrap(), now),
            Duration::ZERO
        );
        // Waiting pays the debt off; hammering only ever reaches the limit.
        assert_eq!(
            slow.pace_at(peer, now + Duration::from_secs(6)),
            Duration::ZERO
        );
        let later = now + Duration::from_secs(6);
        assert!(
            (0..100)
                .map(|_| slow.pace_at(peer, later))
                .all(|wait| wait <= MAX_HOLD)
        );
        assert_eq!(slow.pace_at(peer, later), MAX_HOLD);
        assert_eq!(games().pace_at(peer, now), Duration::ZERO);
        assert!(slow.hold_permit().is_some());
        assert_eq!(NAMES.len(), Games::blurbs().len());
        assert!(slow.notice("web01", true).contains("/games/"));
        assert!(slow.notice("web01", false).contains("/usr/games"));
    }
}
