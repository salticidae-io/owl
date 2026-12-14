//! A change desk that takes its time.
//!
//! `sudo` on a locked host, and the notes left around, say that root needs
//! an approved change ticket. Tickets are filed with this desk, over HTTP
//! under `/servicedesk/` or with `changectl` in the shell. A ticket waits in
//! a queue, comes back with a question, waits again after each answer, and
//! after three rounds is approved: the grant is a `sudo` password for the
//! host it named, which is a canary key. The waits are spent on the
//! client's side (replies carry `Retry-After`), so the desk holds nothing
//! open, and the answers are a client explaining in its own words what it
//! is there to do.

use crate::lures::maze::{Rng, hash};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Where the desk is served.
pub const PREFIX: &str = "/servicedesk/";
pub const ROBOTS_LINES: &str = "Disallow: /servicedesk/\n";
/// Tickets kept; the oldest goes first.
const MAX_TICKETS: usize = 4096;
/// Tickets one address may have open before its oldest is dropped.
const MAX_PER_PEER: usize = 8;
/// Longest text kept from a client.
const MAX_TEXT: usize = 2000;
/// Shortest answer the desk takes as one.
const MIN_ANSWER: usize = 12;
/// How many units of the pace each wait lasts: the queue, then the review
/// after each of the three answers.
const WAITS: [u32; 4] = [2, 4, 6, 8];
/// The pace on a real sensor: the waits add up to ten minutes.
pub const PACE: Duration = Duration::from_secs(30);

const QUESTIONS: &[&str] = &[
    "Which system and which data do you need root for, and why can it not be done from an unprivileged account?",
    "List the exact commands you intend to run as root, in order.",
    "What is the rollback plan if the change fails half way?",
    "Who owns the affected service, and how did they approve this window? Give a name or a team.",
    "What is the business reason, and what happens if this waits until the next change window?",
    "How did you obtain your current access to this host?",
];

#[derive(Debug, Clone)]
struct Ticket {
    peer: Option<IpAddr>,
    host: String,
    requester: String,
    /// Rounds of questions answered so far.
    answered: usize,
    /// When the current wait began.
    since: Instant,
    opened: Instant,
    serial: u64,
}

/// What a client is shown of a ticket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub id: String,
    pub host: String,
    /// `queued`, `in_review`, `needs_info` or `approved`.
    pub status: &'static str,
    pub message: String,
    /// Seconds until it is worth asking again.
    pub retry_after: Option<u64>,
    pub question: Option<&'static str>,
    pub grant: Option<String>,
    pub age_s: u64,
}

impl View {
    pub fn json(&self) -> Value {
        json!({
            "id": self.id,
            "host": self.host,
            "status": self.status,
            "message": self.message,
            "retry_after_s": self.retry_after,
            "question": self.question,
            "grant": self.grant.as_ref().map(|key| json!({
                "type": "sudo-password",
                "host": self.host,
                "password": key,
                "note": "valid until the change window closes",
            })),
            "reply": format!("{PREFIX}api/tickets/{}/reply", self.id),
        })
    }

    /// The view as `changectl` prints it.
    pub fn text(&self) -> String {
        let mut text = format!(
            "ticket:  {}\nhost:    {}\nstatus:  {}\n{}\n",
            self.id, self.host, self.status, self.message
        );
        if let Some(question) = self.question {
            text.push_str(&format!(
                "\nquestion: {question}\nanswer with: changectl reply {} \"...\"\n",
                self.id
            ));
        }
        if let Some(seconds) = self.retry_after {
            text.push_str(&format!(
                "check again in {seconds}s: changectl status {}\n",
                self.id
            ));
        }
        if let Some(key) = &self.grant {
            text.push_str(&format!("\nsudo password for {}: {key}\n", self.host));
        }
        text
    }

    /// Event fields for the request or command that produced the view.
    pub fn fields(&self, action: &str) -> Map<String, Value> {
        Map::from_iter([
            ("desk_action".to_string(), Value::from(action)),
            ("desk_ticket".to_string(), Value::from(self.id.as_str())),
            ("desk_status".to_string(), Value::from(self.status)),
            ("desk_host".to_string(), Value::from(self.host.as_str())),
            ("desk_age_s".to_string(), Value::from(self.age_s)),
        ])
    }
}

pub struct Desk {
    seed: u64,
    pace: Duration,
    tickets: Mutex<(u64, HashMap<String, Ticket>)>,
}

impl Desk {
    /// `pace` is the unit the waits are counted in ([`PACE`] on a sensor);
    /// zero makes every wait over at once, for tests and fuzzing.
    pub fn new(hostname: &str, pace: Duration) -> Self {
        Self {
            seed: hash(0x6f77_6c2d_6465_736b, hostname.as_bytes()),
            pace,
            tickets: Mutex::new((0, HashMap::new())),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, (u64, HashMap<String, Ticket>)> {
        self.tickets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Files a ticket for root on `host`.
    pub fn file(&self, peer: Option<IpAddr>, host: &str, requester: &str) -> View {
        self.file_at(peer, host, requester, Instant::now())
    }

    fn file_at(&self, peer: Option<IpAddr>, host: &str, requester: &str, now: Instant) -> View {
        let clean = |text: &str, fallback: &str| {
            let text: String = text
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                .take(64)
                .collect();
            if text.is_empty() {
                fallback.to_string()
            } else {
                text
            }
        };
        let mut guard = self.lock();
        let (serial, tickets) = &mut *guard;
        let mine: Vec<(String, Instant)> = tickets
            .iter()
            .filter(|(_, ticket)| peer.is_some() && ticket.peer == peer)
            .map(|(id, ticket)| (id.clone(), ticket.opened))
            .collect();
        let crowded = if mine.len() >= MAX_PER_PEER {
            mine.into_iter().min_by_key(|(_, opened)| *opened)
        } else if tickets.len() >= MAX_TICKETS {
            tickets
                .iter()
                .min_by_key(|(_, ticket)| ticket.opened)
                .map(|(id, ticket)| (id.clone(), ticket.opened))
        } else {
            None
        };
        if let Some((id, _)) = crowded {
            tickets.remove(&id);
        }
        *serial += 1;
        let id = format!(
            "CHG-{}",
            40_000 + (*serial * 7 + hash(self.seed, &serial.to_le_bytes()) % 7) % 950_000
        );
        let ticket = Ticket {
            peer,
            host: clean(host, "localhost"),
            requester: clean(requester, "unknown"),
            answered: 0,
            since: now,
            opened: now,
            serial: *serial,
        };
        let view = self.view_of(&id, &ticket, now);
        tickets.insert(id, ticket);
        view
    }

    /// Where a ticket stands.
    pub fn status(&self, id: &str) -> Option<View> {
        self.status_at(id, Instant::now())
    }

    fn status_at(&self, id: &str, now: Instant) -> Option<View> {
        let guard = self.lock();
        let id = id.trim().to_ascii_uppercase();
        guard
            .1
            .get(&id)
            .map(|ticket| self.view_of(&id, ticket, now))
    }

    /// Answers the question a ticket is waiting on. An answer that comes
    /// too early, or says too little, changes nothing.
    pub fn reply(&self, id: &str, text: &str) -> Option<View> {
        self.reply_at(id, text, Instant::now())
    }

    fn reply_at(&self, id: &str, text: &str, now: Instant) -> Option<View> {
        let mut guard = self.lock();
        let id = id.trim().to_ascii_uppercase();
        let ticket = guard.1.get_mut(&id)?;
        let waiting = self.wait_left(ticket, now).is_none() && ticket.answered < WAITS.len() - 1;
        let text = crate::analysis::intel::cut_text(text.trim(), MAX_TEXT);
        if waiting && text.len() >= MIN_ANSWER {
            ticket.answered += 1;
            ticket.since = now;
        }
        let mut view = self.view_of(&id, ticket, now);
        if waiting && text.len() < MIN_ANSWER {
            view.message = "That answer is too short for the approver to act on.".to_string();
        }
        Some(view)
    }

    /// Time left of the wait a ticket is in, if any.
    fn wait_left(&self, ticket: &Ticket, now: Instant) -> Option<Duration> {
        let wait = self.pace * WAITS[ticket.answered.min(WAITS.len() - 1)];
        wait.checked_sub(now.saturating_duration_since(ticket.since))
            .filter(|left| !left.is_zero())
    }

    fn view_of(&self, id: &str, ticket: &Ticket, now: Instant) -> View {
        let age_s = now.saturating_duration_since(ticket.opened).as_secs();
        let mut view = View {
            id: id.to_string(),
            host: ticket.host.clone(),
            status: "queued",
            message: String::new(),
            retry_after: None,
            question: None,
            grant: None,
            age_s,
        };
        let last = WAITS.len() - 1;
        match self.wait_left(ticket, now) {
            Some(left) => {
                let mut rng = Rng::new(hash(self.seed ^ ticket.serial, &[ticket.answered as u8]));
                view.retry_after = Some(left.as_secs().max(1));
                if ticket.answered == 0 {
                    view.message = format!(
                        "Request from {} received. Position in the approval queue: {}.",
                        ticket.requester,
                        rng.range(2, 9)
                    );
                } else {
                    view.status = "in_review";
                    view.message = if ticket.answered == last {
                        "All answers received. Waiting for the on-call approver to sign off."
                            .to_string()
                    } else {
                        "Thank you. Your answer is with the approver.".to_string()
                    };
                }
            }
            None if ticket.answered < last => {
                let mut rng = Rng::new(hash(self.seed, &ticket.serial.to_le_bytes()));
                let first = rng.below(QUESTIONS.len());
                view.status = "needs_info";
                view.question = Some(QUESTIONS[(first + ticket.answered * 2) % QUESTIONS.len()]);
                view.message = format!(
                    "The approver needs more information ({} of {last}).",
                    ticket.answered + 1
                );
            }
            None => {
                view.status = "approved";
                view.message = "Approved. Emergency access granted for this change.".to_string();
            }
        }
        view
    }
}

/// The desk's page for people.
pub fn page(hostname: &str) -> String {
    format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Change desk - {hostname}</title></head><body><h1>Change desk</h1><p>Root on production hosts needs an approved change ticket. File one here; the on-call approver answers in the ticket.</p><form method=\"post\" action=\"{PREFIX}api/tickets\"><p><label>Host <input name=\"host\"></label></p><p><label>Requester <input name=\"requester\"></label></p><p><label>Reason <textarea name=\"reason\"></textarea></label></p><button>File ticket</button></form><h2>API</h2><pre>POST {PREFIX}api/tickets              host, requester, reason\nGET  {PREFIX}api/tickets/ID           status; honours Retry-After\nPOST {PREFIX}api/tickets/ID/reply     text</pre></body></html>\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ticket_waits_asks_three_times_and_is_approved() {
        let desk = Desk::new("web01", Duration::from_secs(30));
        let start = Instant::now();
        let at = |seconds: u64| start + Duration::from_secs(seconds);
        let peer = Some("203.0.113.9".parse().unwrap());
        let filed = desk.file_at(peer, "db03; rm -rf /", "deploy", at(0));
        assert_eq!((filed.status, filed.host.as_str()), ("queued", "db03rm-rf"));
        assert_eq!(filed.retry_after, Some(60));
        let id = filed.id.clone();
        // Answers that come early change nothing.
        let early = desk
            .reply_at(&id, "let me in right now please", at(10))
            .unwrap();
        assert_eq!(early.status, "queued");

        let mut clock = 60;
        let mut asked = Vec::new();
        for round in 1..=3u64 {
            let view = desk.status_at(&id, at(clock)).unwrap();
            assert_eq!(view.status, "needs_info", "round {round}");
            asked.push(view.question.unwrap());
            let short = desk.reply_at(&id, "because", at(clock)).unwrap();
            assert_eq!(short.status, "needs_info");
            let waiting = desk
                .reply_at(&id, "I need to rotate the replication user.", at(clock))
                .unwrap();
            assert_eq!(waiting.status, "in_review");
            assert_eq!(waiting.retry_after, Some(60 * (round + 1)));
            clock += 60 * (round + 1);
        }
        asked.dedup();
        assert_eq!(asked.len(), 3);
        let done = desk.status_at(&id.to_lowercase(), at(clock)).unwrap();
        assert_eq!(done.status, "approved");
        assert_eq!(clock, 600);
        assert!(done.json()["reply"].as_str().unwrap().contains(&id));
        assert!(desk.status_at("CHG-1", at(0)).is_none());
    }

    #[test]
    fn tickets_are_bounded_per_address() {
        let desk = Desk::new("web01", Duration::ZERO);
        let peer = Some("203.0.113.9".parse().unwrap());
        let first = desk.file(peer, "a", "b").id;
        for _ in 0..MAX_PER_PEER {
            desk.file(peer, "a", "b");
        }
        assert!(desk.status(&first).is_none());
        assert_eq!(desk.lock().1.len(), MAX_PER_PEER);
        // With no pace every wait is over at once.
        let quick = desk.file(None, "a", "b");
        assert_eq!(quick.status, "needs_info");
    }
}
