//! Fuzzing entry points for every service an attacker can reach.
//!
//! Each function takes the raw bytes a client sends and exercises its real
//! protocol handler or parser (framing, parsing, authentication, the fake
//! mailbox, SQL engine, shell and DNS response builder). Responses are drained
//! and discarded, events are formatted and dropped.
//!
//! A handler that panics, hangs, or allocates without bound on some input is a
//! bug: owl runs on the open internet and every connection is hostile.
//!
//! The cargo-fuzz targets in `fuzz/` call these; the tests at the bottom run
//! the same harnesses over the seed corpus plus deterministic mutations on
//! stable Rust, so every `cargo test` covers them too.

use crate::config::{LogFormat, WebServer};
use crate::events::EventLogger;
use crate::services::mail::MailSettings;
use crate::services::web::WebSettings;
use crate::shell::Shell;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::runtime::Runtime;

const PEER: &str = "198.51.100.200:40000";
const HOSTNAME: &str = "fuzz.example.test";

fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime")
    })
}

fn peer() -> SocketAddr {
    PEER.parse().expect("static peer address")
}

fn events() -> EventLogger {
    // Vector is the richer schema; formatting it exercises every field.
    EventLogger::discard(LogFormat::Vector)
}

/// Runs one client session: writes `data`, closes the client's write side, and
/// drains everything the server sends until it hangs up.
fn session<F, Fut>(data: &[u8], handler: F)
where
    F: FnOnce(DuplexStream) -> Fut,
    Fut: Future<Output = io::Result<()>>,
{
    runtime().block_on(async {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (mut reader, mut writer) = tokio::io::split(client);
        let server = handler(server);
        let send = async {
            // A server that hangs up early makes this fail; that is fine.
            let _ = writer.write_all(data).await;
            let _ = writer.shutdown().await;
        };
        let drain = async {
            let mut buffer = [0u8; 16 * 1024];
            while let Ok(read) = reader.read(&mut buffer).await {
                if read == 0 {
                    break;
                }
            }
        };
        // I/O errors are expected for garbage input; only panics and hangs
        // are findings.
        let (_, _, _) = tokio::join!(server, send, drain);
    });
}

/// HTTP/1.x on both the nginx and Apache personas.
pub fn http(data: &[u8]) {
    for persona in [WebServer::Nginx, WebServer::Apache] {
        let keys = Arc::new(
            crate::lures::games::Games::new(HOSTNAME, Duration::ZERO).with_proof_of_work(true),
        );
        let settings = WebSettings {
            persona,
            events: events(),
            hostname: HOSTNAME.into(),
            challenges: Arc::new(RwLock::new(HashMap::from([(
                "fuzz-token".to_string(),
                "fuzz-token.key".to_string(),
            )]))),
            injection: Some(Arc::new(crate::lures::injection::Injector::new(
                &crate::lures::injection::InjectionConfig::for_tests(),
                &[0],
            ))),
            oob_bait: true,
            browser_beacon: true,
            // No waiting: a held response would look like a hang.
            sqli: Some(Arc::new(crate::lures::sqli::Bait::new(
                HOSTNAME,
                Duration::ZERO,
            ))),
            games: Some(keys.clone()),
            keys: Some(keys.clone()),
            webshell: Some(Arc::new(crate::services::web::Webshell::new(
                HOSTNAME,
                shell_extras(),
            ))),
            desk: Some(Arc::new(crate::lures::desk::Desk::new(
                HOSTNAME,
                Duration::ZERO,
            ))),
            trail: Some(Arc::new(crate::lures::trail::Trail::new(HOSTNAME, keys))),
            loot: Some(Arc::new(crate::lures::loot::Loot::new(HOSTNAME, 0))),
            limiter: Some(Arc::default()),
            decoys: Some(decoys()),
            mode: crate::services::web::Mode::Site,
            shell_extras: shell_extras(),
        };
        let mut tarpit = settings.clone();
        tarpit.events = events().with_policy(tarpit_policy().clone());
        session(data, |stream| {
            crate::services::web::handle_connection(stream, peer(), settings, false, None)
        });
        session(data, |stream| {
            crate::services::web::handle_connection(stream, peer(), tarpit, false, None)
        });
        // The decoys with a port of their own.
        for mode in [
            crate::services::web::Mode::Ollama,
            crate::services::web::Mode::Kube,
            crate::services::web::Mode::Vault("vault01".into()),
        ] {
            let settings = WebSettings::for_decoy(
                events(),
                HOSTNAME.to_string(),
                persona,
                decoys(),
                mode,
                shell_extras(),
            );
            session(data, |stream| {
                crate::services::web::handle_connection(stream, peer(), settings, false, None)
            });
        }
    }
}

/// A central policy that runs the AI tarpit on this sensor, without delay so
/// fuzzing stays fast.
fn tarpit_policy() -> &'static crate::central::Policy {
    static POLICY: OnceLock<crate::central::Policy> = OnceLock::new();
    POLICY.get_or_init(|| {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
            .expect("key generation");
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("key");
        let payload = serde_json::json!({
            "version": 1,
            "serial": 1,
            "ai_tarpit": {"sensors": [HOSTNAME], "page_delay_ms": 0},
        })
        .to_string()
        .into_bytes();
        let envelope = serde_json::json!({
            "payload": crate::services::web::base64_encode(&payload),
            "signature": crate::services::web::base64_encode(pair.sign(&payload).as_ref()),
        })
        .to_string();
        let policy = crate::central::Policy::new(HOSTNAME);
        policy
            .install(envelope.as_bytes(), pair.public_key().as_ref())
            .expect("tarpit policy installs");
        assert!(policy.ai_tarpit().is_some());
        policy
    })
}

/// Every decoy, with nothing that waits.
fn decoys() -> Arc<crate::lures::decoys::Decoys> {
    static DECOYS: OnceLock<Arc<crate::lures::decoys::Decoys>> = OnceLock::new();
    DECOYS
        .get_or_init(|| {
            Arc::new(crate::lures::decoys::Decoys::new(
                HOSTNAME,
                &[],
                crate::lures::decoys::NAMES.len(),
                Duration::ZERO,
                None,
            ))
        })
        .clone()
}

/// Every optional part of the shell, with nothing that waits.
fn shell_extras() -> crate::shell::ShellExtras {
    let keys = Arc::new(
        crate::lures::games::Games::new(HOSTNAME, Duration::ZERO).with_proof_of_work(true),
    );
    crate::shell::ShellExtras {
        network: Some(Arc::new(crate::lures::pivot::Network::new(HOSTNAME))),
        games: Some(keys.clone()),
        trail: Some(Arc::new(crate::lures::trail::Trail::new(HOSTNAME, keys))),
        desk: Some(Arc::new(crate::lures::desk::Desk::new(
            HOSTNAME,
            Duration::ZERO,
        ))),
        loot: Some(Arc::new(crate::lures::loot::Loot::new(HOSTNAME, 0))),
        agents: None,
        decoys: Some(decoys()),
    }
}

/// The MariaDB wire protocol: handshake response, auth switch, then commands
/// (COM_QUERY into the fake SQL engine, COM_INIT_DB, COM_FIELD_LIST, ...).
pub fn mysql(data: &[u8]) {
    session(data, |stream| {
        crate::services::mysql::handle_client(
            stream,
            peer(),
            events(),
            HOSTNAME.into(),
            3306,
            Arc::new(Mutex::new(HashMap::new())),
            Arc::default(),
        )
    });
}

/// IMAP4rev1 (the same session code serves IMAPS once TLS is up).
pub fn imap(data: &[u8]) {
    // Mail waiting from a password reset, as the reset decoy leaves it.
    decoys().request_reset(peer().ip(), "admin", "http://fuzz");
    let settings = MailSettings::new(events(), HOSTNAME.into()).with_decoys(Some(decoys()));
    session(data, |stream| {
        crate::services::mail::imap::handle_connection(stream, peer(), settings, None, false)
    });
}

/// ESMTP as both the open relay on port 25 and the authenticated-relay
/// submission service, which differ in RCPT handling.
pub fn smtp(data: &[u8]) {
    for mode in [
        crate::services::mail::smtp::Mode::Smtp,
        crate::services::mail::smtp::Mode::Submission,
    ] {
        let settings = MailSettings::new(events(), HOSTNAME.into());
        session(data, |stream| {
            crate::services::mail::smtp::handle_connection(stream, peer(), settings, None, mode)
        });
    }
}

/// The interactive fake shell an SSH login lands in, fed keystrokes exactly
/// as the SSH channel delivers them, followed by exec-style single commands.
pub fn shell(data: &[u8]) {
    let injector = Arc::new(crate::lures::injection::Injector::new(
        &crate::lures::injection::InjectionConfig::for_tests(),
        &[0, 0],
    ));
    let extras = shell_extras();
    let mut shell = Shell::new_with_web_server("root", HOSTNAME, WebServer::Nginx)
        .with_extras(extras.clone())
        .with_injection(injector, peer());
    let _ = shell.greeting();
    let _ = shell.take_motd_injection();
    let _ = shell.handle_input(data);
    let _ = shell.take_executed();
    let _ = shell.take_delay();

    let mut exec =
        Shell::new_with_web_server("deploy", HOSTNAME, WebServer::Apache).with_extras(extras);
    for line in String::from_utf8_lossy(data).lines().take(64) {
        if exec.run_line(line).exit {
            break;
        }
    }
}

/// Authoritative DNS message parsing and response construction over raw wire bytes.
pub fn dns(data: &[u8]) {
    crate::services::dns::fuzz(data);
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    type Target = fn(&[u8]);

    const TARGETS: [(&str, Target); 6] = [
        ("http", super::http),
        ("mysql", super::mysql),
        ("imap", super::imap),
        ("smtp", super::smtp),
        ("shell", super::shell),
        ("dns", super::dns),
    ];

    /// Mutations per seed in the stable smoke run. The real fuzzing happens
    /// under cargo-fuzz; this keeps every target compiling, wired up, and free
    /// of the shallow crashes a few hundred mutations find.
    const MUTATIONS_PER_SEED: usize = 40;

    /// Files in `fuzz/<kind>/<target>/`, sorted by name; empty if the
    /// directory does not exist.
    fn inputs(kind: &str, target: &str) -> Vec<(String, Vec<u8>)> {
        let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fuzz")
            .join(kind)
            .join(target);
        let Ok(entries) = std::fs::read_dir(&directory) else {
            return Vec::new();
        };
        let mut inputs = entries
            .map(|entry| {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                (name, std::fs::read(&path).unwrap())
            })
            .collect::<Vec<_>>();
        inputs.sort();
        inputs
    }

    fn seeds(target: &str) -> Vec<Vec<u8>> {
        let seeds = inputs("seeds", target)
            .into_iter()
            .map(|(_, data)| data)
            .collect::<Vec<_>>();
        assert!(!seeds.is_empty(), "no seeds in fuzz/seeds/{target}");
        seeds
    }

    /// Every input fuzzing ever found a bug with, kept in
    /// `fuzz/regressions/<target>/` and replayed on each `cargo test`.
    #[test]
    fn past_fuzzing_findings_stay_fixed() {
        for (target_name, target) in TARGETS {
            for (name, input) in inputs("regressions", target_name) {
                let started = Instant::now();
                target(&input);
                assert!(
                    started.elapsed() < Duration::from_secs(1),
                    "{target_name}/{name} took {:?}",
                    started.elapsed()
                );
            }
        }
    }

    /// xorshift64*: deterministic, so a smoke-test failure reproduces exactly.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn below(&mut self, bound: usize) -> usize {
            (self.next() % bound.max(1) as u64) as usize
        }
    }

    /// Byte-level mutations in the spirit of libFuzzer's: flips, interesting
    /// bytes, deletions, duplications, and splices between seeds.
    fn mutate(rng: &mut Rng, input: &[u8], seeds: &[Vec<u8>]) -> Vec<u8> {
        let mut data = input.to_vec();
        for _ in 0..=rng.below(4) {
            let position = rng.below(data.len() + 1);
            match rng.below(7) {
                0 if !data.is_empty() => {
                    let index = rng.below(data.len());
                    data[index] ^= 1 << rng.below(8);
                }
                1 if !data.is_empty() => {
                    let index = rng.below(data.len());
                    data[index] = [0, 0xff, b'\r', b'\n', b' ', b'{', b'"', b'('][rng.below(8)];
                }
                2 if position < data.len() => {
                    let end = (position + 1 + rng.below(16)).min(data.len());
                    data.drain(position..end);
                }
                3 if position < data.len() => {
                    let end = (position + 1 + rng.below(64)).min(data.len());
                    let chunk = data[position..end].to_vec();
                    data.splice(
                        position..position,
                        chunk
                            .iter()
                            .copied()
                            .cycle()
                            .take(chunk.len() * (1 + rng.below(8))),
                    );
                }
                4 => {
                    let other = &seeds[rng.below(seeds.len())];
                    let start = rng.below(other.len());
                    let end = (start + rng.below(256)).min(other.len());
                    data.splice(position..position, other[start..end].iter().copied());
                }
                5 => data.truncate(position),
                _ => {
                    let number = [
                        "0",
                        "4294967295",
                        "18446744073709551616",
                        "-1",
                        "*",
                        "{99999999}",
                    ][rng.below(6)];
                    data.splice(position..position, number.bytes());
                }
            }
        }
        data
    }

    #[test]
    fn every_target_survives_its_seeds_and_mutations() {
        for (name, target) in TARGETS {
            let seeds = seeds(name);
            let mut rng = Rng(0x6f77_6c5f_6675_7a7a ^ name.len() as u64);
            let started = Instant::now();
            for seed in &seeds {
                target(seed);
                for _ in 0..MUTATIONS_PER_SEED {
                    let input = mutate(&mut rng, seed, &seeds);
                    let case_started = Instant::now();
                    target(&input);
                    // Catches inputs that make a handler grind; a real hang
                    // would never return, which the test runner reports.
                    assert!(
                        case_started.elapsed() < Duration::from_secs(5),
                        "{name}: one input took {:?}: {:?}",
                        case_started.elapsed(),
                        String::from_utf8_lossy(&input)
                    );
                }
            }
            eprintln!(
                "{name}: {} seeds x {MUTATIONS_PER_SEED} mutations in {:?}",
                seeds.len(),
                started.elapsed()
            );
        }
    }

    #[test]
    fn empty_and_tiny_inputs_are_handled() {
        for (_, target) in TARGETS {
            for input in [&b""[..], b"\0", b"\r\n", b"\xff\xff\xff\xff"] {
                target(input);
            }
        }
    }
}
