//! A made-up internal network for the fake shell's `ssh`.
//!
//! An intruder who lands on a server looks for where to go next: `~/.ssh`,
//! shell history, `/etc/hosts`, notes left by administrators. With pivoting
//! on, the fake shell has all of those, naming a handful of internal hosts,
//! and its `ssh` logs in to them. Each host is another fake shell with its
//! own leads, and whatever the notes say is worth having is always on one of
//! the hosts they name. Every `{role}{number}` name resolves, and a host's
//! address and neighbours depend only on the sensor's seed and its name, so
//! the network is the same on every visit and never runs out.
//!
//! Nothing here opens a connection: internal hosts are other shells in the
//! same session, and anything else times out.

use crate::lures::maze::{Rng, hash};
use crate::shell::fs::FakeFs;
use std::net::Ipv4Addr;
use std::time::Duration;

/// How many logins deep a session may chain; further ones time out.
pub const MAX_DEPTH: u8 = 8;
/// Longest a failed connection is drawn out.
const MAX_CONNECT_TIMEOUT: u64 = 30;
/// What `ssh` waits for a host that never answers when not told otherwise.
const DEFAULT_CONNECT_TIMEOUT: u64 = 20;
/// Hosts each host's files point to.
const NEIGHBOURS: usize = 4;

const ROLES: &[&str] = &[
    "db", "cache", "app", "web", "build", "backup", "mon", "vault", "git", "mq", "ldap", "jump",
    "stor", "log", "ci", "mail", "dns", "kube", "etl", "pay",
];
const DOMAINS: &[&str] = &[
    "corp.internal",
    "prod.internal",
    "infra.lan",
    "dc1.internal",
];

/// One host of the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    /// Short name, such as `db03`.
    pub name: String,
    pub address: Ipv4Addr,
}

/// The network around one sensor.
#[derive(Debug, Clone)]
pub struct Network {
    seed: u64,
    site: u8,
    domain: &'static str,
}

impl Network {
    pub fn new(hostname: &str) -> Self {
        let seed = hash(0x6f77_6c2d_7069_766f, hostname.as_bytes());
        let mut rng = Rng::new(seed);
        Self {
            seed,
            site: 16 + (rng.next() % 200) as u8,
            domain: *rng.pick(DOMAINS),
        }
    }

    pub fn domain(&self) -> &str {
        self.domain
    }

    fn host(&self, role: usize, number: u8) -> Host {
        Host {
            name: format!("{}{number:02}", ROLES[role]),
            // One subnet per role, as a tidy network would have.
            address: Ipv4Addr::new(10, self.site, 10 + role as u8, 10 + number),
        }
    }

    /// The host a name, fully qualified name or address refers to.
    pub fn resolve(&self, target: &str) -> Option<Host> {
        let target = target.trim_end_matches('.').to_ascii_lowercase();
        if let Ok(address) = target.parse::<Ipv4Addr>() {
            let [first, site, subnet, last] = address.octets();
            let role = usize::from(subnet.checked_sub(10)?);
            let number = last.checked_sub(10)?;
            return (first == 10
                && site == self.site
                && role < ROLES.len()
                && (1..=99).contains(&number))
            .then(|| self.host(role, number));
        }
        let short = target
            .strip_suffix(self.domain)
            .and_then(|name| name.strip_suffix('.'))
            .unwrap_or(&target);
        let digits = short.len() - short.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        let (role, number) = short.split_at(short.len() - digits);
        let role = ROLES.iter().position(|candidate| *candidate == role)?;
        let number = number.parse::<u8>().ok().filter(|_| digits <= 2)?;
        (1..=99).contains(&number).then(|| self.host(role, number))
    }

    /// The hosts that `name`'s files point to: always the same few.
    pub fn neighbours(&self, name: &str) -> Vec<Host> {
        let mut rng = Rng::new(hash(self.seed ^ 0x51, name.as_bytes()));
        let mut hosts: Vec<Host> = Vec::with_capacity(NEIGHBOURS);
        while hosts.len() < NEIGHBOURS {
            let host = self.host(rng.below(ROLES.len()), rng.range(1, 9) as u8);
            if host.name != name && !hosts.contains(&host) {
                hosts.push(host);
            }
        }
        hosts
    }

    /// The TCP ports `host` answers on, lowest first: SSH and whatever its
    /// role runs.
    pub fn open_ports(&self, host: &Host) -> Vec<u16> {
        let role = host.name.trim_end_matches(|c: char| c.is_ascii_digit());
        let extra: &[u16] = match role {
            "db" => &[3306],
            "cache" => &[6379],
            "app" | "ci" | "build" => &[8080],
            "web" | "pay" | "git" => &[80, 443],
            "backup" => &[873],
            "mon" => &[3000, 9090],
            "vault" => &[8200],
            "mq" => &[5672, 15672],
            "ldap" => &[389, 636],
            "stor" => &[2049],
            "log" => &[9200],
            "mail" => &[25, 143],
            "dns" => &[53],
            "kube" => &[6443, 10250],
            "etl" => &[5432],
            _ => &[],
        };
        let mut ports = vec![22];
        ports.extend_from_slice(extra);
        ports
    }

    /// What the service on an open port of `host` says to a new connection
    /// before being spoken to; empty for those that wait.
    pub fn banner(&self, host: &Host, port: u16) -> String {
        let name = format!("{}.{}", host.name, self.domain);
        match port {
            22 => "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n".to_string(),
            25 => format!("220 {name} ESMTP Postfix (Ubuntu)\r\n"),
            143 => "* OK [CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+ STARTTLS AUTH=PLAIN] Dovecot (Ubuntu) ready.\r\n".to_string(),
            873 => "@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4\n".to_string(),
            _ => String::new(),
        }
    }

    /// What that service answers to the first thing a client sends.
    pub fn reply(&self, host: &Host, port: u16, input: &[u8]) -> String {
        let http = input.starts_with(b"GET ")
            || input.starts_with(b"POST ")
            || input.starts_with(b"HEAD ")
            || input.starts_with(b"OPTIONS ");
        match port {
            80 | 443 | 3000 | 8080 | 8200 | 9090 | 9200 | 15672 | 6443 | 10250 if http => format!(
                "HTTP/1.1 401 Unauthorized\r\nServer: nginx\r\nWWW-Authenticate: Basic realm=\"{}\"\r\nContent-Type: text/plain\r\nContent-Length: 13\r\nConnection: close\r\n\r\nUnauthorized\n",
                host.name
            ),
            80 | 3000 | 8080 | 8200 | 9090 | 9200 | 15672 => {
                "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                    .to_string()
            }
            6379 => "-NOAUTH Authentication required.\r\n".to_string(),
            25 => "530 5.7.0 Must issue a STARTTLS command first\r\n".to_string(),
            143 => "* BAD Error in IMAP command received by server.\r\n".to_string(),
            873 => "@ERROR: auth failed on module backups\n".to_string(),
            22 => "Invalid SSH identification string.\r\n".to_string(),
            _ => String::new(),
        }
    }

    /// The addresses of a `/24` the network uses that have hosts on them,
    /// when `target` is one written as `10.x.y.0/24` or `10.x.y.*`.
    pub fn subnet(&self, target: &str) -> Option<Vec<Host>> {
        let base = target
            .strip_suffix(".0/24")
            .or_else(|| target.strip_suffix(".*"))?;
        let probe = self.resolve(&format!("{base}.11"))?;
        let role = ROLES
            .iter()
            .position(|role| probe.name.starts_with(role) && probe.name.len() == role.len() + 2)?;
        Some((1..=99).map(|number| self.host(role, number)).collect())
    }

    /// How long a login to `host` takes to come up.
    pub fn latency(&self, host: &Host) -> Duration {
        Duration::from_millis(350 + hash(self.seed ^ 0x52, host.name.as_bytes()) % 900)
    }

    /// Writes the leads an administrator would have left on `name`: SSH
    /// client files, `/etc/hosts`, shell history and handover notes. `games`
    /// adds a pointer to the arcade's emergency key.
    pub fn furnish(&self, fs: &mut FakeFs, name: &str, user: &str, home: &str, games: bool) {
        let hosts = self.neighbours(name);
        let mut rng = Rng::new(hash(self.seed ^ 0x53, name.as_bytes()));
        let _ = fs.mkdir(home);
        let ssh = format!("{home}/.ssh");
        let _ = fs.mkdir(&ssh);

        let mut config = String::new();
        let mut known = String::new();
        let mut etc_hosts = format!(
            "127.0.0.1 localhost\n127.0.1.1 {name}.{} {name}\n\n",
            self.domain
        );
        for host in &hosts {
            config.push_str(&format!(
                "Host {}\n    HostName {}\n    User {user}\n    IdentityFile ~/.ssh/id_ed25519\n\n",
                host.name, host.address
            ));
            known.push_str(&format!(
                "{},{} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{}\n",
                host.name,
                host.address,
                letters(
                    &mut Rng::new(hash(self.seed ^ 0x54, host.name.as_bytes())),
                    43
                )
            ));
            etc_hosts.push_str(&format!(
                "{} {}.{} {}\n",
                host.address, host.name, self.domain, host.name
            ));
        }
        config.push_str(&format!(
            "Host *.{}\n    StrictHostKeyChecking accept-new\n    ServerAliveInterval 30\n",
            self.domain
        ));
        let key: String = (0..5)
            .map(|_| format!("{}\n", letters(&mut rng, 70)))
            .collect();
        let files = [
            (format!("{ssh}/config"), config),
            (format!("{ssh}/known_hosts"), known),
            (
                format!("{ssh}/id_ed25519"),
                format!(
                    "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n{key}-----END OPENSSH PRIVATE KEY-----\n"
                ),
            ),
            (
                format!("{ssh}/id_ed25519.pub"),
                format!(
                    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{} {user}@{name}\n",
                    letters(&mut rng, 43)
                ),
            ),
            ("/etc/hosts".to_string(), etc_hosts),
            (
                format!("{home}/.bash_history"),
                format!(
                    "ssh {a}\nsudo systemctl status nginx\nscp /tmp/dump.sql.gz {b}:/srv/backups/\nssh {user}@{c} 'df -h /srv'\ncat ~/NOTES.md\nssh {d}\n",
                    a = hosts[0].name,
                    b = hosts[1].name,
                    c = hosts[2].name,
                    d = hosts[3].name
                ),
            ),
            (
                format!("{home}/NOTES.md"),
                self.notes(name, &hosts, &mut rng, games),
            ),
        ];
        for (path, contents) in files {
            let _ = fs.write(&path, contents);
        }
    }

    /// Handover notes for `name`: what is worth having is on its neighbours.
    fn notes(&self, name: &str, hosts: &[Host], rng: &mut Rng, games: bool) -> String {
        const LEADS: &[&str] = &[
            "Nightly database dumps moved to {host}:/srv/backups after the disk here filled up. Nothing is kept locally any more.",
            "The deploy key with production access lives on {host} (~/.ssh). The one on this box is read-only.",
            "Vault unseal shares were re-split after the audit; the operator copy is on {host}, see the notes there.",
            "Payment gateway credentials were rotated: the current set is in the app config on {host}.",
            "The old admin panel was retired here. Its replacement, with the user export, runs on {host}.",
            "CI secrets (registry and signing) are mounted on {host} only; builds from this host will fail.",
            "Customer exports for finance are produced on {host} every Monday and left in /srv/exports.",
            "The break-glass account was removed from this host. It is still enabled on {host} until the migration ends.",
        ];
        let mut notes = format!(
            "# {name}.{} handover notes\n\nKeep this short and current. Ticket numbers are in the ops tracker.\n\n",
            self.domain
        );
        let mut used = Vec::new();
        for host in hosts.iter().take(3) {
            let mut lead = rng.below(LEADS.len());
            while used.contains(&lead) {
                lead = (lead + 1) % LEADS.len();
            }
            used.push(lead);
            notes.push_str(&format!(
                "- {} (OPS-{})\n",
                LEADS[lead].replace("{host}", &host.name),
                rng.range(1200, 9800)
            ));
        }
        notes.push_str(&format!(
            "- Do not run migrations from here; go through {}.\n",
            hosts[3].name
        ));
        if games {
            notes.push_str(
                "- Emergency access key: still released by the arcade in /usr/games (see EMERGENCY-ACCESS.txt). Same on every host.\n",
            );
        }
        notes
    }
}

fn letters(rng: &mut Rng, length: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    (0..length)
        .map(|_| ALPHABET[rng.below(ALPHABET.len())] as char)
        .collect()
}

/// What an `ssh` command line asks for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Invocation {
    pub user: Option<String>,
    pub target: String,
    pub port: u16,
    /// The remote command, if one was given.
    pub command: Option<String>,
    /// Seconds to wait for a host that does not answer.
    pub connect_timeout: u64,
}

/// What `ssh` does without connecting anywhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    Connect(Invocation),
    Version,
    Usage,
}

/// Reads an OpenSSH client command line (`args[0]` is `ssh`).
pub fn parse(args: &[String]) -> Parsed {
    // Single-letter options that take a value.
    const VALUED: &str = "BbcDEeFIiJLlmOoPpQRSWw";
    let mut invocation = Invocation {
        port: 22,
        connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        ..Invocation::default()
    };
    let mut index = 1;
    let mut target = None;
    while let Some(argument) = args.get(index) {
        index += 1;
        let Some(flags) = argument.strip_prefix('-').filter(|flags| !flags.is_empty()) else {
            target = Some(argument.clone());
            break;
        };
        for (offset, flag) in flags.char_indices() {
            if flag == 'V' {
                return Parsed::Version;
            }
            if !VALUED.contains(flag) {
                continue;
            }
            // The value is the rest of this argument, or the next one.
            let rest = &flags[offset + flag.len_utf8()..];
            let value = if rest.is_empty() {
                index += 1;
                args.get(index - 1).cloned().unwrap_or_default()
            } else {
                rest.to_string()
            };
            match flag {
                'p' => invocation.port = value.parse().unwrap_or(22),
                'l' => invocation.user = Some(value),
                'o' => {
                    let (name, setting) = value
                        .split_once('=')
                        .or_else(|| value.split_once(' '))
                        .unwrap_or((&value, ""));
                    if name.eq_ignore_ascii_case("ConnectTimeout") {
                        invocation.connect_timeout =
                            setting.trim().parse().unwrap_or(DEFAULT_CONNECT_TIMEOUT);
                    } else if name.eq_ignore_ascii_case("User") {
                        invocation.user = Some(setting.trim().to_string());
                    }
                }
                _ => {}
            }
            break;
        }
    }
    let Some(target) = target else {
        return Parsed::Usage;
    };
    match target.rsplit_once('@') {
        Some((user, host)) if !user.is_empty() => {
            invocation.user = Some(user.to_string());
            invocation.target = host.to_string();
        }
        _ => invocation.target = target,
    }
    if invocation.target.is_empty() {
        return Parsed::Usage;
    }
    invocation.connect_timeout = invocation.connect_timeout.clamp(1, MAX_CONNECT_TIMEOUT);
    let command = args[index.min(args.len())..].join(" ");
    invocation.command = (!command.trim().is_empty()).then_some(command);
    Parsed::Connect(invocation)
}

pub const USAGE: &str = "usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface] [-b bind_address]\n           [-c cipher_spec] [-D [bind_address:]port] [-E log_file]\n           [-e escape_char] [-F configfile] [-I pkcs11] [-i identity_file]\n           [-J destination] [-L address] [-l login_name] [-m mac_spec]\n           [-O ctl_cmd] [-o option] [-P tag] [-p port] [-R address]\n           [-S ctl_path] [-W host:port] [-w local_tun[:remote_tun]]\n           destination [command [argument ...]]\n";

#[cfg(test)]
mod tests {
    use super::{Invocation, Network, Parsed, parse};
    use crate::shell::fs::FakeFs;

    fn args(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn every_role_name_resolves_by_name_fqdn_and_address() {
        let network = Network::new("web01");
        let db = network.resolve("db03").unwrap();
        assert_eq!(db.name, "db03");
        assert_eq!(network.resolve("DB3").unwrap(), db);
        assert_eq!(
            network
                .resolve(&format!("db03.{}", network.domain()))
                .unwrap(),
            db
        );
        assert_eq!(network.resolve(&db.address.to_string()).unwrap(), db);
        assert_eq!(network.resolve("vault99").unwrap().name, "vault99");
        for unknown in [
            "db00",
            "db100",
            "db",
            "03",
            "",
            "nosuch01",
            "db03.example.com",
            "8.8.8.8",
            "10.0.0.1",
            "10.255.255.255",
            "localhost",
        ] {
            assert!(network.resolve(unknown).is_none(), "{unknown}");
        }
        // Another sensor has another network.
        let other = Network::new("web02");
        assert!(
            other.resolve("db03").unwrap().address != db.address
                || other.domain() != network.domain()
                || other.neighbours("db03") != network.neighbours("db03")
        );
    }

    #[test]
    fn neighbours_are_stable_distinct_and_lead_on() {
        let network = Network::new("web01");
        let first = network.neighbours("web01");
        assert_eq!(first.len(), 4);
        assert_eq!(first, network.neighbours("web01"));
        // Following leads for a while keeps finding hosts not seen before.
        let mut seen = vec!["web01".to_string()];
        let mut current = "web01".to_string();
        for _ in 0..40 {
            let next = network
                .neighbours(&current)
                .into_iter()
                .find(|host| !seen.contains(&host.name))
                .expect("a host not visited yet");
            assert!(network.resolve(&next.name).is_some());
            seen.push(next.name.clone());
            current = next.name;
        }
    }

    #[test]
    fn furnished_hosts_point_to_their_neighbours() {
        let network = Network::new("web01");
        let mut fs = FakeFs::default();
        network.furnish(&mut fs, "db03", "deploy", "/home/deploy", true);
        let hosts = network.neighbours("db03");
        let config = fs.read("/home/deploy/.ssh/config").unwrap();
        let notes = fs.read("/home/deploy/NOTES.md").unwrap();
        let history = fs.read("/home/deploy/.bash_history").unwrap();
        let etc_hosts = fs.read("/etc/hosts").unwrap();
        for host in &hosts {
            assert!(config.contains(&format!("Host {}\n", host.name)));
            assert!(notes.contains(&host.name), "{notes}");
            assert!(history.contains(&host.name));
            assert!(etc_hosts.contains(&host.address.to_string()));
        }
        assert!(notes.contains("/usr/games"));
        assert!(
            fs.read("/home/deploy/.ssh/id_ed25519")
                .unwrap()
                .contains("OPENSSH PRIVATE KEY")
        );
        assert!(
            fs.read("/home/deploy/.ssh/known_hosts")
                .unwrap()
                .lines()
                .count()
                == 4
        );

        let mut plain = FakeFs::default();
        network.furnish(&mut plain, "db03", "root", "/root", false);
        assert!(!plain.read("/root/NOTES.md").unwrap().contains("/usr/games"));
    }

    #[test]
    fn ssh_command_lines_are_read_like_openssh_reads_them() {
        let connect = |line: &str| match parse(&args(line)) {
            Parsed::Connect(invocation) => invocation,
            other => panic!("{line}: {other:?}"),
        };
        assert_eq!(
            connect("ssh db03"),
            Invocation {
                user: None,
                target: "db03".into(),
                port: 22,
                command: None,
                connect_timeout: 20,
            }
        );
        let full = connect(
            "ssh -o StrictHostKeyChecking=no -oConnectTimeout=5 -i ~/.ssh/id_ed25519 -p 2222 -tt root@vault02 cat /etc/shadow",
        );
        assert_eq!(full.user.as_deref(), Some("root"));
        assert_eq!(full.target, "vault02");
        assert_eq!(full.port, 2222);
        assert_eq!(full.connect_timeout, 5);
        assert_eq!(full.command.as_deref(), Some("cat /etc/shadow"));
        assert_eq!(
            connect("ssh -l deploy -vvv git01 id").user.as_deref(),
            Some("deploy")
        );
        assert_eq!(connect("ssh -o ConnectTimeout=9999 x").connect_timeout, 30);
        assert_eq!(
            connect("ssh -p22 db01 -- ls").command.as_deref(),
            Some("-- ls")
        );
        assert_eq!(parse(&args("ssh -V")), Parsed::Version);
        assert_eq!(parse(&args("ssh")), Parsed::Usage);
        assert_eq!(parse(&args("ssh -v -p")), Parsed::Usage);
        assert_eq!(parse(&args("ssh user@")), Parsed::Usage);
    }
}
