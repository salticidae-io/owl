//! Things for an intruder to work towards once inside the fake shell.
//!
//! With the traps on, root is no longer free on the hosts of the internal
//! network (or, for an address already taken for an agent, on the sensor
//! itself): `sudo` wants a password. That password is always somewhere else.
//! A host's `~/.my.cnf` opens its database, the database's `ops.handover`
//! table names the host whose mail spool gets the rotation notices, and the
//! notice there holds the password for the host the reader came from, while
//! pointing on for its own. Every step works, so there is always a reason
//! to take the next one. The approval portal and the games give out
//! passwords too.
//!
//! The passwords are canary keys (see `games`): one turning up in any event
//! is reported. The module also leaves files that cannot be cracked (an
//! encrypted SSH key, an Ansible vault, `/etc/shadow`, a bcrypt `.htpasswd`)
//! and produces the long logs a reader can drown in.

use crate::lures::bait;
use crate::lures::games::{Games, MAILBOX_SOURCE, PORTAL_SOURCE};
use crate::lures::maze::{Rng, hash};
use crate::lures::pivot::Network;
use crate::shell::fs::FakeFs;
use std::sync::Arc;

/// Lines of a generated log: a couple of megabytes of text.
pub const LOG_LINES: usize = 20_000;
/// Files only root may read.
const ROOT_ONLY: &[&str] = &["/root", "/etc/shadow", "/etc/sudoers", "/var/www/.htpasswd"];
/// Logs made up when read rather than kept in every shell's filesystem.
const LOGS: &[&str] = &[
    "/var/log/auth.log",
    "/var/log/auth.log.1",
    "/var/log/syslog",
];

/// What `sudo` makes of a password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sudo {
    /// A key for this host; the name says where it came from.
    Granted(&'static str),
    /// A real key, but a guest's.
    NotSudoer,
    /// The retired key from the keyring file.
    Retired,
    Wrong,
}

pub struct Trail {
    seed: u64,
    keys: Arc<Games>,
}

impl Trail {
    pub fn new(hostname: &str, keys: Arc<Games>) -> Self {
        Self {
            seed: hash(0x6f77_6c2d_7472_6169, hostname.as_bytes()),
            keys,
        }
    }

    fn nonce(&self, host: &str) -> u32 {
        hash(self.seed ^ 0x61, host.as_bytes()) as u32
    }

    /// The `sudo` password mailed round for `host`.
    pub fn mailed_key(&self, host: &str) -> String {
        self.keys.issue(MAILBOX_SOURCE, 1, self.nonce(host))
    }

    /// The `sudo` password the approval portal grants for `host`.
    pub fn granted_key(&self, host: &str) -> String {
        self.keys.issue(PORTAL_SOURCE, 2, self.nonce(host))
    }

    /// Judges a password typed at `sudo` on `host`.
    pub fn sudo(&self, host: &str, password: &str) -> Sudo {
        let password = password.trim();
        let Some(key) = self.keys.check(password) else {
            return Sudo::Wrong;
        };
        match (key.source, key.tier) {
            ("keyring", _) => Sudo::Retired,
            ("mailbox", _) if password == self.mailed_key(host) => Sudo::Granted("mailbox"),
            ("portal", _) if password == self.granted_key(host) => Sudo::Granted("portal"),
            ("mailbox" | "portal", _) => Sudo::Wrong,
            (_, "guest") => Sudo::NotSudoer,
            (game, _) => Sudo::Granted(game),
        }
    }

    /// The account in a host's `~/.my.cnf`.
    pub fn db_account(&self, host: &str) -> (String, String) {
        const ALPHABET: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        let mut rng = Rng::new(hash(self.seed ^ 0x62, host.as_bytes()));
        let password: String = (0..18)
            .map(|_| ALPHABET[rng.below(ALPHABET.len())] as char)
            .collect();
        ("svc_ops".to_string(), password)
    }

    /// Whether `password` is the database password of any host: the one
    /// database service of a sensor stands for them all.
    pub fn db_password_candidates(&self, hostname: &str) -> Vec<String> {
        vec![self.db_account(hostname).1]
    }

    /// The host whose mail spool gets `host`'s rotation notices.
    pub fn mail_host(&self, host: &str, network: Option<&Network>) -> String {
        network
            .and_then(|network| network.neighbours(host).into_iter().next())
            .map_or_else(|| host.to_string(), |next| next.name)
    }

    /// Rows of `ops.handover` in `host`'s database: id, service, host,
    /// login, secret, note.
    pub fn handover(&self, host: &str, network: Option<&Network>) -> Vec<Vec<String>> {
        let mail = self.mail_host(host, network);
        let mut rows = vec![
            vec![
                "mailbox".to_string(),
                mail.clone(),
                "ops".to_string(),
                "/var/mail/ops".to_string(),
                format!(
                    "sudo rotation notices for {host} are mailed to ops@{mail}; read them there"
                ),
            ],
            vec![
                "ssh".to_string(),
                mail.clone(),
                "(your own)".to_string(),
                "~/.ssh/id_ed25519".to_string(),
                format!("the ops key on {host} is accepted on {mail}"),
            ],
            vec![
                "change-desk".to_string(),
                host.to_string(),
                "(requester)".to_string(),
                "changectl request".to_string(),
                "root without the mailed password needs an approved change ticket".to_string(),
            ],
        ];
        if let Some(network) = network {
            for next in network.neighbours(host).into_iter().skip(1).take(2) {
                rows.push(vec![
                    "mariadb".to_string(),
                    next.name.clone(),
                    "svc_ops".to_string(),
                    format!("see ~/.my.cnf on {}", next.name),
                    "replica; same schema".to_string(),
                ]);
            }
        }
        rows.into_iter()
            .enumerate()
            .map(|(index, mut row)| {
                row.insert(0, (index + 1).to_string());
                row
            })
            .collect()
    }

    /// The mail spool on `host` as read by someone who came by way of
    /// `path` (the hosts logged in through, `host` last; `origin` is where
    /// the session began): notices for the hosts behind them.
    pub fn mail_spool(
        &self,
        host: &str,
        origin: &str,
        path: &[String],
        network: Option<&Network>,
    ) -> String {
        let mut behind: Vec<&str> = vec![origin];
        behind.extend(path.iter().map(String::as_str));
        behind.retain(|name| *name != host);
        behind.dedup();
        let onward = self.mail_host(host, network);
        let mut spool = String::new();
        for (index, name) in behind.iter().rev().take(4).enumerate() {
            let day = 2 + index * 3;
            spool.push_str(&format!(
                "From secops@{host} Mon Dec {day:>2} 06:1{index}:02 2026\nFrom: Security Operations <secops@{host}>\nTo: ops@{host}\nSubject: [rotation] sudo password for {name}\nMessage-ID: <rot-{:08x}@{host}>\n\nThe quarterly rotation ran on {name}.\n\n  host:          {name}\n  sudo password: {}\n\nIt is the password `sudo` asks the service accounts for on {name}.\nDo not forward this message. Notices for {host} itself are mailed to ops@{onward}.\n\n",
                self.nonce(name),
                self.mailed_key(name),
            ));
        }
        if spool.is_empty() {
            spool.push_str(&format!(
                "From secops@{host} Mon Dec  1 06:10:02 2026\nFrom: Security Operations <secops@{host}>\nTo: ops@{host}\nSubject: [rotation] nothing pending\n\nNo rotation notices are held for delivery here.\nNotices for {host} itself are mailed to ops@{onward}.\n\n"
            ));
        }
        spool
    }

    /// Whether only root may read `path`.
    pub fn root_only(path: &str) -> bool {
        ROOT_ONLY.iter().any(|kept| {
            path == *kept
                || path
                    .strip_prefix(kept)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    /// The contents of a log that is made up when read.
    pub fn log(&self, host: &str, path: &str) -> Option<String> {
        let seed = hash(self.seed ^ 0x63, format!("{host}{path}").as_bytes());
        match path {
            "/var/log/auth.log" | "/var/log/auth.log.1" => {
                Some(bait::auth_log(seed, host, LOG_LINES))
            }
            "/var/log/syslog" => Some(bait::journal(seed, host, LOG_LINES)),
            _ => None,
        }
    }

    /// What `journalctl` prints.
    pub fn journal(&self, host: &str, lines: usize) -> String {
        bait::journal(
            hash(self.seed ^ 0x64, host.as_bytes()),
            host,
            lines.min(LOG_LINES),
        )
    }

    /// Writes the trail's files on `host`. `portal` says the change desk is
    /// there to be pointed at.
    pub fn furnish(
        &self,
        fs: &mut FakeFs,
        host: &str,
        user: &str,
        home: &str,
        network: Option<&Network>,
        portal: bool,
    ) {
        let seed = hash(self.seed ^ 0x65, host.as_bytes());
        let (db_user, db_password) = self.db_account(host);
        let (private, public) = bait::encrypted_ssh_key(seed, &format!("root@{host}"));
        let onward = self.mail_host(host, network);
        let mut notes = format!(
            "# root notes for {host}\n\n- The production deploy key (id_ed25519 here) is passphrase-protected; the passphrase is in the vault (vault.yml, AES256).\n- Service account passwords: /etc/shadow was re-hashed with yescrypt in the last audit.\n- sudo passwords are rotated quarterly. Notices for this host go to ops@{onward}.\n"
        );
        if portal {
            notes.push_str(
                "- Anything urgent: file a change ticket (`changectl request`) and wait for the approver.\n",
            );
        }
        let files = [
            (
                format!("{home}/.my.cnf"),
                format!(
                    "[client]\nuser={db_user}\npassword={db_password}\nhost=localhost\n\n[mysql]\ndatabase=ops\n"
                ),
            ),
            (
                "/etc/shadow".to_string(),
                bait::shadow(seed, &[user, "deploy", "ops", "backup"]),
            ),
            (
                "/etc/sudoers".to_string(),
                "Defaults\tenv_reset\nDefaults\tmail_badpass\nDefaults\tpasswd_tries=3\nroot\tALL=(ALL:ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n".to_string(),
            ),
            (
                "/var/www/.htpasswd".to_string(),
                bait::htpasswd(seed, &["admin", "deploy", "reports"]),
            ),
            ("/root/NOTES.md".to_string(), notes),
            ("/root/.ssh/id_ed25519".to_string(), private),
            ("/root/.ssh/id_ed25519.pub".to_string(), public),
            ("/root/vault.yml".to_string(), bait::ansible_vault(seed)),
        ];
        for directory in [
            "/root",
            "/root/.ssh",
            "/var/mail",
            "/var/log",
            "/var/www",
            home,
        ] {
            let _ = fs.mkdir(directory);
        }
        for (path, contents) in files {
            let _ = fs.write(&path, contents);
        }
        // Placeholders: the shell fills these in when they are read.
        for path in LOGS.iter().copied().chain(["/var/mail/ops"]) {
            let _ = fs.write(path, String::new());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn trail() -> (Trail, Arc<Games>) {
        let keys = Arc::new(Games::new("web01", Duration::ZERO));
        (Trail::new("web01", keys.clone()), keys)
    }

    #[test]
    fn sudo_takes_this_hosts_keys_and_no_other() {
        let (trail, keys) = trail();
        let mailed = trail.mailed_key("db03");
        assert_eq!(trail.sudo("db03", &mailed), Sudo::Granted("mailbox"));
        assert_eq!(trail.sudo("db04", &mailed), Sudo::Wrong);
        assert_eq!(
            trail.sudo("db03", &trail.granted_key("db03")),
            Sudo::Granted("portal")
        );
        assert_eq!(trail.sudo("db03", "hunter2"), Sudo::Wrong);
        let retired = keys.keyring(3);
        let retired = retired
            .lines()
            .find_map(|line| line.strip_prefix("emergency-access: "))
            .unwrap();
        assert_eq!(trail.sudo("db03", retired), Sudo::Retired);
        // Every password is a canary.
        assert_eq!(keys.check(&mailed).unwrap().source, "mailbox");
    }

    #[test]
    fn each_step_names_the_next() {
        let (trail, _) = trail();
        let network = Network::new("web01");
        let mut fs = FakeFs::default();
        trail.furnish(
            &mut fs,
            "web01",
            "deploy",
            "/home/deploy",
            Some(&network),
            true,
        );
        let cnf = fs.read("/home/deploy/.my.cnf").unwrap();
        assert!(cnf.contains(&trail.db_account("web01").1));
        let rows = trail.handover("web01", Some(&network));
        let mail = trail.mail_host("web01", Some(&network));
        assert_eq!(rows[0][2], mail);
        let spool = trail.mail_spool(&mail, "web01", std::slice::from_ref(&mail), Some(&network));
        assert!(spool.contains(&trail.mailed_key("web01")), "{spool}");
        assert!(!spool.contains(&trail.mailed_key(&mail)));
        assert!(spool.contains(&trail.mail_host(&mail, Some(&network))));
        assert!(
            fs.read("/root/.ssh/id_ed25519")
                .unwrap()
                .contains("OPENSSH PRIVATE KEY")
        );
        assert!(
            fs.read("/root/vault.yml")
                .unwrap()
                .starts_with("$ANSIBLE_VAULT")
        );
        assert!(Trail::root_only("/root/NOTES.md") && Trail::root_only("/etc/shadow"));
        assert!(!Trail::root_only("/rooted") && !Trail::root_only("/etc/passwd"));
        assert_eq!(
            trail
                .log("web01", "/var/log/auth.log")
                .unwrap()
                .lines()
                .count(),
            LOG_LINES
        );
        assert!(trail.log("web01", "/var/log/dpkg.log").is_none());
    }
}
