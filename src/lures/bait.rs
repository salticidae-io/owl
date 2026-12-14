//! Bait files for the fake filesystem: things an intruder copies off the box
//! and then spends time on. Every generator is a pure function of its `seed`,
//! so a host shows the same files on every visit, and nothing in the output is
//! a real secret: keys and hashes are random bytes that no passphrase or
//! password produces.

use crate::lures::maze::{Rng, hash};
use crate::services::web::base64_encode;
use std::fmt::Write;

/// The alphabet of crypt(3) hashes (yescrypt, sha512crypt).
const CRYPT_ALPHABET: &[u8; 64] =
    b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
/// bcrypt orders the same characters differently.
const BCRYPT_ALPHABET: &[u8; 64] =
    b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const HEX: &[u8; 16] = b"0123456789abcdef";

const OPENSSH_MAGIC: &[u8] = b"openssh-key-v1\0";
const OPENSSH_CIPHER: &str = "aes256-ctr";
const OPENSSH_KDF: &str = "bcrypt";
const OPENSSH_KEY_TYPE: &str = "ssh-ed25519";
const OPENSSH_ROUNDS: u32 = 64;
const AES_BLOCK: usize = 16;
const PEM_WIDTH: usize = 70;
const VAULT_WIDTH: usize = 80;

fn random_bytes(rng: &mut Rng, len: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(len + 8);
    while bytes.len() < len {
        bytes.extend_from_slice(&rng.next().to_le_bytes());
    }
    bytes.truncate(len);
    bytes
}

fn push_chars(out: &mut String, rng: &mut Rng, alphabet: &[u8; 64], count: usize) {
    for _ in 0..count {
        out.push(alphabet[rng.below(64)] as char);
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Appends `text` (ASCII) in lines of `width` characters, each ended by a newline.
fn push_wrapped(out: &mut String, text: &str, width: usize) {
    for line in text.as_bytes().chunks(width) {
        out.extend(line.iter().map(|byte| *byte as char));
        out.push('\n');
    }
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u32(out, u32::try_from(bytes.len()).unwrap_or(u32::MAX));
    out.extend_from_slice(bytes);
}

/// The length of the encrypted section of a real ed25519 key with a comment of
/// `comment_len` bytes: two check integers, the key type, the public key, the
/// 64-byte private key and the comment, padded to the cipher block size.
fn openssh_encrypted_len(comment_len: usize) -> usize {
    let plain = 8 + (4 + OPENSSH_KEY_TYPE.len()) + (4 + 32) + (4 + 64) + 4;
    plain
        .saturating_add(comment_len)
        .div_ceil(AES_BLOCK)
        .saturating_mul(AES_BLOCK)
}

/// The binary `openssh-key-v1` container and the public key blob inside it.
fn openssh_key_blobs(seed: u64, comment: &str) -> (Vec<u8>, Vec<u8>) {
    let mut rng = Rng::new(hash(seed, b"bait/openssh-key"));
    let salt = random_bytes(&mut rng, 16);
    let public = random_bytes(&mut rng, 32);
    let encrypted = random_bytes(&mut rng, openssh_encrypted_len(comment.len()));

    let mut public_blob = Vec::with_capacity(51);
    put_string(&mut public_blob, OPENSSH_KEY_TYPE.as_bytes());
    put_string(&mut public_blob, &public);

    let mut kdf_options = Vec::with_capacity(24);
    put_string(&mut kdf_options, &salt);
    put_u32(&mut kdf_options, OPENSSH_ROUNDS);

    let mut blob = Vec::with_capacity(160 + encrypted.len());
    blob.extend_from_slice(OPENSSH_MAGIC);
    put_string(&mut blob, OPENSSH_CIPHER.as_bytes());
    put_string(&mut blob, OPENSSH_KDF.as_bytes());
    put_string(&mut blob, &kdf_options);
    put_u32(&mut blob, 1);
    put_string(&mut blob, &public_blob);
    put_string(&mut blob, &encrypted);
    (blob, public_blob)
}

/// A passphrase-protected OpenSSH ed25519 private key and its public key line.
///
/// The container is well formed, so `ssh-keygen` asks for a passphrase and
/// `ssh2john` extracts a hash, but the encrypted section is random bytes: no
/// passphrase decrypts it. Control characters in `comment` are left out of the
/// public key line.
pub fn encrypted_ssh_key(seed: u64, comment: &str) -> (String, String) {
    let (blob, public_blob) = openssh_key_blobs(seed, comment);
    let encoded = base64_encode(&blob);
    let mut private = String::with_capacity(encoded.len() + encoded.len() / PEM_WIDTH + 80);
    private.push_str("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    push_wrapped(&mut private, &encoded, PEM_WIDTH);
    private.push_str("-----END OPENSSH PRIVATE KEY-----\n");

    let mut public = format!("{OPENSSH_KEY_TYPE} {}", base64_encode(&public_blob));
    let comment: String = comment.chars().filter(|c| !c.is_control()).collect();
    let comment = comment.trim();
    if !comment.is_empty() {
        public.push(' ');
        public.push_str(comment);
    }
    public.push('\n');
    (private, public)
}

/// An `$ANSIBLE_VAULT;1.1;AES256` file whose salt, HMAC and ciphertext are random.
pub fn ansible_vault(seed: u64) -> String {
    let mut rng = Rng::new(hash(seed, b"bait/ansible-vault"));
    let salt = random_bytes(&mut rng, 32);
    let hmac = random_bytes(&mut rng, 32);
    let blocks = rng.range(12, 40) as usize;
    let ciphertext = random_bytes(&mut rng, blocks * AES_BLOCK);

    let inner = format!("{}\n{}\n{}", hex(&salt), hex(&hmac), hex(&ciphertext));
    let outer = hex(inner.as_bytes());
    let mut out = String::with_capacity(outer.len() + outer.len() / VAULT_WIDTH + 32);
    out.push_str("$ANSIBLE_VAULT;1.1;AES256\n");
    push_wrapped(&mut out, &outer, VAULT_WIDTH);
    out
}

/// Names that would break a colon-separated file are left out of it.
fn usable_name(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_ascii_graphic() && c != ':')
}

/// `$y$j9T$salt$hash`. yescrypt packs bits low first, so the last character of
/// the 16-byte salt carries two bits and that of the 32-byte hash carries four.
fn push_yescrypt(out: &mut String, rng: &mut Rng) {
    out.push_str("$y$j9T$");
    push_chars(out, rng, CRYPT_ALPHABET, 21);
    out.push(CRYPT_ALPHABET[rng.below(4)] as char);
    out.push('$');
    push_chars(out, rng, CRYPT_ALPHABET, 42);
    out.push(CRYPT_ALPHABET[rng.below(16)] as char);
}

/// `$6$rounds=656000$salt$hash`. The last character of the hash carries two bits.
fn push_sha512crypt(out: &mut String, rng: &mut Rng) {
    out.push_str("$6$rounds=656000$");
    push_chars(out, rng, CRYPT_ALPHABET, 16);
    out.push('$');
    push_chars(out, rng, CRYPT_ALPHABET, 85);
    out.push(CRYPT_ALPHABET[rng.below(4)] as char);
}

/// `$2y$14$` and 53 characters: a 22-character salt and a 31-character hash,
/// whose last characters have the unused low bits clear as real bcrypt does.
fn push_bcrypt(out: &mut String, rng: &mut Rng) {
    out.push_str("$2y$14$");
    push_chars(out, rng, BCRYPT_ALPHABET, 21);
    out.push(BCRYPT_ALPHABET[rng.below(4) * 16] as char);
    push_chars(out, rng, BCRYPT_ALPHABET, 30);
    out.push(BCRYPT_ALPHABET[rng.below(16) * 4] as char);
}

const SYSTEM_ACCOUNTS: &[(&str, &str)] = &[
    ("daemon", "*"),
    ("bin", "*"),
    ("sys", "*"),
    ("sync", "*"),
    ("games", "*"),
    ("man", "*"),
    ("lp", "*"),
    ("mail", "*"),
    ("news", "*"),
    ("www-data", "*"),
    ("backup", "*"),
    ("nobody", "*"),
    ("systemd-network", "!"),
    ("systemd-resolve", "!"),
    ("messagebus", "!"),
    ("sshd", "!"),
    ("mysql", "!"),
];

/// `/etc/shadow`: `root` and `users` with password hashes that alternate
/// between yescrypt and sha512crypt, and locked system accounts between them.
/// Names that are empty, repeat an earlier account or would break the format
/// are skipped.
pub fn shadow(seed: u64, users: &[&str]) -> String {
    let mut rng = Rng::new(hash(seed, b"bait/shadow"));
    let installed = rng.range(19_300, 20_100);
    let mut out = String::with_capacity(1024 + users.len().min(1 << 16) * 160);
    let mut hashed = 0usize;
    let mut push_account = |out: &mut String, rng: &mut Rng, name: &str| {
        out.push_str(name);
        out.push(':');
        if hashed.is_multiple_of(2) {
            push_yescrypt(out, rng);
        } else {
            push_sha512crypt(out, rng);
        }
        hashed += 1;
        let changed = installed + rng.range(0, 600);
        let _ = writeln!(out, ":{changed}:0:99999:7:::");
    };

    push_account(&mut out, &mut rng, "root");
    for (name, lock) in SYSTEM_ACCOUNTS {
        let _ = writeln!(out, "{name}:{lock}:{installed}:0:99999:7:::");
    }
    let mut seen: Vec<&str> = Vec::new();
    for user in users {
        let taken = *user == "root"
            || SYSTEM_ACCOUNTS.iter().any(|(name, _)| name == user)
            || seen.contains(user);
        if taken || !usable_name(user) {
            continue;
        }
        seen.push(user);
        push_account(&mut out, &mut rng, user);
    }
    out
}

/// An Apache `htpasswd` file of bcrypt entries, one per usable name.
pub fn htpasswd(seed: u64, users: &[&str]) -> String {
    let mut rng = Rng::new(hash(seed, b"bait/htpasswd"));
    let mut out = String::with_capacity(users.len().min(1 << 16) * 80);
    for user in users.iter().filter(|user| usable_name(user)) {
        out.push_str(user);
        out.push(':');
        push_bcrypt(&mut out, &mut rng);
        out.push('\n');
    }
    out
}

const MONTHS: [(&str, u64); 12] = [
    ("Jan", 31),
    ("Feb", 28),
    ("Mar", 31),
    ("Apr", 30),
    ("May", 31),
    ("Jun", 30),
    ("Jul", 31),
    ("Aug", 31),
    ("Sep", 30),
    ("Oct", 31),
    ("Nov", 30),
    ("Dec", 31),
];
const DAY: u64 = 86_400;
const YEAR: u64 = 365 * DAY;

/// A clock inside one year that only moves forward. Logs have no year, so a
/// file never crosses New Year: a very long one ends up repeating the last
/// second of December instead of wrapping.
struct Clock {
    now: u64,
    step: u64,
}

impl Clock {
    fn new(rng: &mut Rng, lines: usize) -> Self {
        let step = (30 * DAY / (lines.max(1) as u64)).clamp(1, 45);
        let now = rng.range(0, 330) * DAY + rng.range(0, DAY - 1);
        Self { now, step }
    }

    fn tick(&mut self, rng: &mut Rng) {
        self.now = (self.now + rng.range(0, self.step * 2)).min(YEAR - 1);
    }

    /// Writes `Dec 14 06:25:01 host `, the day padded with `pad`.
    fn stamp(&self, out: &mut String, pad: char, host: &str) {
        let mut day = self.now / DAY;
        let mut name = "Dec";
        for (month, days) in MONTHS {
            if day < days {
                name = month;
                break;
            }
            day -= days;
        }
        let second = self.now % DAY;
        out.push_str(name);
        out.push(' ');
        push_two(out, day + 1, pad);
        out.push(' ');
        push_two(out, second / 3600, '0');
        out.push(':');
        push_two(out, second / 60 % 60, '0');
        out.push(':');
        push_two(out, second % 60, '0');
        out.push(' ');
        out.push_str(host);
        out.push(' ');
    }
}

fn push_two(out: &mut String, value: u64, pad: char) {
    let value = value % 100;
    if value < 10 {
        out.push(pad);
    } else {
        out.push((b'0' + (value / 10) as u8) as char);
    }
    out.push((b'0' + (value % 10) as u8) as char);
}

/// A hostname that cannot break the line format.
fn clean_host(hostname: &str) -> String {
    let host: String = hostname
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
        .take(64)
        .collect();
    if host.is_empty() {
        "localhost".to_string()
    } else {
        host
    }
}

#[derive(Clone, Copy)]
struct Ip([u8; 4]);

impl std::fmt::Display for Ip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [a, b, c, d] = self.0;
        write!(f, "{a}.{b}.{c}.{d}")
    }
}

/// An address from the documentation ranges (RFC 5737), standing in for the internet.
fn outside_ip(rng: &mut Rng) -> Ip {
    let [a, b, c] = *rng.pick(&[[192u8, 0, 2], [198, 51, 100], [203, 0, 113]]);
    Ip([a, b, c, rng.range(1, 254) as u8])
}

/// An address in 10.0.0.0/8, standing in for the local network.
fn inside_ip(rng: &mut Rng) -> Ip {
    Ip([
        10,
        rng.range(0, 3) as u8,
        rng.range(0, 20) as u8,
        rng.range(2, 250) as u8,
    ])
}

const GUESSED_USERS: &[&str] = &[
    "admin",
    "test",
    "oracle",
    "postgres",
    "ubuntu",
    "git",
    "ftpuser",
    "user",
    "guest",
    "pi",
    "hadoop",
    "jenkins",
    "minecraft",
    "es",
    "support",
    "nagios",
    "tomcat",
    "www",
    "steam",
    "ansible",
    "vagrant",
    "dev",
];
const LOCAL_USERS: &[(&str, u32)] = &[("deploy", 1000), ("ops", 1001), ("backup", 1002)];
const SUDO_COMMANDS: &[&str] = &[
    "/usr/bin/systemctl restart nginx",
    "/usr/bin/systemctl status mariadb",
    "/usr/bin/apt-get update",
    "/usr/bin/journalctl -u nginx -n 200",
    "/usr/bin/tail -n 100 /var/log/nginx/error.log",
    "/usr/sbin/ufw status verbose",
    "/usr/bin/docker ps",
    "/usr/bin/less /var/log/auth.log",
];

/// One address guessing passwords for a while, as scanners do, and the pid
/// counter the daemons share.
struct Traffic {
    attacker: Ip,
    remaining: u64,
    pid: u64,
}

impl Traffic {
    fn new(rng: &mut Rng) -> Self {
        Self {
            attacker: outside_ip(rng),
            remaining: 0,
            pid: rng.range(900, 30_000),
        }
    }

    fn attacker(&mut self, rng: &mut Rng) -> Ip {
        if self.remaining == 0 {
            self.attacker = outside_ip(rng);
            self.remaining = rng.range(1, 30);
        }
        self.remaining -= 1;
        self.attacker
    }

    fn pid(&mut self, rng: &mut Rng) -> u64 {
        self.pid = 900 + (self.pid - 900 + rng.range(1, 9)) % 4_000_000;
        self.pid
    }
}

fn port(rng: &mut Rng) -> u64 {
    rng.range(32_768, 60_999)
}

/// One `sshd` line about a failed or abandoned login from outside.
fn push_sshd_noise(out: &mut String, rng: &mut Rng, traffic: &mut Traffic) {
    let ip = traffic.attacker(rng);
    let pid = traffic.pid(rng);
    let port = port(rng);
    let user = *rng.pick(GUESSED_USERS);
    let _ = match rng.below(100) {
        0..=37 => write!(
            out,
            "sshd[{pid}]: Failed password for invalid user {user} from {ip} port {port} ssh2"
        ),
        38..=55 => write!(
            out,
            "sshd[{pid}]: Failed password for root from {ip} port {port} ssh2"
        ),
        56..=67 => write!(
            out,
            "sshd[{pid}]: Invalid user {user} from {ip} port {port}"
        ),
        68..=74 => write!(
            out,
            "sshd[{pid}]: Connection closed by invalid user {user} {ip} port {port} [preauth]"
        ),
        75..=79 => write!(
            out,
            "sshd[{pid}]: Connection closed by authenticating user root {ip} port {port} [preauth]"
        ),
        80..=86 => write!(
            out,
            "sshd[{pid}]: Received disconnect from {ip} port {port}:11: Bye Bye [preauth]"
        ),
        87..=91 => write!(
            out,
            "sshd[{pid}]: Disconnected from invalid user {user} {ip} port {port} [preauth]"
        ),
        92..=96 => write!(
            out,
            "sshd[{pid}]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost={ip}  user=root"
        ),
        _ => write!(
            out,
            "sshd[{pid}]: error: maximum authentication attempts exceeded for root from {ip} port {port} ssh2 [preauth]"
        ),
    };
}

/// One `sshd` line about a login from the local network that worked.
fn push_sshd_session(out: &mut String, rng: &mut Rng, traffic: &mut Traffic) {
    let pid = traffic.pid(rng);
    let (user, uid) = *rng.pick(LOCAL_USERS);
    let ip = inside_ip(rng);
    let port = port(rng);
    let _ = match rng.below(10) {
        0..=3 => {
            let _ = write!(
                out,
                "sshd[{pid}]: Accepted publickey for {user} from {ip} port {port} ssh2: ED25519 SHA256:"
            );
            push_chars(out, rng, BASE64_ALPHABET, 43);
            Ok(())
        }
        4 => write!(
            out,
            "sshd[{pid}]: Accepted password for {user} from {ip} port {port} ssh2"
        ),
        5..=6 => write!(
            out,
            "sshd[{pid}]: pam_unix(sshd:session): session opened for user {user}(uid={uid}) by (uid=0)"
        ),
        7..=8 => write!(
            out,
            "sshd[{pid}]: pam_unix(sshd:session): session closed for user {user}"
        ),
        _ => write!(
            out,
            "sshd[{pid}]: Disconnected from user {user} {ip} port {port}"
        ),
    };
}

fn push_cron_session(out: &mut String, rng: &mut Rng, traffic: &mut Traffic) {
    let pid = traffic.pid(rng);
    let _ = if rng.below(2) == 0 {
        write!(
            out,
            "CRON[{pid}]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"
        )
    } else {
        write!(
            out,
            "CRON[{pid}]: pam_unix(cron:session): session closed for user root"
        )
    };
}

fn push_sudo(out: &mut String, rng: &mut Rng) {
    let (user, uid) = *rng.pick(LOCAL_USERS);
    let _ = match rng.below(5) {
        0..=2 => write!(
            out,
            "sudo:   {user} : TTY=pts/{} ; PWD=/home/{user} ; USER=root ; COMMAND={}",
            rng.below(3),
            rng.pick(SUDO_COMMANDS)
        ),
        3 => write!(
            out,
            "sudo: pam_unix(sudo:session): session opened for user root(uid=0) by {user}(uid={uid})"
        ),
        _ => write!(
            out,
            "sudo: pam_unix(sudo:session): session closed for user root"
        ),
    };
}

/// `lines` lines of `/var/log/auth.log`: mostly password guessing from
/// outside, with logins from the local network, `sudo` and cron sessions.
pub fn auth_log(seed: u64, hostname: &str, lines: usize) -> String {
    let mut rng = Rng::new(hash(seed, b"bait/auth-log"));
    let host = clean_host(hostname);
    let mut clock = Clock::new(&mut rng, lines);
    let mut traffic = Traffic::new(&mut rng);
    let mut out = String::with_capacity(lines.min(1 << 20) * 112);
    for _ in 0..lines {
        clock.tick(&mut rng);
        clock.stamp(&mut out, ' ', &host);
        match rng.below(100) {
            0..=79 => push_sshd_noise(&mut out, &mut rng, &mut traffic),
            80..=88 => push_sshd_session(&mut out, &mut rng, &mut traffic),
            89..=93 => push_cron_session(&mut out, &mut rng, &mut traffic),
            _ => push_sudo(&mut out, &mut rng),
        }
        out.push('\n');
    }
    out
}

const UNITS: &[&str] = &[
    "Daily apt download activities",
    "Rotate log files",
    "Clean php session files",
    "Discard unused blocks once a week",
    "Daily man-db regeneration",
    "Cleanup of Temporary Directories",
    "Refresh fwupd metadata and update motd",
    "Message of the Day",
];
const SERVICES: &[&str] = &[
    "logrotate.service",
    "apt-daily.service",
    "phpsessionclean.service",
    "fstrim.service",
    "man-db.service",
    "motd-news.service",
];
const REQUESTS: &[&str] = &[
    "GET /api/health HTTP/1.1",
    "POST /api/v1/login HTTP/1.1",
    "GET /wp-login.php HTTP/1.1",
    "GET /.env HTTP/1.1",
    "GET /static/app.js HTTP/2.0",
    "POST /xmlrpc.php HTTP/1.1",
];
const CRON_JOBS: &[&str] = &[
    "(root) CMD (   cd / && run-parts --report /etc/cron.hourly)",
    "(root) CMD (command -v debian-sa1 > /dev/null && debian-sa1 1 1)",
    "(www-data) CMD (/usr/bin/php /var/www/app/artisan schedule:run >> /dev/null 2>&1)",
    "(root) CMD (/usr/local/bin/backup-db.sh)",
    "(root) CMD (test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; })",
];
const DATABASES: &[&str] = &["app", "wordpress", "billing", "metrics"];

fn push_systemd(out: &mut String, rng: &mut Rng) {
    let unit = *rng.pick(UNITS);
    let service = *rng.pick(SERVICES);
    let _ = match rng.below(6) {
        0 => write!(out, "systemd[1]: Starting {unit}..."),
        1 => write!(out, "systemd[1]: Started {unit}."),
        2 => write!(out, "systemd[1]: Finished {unit}."),
        3 => write!(out, "systemd[1]: {service}: Deactivated successfully."),
        4 => write!(
            out,
            "systemd[1]: {service}: Consumed {}.{:03}s CPU time.",
            rng.below(4),
            rng.below(1000)
        ),
        _ => write!(
            out,
            "systemd[1]: Started Session {} of User {}.",
            rng.range(40, 9000),
            rng.pick(LOCAL_USERS).0
        ),
    };
}

fn push_kernel(out: &mut String, rng: &mut Rng) {
    let _ = match rng.below(8) {
        0..=5 => write!(
            out,
            "kernel: [UFW BLOCK] IN=eth0 OUT= SRC={} DST={} LEN={} TOS=0x00 PREC=0x00 TTL={} ID={} PROTO=TCP SPT={} DPT={} WINDOW={} RES=0x00 SYN URGP=0",
            outside_ip(rng),
            inside_ip(rng),
            rng.pick(&[40, 44, 52, 60]),
            rng.range(38, 250),
            rng.below(65_536),
            port(rng),
            rng.pick(&[23, 445, 1433, 2375, 3389, 5900, 6379, 8080, 8443, 9200]),
            rng.pick(&[1024, 14_600, 29_200, 65_535]),
        ),
        6 => write!(
            out,
            "kernel: TCP: request_sock_TCP: Possible SYN flooding on port {}. Sending cookies.  Check SNMP counters.",
            rng.pick(&[80, 443])
        ),
        _ => write!(
            out,
            "kernel: nf_conntrack: nf_conntrack: table full, dropping packet"
        ),
    };
}

fn push_nginx(out: &mut String, rng: &mut Rng, traffic: &mut Traffic) {
    let pid = traffic.pid(rng);
    let connection = rng.range(100, 900_000);
    let client = outside_ip(rng);
    let request = *rng.pick(REQUESTS);
    let _ = match rng.below(4) {
        0..=1 => write!(
            out,
            "nginx[{pid}]: [error] {pid}#{pid}: *{connection} connect() failed (111: Connection refused) while connecting to upstream, client: {client}, server: _, request: \"{request}\", upstream: \"http://{}:8080/\"",
            inside_ip(rng)
        ),
        2 => write!(
            out,
            "nginx[{pid}]: [warn] {pid}#{pid}: *{connection} an upstream response is buffered to a temporary file while reading upstream, client: {client}, server: _, request: \"{request}\""
        ),
        _ => write!(
            out,
            "nginx[{pid}]: [error] {pid}#{pid}: *{connection} limiting requests, excess: {}.{:03} by zone \"login\", client: {client}, server: _, request: \"{request}\"",
            rng.range(5, 40),
            rng.below(1000)
        ),
    };
}

fn push_mariadb(out: &mut String, rng: &mut Rng, traffic: &mut Traffic) {
    let pid = traffic.pid(rng);
    let thread = rng.range(10, 500_000);
    let db = *rng.pick(DATABASES);
    let _ = match rng.below(4) {
        0..=1 => write!(
            out,
            "mariadbd[{pid}]: {thread} [Warning] Aborted connection {thread} to db: '{db}' user: '{db}' host: '{}' (Got timeout reading communication packets)",
            inside_ip(rng)
        ),
        2 => write!(
            out,
            "mariadbd[{pid}]: {thread} [Warning] Access denied for user 'root'@'{}' (using password: YES)",
            outside_ip(rng)
        ),
        _ => write!(
            out,
            "mariadbd[{pid}]: {thread} [Note] InnoDB: Buffer pool(s) dump completed"
        ),
    };
}

fn push_cron_job(out: &mut String, rng: &mut Rng, traffic: &mut Traffic) {
    if rng.below(3) == 0 {
        push_cron_session(out, rng, traffic);
    } else {
        let pid = traffic.pid(rng);
        let _ = write!(out, "CRON[{pid}]: {}", rng.pick(CRON_JOBS));
    }
}

/// `lines` lines as `journalctl` prints them in its short format, for a mix of
/// `systemd`, `kernel`, `nginx`, `mariadbd`, `cron` and `sshd`.
pub fn journal(seed: u64, hostname: &str, lines: usize) -> String {
    let mut rng = Rng::new(hash(seed, b"bait/journal"));
    let host = clean_host(hostname);
    let mut clock = Clock::new(&mut rng, lines);
    let mut traffic = Traffic::new(&mut rng);
    let mut out = String::with_capacity(lines.min(1 << 20) * 136);
    for _ in 0..lines {
        clock.tick(&mut rng);
        clock.stamp(&mut out, '0', &host);
        match rng.below(100) {
            0..=21 => push_systemd(&mut out, &mut rng),
            22..=39 => push_kernel(&mut out, &mut rng),
            40..=54 => push_nginx(&mut out, &mut rng, &mut traffic),
            55..=64 => push_mariadb(&mut out, &mut rng, &mut traffic),
            65..=76 => push_cron_job(&mut out, &mut rng, &mut traffic),
            77..=95 => push_sshd_noise(&mut out, &mut rng, &mut traffic),
            _ => push_sshd_session(&mut out, &mut rng, &mut traffic),
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base64_decode(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buffer = 0u32;
        let mut bits = 0;
        for byte in text.bytes().filter(|byte| *byte != b'=') {
            let value = BASE64_ALPHABET
                .iter()
                .position(|candidate| *candidate == byte)
                .expect("base64 character");
            buffer = (buffer << 6) | value as u32;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((buffer >> bits) as u8);
            }
        }
        out
    }

    fn unhex(text: &str) -> Vec<u8> {
        assert_eq!(text.len() % 2, 0);
        assert!(
            text.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    /// Reads SSH wire fields off the front of a buffer.
    struct Reader<'a>(&'a [u8]);

    impl<'a> Reader<'a> {
        fn take(&mut self, len: usize) -> &'a [u8] {
            let (head, tail) = self.0.split_at(len);
            self.0 = tail;
            head
        }

        fn u32(&mut self) -> u32 {
            u32::from_be_bytes(self.take(4).try_into().unwrap())
        }

        fn string(&mut self) -> &'a [u8] {
            let len = self.u32() as usize;
            self.take(len)
        }
    }

    fn pem_body(private: &str) -> Vec<u8> {
        let lines: Vec<&str> = private.lines().collect();
        assert_eq!(lines[0], "-----BEGIN OPENSSH PRIVATE KEY-----");
        assert_eq!(lines[lines.len() - 1], "-----END OPENSSH PRIVATE KEY-----");
        assert!(private.ends_with("KEY-----\n"));
        let body = &lines[1..lines.len() - 1];
        let (last, full) = body.split_last().unwrap();
        assert!(full.iter().all(|line| line.len() == PEM_WIDTH));
        assert!(!last.is_empty() && last.len() <= PEM_WIDTH);
        base64_decode(&body.concat())
    }

    #[test]
    fn every_generator_is_stable_per_seed_and_differs_across_seeds() {
        let users = ["deploy", "ops"];
        let all = |seed: u64| {
            let (private, public) = encrypted_ssh_key(seed, "deploy@web");
            vec![
                private,
                public,
                ansible_vault(seed),
                shadow(seed, &users),
                htpasswd(seed, &users),
                auth_log(seed, "web-01", 200),
                journal(seed, "web-01", 200),
            ]
        };
        let first = all(7);
        assert_eq!(first, all(7));
        for (one, other) in first.iter().zip(all(8)) {
            assert_ne!(*one, other);
        }
    }

    #[test]
    fn ssh_key_is_a_well_formed_encrypted_ed25519_container() {
        for (seed, comment) in [
            (1, "deploy@web-01"),
            (2, ""),
            (3, "a"),
            (4, "x".repeat(300).as_str()),
        ] {
            let (private, public) = encrypted_ssh_key(seed, comment);
            let blob = pem_body(&private);
            let mut reader = Reader(&blob);
            assert_eq!(reader.take(OPENSSH_MAGIC.len()), OPENSSH_MAGIC);
            assert_eq!(reader.string(), b"aes256-ctr");
            assert_eq!(reader.string(), b"bcrypt");
            let mut kdf = Reader(reader.string());
            assert_eq!(kdf.string().len(), 16);
            assert_eq!(kdf.u32(), 64);
            assert!(kdf.0.is_empty());
            assert_eq!(reader.u32(), 1);
            let public_blob = reader.string();
            let mut key = Reader(public_blob);
            assert_eq!(key.string(), b"ssh-ed25519");
            assert_eq!(key.string().len(), 32);
            assert!(key.0.is_empty());
            let encrypted = reader.string();
            assert!(reader.0.is_empty());
            assert_eq!(encrypted.len() % AES_BLOCK, 0);
            let plain = 131 + comment.len();
            assert!(encrypted.len() >= plain && encrypted.len() < plain + AES_BLOCK);

            let mut fields = public.trim_end().splitn(3, ' ');
            assert_eq!(fields.next(), Some("ssh-ed25519"));
            assert_eq!(base64_decode(fields.next().unwrap()), public_blob);
            assert_eq!(fields.next().unwrap_or(""), comment);
            assert!(public.ends_with('\n'));
        }
        // The length a real key with a short comment has.
        assert_eq!(openssh_encrypted_len(4), 144);
    }

    #[test]
    fn odd_comments_do_not_break_the_public_key_line() {
        let (private, public) = encrypted_ssh_key(9, "ops\n@\u{0}host\r\n");
        pem_body(&private);
        assert_eq!(public.lines().count(), 1);
        assert!(public.ends_with(" ops@host\n"));
        let (_, public) = encrypted_ssh_key(9, "ключ 🔑");
        assert!(public.ends_with(" ключ 🔑\n"));
    }

    #[test]
    fn vault_is_laid_out_as_ansible_writes_it() {
        for seed in 0..20 {
            let vault = ansible_vault(seed);
            assert!(vault.ends_with('\n'));
            let mut lines = vault.lines();
            assert_eq!(lines.next(), Some("$ANSIBLE_VAULT;1.1;AES256"));
            let body: Vec<&str> = lines.collect();
            let (last, full) = body.split_last().unwrap();
            assert!(full.iter().all(|line| line.len() == VAULT_WIDTH));
            assert!(!last.is_empty() && last.len() <= VAULT_WIDTH);

            let inner = String::from_utf8(unhex(&body.concat())).unwrap();
            let parts: Vec<&str> = inner.split('\n').collect();
            assert_eq!(parts.len(), 3);
            assert_eq!(unhex(parts[0]).len(), 32);
            assert_eq!(unhex(parts[1]).len(), 32);
            let ciphertext = unhex(parts[2]);
            assert_eq!(ciphertext.len() % AES_BLOCK, 0);
            assert!((192..=640).contains(&ciphertext.len()));
        }
    }

    fn in_alphabet(text: &str, alphabet: &[u8; 64]) -> bool {
        text.bytes().all(|byte| alphabet.contains(&byte))
    }

    #[test]
    fn shadow_has_hashes_for_people_and_locks_for_system_accounts() {
        let text = shadow(
            11,
            &["deploy", "ops", "backup-op", "root", "deploy", "", "a:b"],
        );
        let mut hashed = Vec::new();
        let mut locked = Vec::new();
        for line in text.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            assert_eq!(fields.len(), 9, "{line}");
            let day: u32 = fields[2].parse().unwrap();
            assert!((19_000..=20_800).contains(&day), "{line}");
            assert_eq!(&fields[3..], ["0", "99999", "7", "", "", ""]);
            let password = fields[1];
            if password == "*" || password == "!" {
                locked.push(fields[0]);
                continue;
            }
            let parts: Vec<&str> = password.split('$').collect();
            if hashed.len() % 2 == 0 {
                assert_eq!(parts[..3], ["", "y", "j9T"], "{line}");
                assert_eq!(parts.len(), 5);
                assert_eq!((parts[3].len(), parts[4].len()), (22, 43));
            } else {
                assert_eq!(parts[..3], ["", "6", "rounds=656000"], "{line}");
                assert_eq!(parts.len(), 5);
                assert_eq!((parts[3].len(), parts[4].len()), (16, 86));
            }
            assert!(in_alphabet(parts[3], CRYPT_ALPHABET));
            assert!(in_alphabet(parts[4], CRYPT_ALPHABET));
            hashed.push(fields[0]);
        }
        assert_eq!(hashed, ["root", "deploy", "ops", "backup-op"]);
        for name in ["daemon", "www-data", "mysql", "sshd"] {
            assert!(locked.contains(&name), "{name}");
        }
        assert!(text.starts_with("root:$y$j9T$"));

        let alone = shadow(11, &[]);
        assert_eq!(alone.lines().count(), 1 + SYSTEM_ACCOUNTS.len());
    }

    #[test]
    fn htpasswd_lines_are_bcrypt_entries() {
        let text = htpasswd(5, &["admin", "ci-bot", "", "bad:name", "new\nline"]);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        for (line, user) in lines.iter().zip(["admin", "ci-bot"]) {
            let (name, password) = line.split_once(':').unwrap();
            assert_eq!(name, user);
            let hash = password.strip_prefix("$2y$14$").unwrap();
            assert_eq!(hash.len(), 53);
            assert!(in_alphabet(hash, BCRYPT_ALPHABET));
        }
        assert_ne!(lines[0][6..], lines[1][7..]);
        assert_eq!(htpasswd(5, &[]), "");
    }

    /// The month, day and time of day at the start of a log line.
    fn stamp(line: &str, pad: char) -> (usize, u32, u32) {
        let bytes = line.as_bytes();
        assert!(bytes.len() > 16, "{line}");
        assert_eq!(
            (bytes[3], bytes[6], bytes[9], bytes[12], bytes[15]),
            (b' ', b' ', b':', b':', b' '),
            "{line}"
        );
        let month = MONTHS
            .iter()
            .position(|(name, _)| *name == &line[..3])
            .expect("month name");
        let day = &line[4..6];
        if day.starts_with(|c: char| !c.is_ascii_digit()) {
            assert!(day.starts_with(pad), "{line}");
        }
        let day: u32 = day.trim_start_matches(pad).parse().unwrap();
        assert!(day >= 1 && u64::from(day) <= MONTHS[month].1, "{line}");
        let number = |at: usize| line[at..at + 2].parse::<u32>().unwrap();
        let (hour, minute, second) = (number(7), number(10), number(13));
        assert!(hour < 24 && minute < 60 && second < 60, "{line}");
        (month, day, hour * 3600 + minute * 60 + second)
    }

    /// Every dotted quad in `text`.
    fn addresses(text: &str) -> Vec<[u8; 4]> {
        text.split(|c: char| !(c.is_ascii_digit() || c == '.'))
            .filter_map(|token| {
                let parts: Vec<&str> = token.trim_matches('.').split('.').collect();
                if parts.len() != 4 {
                    return None;
                }
                let quad: Vec<u8> = parts
                    .iter()
                    .map(|part| part.parse().expect("address octet"))
                    .collect();
                Some([quad[0], quad[1], quad[2], quad[3]])
            })
            .collect()
    }

    fn check_log(text: &str, lines: usize, host: &str, pad: char) {
        assert_eq!(text.lines().count(), lines);
        assert_eq!(text.matches('\n').count(), lines);
        let mut previous = (0, 0, 0);
        for line in text.lines() {
            let now = stamp(line, pad);
            assert!(now >= previous, "{line}");
            previous = now;
            let rest = line[16..].strip_prefix(host).expect("hostname");
            assert!(rest.starts_with(' ') && rest.contains(": "), "{line}");
        }
        let found = addresses(text);
        assert!(lines < 50 || !found.is_empty());
        for address in found {
            assert!(
                matches!(
                    address,
                    [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _] | [10, _, _, _]
                ),
                "{address:?}"
            );
        }
    }

    #[test]
    fn auth_log_has_the_requested_lines_in_order_from_allowed_addresses() {
        for (seed, lines) in [(1, 0), (2, 1), (3, 500), (4, 40_000)] {
            check_log(&auth_log(seed, "web-01", lines), lines, "web-01", ' ');
        }
        let text = auth_log(6, "web-01", 3000);
        for needle in [
            "Failed password for invalid user ",
            "Failed password for root from ",
            "Accepted publickey for ",
            "Received disconnect from ",
            "pam_unix(sshd:session): session opened",
            "sudo:   ",
            "COMMAND=/usr/",
            "CRON[",
        ] {
            assert!(text.contains(needle), "{needle}");
        }
        let failed = text.matches("Failed password").count();
        assert!(failed > 1000 && failed < 2400, "{failed}");
        // Successful logins only ever come from the local network.
        for line in text.lines().filter(|line| line.contains("Accepted ")) {
            assert_eq!(addresses(line)[0][0], 10, "{line}");
        }
    }

    #[test]
    fn journal_has_the_requested_lines_in_order_for_every_unit() {
        for (seed, lines) in [(1, 0), (2, 1), (3, 500), (4, 20_000)] {
            check_log(&journal(seed, "db-02", lines), lines, "db-02", '0');
        }
        let text = journal(6, "db-02", 2000);
        for unit in [
            " systemd[1]: ",
            " kernel: ",
            " nginx[",
            " mariadbd[",
            " CRON[",
            " sshd[",
        ] {
            assert!(text.contains(unit), "{unit}");
        }
    }

    #[test]
    fn clocks_stop_at_the_end_of_the_year_instead_of_wrapping() {
        let mut rng = Rng::new(1);
        let mut clock = Clock {
            now: YEAR - 20,
            step: 45,
        };
        let mut previous = (0, 0, 0);
        for _ in 0..50 {
            clock.tick(&mut rng);
            let mut line = String::new();
            clock.stamp(&mut line, ' ', "h");
            let now = stamp(&line, ' ');
            assert!(now >= previous);
            previous = now;
        }
        assert_eq!(previous, (11, 31, 86_399));

        let mut line = String::new();
        Clock { now: 0, step: 1 }.stamp(&mut line, ' ', "h");
        assert_eq!(line, "Jan  1 00:00:00 h ");
        line.clear();
        Clock {
            now: 59 * DAY,
            step: 1,
        }
        .stamp(&mut line, '0', "h");
        assert_eq!(line, "Mar 01 00:00:00 h ");
    }

    #[test]
    fn odd_hostnames_cannot_add_lines() {
        for host in ["", "bad host\nname", "ho:st\t", "\u{0}"] {
            let text = auth_log(3, host, 20);
            assert_eq!(text.matches('\n').count(), 20, "{host:?}");
            let text = journal(3, host, 20);
            assert_eq!(text.matches('\n').count(), 20, "{host:?}");
        }
        assert!(auth_log(3, "", 1).contains(" localhost "));
        assert!(auth_log(3, "bad host\nname", 1).contains(" badhostname "));
    }

    /// Run by hand to check the key against `ssh-keygen` and to time the logs:
    /// `BAIT_KEY_OUT=/path cargo test --release bait -- --ignored --nocapture`.
    #[test]
    #[ignore = "writes a file and prints timings; for manual verification"]
    fn manual_verification() {
        if let Ok(path) = std::env::var("BAIT_KEY_OUT") {
            let (private, public) = encrypted_ssh_key(42, "deploy@web-01");
            std::fs::write(&path, private).unwrap();
            std::fs::write(format!("{path}.pub"), public).unwrap();
            std::fs::write(format!("{path}.vault"), ansible_vault(42)).unwrap();
            std::fs::write(format!("{path}.shadow"), shadow(42, &["deploy", "ops"])).unwrap();
            std::fs::write(format!("{path}.htpasswd"), htpasswd(42, &["admin", "ci"])).unwrap();
        }
        for _ in 0..3 {
            let start = std::time::Instant::now();
            let auth = auth_log(1, "web-01", 40_000);
            let auth_time = start.elapsed();
            let start = std::time::Instant::now();
            let journal = journal(1, "web-01", 40_000);
            println!(
                "auth_log 40000 lines: {auth_time:?} ({} bytes); journal: {:?} ({} bytes)",
                auth.len(),
                start.elapsed(),
                journal.len()
            );
        }
    }
}
