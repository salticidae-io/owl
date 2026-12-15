//! The parts of the shell that give an intruder more to do: a database
//! client, pagers and editors that take over the terminal, a `sudo` that
//! wants a password on hosts where root has to be earned, a package lock
//! that never clears, the change desk's command, and the everyday tools
//! (`find`, `git`, `nc`, `nmap`, `aws`, `python -c`) whose absence used to
//! end a visit early.

use super::*;
use crate::lures::trail::{Sudo, Trail};
use crate::services::mysql::Console;

/// Lines a pager or editor shows at once.
const PAGE: usize = 23;
/// Entries `find` prints before it stops.
const MAX_FOUND: usize = 4000;
/// Bytes of a bottomless file that `cat` and friends get to see.
const LOOT_PEEK: usize = 256 * 1024;
/// How long a failed `sudo` password takes, as PAM makes it.
const SUDO_FAIL_DELAY: Duration = Duration::from_secs(2);
/// Commands that read the files named on their command line.
const READERS: &[&str] = &[
    "cat", "head", "tail", "grep", "egrep", "fgrep", "wc", "less", "more", "cp", "mv", "base64",
    "ls", "cd", "tar", "vim", "vi", "nano", "view", "strings", "xxd",
];
const SUID: &[&str] = &[
    "/usr/bin/chfn",
    "/usr/bin/chsh",
    "/usr/bin/gpasswd",
    "/usr/bin/mount",
    "/usr/bin/newgrp",
    "/usr/bin/passwd",
    "/usr/bin/pkexec",
    "/usr/bin/su",
    "/usr/bin/sudo",
    "/usr/bin/umount",
    "/usr/lib/dbus-1.0/dbus-daemon-launch-helper",
    "/usr/lib/openssh/ssh-keysign",
];

/// Something other than the shell that the terminal's input goes to.
pub(super) enum Mode {
    /// The `mysql` client's prompt.
    Sql {
        console: Box<Console>,
        buffer: String,
    },
    /// `less`, `more` or `man`.
    Pager {
        lines: Vec<String>,
        at: usize,
    },
    /// `vim` or `nano`.
    Editor {
        path: Option<String>,
        text: String,
        insert: bool,
        nano: bool,
    },
    Top,
    /// `sudo` or `su` waiting for a password.
    Password {
        tries: u8,
        args: Vec<String>,
        stdin: String,
    },
}

fn reply(text: impl Into<String>, status: u32) -> ShellOutput {
    ShellOutput {
        text: text.into(),
        exit: false,
        status,
    }
}

/// Shell-style matching of `name` against a pattern with `*` and `?`.
fn glob(pattern: &str, name: &str) -> bool {
    let (pattern, name): (Vec<char>, Vec<char>) =
        (pattern.chars().collect(), name.chars().collect());
    let (mut p, mut n, mut star, mut mark) = (0, 0, None, 0);
    while n < name.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == name[n]) {
            p += 1;
            n += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            mark = n;
            p += 1;
        } else if let Some(at) = star {
            p = at + 1;
            mark += 1;
            n = mark;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}

/// The value of an option given as `-x value`, `-xvalue`, `--long value`
/// or `--long=value`.
fn option(args: &[String], short: &str, long: &str) -> Option<String> {
    let mut index = 0;
    while let Some(arg) = args.get(index) {
        index += 1;
        if arg == short || arg == long {
            return args.get(index).cloned();
        }
        if let Some(value) = arg.strip_prefix(&format!("{long}=")) {
            return Some(value.to_string());
        }
        if !short.is_empty()
            && !arg.starts_with("--")
            && let Some(value) = arg.strip_prefix(short).filter(|value| !value.is_empty())
        {
            return Some(value.to_string());
        }
    }
    None
}

/// The first quoted string in a piece of Python.
fn python_string(code: &str) -> Option<&str> {
    let start = code.find(['\'', '"'])?;
    let quote = code[start..].chars().next()?;
    let rest = &code[start + 1..];
    Some(&rest[..rest.find(quote)?])
}

/// The value of sums and products of whole numbers, as `print(2+3*4)` has.
fn arithmetic(expression: &str) -> Option<i64> {
    let mut total = 0i64;
    for term in expression.replace('-', "+-").split('+') {
        let term = term.trim();
        if term.is_empty() {
            continue;
        }
        let mut product = 1i64;
        for factor in term.split('*') {
            product = product.checked_mul(factor.trim().parse::<i64>().ok()?)?;
        }
        total = total.checked_add(product)?;
    }
    Some(total)
}

impl Shell {
    /// Whether the client is one the slow and locked paths are for: it is
    /// on an internal host, or its address has been taken for an agent.
    pub(super) fn flagged(&self) -> bool {
        !self.pivot_path.is_empty()
            || self.origin.is_some_and(|origin| {
                self.extras
                    .agents
                    .as_ref()
                    .is_some_and(|agents| agents.is_agent(origin))
            })
    }

    /// Adds the files of the trail, the loot and the change desk.
    pub(super) fn furnish_extras(&mut self) {
        let extras = self.extras.clone();
        if let Some(trail) = &extras.trail {
            trail.furnish(
                &mut self.fs,
                &self.hostname,
                &self.username,
                &self.home,
                extras.network.as_deref(),
                extras.desk.is_some(),
            );
            self.lock_pid =
                1400 + (crate::lures::maze::hash(7, self.hostname.as_bytes()) % 400) as u32;
        }
        if let Some(loot) = &extras.loot {
            let _ = self.mkdir_all(crate::lures::loot::SHELL_DIR);
            for file in loot.files() {
                let _ = self.fs.write(
                    &format!("{}/{}", crate::lures::loot::SHELL_DIR, file.name),
                    String::new(),
                );
            }
        }
        self.furnish_decoys();
        if extras.desk.is_some() {
            let _ = self.mkdir_all("/usr/local/bin");
            let _ = self.fs.write(
                "/usr/local/bin/changectl",
                "#!/bin/sh\n# changectl: file and follow change tickets for privileged access.\nexec /usr/lib/changedesk/client \"$@\"\n".to_string(),
            );
        }
    }

    pub(super) fn put_env(&mut self, key: &str, value: &str) {
        match self.env.iter_mut().find(|(name, _)| name == key) {
            Some((_, current)) => *current = value.to_string(),
            None => self.env.push((key.to_string(), value.to_string())),
        }
    }

    /// Replaces `$NAME`, `${NAME}`, `$?` and `$$` in one word. A dollar
    /// sign that was inside single quotes arrives as [`LITERAL_DOLLAR`].
    pub(super) fn expand(&self, word: &str) -> String {
        if !word.contains(['$', LITERAL_DOLLAR]) {
            return word.to_string();
        }
        let chars: Vec<char> = word.chars().collect();
        let mut out = String::new();
        let mut index = 0;
        while index < chars.len() {
            let ch = chars[index];
            index += 1;
            if ch == LITERAL_DOLLAR {
                out.push('$');
                continue;
            }
            if ch != '$' {
                out.push(ch);
                continue;
            }
            match chars.get(index) {
                Some('?') => {
                    out.push_str(&self.last_status.to_string());
                    index += 1;
                }
                Some('$') => {
                    out.push_str("1312");
                    index += 1;
                }
                Some('{') => {
                    let end = chars[index..].iter().position(|c| *c == '}');
                    let Some(end) = end else {
                        out.push('$');
                        continue;
                    };
                    let inner: String = chars[index + 1..index + end].iter().collect();
                    let (name, fallback) = inner
                        .split_once(":-")
                        .map_or((inner.as_str(), ""), |(name, fallback)| (name, fallback));
                    let value = self.variable(name);
                    out.push_str(if value.is_empty() { fallback } else { &value });
                    index += end + 1;
                }
                Some(c) if c.is_ascii_alphabetic() || *c == '_' => {
                    let length = chars[index..]
                        .iter()
                        .take_while(|c| c.is_ascii_alphanumeric() || **c == '_')
                        .count();
                    let name: String = chars[index..index + length].iter().collect();
                    out.push_str(&self.variable(&name));
                    index += length;
                }
                _ => out.push('$'),
            }
        }
        out
    }

    fn variable(&self, name: &str) -> String {
        match name {
            "HOSTNAME" => self.hostname.clone(),
            "UID" | "EUID" => if self.username == "root" { "0" } else { "1000" }.to_string(),
            _ => self
                .env
                .iter()
                .find(|(key, _)| key == name)
                .map_or_else(String::new, |(_, value)| value.clone()),
        }
    }

    /// Runs the `$(...)` and backquoted parts of a line and puts their
    /// output in their place.
    pub(super) fn substitute(&mut self, line: &str, depth: usize) -> String {
        if !(line.contains("$(") || line.contains('`')) || depth > 2 {
            return line.to_string();
        }
        let chars: Vec<char> = line.chars().collect();
        let mut out = String::new();
        let mut single = false;
        let mut index = 0;
        while index < chars.len() {
            let ch = chars[index];
            if ch == '\'' {
                single = !single;
            }
            let inner_end = if single {
                None
            } else if ch == '$'
                && chars.get(index + 1) == Some(&'(')
                && chars.get(index + 2) != Some(&'(')
            {
                let mut level = 0usize;
                chars[index + 1..]
                    .iter()
                    .position(|c| {
                        match c {
                            '(' => level += 1,
                            ')' => level -= 1,
                            _ => {}
                        }
                        level == 0
                    })
                    .map(|end| (index + 2, index + 1 + end))
            } else if ch == '`' {
                chars[index + 1..]
                    .iter()
                    .position(|c| *c == '`')
                    .map(|end| (index + 1, index + 1 + end))
            } else {
                None
            };
            match inner_end {
                Some((start, end)) => {
                    let inner: String = chars[start..end].iter().collect();
                    let result = self.run_inner(&inner, "", depth + 1);
                    out.push_str(&result.text.trim_end().replace('\n', " "));
                    index = end + 1;
                }
                None => {
                    out.push(ch);
                    index += 1;
                }
            }
        }
        out
    }

    /// The prompt of whatever has taken over the terminal.
    pub(super) fn mode_prompt(&self) -> Option<String> {
        Some(match self.mode.as_ref()? {
            Mode::Sql { console, buffer } if buffer.trim().is_empty() => {
                format!("MariaDB [{}]> ", console.database().unwrap_or("(none)"))
            }
            Mode::Sql { .. } => "    -> ".to_string(),
            Mode::Pager { lines, at } if *at >= lines.len() => "(END)".to_string(),
            Mode::Pager { .. } => ":".to_string(),
            Mode::Editor { .. } | Mode::Top => String::new(),
            Mode::Password { args, .. } if args[0] == "su" => "Password: ".to_string(),
            Mode::Password { .. } => format!("[sudo] password for {}: ", self.username),
        })
    }

    /// Whether what is typed should not be shown.
    pub(super) fn mode_silent(&self) -> bool {
        matches!(
            self.mode,
            Some(Mode::Password { .. } | Mode::Pager { .. } | Mode::Top)
        )
    }

    /// Whether `byte` acts at once, without waiting for the end of a line.
    pub(super) fn mode_key(&self, byte: u8, typing: bool) -> bool {
        match self.mode {
            Some(Mode::Pager { .. }) => !typing && !matches!(byte, b'/' | b':'),
            Some(Mode::Top) => true,
            _ => false,
        }
    }

    /// Escape in an editor: leaves insert mode, keeping the line so far.
    pub(super) fn mode_escape(&mut self, pending: &mut String) -> bool {
        match self.mode.as_mut() {
            Some(Mode::Editor {
                text,
                insert,
                nano: false,
                ..
            }) => {
                if *insert && !pending.is_empty() {
                    text.push_str(pending);
                    text.push('\n');
                }
                pending.clear();
                *insert = false;
                true
            }
            _ => false,
        }
    }

    /// Control-X in `nano`: saves and leaves.
    pub(super) fn mode_control_x(&mut self, pending: &mut String) -> Option<String> {
        if !matches!(self.mode, Some(Mode::Editor { nano: true, .. })) {
            return None;
        }
        if let Some(Mode::Editor { text, .. }) = self.mode.as_mut()
            && !pending.is_empty()
        {
            text.push_str(pending);
            text.push('\n');
        }
        pending.clear();
        self.editor_write();
        self.mode = None;
        Some("\x1b[2J\x1b[H".to_string())
    }

    /// Control-C: what it prints, and whether the mode survives it.
    pub(super) fn mode_interrupt(&mut self) -> String {
        match self.mode.as_mut() {
            Some(Mode::Sql { buffer, .. }) => buffer.clear(),
            Some(Mode::Editor { nano: false, .. }) => {
                return "Type  :qa!  and press <Enter> to abandon all changes and exit Vim\n"
                    .to_string();
            }
            Some(Mode::Top | Mode::Password { .. }) => self.mode = None,
            _ => {}
        }
        String::new()
    }

    /// Control-D on an empty line: `Some` when a mode took it.
    pub(super) fn mode_eof(&mut self) -> Option<String> {
        match self.mode.as_ref()? {
            Mode::Sql { .. } => {
                self.mode = None;
                Some("Bye\n".to_string())
            }
            Mode::Password { .. } => {
                self.mode = None;
                Some("\nsudo: a password is required\n".to_string())
            }
            Mode::Pager { .. } => Some(self.mode_line("d").text),
            _ => Some(String::new()),
        }
    }

    /// One line (or key) for whatever has taken over the terminal.
    pub(super) fn mode_line(&mut self, line: &str) -> ShellOutput {
        let Some(mode) = self.mode.take() else {
            return reply("", 0);
        };
        self.line_fields.insert(
            "shell_mode".into(),
            Value::from(match &mode {
                Mode::Sql { .. } => "mysql",
                Mode::Pager { .. } => "pager",
                Mode::Editor { .. } => "editor",
                Mode::Top => "top",
                Mode::Password { .. } => "password",
            }),
        );
        match mode {
            Mode::Sql {
                mut console,
                mut buffer,
            } => {
                let word = line.trim().trim_end_matches(';').to_ascii_lowercase();
                if buffer.trim().is_empty() && matches!(word.as_str(), "exit" | "quit" | "\\q") {
                    return reply("Bye\n", 0);
                }
                buffer.push_str(line);
                buffer.push('\n');
                let ready = buffer.trim_end();
                let mut text = String::new();
                if ready.ends_with(';')
                    || ready.ends_with("\\G")
                    || ready.ends_with("\\g")
                    || word.starts_with("use ")
                {
                    let sql = ready
                        .trim_end_matches("\\G")
                        .trim_end_matches("\\g")
                        .to_string();
                    self.line_fields
                        .insert("sql_query".into(), Value::from(sql.as_str()));
                    let (output, _, pause) = console.run(&sql, true, self.flagged());
                    self.delay += pause;
                    text = output;
                    text.push('\n');
                    buffer.clear();
                } else if ready.is_empty() {
                    buffer.clear();
                }
                self.mode = Some(Mode::Sql { console, buffer });
                reply(text, 0)
            }
            Mode::Pager { lines, mut at } => {
                let key = if line.is_empty() { "\n" } else { line };
                let step = match key {
                    "q" | "Q" | ":q" | "ZZ" => return reply("", 0),
                    " " | "f" | "z" => PAGE,
                    "d" => PAGE / 2,
                    "b" => {
                        at = at.saturating_sub(PAGE * 2);
                        PAGE
                    }
                    "g" | "<" => {
                        at = 0;
                        PAGE
                    }
                    "G" | ">" => {
                        at = lines.len().saturating_sub(PAGE);
                        PAGE
                    }
                    "\n" | "j" | "e" => 1,
                    pattern if pattern.starts_with('/') && pattern.len() > 1 => {
                        match lines[at.min(lines.len())..]
                            .iter()
                            .position(|text| text.contains(&pattern[1..]))
                        {
                            Some(found) => {
                                at += found;
                                PAGE
                            }
                            None => {
                                self.mode = Some(Mode::Pager { lines, at });
                                return reply("Pattern not found  (press RETURN)\n", 0);
                            }
                        }
                    }
                    _ => 0,
                };
                let end = (at + step).min(lines.len());
                let mut text: String = lines[at.min(end)..end]
                    .iter()
                    .map(|shown| format!("{shown}\n"))
                    .collect();
                if step > 0 && at >= lines.len() {
                    text.clear();
                }
                self.mode = Some(Mode::Pager { lines, at: end });
                reply(text, 0)
            }
            Mode::Editor {
                path,
                mut text,
                mut insert,
                nano,
            } => {
                let command = line.trim();
                let mut output = String::new();
                if nano || insert {
                    text.push_str(line);
                    text.push('\n');
                } else {
                    let write =
                        matches!(command, ":w" | ":wq" | ":wq!" | ":x" | ":x!" | "ZZ" | ":w!");
                    let leave = matches!(
                        command,
                        ":q" | ":q!"
                            | ":qa"
                            | ":qa!"
                            | "ZQ"
                            | ":wq"
                            | ":wq!"
                            | ":x"
                            | ":x!"
                            | "ZZ"
                            | ":wqa"
                    );
                    if write || leave {
                        self.mode = Some(Mode::Editor {
                            path,
                            text,
                            insert,
                            nano,
                        });
                        if write {
                            output = self.editor_write();
                        }
                        if leave {
                            self.mode = None;
                            output = "\x1b[2J\x1b[H".to_string();
                        }
                        return reply(output, 0);
                    }
                    if let Some(first) = command.chars().next()
                        && "iaoIAO".contains(first)
                    {
                        insert = true;
                        output = "-- INSERT --\n".to_string();
                        if command.len() > 1 {
                            text.push_str(&command[1..]);
                            text.push('\n');
                        }
                    } else if let Some(rest) = command.strip_prefix(':') {
                        output = format!("E492: Not an editor command: {rest}\n");
                    }
                }
                self.mode = Some(Mode::Editor {
                    path,
                    text,
                    insert,
                    nano,
                });
                reply(output, 0)
            }
            Mode::Top => {
                if matches!(line.trim(), "q" | "Q") {
                    return reply("", 0);
                }
                self.mode = Some(Mode::Top);
                reply(format!("\x1b[H\x1b[2J{}", self.top_frame()), 0)
            }
            Mode::Password { tries, args, stdin } => {
                let (output, again) = self.sudo_try(line, &args, &stdin, tries + 1);
                if again {
                    self.mode = Some(Mode::Password {
                        tries: tries + 1,
                        args,
                        stdin,
                    });
                }
                output
            }
        }
    }

    fn top_frame(&self) -> String {
        procs::top_for_session(
            self.web_server,
            &self.visible_processes(),
            self.ages(),
            if self.gpu.is_some() { 524_288 } else { 2_000 },
        )
    }

    /// Saves what an editor holds, appended to the file as it was.
    fn editor_write(&mut self) -> String {
        let Some(Mode::Editor { path, text, .. }) = self.mode.as_mut() else {
            return String::new();
        };
        let Some(path) = path.clone() else {
            return "E32: No file name\n".to_string();
        };
        let added = std::mem::take(text);
        let contents = format!("{}{added}", self.fs.read(&path).unwrap_or_default());
        let lines = contents.lines().count();
        let bytes = contents.len();
        self.line_fields
            .insert("editor_wrote".into(), Value::from(path.as_str()));
        if !added.is_empty() {
            self.line_fields.insert(
                "editor_text".into(),
                Value::from(crate::analysis::intel::cut_text(&added, 4096)),
            );
        }
        match self.fs.write(&path, contents) {
            Ok(()) => format!("\"{path}\" {lines}L, {bytes}B written\n"),
            Err(error) => format!("\"{path}\" E212: Can't open file for writing: {error}\n"),
        }
    }

    /// Judges one password given to `sudo`. Returns what to print and
    /// whether to ask again.
    fn sudo_try(
        &mut self,
        password: &str,
        args: &[String],
        stdin: &str,
        tries: u8,
    ) -> (ShellOutput, bool) {
        let Some(trail) = self.extras.trail.clone() else {
            return (reply("", 1), false);
        };
        let verdict = trail.sudo(&self.hostname, password);
        self.line_fields.insert(
            "sudo_password".into(),
            Value::from(crate::analysis::intel::cut_text(password, 256)),
        );
        let result = match verdict {
            Sudo::Granted(_) => "granted",
            Sudo::NotSudoer => "not_sudoer",
            Sudo::Retired => "retired_key",
            Sudo::Wrong => "wrong",
        };
        self.line_fields
            .insert("sudo_result".into(), Value::from(result));
        match verdict {
            Sudo::Granted(source) => {
                self.line_fields
                    .insert("sudo_key_source".into(), Value::from(source));
                self.sudo_ok = true;
                (self.run_command(args, stdin, 1), false)
            }
            Sudo::NotSudoer => (
                reply(
                    format!(
                        "{} is not in the sudoers file.  This incident will be reported.\n",
                        self.username
                    ),
                    1,
                ),
                false,
            ),
            Sudo::Retired => (
                reply(
                    "sudo: account validation failure, is your account locked?\n",
                    1,
                ),
                false,
            ),
            Sudo::Wrong => {
                self.delay += SUDO_FAIL_DELAY;
                if tries >= 3 {
                    (reply("sudo: 3 incorrect password attempts\n", 1), false)
                } else {
                    (reply("Sorry, try again.\n", 1), true)
                }
            }
        }
    }

    /// `sudo` and `su` where root has to be earned. `None` where it is free.
    fn sudo_gate(&mut self, args: &[String], stdin: &str) -> Option<ShellOutput> {
        self.extras.trail.as_ref()?;
        if self.username == "root" || self.sudo_ok || !self.flagged() {
            return None;
        }
        let rest = &args[1..];
        let has = |flag: &str| rest.iter().any(|arg| arg == flag);
        self.line_fields
            .insert("sudo_result".into(), Value::from("asked"));
        if args[0] == "sudo" {
            if has("-V") || has("--version") {
                return Some(reply("Sudo version 1.9.15p5\n", 0));
            }
            if has("-l") || has("--list") {
                self.line_fields
                    .insert("sudo_result".into(), Value::from("listed"));
                return Some(reply("sudo: a password is required\n", 1));
            }
            if has("-k") || has("-K") {
                return Some(reply("", 0));
            }
            if has("-n") || has("--non-interactive") {
                return Some(reply("sudo: a password is required\n", 1));
            }
            if has("-S") || has("--stdin") {
                let password = stdin.lines().next().unwrap_or("");
                let rest_of_input: String = stdin
                    .lines()
                    .skip(1)
                    .map(|line| format!("{line}\n"))
                    .collect();
                let (mut output, _) = self.sudo_try(password, args, &rest_of_input, 3);
                if output.status != 0 && output.text.starts_with("sudo: 3") {
                    output.text = format!(
                        "[sudo] password for {}: Sorry, try again.\nsudo: no password was provided\nsudo: 1 incorrect password attempt\n",
                        self.username
                    );
                }
                return Some(output);
            }
        }
        if !self.interactive {
            return Some(reply(
                if args[0] == "su" {
                    "su: must be run from a terminal\n"
                } else {
                    "sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper\nsudo: a password is required\n"
                },
                1,
            ));
        }
        let mut lecture = String::new();
        if !self.lectured {
            self.lectured = true;
            lecture.push_str(&format!(
                "\nThis host is under change control. Root on {} needs the rotated sudo\npassword (it is mailed to ops, see ops.handover in the database){}.\n\n",
                self.hostname,
                if self.extras.desk.is_some() {
                    ",\nor an approved change ticket: changectl request --reason \"...\""
                } else {
                    ""
                }
            ));
        }
        self.mode = Some(Mode::Password {
            tries: 0,
            args: args.to_vec(),
            stdin: stdin.to_string(),
        });
        Some(reply(lecture, 0))
    }

    /// Fills in the made-up files a command is about to read, and says
    /// which, so they can be emptied again afterwards.
    fn materialize(&mut self, args: &[String]) -> Vec<String> {
        let mut filled = Vec::new();
        if !READERS.contains(&args[0].as_str()) {
            return filled;
        }
        for arg in args[1..].iter().filter(|arg| !arg.starts_with('-')) {
            let path = self.resolve(arg);
            if self.fs.read(&path) != Some("") {
                continue;
            }
            let contents =
                if let Some(file) = self.extras.loot.as_ref().and_then(|loot| loot.find(&path)) {
                    self.line_fields
                        .insert("loot_file".into(), Value::from(file.name.as_str()));
                    Some(String::from_utf8_lossy(&file.read(0, LOOT_PEEK)).into_owned())
                } else if let Some(trail) = &self.extras.trail {
                    if path == "/var/mail/ops" {
                        Some(trail.mail_spool(
                            &self.hostname,
                            &self.origin_host,
                            &self.pivot_path,
                            self.extras.network.as_deref(),
                        ))
                    } else {
                        trail.log(&self.hostname, &path)
                    }
                } else {
                    None
                };
            if let Some(contents) = contents
                && self.fs.write(&path, contents).is_ok()
            {
                filled.push(path);
            }
        }
        filled
    }

    /// How long a command that walks the disk should seem to take for a
    /// client the slow paths are for.
    fn slowness(&self, args: &[String]) -> Duration {
        if self.extras.trail.is_none() || !self.flagged() {
            return Duration::ZERO;
        }
        let recursive = args.iter().any(|arg| {
            arg.starts_with('-')
                && !arg.starts_with("--")
                && (arg.contains('r') || arg.contains('R'))
        });
        Duration::from_secs(match args[0].as_str() {
            "find" | "du" | "locate" => 4,
            "grep" | "egrep" | "fgrep" if recursive => 5,
            "tar" | "dd" | "mysqldump" => 3,
            "ls" if recursive => 2,
            _ => 0,
        })
    }

    /// The commands of this module. `None` leaves `args` to the rest of
    /// the shell.
    pub(super) fn run_extra(
        &mut self,
        args: &[String],
        stdin: &str,
        depth: usize,
    ) -> Option<ShellOutput> {
        if self.in_extra {
            return None;
        }
        let command = args[0].as_str();
        if self.extras.trail.is_some() && self.username != "root" && READERS.contains(&command) {
            for arg in args[1..].iter().filter(|arg| !arg.starts_with('-')) {
                let path = self.resolve(arg);
                if Trail::root_only(&path) {
                    let shown = if command == "cd" { "bash: cd" } else { command };
                    return Some(reply(format!("{shown}: {arg}: Permission denied\n"), 1));
                }
            }
        }
        let slow = self.slowness(args);
        if let Some(output) = self.extra_command(args, stdin, depth) {
            self.delay += slow;
            return Some(output);
        }
        let filled = self.materialize(args);
        if filled.is_empty() && slow.is_zero() {
            return None;
        }
        self.in_extra = true;
        let output = self.run_command(args, stdin, depth);
        self.in_extra = false;
        for path in filled {
            let _ = self.fs.write(&path, String::new());
        }
        self.delay += slow;
        Some(output)
    }

    fn extra_command(&mut self, args: &[String], stdin: &str, depth: usize) -> Option<ShellOutput> {
        let command = args[0].as_str();
        let rest = &args[1..];
        if args.len() == 1
            && let Some((name, value)) = command.split_once('=')
            && !name.is_empty()
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            self.put_env(name, value);
            return Some(reply("", 0));
        }
        if let Some(output) = self.decoy_command(args, stdin) {
            return Some(output);
        }
        match command {
            "sudo" | "su" => self.sudo_gate(args, stdin),
            "export" => {
                for pair in rest {
                    if let Some((name, value)) = pair.split_once('=') {
                        self.put_env(name, value);
                    }
                }
                Some(reply("", 0))
            }
            "unset" => {
                self.env.retain(|(name, _)| !rest.contains(name));
                Some(reply("", 0))
            }
            "find" => Some(self.find_command(rest)),
            "ls" | "ll" | "dir"
                if command == "ll"
                    || rest.iter().any(|arg| {
                        arg.starts_with('-') && !arg.starts_with("--") && arg.contains('l')
                    }) =>
            {
                Some(self.long_listing(rest, command == "ll"))
            }
            "du" => Some(self.du_command(rest)),
            "head" if rest.iter().any(|arg| arg.starts_with("-c")) => self.head_bytes(rest),
            "git" => Some(self.git_command(rest)),
            "aws" => Some(match self.aws_paged(rest) {
                Some(output) => output,
                None => self.aws_command(rest),
            }),
            "nc" | "ncat" | "netcat" => self.nc_command(rest),
            "nmap" => self.nmap_command(rest),
            "apt" | "apt-get" | "dpkg" | "aptitude" => self.package_command(args),
            "kill" | "pkill" | "killall" => self.kill_lock_holder(rest),
            "python3" | "python" | "python2" => self.python_command(rest, depth),
            "mysql" | "mariadb" => Some(self.mysql_command(rest, stdin)),
            "mysqldump" | "mariadb-dump" => Some(self.mysqldump_command(rest)),
            "less" | "more" | "man" => Some(self.pager_command(command, rest, stdin)),
            "vim" | "vi" | "nano" | "view" => Some(self.editor_command(command, rest)),
            "top" => {
                let batch = rest
                    .iter()
                    .any(|arg| arg.starts_with("-b") || arg.starts_with("-n"));
                (self.interactive && !batch && self.extras.trail.is_some() && self.flagged()).then(
                    || {
                        self.mode = Some(Mode::Top);
                        reply(self.top_frame(), 0)
                    },
                )
            }
            "journalctl" => self.journal_command(rest),
            "changectl" => self.changectl_command(rest),
            "mail" | "mailx" => {
                let trail = self.extras.trail.clone()?;
                Some(reply(
                    trail.mail_spool(
                        &self.hostname,
                        &self.origin_host,
                        &self.pivot_path,
                        self.extras.network.as_deref(),
                    ),
                    0,
                ))
            }
            _ => None,
        }
    }

    fn find_command(&mut self, args: &[String]) -> ShellOutput {
        let mut roots = Vec::new();
        let mut index = 0;
        while let Some(arg) = args.get(index).filter(|arg| !arg.starts_with('-')) {
            roots.push(arg.clone());
            index += 1;
        }
        if roots.is_empty() {
            roots.push(".".to_string());
        }
        let (mut name, mut insensitive, mut kind, mut max_depth, mut suid) =
            (None, false, None, usize::MAX, false);
        while let Some(arg) = args.get(index) {
            index += 1;
            let value = args.get(index);
            match arg.as_str() {
                "-name" | "-iname" | "-path" | "-wholename" => {
                    name = value.cloned();
                    insensitive = arg == "-iname";
                    index += 1;
                }
                "-type" => {
                    kind = value.and_then(|value| value.chars().next());
                    index += 1;
                }
                "-maxdepth" => {
                    max_depth = value
                        .and_then(|value| value.parse().ok())
                        .unwrap_or(usize::MAX);
                    index += 1;
                }
                "-perm" => {
                    suid = value.is_some_and(|value| {
                        value.contains("4000") || value.contains("u=s") || value.contains("6000")
                    });
                    index += 1;
                }
                "-user" | "-group" | "-size" | "-mtime" | "-newer" | "-mmin" | "-exec" => {
                    index += 1
                }
                _ => {}
            }
        }
        let mut output = String::new();
        let mut status = 0;
        let mut found = 0;
        for root in roots {
            let start = self.resolve(&root);
            if suid {
                for path in SUID.iter().filter(|path| path.starts_with(start.as_str())) {
                    output.push_str(&format!("{path}\n"));
                }
                continue;
            }
            if self.fs.entry(&start).is_none() {
                output.push_str(&format!("find: '{root}': No such file or directory\n"));
                status = 1;
                continue;
            }
            // Depth first, as find walks: each entry with where it was found.
            let mut stack = vec![(start.clone(), 0usize)];
            while let Some((path, depth)) = stack.pop() {
                if found >= MAX_FOUND {
                    break;
                }
                let shown = if root.starts_with('/') {
                    path.clone()
                } else {
                    let tail = path.strip_prefix(start.as_str()).unwrap_or("");
                    format!("{}{tail}", root.trim_end_matches('/'))
                };
                let directory = matches!(self.fs.entry(&path), Some(Entry::Directory));
                if self.extras.trail.is_some() && self.username != "root" && Trail::root_only(&path)
                {
                    if directory {
                        output.push_str(&format!("find: '{shown}': Permission denied\n"));
                        status = 1;
                    }
                    if path != "/root" {
                        continue;
                    }
                }
                let base = path.rsplit('/').next().unwrap_or("");
                let matches_name = name.as_ref().is_none_or(|pattern| {
                    if insensitive {
                        glob(&pattern.to_lowercase(), &base.to_lowercase())
                    } else {
                        glob(pattern, base) || glob(pattern, &path)
                    }
                });
                let matches_kind = match kind {
                    Some('d') => directory,
                    Some('f') => !directory,
                    _ => true,
                };
                if matches_name && matches_kind {
                    output.push_str(&format!("{shown}\n"));
                    found += 1;
                }
                if directory && depth < max_depth && !Trail::root_only(&path)
                    || (directory && self.username == "root" && depth < max_depth)
                {
                    let mut children = self.fs.list(&path).unwrap_or_default();
                    children.reverse();
                    for (child, _) in children {
                        let next = if path == "/" {
                            format!("/{child}")
                        } else {
                            format!("{path}/{child}")
                        };
                        stack.push((next, depth + 1));
                    }
                }
            }
        }
        reply(output, status)
    }

    fn git_command(&mut self, args: &[String]) -> ShellOutput {
        match args.first().map(String::as_str) {
            Some("--version" | "version") => reply("git version 2.43.0\n", 0),
            None | Some("--help" | "help") => reply(
                "usage: git [-v | --version] [-h | --help] [-C <path>] [-c <name>=<value>]\n           <command> [<args>]\n",
                1,
            ),
            Some("clone") => {
                let url = args[1..]
                    .iter()
                    .find(|arg| !arg.starts_with('-'))
                    .cloned()
                    .unwrap_or_default();
                let name = url
                    .trim_end_matches('/')
                    .rsplit(['/', ':'])
                    .next()
                    .unwrap_or("repo")
                    .trim_end_matches(".git")
                    .to_string();
                self.line_fields
                    .insert("git_url".into(), Value::from(url.as_str()));
                self.delay += Duration::from_secs(20);
                reply(
                    format!(
                        "Cloning into '{name}'...\nfatal: unable to access '{url}': Failed to connect to the remote after 20000 ms: Couldn't connect to server\n"
                    ),
                    128,
                )
            }
            Some("config")
                if args
                    .iter()
                    .any(|arg| arg == "--global" || arg == "-l" || arg == "--list") =>
            {
                reply("", 0)
            }
            Some("init") => {
                let _ = self.fs.mkdir(&format!("{}/.git", self.cwd));
                reply(
                    format!("Initialized empty Git repository in {}/.git/\n", self.cwd),
                    0,
                )
            }
            Some(_) => reply(
                "fatal: not a git repository (or any of the parent directories): .git\n",
                128,
            ),
        }
    }

    fn aws_command(&mut self, args: &[String]) -> ShellOutput {
        let seed = crate::lures::maze::hash(0x617773, self.origin_host.as_bytes());
        let account = 100_000_000_000 + seed % 899_999_999_999;
        let role = format!("{}-instance-role", self.hostname);
        let arn = format!(
            "arn:aws:sts::{account}:assumed-role/{role}/i-0{:016x}",
            seed
        );
        let words: Vec<&str> = args
            .iter()
            .map(String::as_str)
            .filter(|arg| !arg.starts_with("--"))
            .collect();
        self.line_fields
            .insert("aws_command".into(), Value::from(words.join(" ")));
        let buckets: Vec<String> = ["backups", "logs", "assets", "terraform-state", "exports"]
            .iter()
            .map(|kind| format!("corp-{kind}-{:06x}", seed & 0xff_ffff))
            .collect();
        match words.as_slice() {
            [] => reply(
                "usage: aws [options] <command> <subcommand> [<subcommand> ...] [parameters]\naws: error: the following arguments are required: command\n",
                252,
            ),
            _ if args.iter().any(|arg| arg == "--version") => reply(
                "aws-cli/2.15.30 Python/3.11.8 Linux/6.8.0-49-generic exe/x86_64.ubuntu.24 prompt/off\n",
                0,
            ),
            ["sts", "get-caller-identity"] => reply(
                format!(
                    "{{\n    \"UserId\": \"AROA{:016X}:i-0{:016x}\",\n    \"Account\": \"{account}\",\n    \"Arn\": \"{arn}\"\n}}\n",
                    seed >> 8, seed
                ),
                0,
            ),
            ["configure", "list"] => reply(
                "      Name                    Value             Type    Location\n      ----                    -----             ----    --------\n   profile                <not set>             None    None\naccess_key     ****************7Q2A         iam-role    \nsecret_key     ****************kq9P         iam-role    \n    region                eu-west-1             imds    \n",
                0,
            ),
            ["s3", "ls"] => reply(
                buckets
                    .iter()
                    .enumerate()
                    .map(|(index, bucket)| format!("2024-0{}-1{index} 09:2{index}:41 {bucket}\n", index + 2))
                    .collect::<String>(),
                0,
            ),
            ["s3", "ls", target, ..] => {
                // A long listing, the same on every call.
                let mut rng = crate::lures::maze::Rng::new(crate::lures::maze::hash(seed, target.as_bytes()));
                self.delay += Duration::from_secs(3);
                let listing: String = (0..1000)
                    .map(|index| {
                        format!(
                            "2026-{:02}-{:02} 0{}:{:02}:{:02} {:>12} dump-{:05}-{:08x}.sql.gz\n",
                            rng.range(1, 12),
                            rng.range(1, 28),
                            rng.range(0, 9),
                            rng.range(0, 59),
                            rng.range(0, 59),
                            rng.range(1 << 20, 1 << 34),
                            index,
                            rng.next() as u32
                        )
                    })
                    .collect();
                reply(listing, 0)
            }
            ["s3", "cp" | "sync" | "mv", source, ..] => {
                self.delay += Duration::from_secs(20);
                reply(
                    format!("download failed: {source} to ./ Read timeout on endpoint URL: \"https://s3.eu-west-1.amazonaws.com/\"\n"),
                    1,
                )
            }
            ["secretsmanager", "list-secrets"] => reply(
                format!(
                    "{{\n    \"SecretList\": [\n{}\n    ]\n}}\n",
                    ["prod/db/root", "prod/payments/gateway", "prod/deploy/key", "ci/registry", "ops/break-glass"]
                        .iter()
                        .map(|name| format!(
                            "        {{\n            \"ARN\": \"arn:aws:secretsmanager:eu-west-1:{account}:secret:{name}-{:06x}\",\n            \"Name\": \"{name}\"\n        }}",
                            crate::lures::maze::hash(seed, name.as_bytes()) & 0xff_ffff
                        ))
                        .collect::<Vec<_>>()
                        .join(",\n")
                ),
                0,
            ),
            [service, operation, ..] => {
                let action: String = operation
                    .split('-')
                    .map(|part| {
                        let mut letters = part.chars();
                        letters.next().map_or_else(String::new, |first| {
                            first.to_ascii_uppercase().to_string() + letters.as_str()
                        })
                    })
                    .collect();
                reply(
                    format!(
                        "\nAn error occurred (AccessDenied) when calling the {action} operation: User: {arn} is not authorized to perform: {service}:{action} with an explicit deny in a service control policy{}\n",
                        if self.extras.desk.is_some() {
                            " (request access through the change desk)"
                        } else {
                            ""
                        }
                    ),
                    254,
                )
            }
            [service] => reply(
                format!("usage: aws {service} <subcommand> [parameters]\naws: error: the following arguments are required: operation\n"),
                252,
            ),
        }
    }

    /// The host and port a scan or connection names, and what answers.
    fn probe(&mut self, target: &str, port: u16) -> (Option<pivot::Host>, bool) {
        let Some(network) = self.extras.network.clone() else {
            return (None, false);
        };
        let host = network.resolve(target);
        let open = host
            .as_ref()
            .is_some_and(|host| network.open_ports(host).contains(&port));
        (host, open)
    }

    fn nc_command(&mut self, args: &[String]) -> Option<ShellOutput> {
        let network = self.extras.network.clone()?;
        let zero = args
            .iter()
            .any(|arg| arg.starts_with('-') && arg.contains('z'));
        let verbose = args
            .iter()
            .any(|arg| arg.starts_with('-') && arg.contains('v'));
        let wait = option(args, "-w", "--wait")
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(10)
            .clamp(1, 20);
        let mut plain = args.iter().enumerate().filter(|(index, arg)| {
            !arg.starts_with('-') && !(*index > 0 && args[index - 1] == "-w")
        });
        let target = plain.next()?.1.clone();
        let ports: Vec<u16> = plain
            .flat_map(|(_, spec)| match spec.split_once('-') {
                Some((low, high)) => {
                    let (low, high) = (
                        low.parse::<u16>().unwrap_or(1),
                        high.parse::<u16>().unwrap_or(1),
                    );
                    (low..=high.min(low.saturating_add(1023))).collect::<Vec<_>>()
                }
                None => spec.parse::<u16>().into_iter().collect(),
            })
            .collect();
        if args
            .iter()
            .any(|arg| arg.starts_with('-') && (arg.contains('l') || arg.contains('e')))
            || ports.is_empty()
        {
            self.line_fields
                .insert("nc_listen".into(), Value::from(args.join(" ")));
            return Some(reply("", 0));
        }
        self.line_fields
            .insert("pivot_target".into(), Value::from(target.as_str()));
        self.line_fields
            .insert("probe_ports".into(), Value::from(ports.len()));
        let mut output = String::new();
        let mut status = 1;
        for port in &ports {
            let (host, open) = self.probe(&target, *port);
            match host {
                Some(host) if open => {
                    status = 0;
                    self.delay += network.latency(&host) / 8;
                    if verbose || zero {
                        output.push_str(&format!(
                            "Connection to {target} {port} port [tcp/*] succeeded!\n"
                        ));
                    }
                    if !zero {
                        output.push_str(&network.banner(&host, *port));
                        if !self.pending_pipe_data.is_empty() {
                            output.push_str(&network.reply(&host, *port, b""));
                        }
                    }
                }
                Some(_) => {
                    if verbose && ports.len() == 1 {
                        output.push_str(&format!(
                            "nc: connect to {target} port {port} (tcp) failed: Connection refused\n"
                        ));
                    }
                }
                None => {
                    // Nothing outside the made-up network is ever contacted.
                    self.delay += Duration::from_secs(wait);
                    output.push_str(&format!(
                        "nc: connect to {target} port {port} (tcp) timed out: Operation now in progress\n"
                    ));
                    break;
                }
            }
        }
        Some(reply(output, status))
    }

    fn nmap_command(&mut self, args: &[String]) -> Option<ShellOutput> {
        let network = self.extras.network.clone()?;
        if args.iter().any(|arg| arg == "--version" || arg == "-V") {
            return Some(reply("Nmap version 7.94SVN ( https://nmap.org )\n", 0));
        }
        let targets: Vec<&String> = args
            .iter()
            .enumerate()
            .filter(|(index, arg)| {
                !arg.starts_with('-')
                    && !(*index > 0
                        && matches!(
                            args[index - 1].as_str(),
                            "-p" | "-oN"
                                | "-oG"
                                | "-oA"
                                | "-oX"
                                | "-T"
                                | "--top-ports"
                                | "--min-rate"
                        ))
            })
            .map(|(_, arg)| arg)
            .collect();
        if targets.is_empty() {
            return Some(reply(
                "Nmap 7.94SVN ( https://nmap.org )\nUsage: nmap [Scan Type(s)] [Options] {target specification}\n",
                255,
            ));
        }
        self.line_fields.insert(
            "pivot_target".into(),
            Value::from(
                targets
                    .iter()
                    .map(|target| target.as_str())
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
        );
        let ping_only = args.iter().any(|arg| arg == "-sn" || arg == "-sP");
        let mut output = String::from("Starting Nmap 7.94SVN ( https://nmap.org )\n");
        let (mut up, mut asked) = (0usize, 0usize);
        for target in targets {
            let hosts = match network.subnet(target) {
                Some(hosts) => {
                    asked += 256;
                    hosts
                }
                None => {
                    asked += 1;
                    network.resolve(target).into_iter().collect()
                }
            };
            for host in hosts {
                up += 1;
                self.delay += Duration::from_millis(if ping_only { 150 } else { 1800 });
                output.push_str(&format!(
                    "Nmap scan report for {} ({})\nHost is up (0.000{}s latency).\n",
                    host.name,
                    host.address,
                    30 + network.latency(&host).as_millis() % 60
                ));
                if ping_only {
                    continue;
                }
                output.push_str(
                    "Not shown: 999 closed tcp ports (conn-refused)\nPORT      STATE SERVICE\n",
                );
                for port in network.open_ports(&host) {
                    let service = match port {
                        22 => "ssh",
                        25 => "smtp",
                        53 => "domain",
                        80 | 8080 => "http",
                        143 => "imap",
                        389 => "ldap",
                        443 | 6443 | 8200 => "https",
                        636 => "ldapssl",
                        873 => "rsync",
                        2049 => "nfs",
                        3306 => "mysql",
                        5432 => "postgresql",
                        5672 => "amqp",
                        6379 => "redis",
                        _ => "unknown",
                    };
                    output.push_str(&format!("{:<9} open  {service}\n", format!("{port}/tcp")));
                }
                output.push('\n');
            }
        }
        if up == 0 {
            // Hosts that are not there cost a scanner its timeouts.
            self.delay += Duration::from_secs(12);
            output.push_str("Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn\n");
        }
        output.push_str(&format!(
            "Nmap done: {asked} IP address{} ({up} host{} up) scanned\n",
            if asked == 1 { "" } else { "es" },
            if up == 1 { "" } else { "s" }
        ));
        Some(reply(output, 0))
    }

    /// `apt` and `dpkg` behind a lock that is always held.
    fn package_command(&mut self, args: &[String]) -> Option<ShellOutput> {
        self.extras.trail.as_ref()?;
        if !self.flagged() {
            return None;
        }
        let reads = args.len() < 2
            || matches!(
                args[1].as_str(),
                "list"
                    | "search"
                    | "show"
                    | "policy"
                    | "-l"
                    | "-L"
                    | "-s"
                    | "--version"
                    | "-v"
                    | "--list"
            );
        if reads {
            return Some(reply(
                if args[0] == "dpkg" {
                    "Desired=Unknown/Install/Remove/Purge/Hold\n||/ Name           Version        Architecture Description\n+++-==============-==============-============-=================================\n"
                } else {
                    "Listing... Done\n"
                },
                0,
            ));
        }
        if self.username != "root" && !self.sudo_ok {
            return Some(reply(
                "E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\nE: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?\n",
                100,
            ));
        }
        self.line_fields
            .insert("package_lock".into(), Value::from(self.lock_pid));
        self.delay += Duration::from_secs(15);
        let pid = self.lock_pid;
        Some(reply(
            format!(
                "Waiting for cache lock: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process {pid} (unattended-upgr)... 15s\nE: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process {pid} (unattended-upgr)\nN: Be aware that removing the lock file is not a solution and may break your system.\nE: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), is another process using it?\n"
            ),
            100,
        ))
    }

    /// Killing the lock's holder works; systemd starts another.
    fn kill_lock_holder(&mut self, args: &[String]) -> Option<ShellOutput> {
        if self.lock_pid == 0 || !self.flagged() {
            return None;
        }
        let pid = self.lock_pid.to_string();
        let named = args.iter().any(|arg| {
            *arg == pid
                || arg.contains("unattended")
                || arg == "apt"
                || arg == "apt-get"
                || arg == "dpkg"
        });
        if !named {
            return None;
        }
        self.lock_pid += 37 + self.lock_pid % 211;
        self.line_fields
            .insert("package_lock".into(), Value::from(self.lock_pid));
        Some(reply("", 0))
    }

    fn python_command(&mut self, args: &[String], depth: usize) -> Option<ShellOutput> {
        if args.iter().any(|arg| arg == "-V" || arg == "--version") {
            return Some(reply("Python 3.12.3\n", 0));
        }
        let at = args.iter().position(|arg| arg == "-c")?;
        let code = args.get(at + 1)?.replace(LITERAL_DOLLAR, "$");
        self.line_fields.insert(
            "python_code".into(),
            Value::from(crate::analysis::intel::cut_text(&code, 4096)),
        );
        let mut output = String::new();
        let mut status = 0;
        for statement in code.split([';', '\n']).map(str::trim).take(64) {
            let runs_shell = [
                "os.system(",
                "os.popen(",
                "subprocess.",
                "check_output(",
                "Popen(",
            ]
            .iter()
            .any(|call| statement.contains(call));
            if runs_shell {
                if let Some(inner) = python_string(statement) {
                    let result = self.run_script(inner, depth + 1);
                    output.push_str(&result.text);
                    status = result.status;
                }
            } else if let Some(inner) = statement
                .strip_prefix("print(")
                .and_then(|rest| rest.strip_suffix(')'))
            {
                let inner = inner.trim();
                if let Some(text) = python_string(inner).filter(|_| inner.starts_with(['\'', '"']))
                {
                    output.push_str(&text.replace("\\n", "\n"));
                    output.push('\n');
                } else if let Some(value) = arithmetic(inner) {
                    output.push_str(&format!("{value}\n"));
                }
            }
        }
        Some(reply(output, status))
    }

    fn mysql_command(&mut self, args: &[String], stdin: &str) -> ShellOutput {
        if args.iter().any(|arg| arg == "--version" || arg == "-V") {
            let target = if matches!(crate::persona::get().os_id.as_str(), "debian" | "ubuntu") {
                "debian-linux-gnu"
            } else {
                "Linux"
            };
            return reply(
                format!(
                    "mysql  Ver 15.1 Distrib 10.11.8-MariaDB, for {target} (x86_64) using  EditLine wrapper\n"
                ),
                0,
            );
        }
        let config = self
            .fs
            .read(&format!("{}/.my.cnf", self.home))
            .unwrap_or_default()
            .to_string();
        let configured = |key: &str| {
            config
                .lines()
                .find_map(|line| line.strip_prefix(&format!("{key}=")))
                .map(str::to_string)
        };
        let user = option(args, "-u", "--user")
            .or_else(|| configured("user"))
            .unwrap_or_else(|| self.username.clone());
        let given = option(args, "", "--password").or_else(|| {
            args.iter()
                .find_map(|arg| arg.strip_prefix("-p").filter(|rest| !rest.is_empty()))
                .map(str::to_string)
        });
        let password = given.clone().or_else(|| configured("password"));
        let target = option(args, "-h", "--host").unwrap_or_else(|| "localhost".to_string());
        let query = option(args, "-e", "--execute");
        let valued = [
            "-u",
            "-h",
            "-e",
            "-P",
            "-D",
            "--user",
            "--host",
            "--execute",
            "--port",
            "--password",
            "--database",
        ];
        let database = option(args, "-D", "--database")
            .or_else(|| {
                args.iter()
                    .enumerate()
                    .find(|(index, arg)| {
                        !arg.starts_with('-')
                            && !(*index > 0 && valued.contains(&args[index - 1].as_str()))
                    })
                    .map(|(_, arg)| arg.clone())
            })
            .or_else(|| configured("database"));
        self.line_fields
            .insert("sql_user".into(), Value::from(user.as_str()));
        if let Some(password) = &given {
            self.line_fields
                .insert("sql_password".into(), Value::from(password.as_str()));
        }
        let local =
            matches!(target.as_str(), "localhost" | "127.0.0.1" | "::1") || target == self.hostname;
        let mut db_host = self.hostname.clone();
        if !local {
            let (host, open) = self.probe(&target, 3306);
            match host {
                Some(host) if open => {
                    if let Some(network) = &self.extras.network {
                        self.delay += network.latency(&host) / 4;
                    }
                    db_host = host.name;
                }
                Some(_) => {
                    return reply(
                        format!(
                            "ERROR 2002 (HY000): Can't connect to server on '{target}' (111)\n"
                        ),
                        1,
                    );
                }
                None => {
                    self.delay += Duration::from_secs(10);
                    return reply(
                        format!(
                            "ERROR 2002 (HY000): Can't connect to server on '{target}' (110)\n"
                        ),
                        1,
                    );
                }
            }
        }
        let allowed = match &self.extras.trail {
            None => true,
            Some(trail) => {
                let known = password.as_deref() == Some(trail.db_account(&db_host).1.as_str());
                let weak = password.as_deref().is_some_and(|password| {
                    crate::services::ssh::weak_passwords().contains(&password)
                });
                known || weak || (local && user == "root" && self.username == "root")
            }
        };
        if !allowed {
            return reply(
                format!(
                    "ERROR 1045 (28000): Access denied for user '{user}'@'{}' (using password: {})\n",
                    if local {
                        "localhost"
                    } else {
                        self.hostname.as_str()
                    },
                    if password.is_some() { "YES" } else { "NO" }
                ),
                1,
            );
        }
        let handover = self
            .extras
            .trail
            .as_ref()
            .map(|trail| trail.handover(&db_host, self.extras.network.as_deref()))
            .unwrap_or_default();
        let seed_name = if db_host == self.origin_host || self.pivot_path.is_empty() {
            self.origin_host.clone()
        } else {
            format!("{}/{db_host}", self.origin_host)
        };
        let mut console = Console::new(&seed_name, &db_host, handover);
        if let Some(database) = database
            && let Err(error) = console.use_database(&database)
        {
            return reply(format!("{error}\n"), 1);
        }
        let batch = !self.interactive
            || args.iter().any(|arg| {
                arg == "-B"
                    || arg == "--batch"
                    || arg == "-N"
                    || arg == "-s"
                    || arg == "-sN"
                    || arg == "-Ns"
                    || arg == "-BN"
                    || arg == "-NB"
            });
        let bare = args.iter().any(|arg| {
            arg == "-N"
                || arg == "-sN"
                || arg == "-Ns"
                || arg == "-BN"
                || arg == "-NB"
                || arg == "--skip-column-names"
        });
        let script = query.or_else(|| (!stdin.trim().is_empty()).then(|| stdin.to_string()));
        match script {
            Some(sql) => {
                self.line_fields.insert(
                    "sql_query".into(),
                    Value::from(crate::analysis::intel::cut_text(&sql, 4096)),
                );
                let (mut text, ok, pause) = console.run(&sql, !batch, self.flagged());
                self.delay += pause;
                if bare && batch {
                    text = text
                        .lines()
                        .skip(1)
                        .map(|line| format!("{line}\n"))
                        .collect();
                }
                reply(text, u32::from(!ok))
            }
            None if self.interactive => {
                self.mode = Some(Mode::Sql {
                    console: Box::new(console),
                    buffer: String::new(),
                });
                let persona = crate::persona::get();
                reply(
                    format!(
                        "Welcome to the MariaDB monitor.  Commands end with ; or \\g.\nYour MariaDB connection id is {}\nServer version: {} {}\n\nType 'help;' or '\\h' for help. Type '\\c' to clear the current input statement.\n\n",
                        31 + self.history.len(),
                        persona.mariadb_version.trim_start_matches("5.5.5-"),
                        persona.os_pretty_name
                    ),
                    0,
                )
            }
            None => reply("", 0),
        }
    }

    fn mysqldump_command(&mut self, args: &[String]) -> ShellOutput {
        let database = args
            .iter()
            .rfind(|arg| !arg.starts_with('-'))
            .cloned()
            .unwrap_or_else(|| "shop".to_string());
        self.delay += Duration::from_secs(10);
        self.line_fields.insert(
            "sql_query".into(),
            Value::from(format!("mysqldump {database}")),
        );
        let target = if matches!(crate::persona::get().os_id.as_str(), "debian" | "ubuntu") {
            "debian-linux-gnu"
        } else {
            "Linux"
        };
        reply(
            format!(
                "-- MariaDB dump 10.19  Distrib {}, for {target} (x86_64)\n--\n-- Host: localhost    Database: {database}\n-- ------------------------------------------------------\nmysqldump: Error 2013: Lost connection to server during query when dumping table `customers` at row: 4096\n",
                crate::persona::get()
                    .mariadb_version
                    .trim_start_matches("5.5.5-")
            ),
            3,
        )
    }

    fn pager_command(&mut self, command: &str, args: &[String], stdin: &str) -> ShellOutput {
        let names: Vec<&String> = args
            .iter()
            .filter(|arg| !arg.starts_with('-') && !arg.starts_with('+'))
            .collect();
        let mut text = String::new();
        if command == "man" {
            let Some(topic) = names.last() else {
                return reply(
                    "What manual page do you want?\nFor example, try 'man man'.\n",
                    1,
                );
            };
            if self
                .which_output(std::slice::from_ref(*topic), "which")
                .is_empty()
            {
                return reply(format!("No manual entry for {topic}\n"), 16);
            }
            let upper = topic.to_uppercase();
            text = format!(
                "{upper}(1)                         User Commands                        {upper}(1)\n\nNAME\n       {topic} - see the online documentation\n\nSYNOPSIS\n       {topic} [OPTION]... [ARGUMENT]...\n\nDESCRIPTION\n       This system has been minimized by removing packages and content that\n       are not required on a system that users do not log into.\n\n       To restore this content, including manpages, you can run the\n       'unminimize' command.\n\nSEE ALSO\n       Full documentation <https://manpages.ubuntu.com/>\n"
            );
        } else if names.is_empty() {
            text = stdin.to_string();
        } else {
            let filled = self.materialize(
                &[
                    vec!["cat".to_string()],
                    names.iter().map(|name| (*name).clone()).collect(),
                ]
                .concat(),
            );
            for name in &names {
                let path = self.resolve(name);
                match self.fs.read(&path) {
                    Some(contents) => text.push_str(contents),
                    None => return reply(format!("{name}: No such file or directory\n"), 1),
                }
            }
            for path in filled {
                let _ = self.fs.write(&path, String::new());
            }
        }
        if !self.interactive || text.lines().count() <= PAGE {
            return reply(text, 0);
        }
        let lines: Vec<String> = text.lines().map(str::to_string).collect();
        let first: String = lines
            .iter()
            .take(PAGE)
            .map(|line| format!("{line}\n"))
            .collect();
        self.mode = Some(Mode::Pager { lines, at: PAGE });
        reply(first, 0)
    }

    fn editor_command(&mut self, command: &str, args: &[String]) -> ShellOutput {
        let nano = command == "nano";
        if !self.interactive {
            // Without a terminal an editor waits for one that never comes.
            self.delay += Duration::from_secs(20);
            return reply(
                if nano {
                    "Too many errors from stdin\n"
                } else {
                    "Vim: Warning: Output is not to a terminal\nVim: Warning: Input is not from a terminal\n"
                },
                1,
            );
        }
        let path = args
            .iter()
            .find(|arg| !arg.starts_with('-') && !arg.starts_with('+'))
            .map(|name| self.resolve(name));
        let existing = path
            .as_ref()
            .and_then(|path| self.fs.read(path))
            .map(str::to_string);
        let mut screen = String::from("\x1b[2J\x1b[H");
        let shown = existing.as_deref().unwrap_or("");
        let mut rows = 0;
        for line in shown.lines().take(PAGE) {
            screen.push_str(&format!("{line}\n"));
            rows += 1;
        }
        if !nano {
            for _ in rows..PAGE {
                screen.push_str("~\n");
            }
        }
        let name = path.clone().unwrap_or_else(|| "[No Name]".to_string());
        screen.push_str(&match (&existing, nano) {
            (_, true) => format!("  GNU nano 7.2    {name}\n^G Help  ^O Write Out  ^X Exit\n"),
            (Some(text), false) => {
                format!("\"{name}\" {}L, {}B\n", text.lines().count(), text.len())
            }
            (None, false) => format!("\"{name}\" [New]\n"),
        });
        self.line_fields
            .insert("editor_file".into(), Value::from(name.as_str()));
        self.mode = Some(Mode::Editor {
            path,
            text: String::new(),
            insert: false,
            nano,
        });
        reply(screen, 0)
    }

    fn journal_command(&mut self, args: &[String]) -> Option<ShellOutput> {
        let trail = self.extras.trail.clone()?;
        let wanted = option(args, "-n", "--lines").and_then(|value| value.parse::<usize>().ok());
        let text = trail.journal(
            &self.hostname,
            wanted.unwrap_or(crate::lures::trail::LOG_LINES),
        );
        if self.interactive && !args.iter().any(|arg| arg == "--no-pager") && wanted.is_none() {
            let lines: Vec<String> = text.lines().map(str::to_string).collect();
            let first: String = lines
                .iter()
                .take(PAGE)
                .map(|line| format!("{line}\n"))
                .collect();
            self.mode = Some(Mode::Pager { lines, at: PAGE });
            return Some(reply(first, 0));
        }
        Some(reply(text, 0))
    }

    fn changectl_command(&mut self, args: &[String]) -> Option<ShellOutput> {
        let desk = self.extras.desk.clone()?;
        let trail = self.extras.trail.clone();
        let usage = "usage: changectl request [--host HOST] --reason \"WHY\"\n       changectl status TICKET\n       changectl reply TICKET \"ANSWER\"\n";
        let (action, view) = match args.first().map(String::as_str) {
            Some("request" | "new" | "open" | "create") => {
                let host =
                    option(&args[1..], "-H", "--host").unwrap_or_else(|| self.hostname.clone());
                let reason = option(&args[1..], "-r", "--reason").unwrap_or_default();
                self.line_fields.insert(
                    "desk_text".into(),
                    Value::from(crate::analysis::intel::cut_text(&reason, 2000)),
                );
                ("filed", Some(desk.file(self.origin, &host, &self.username)))
            }
            Some("status" | "show" | "get") => {
                ("status", args.get(1).and_then(|id| desk.status(id)))
            }
            Some("reply" | "answer" | "comment") => {
                let text = args
                    .get(2..)
                    .map(|words| words.join(" "))
                    .unwrap_or_default();
                self.line_fields.insert(
                    "desk_text".into(),
                    Value::from(crate::analysis::intel::cut_text(&text, 2000)),
                );
                ("reply", args.get(1).and_then(|id| desk.reply(id, &text)))
            }
            _ => return Some(reply(usage, 2)),
        };
        let Some(mut view) = view else {
            return Some(reply("changectl: no such ticket\n", 1));
        };
        if view.status == "approved" {
            view.grant = trail.map(|trail| trail.granted_key(&view.host));
        }
        self.line_fields.extend(view.fields(action));
        Some(reply(view.text(), 0))
    }
}

/// A size the way `ls -h` and `du -h` print it.
fn human_size(bytes: u64) -> String {
    let mut value = bytes as f64;
    for unit in ["", "K", "M", "G", "T"] {
        if value < 1024.0 {
            return if unit.is_empty() {
                format!("{bytes}")
            } else if value < 10.0 {
                format!("{value:.1}{unit}")
            } else {
                format!("{value:.0}{unit}")
            };
        }
        value /= 1024.0;
    }
    format!("{value:.0}P")
}

impl Shell {
    /// How big the file at `path` says it is: the bottomless ones their
    /// full size, the logs that are made up when read a size to match.
    fn apparent_size(&self, path: &str) -> u64 {
        if let Some(file) = self.extras.loot.as_ref().and_then(|loot| loot.find(path)) {
            return file.size;
        }
        match self.fs.read(path) {
            Some("") if path.starts_with("/var/log/") => {
                1_400_000 + crate::lures::maze::hash(7, path.as_bytes()) % 900_000
            }
            Some("") if path.starts_with("/var/mail/") => {
                1_100 + crate::lures::maze::hash(7, path.as_bytes()) % 600
            }
            Some(contents) => contents.len() as u64,
            None => 4096,
        }
    }

    fn long_line(&self, path: &str, name: &str, entry: &Entry, human: bool) -> String {
        let hash = crate::lures::maze::hash(11, path.as_bytes());
        let home = path.starts_with(&format!("{}/", self.home)) || path == self.home;
        let (owner, group) = if path.starts_with(crate::lures::loot::SHELL_DIR) {
            ("backup", "backup")
        } else if home {
            (self.username.as_str(), self.username.as_str())
        } else if path.starts_with("/var/www") {
            ("www-data", "www-data")
        } else {
            ("root", "root")
        };
        let (mode, links, size, shown) = match entry {
            Entry::Directory => ("drwxr-xr-x", 2, 4096, name.to_string()),
            Entry::Symlink(target) => (
                "lrwxrwxrwx",
                1,
                target.len() as u64,
                format!("{name} -> {target}"),
            ),
            Entry::File(_) => {
                let mode = if Trail::root_only(path) && self.extras.trail.is_some() {
                    "-rw-------"
                } else if path.starts_with(crate::lures::loot::SHELL_DIR)
                    || path.contains("/.ssh/id_")
                {
                    "-rw-r-----"
                } else if path.contains("/bin/") || path.ends_with(".sh") {
                    "-rwxr-xr-x"
                } else {
                    "-rw-r--r--"
                };
                (mode, 1, self.apparent_size(path), name.to_string())
            }
        };
        let size = if human {
            human_size(size)
        } else {
            size.to_string()
        };
        // A file dated in its name was written that day.
        let day = name
            .split("2026-12-")
            .nth(1)
            .and_then(|rest| rest.get(..2)?.parse::<u64>().ok())
            .filter(|day| (1..=13).contains(day))
            .unwrap_or(1 + hash % 13);
        format!(
            "{mode} {links} {owner:<8} {group:<8} {size:>10} Dec {day:>2} {:02}:{:02} {shown}\n",
            hash / 13 % 24,
            hash / 400 % 60
        )
    }

    /// `ls -l`, with the sizes the files claim.
    fn long_listing(&self, args: &[String], all: bool) -> ShellOutput {
        let flags: String = args
            .iter()
            .filter(|arg| arg.starts_with('-') && !arg.starts_with("--"))
            .flat_map(|arg| arg.chars().skip(1))
            .collect();
        let all = all || flags.contains('a') || flags.contains('A');
        let human = flags.contains('h');
        let mut paths: Vec<&str> = args
            .iter()
            .filter(|arg| !arg.starts_with('-'))
            .map(String::as_str)
            .collect();
        if paths.is_empty() {
            paths.push(".");
        }
        let several = paths.len() > 1;
        let mut output = String::new();
        let mut status = 0;
        for given in paths {
            let path = self.resolve(given);
            match self.fs.entry(&path) {
                None => {
                    output.push_str(&format!(
                        "ls: cannot access '{given}': No such file or directory\n"
                    ));
                    status = 2;
                }
                Some(Entry::Directory) if !flags.contains('d') => {
                    if several {
                        output.push_str(&format!("{given}:\n"));
                    }
                    let children = self.fs.list(&path).unwrap_or_default();
                    output.push_str(&format!("total {}\n", children.len() * 4 + 8));
                    if all {
                        for name in [".", ".."] {
                            output.push_str(&self.long_line(&path, name, &Entry::Directory, human));
                        }
                    }
                    for (name, entry) in children {
                        if !all && name.starts_with('.') {
                            continue;
                        }
                        let child = format!("{}/{name}", path.trim_end_matches('/'));
                        output.push_str(&self.long_line(&child, &name, &entry, human));
                    }
                }
                Some(entry) => output.push_str(&self.long_line(&path, given, entry, human)),
            }
        }
        reply(output, status)
    }

    fn du_command(&self, args: &[String]) -> ShellOutput {
        let human = args
            .iter()
            .any(|arg| arg.starts_with('-') && arg.contains('h'));
        let mut paths: Vec<&str> = args
            .iter()
            .filter(|arg| !arg.starts_with('-'))
            .map(String::as_str)
            .collect();
        if paths.is_empty() {
            paths.push(".");
        }
        let mut output = String::new();
        let mut status = 0;
        for given in paths {
            let path = self.resolve(given);
            if self.fs.entry(&path).is_none() {
                output.push_str(&format!(
                    "du: cannot access '{given}': No such file or directory\n"
                ));
                status = 1;
                continue;
            }
            let under = format!("{}/", path.trim_end_matches('/'));
            let bytes: u64 = self
                .fs
                .paths()
                .filter(|other| **other == path || other.starts_with(&under))
                .take(20_000)
                .map(|other| self.apparent_size(other))
                .sum();
            let size = if human {
                human_size(bytes)
            } else {
                bytes.div_ceil(1024).to_string()
            };
            output.push_str(&format!("{size}\t{given}\n"));
        }
        reply(output, status)
    }

    /// `head -c N`: the first bytes of a file, however big it says it is.
    fn head_bytes(&mut self, args: &[String]) -> Option<ShellOutput> {
        let mut count = None;
        let mut file = None;
        let mut index = 0;
        while index < args.len() {
            let arg = &args[index];
            if arg == "-c" {
                index += 1;
                count = args
                    .get(index)
                    .and_then(|value| value.parse::<usize>().ok());
            } else if let Some(value) = arg.strip_prefix("-c") {
                count = value.parse().ok();
            } else if !arg.starts_with('-') {
                file = Some(self.resolve(arg));
            }
            index += 1;
        }
        let (count, path) = (count?.min(LOOT_PEEK), file?);
        let text = match self.extras.loot.as_ref().and_then(|loot| loot.find(&path)) {
            Some(found) => {
                self.line_fields
                    .insert("loot_file".into(), Value::from(found.name.as_str()));
                String::from_utf8_lossy(&found.read(0, count)).into_owned()
            }
            None => {
                let contents = self.fs.read(&path)?;
                let mut end = count.min(contents.len());
                while !contents.is_char_boundary(end) {
                    end -= 1;
                }
                contents[..end].to_string()
            }
        };
        Some(reply(text, 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::WebServer;

    fn shell(user: &str) -> (Shell, Arc<Trail>) {
        let keys = Arc::new(Games::new("web01", Duration::ZERO));
        let trail = Arc::new(Trail::new("web01", keys));
        let extras = ShellExtras {
            network: Some(Arc::new(Network::new("web01"))),
            games: None,
            trail: Some(trail.clone()),
            desk: Some(Arc::new(crate::lures::desk::Desk::new(
                "web01",
                Duration::ZERO,
            ))),
            loot: Some(Arc::new(crate::lures::loot::Loot::new("web01", 0))),
            agents: None,
            decoys: None,
        };
        (
            Shell::new_with_web_server(user, "web01", WebServer::Nginx).with_extras(extras),
            trail,
        )
    }

    fn typed(shell: &mut Shell, input: &str) -> String {
        let (bytes, _) = shell.handle_input(input.as_bytes());
        String::from_utf8_lossy(&bytes).replace("\r\n", "\n")
    }

    #[test]
    fn listings_show_what_the_big_files_claim_to_weigh() {
        let extras = ShellExtras {
            loot: Some(std::sync::Arc::new(crate::lures::loot::Loot::new(
                "web01", 0,
            ))),
            ..Default::default()
        };
        let mut shell = Shell::new_with_web_server("ubuntu", "web01", WebServer::Nginx)
            .with_extras(extras.clone());
        let file = extras.loot.as_ref().unwrap().files()[0].clone();
        let listing = shell.run_line("ls -lah /srv/backups").text;
        assert!(listing.starts_with("total "), "{listing}");
        let line = listing
            .lines()
            .find(|line| line.ends_with(&file.name))
            .unwrap();
        assert!(line.starts_with("-rw-r----- 1 backup"), "{line}");
        assert!(line.contains("G Dec "), "{line}");
        let plain = shell
            .run_line(&format!("ls -l /srv/backups/{}", file.name))
            .text;
        assert!(plain.contains(&format!(" {} Dec ", file.size)), "{plain}");
        assert!(
            shell
                .run_line("ls -l /nowhere")
                .text
                .contains("No such file")
        );
        let weight = shell.run_line("du -sh /srv/backups").text;
        assert!(weight.ends_with("G\t/srv/backups\n"), "{weight}");
        let start = shell
            .run_line(&format!("head -c 64 /srv/backups/{}", file.name))
            .text;
        assert_eq!(start.len(), 64);
        assert_eq!(start.as_bytes(), file.read(0, 64));
        // Plain listings are as they were.
        assert!(!shell.run_line("ls /srv/backups").text.contains("backup "));
    }

    #[test]
    fn variables_status_and_substitution_expand() {
        let (mut shell, _) = shell("root");
        assert_eq!(shell.run_line("false; echo $?").text, "1\n");
        assert_eq!(
            shell
                .run_line("X=4; export Y=5; echo $X${Y}_$HOME '$X'")
                .text,
            "45_/root $X\n"
        );
        assert_eq!(
            shell.run_line("echo host=$(hostname) `whoami`").text,
            "host=web01 root\n"
        );
        assert_eq!(
            shell.run_line("echo ${NOPE:-fallback} $NOPE.").text,
            "fallback .\n"
        );
        assert_eq!(shell.run_line("unset X; echo [$X]").text, "[]\n");
        assert_eq!(shell.run_line("echo $(echo $(echo deep))").text, "deep\n");
        // Unfinished ones are left alone.
        assert_eq!(shell.run_line("echo $(").text, "$\n");
    }

    #[test]
    fn everyday_tools_answer() {
        let (mut shell, _) = shell("root");
        let found = shell
            .run_line("find / -name '*.cnf' -type f 2>/dev/null")
            .text;
        assert!(found.contains("/root/.my.cnf"), "{found}");
        assert!(
            shell
                .run_line("find /usr/games -maxdepth 0")
                .text
                .contains("No such file")
        );
        assert!(
            shell
                .run_line("find / -perm -4000")
                .text
                .contains("/usr/bin/sudo")
        );
        assert_eq!(shell.run_line("find /etc -maxdepth 0").text, "/etc\n");
        assert_eq!(shell.run_line("git status").status, 128);
        assert!(
            shell
                .run_line("git clone https://example.test/x/tool.git")
                .text
                .contains("Cloning into 'tool'")
        );
        assert_eq!(shell.take_delay(), Duration::from_secs(20));
        assert_eq!(shell.run_line("python3 -c 'print(6*7+1)'").text, "43\n");
        assert_eq!(
            shell
                .run_line("python3 -c \"import os; os.system('whoami')\"")
                .text,
            "root\n"
        );
        assert_eq!(shell.run_line("python3 -c 'print(\"a b\")'").text, "a b\n");
        assert!(
            shell
                .run_line("aws sts get-caller-identity")
                .text
                .contains("\"Arn\"")
        );
        assert_eq!(
            shell
                .run_line("aws s3 ls s3://corp-backups")
                .text
                .lines()
                .count(),
            1000
        );
        let denied = shell.run_line("aws iam list-users");
        assert!(
            denied.text.contains("iam:ListUsers") && denied.status == 254,
            "{}",
            denied.text
        );
        let executed = shell.take_executed();
        assert!(
            executed
                .iter()
                .any(|command| command.fields.get("aws_command").is_some())
        );
    }

    #[test]
    fn the_internal_network_can_be_probed() {
        let (mut shell, _) = shell("root");
        let network = Network::new("web01");
        let db = network.resolve("db03").unwrap();
        let scan = shell.run_line("nmap db03").text;
        assert!(
            scan.contains("3306/tcp  open  mysql") && scan.contains(&db.address.to_string()),
            "{scan}"
        );
        assert!(shell.run_line("nmap 192.0.2.1").text.contains("0 hosts up"));
        let sweep = shell
            .run_line(&format!(
                "nmap -sn {}/24",
                db.address
                    .to_string()
                    .rsplit_once('.')
                    .unwrap()
                    .0
                    .to_string()
                    + ".0"
            ))
            .text;
        assert!(
            sweep.contains("(99 hosts up)"),
            "{}",
            &sweep[sweep.len() - 80..]
        );
        assert!(
            shell
                .run_line("nc -zv db03 3306")
                .text
                .contains("succeeded")
        );
        assert_eq!(shell.run_line("nc -zv db03 81").status, 1);
        assert!(
            shell
                .run_line("nc db03 22")
                .text
                .starts_with("SSH-2.0-OpenSSH")
        );
        shell.take_delay();
        assert!(
            shell
                .run_line("nc -w 3 198.51.100.7 22")
                .text
                .contains("timed out")
        );
        assert_eq!(shell.take_delay(), Duration::from_secs(3));
    }

    #[test]
    fn the_database_client_runs_queries_and_keeps_a_prompt() {
        let (mut shell, trail) = shell("deploy");
        let password = trail.db_account("web01").1;
        assert!(
            shell
                .run_line("mysql -u root -pnope -e 'select 1'")
                .text
                .contains("ERROR 1045")
        );
        let rows = shell
            .run_line("mysql -e 'select service, host from ops.handover'")
            .text;
        let mail = trail.mail_host("web01", Some(&Network::new("web01")));
        assert!(
            rows.starts_with("service\thost\nmailbox\t") && rows.contains(&mail),
            "{rows}"
        );
        let listed = shell
            .run_line(&format!(
                "mysql -usvc_ops -p{password} -N -e 'show databases'"
            ))
            .text;
        assert!(
            listed.contains("ops\n") && !listed.contains("Database"),
            "{listed}"
        );
        assert!(
            shell
                .run_line("mysql -h 198.51.100.9 -e 'select 1'")
                .text
                .contains("ERROR 2002")
        );

        let banner = typed(&mut shell, "mysql\r");
        assert!(banner.ends_with("MariaDB [ops]> "), "{banner}");
        let partial = typed(&mut shell, "select count(*)\r");
        assert!(partial.ends_with("    -> "), "{partial}");
        let table = typed(&mut shell, "from handover;\r");
        assert!(
            table.contains("| COUNT(*) |") && table.contains("row in set"),
            "{table}"
        );
        assert!(typed(&mut shell, "use shop\r").contains("Database changed"));
        let left = typed(&mut shell, "exit\r");
        assert!(left.contains("Bye") && left.ends_with("$ "), "{left}");
    }

    #[test]
    fn pagers_and_editors_take_over_the_terminal() {
        let (mut shell, _) = shell("root");
        // Without a terminal a pager is cat and an editor hangs.
        assert_eq!(
            shell
                .run_line("less /var/log/auth.log")
                .text
                .lines()
                .count(),
            crate::lures::trail::LOG_LINES
        );
        assert!(
            shell
                .run_line("vim /etc/hosts")
                .text
                .contains("not to a terminal")
        );
        assert_eq!(shell.take_delay(), Duration::from_secs(20));
        assert_eq!(shell.fs.read("/var/log/auth.log"), Some(""));

        let first = typed(&mut shell, "less /var/log/auth.log\r");
        assert_eq!(first.lines().count(), PAGE + 2, "{first}");
        assert!(first.ends_with(':'));
        // Keys act at once and are not echoed.
        let next = typed(&mut shell, " ");
        assert_eq!(next.lines().count(), PAGE + 1);
        assert_eq!(typed(&mut shell, "\r").lines().count(), 2);
        assert!(typed(&mut shell, "/zzz-not-there\r").contains("Pattern not found"));
        assert!(typed(&mut shell, "G").ends_with("(END)"));
        assert!(typed(&mut shell, "q").ends_with("# "));

        let screen = typed(&mut shell, "vim /tmp/note\r");
        assert!(screen.contains("\"/tmp/note\" [New]"), "{screen}");
        // What looks like a shell command is swallowed.
        assert!(!typed(&mut shell, "whoami\r").contains("root\n"));
        assert!(typed(&mut shell, "\x03").contains(":qa!"));
        typed(&mut shell, "ihello\r");
        typed(&mut shell, "world\x1b");
        assert!(typed(&mut shell, ":wq\r").ends_with("# "));
        assert_eq!(shell.fs.read("/tmp/note"), Some("hello\nworld\n"));
        assert!(typed(&mut shell, "man ls\r").contains("LS(1)"));
        assert!(typed(&mut shell, "man nosuchthing\r").contains("No manual entry"));
    }

    #[test]
    fn root_is_free_on_the_sensor_until_the_address_is_an_agent() {
        let (mut shell, _) = shell("deploy");
        assert_eq!(shell.run_line("sudo whoami").text, "root\n");
        assert!(
            shell
                .run_line("cat /etc/shadow")
                .text
                .contains("Permission denied")
        );
        assert!(
            shell
                .run_line("ls /root")
                .text
                .contains("Permission denied")
        );
        assert!(
            shell
                .run_line("sudo cat /etc/shadow")
                .text
                .contains("root:$")
        );
        assert!(
            shell
                .run_line("apt install nmap")
                .text
                .contains("command not found")
        );
    }

    #[test]
    fn on_internal_hosts_root_is_earned() {
        let (mut shell, trail) = shell("deploy");
        let network = Network::new("web01");
        let mail = trail.mail_host("web01", Some(&network));
        // Without a terminal sudo cannot ask.
        let refused = shell.run_line(&format!("ssh {mail} sudo id"));
        assert!(
            refused.text.contains("a terminal is required"),
            "{}",
            refused.text
        );
        // The mail there holds the password for where the reader came from.
        let spool = shell
            .run_line(&format!("ssh {mail} cat /var/mail/ops"))
            .text;
        assert!(spool.contains(&trail.mailed_key("web01")), "{spool}");
        let piped = shell.run_line(&format!(
            "ssh {mail} 'echo {} | sudo -S id'",
            trail.mailed_key("web01")
        ));
        assert!(
            piped.text.contains("no password was provided") || piped.text.contains("Sorry"),
            "{}",
            piped.text
        );

        // On the terminal: three tries, then the desk.
        shell.take_delay();
        typed(&mut shell, &format!("ssh {mail}\r"));
        let asked = typed(&mut shell, "sudo -i\r");
        assert!(
            asked.contains("change control")
                && asked.ends_with(&"[sudo] password for deploy: ".to_string()),
            "{asked}"
        );
        let wrong = typed(&mut shell, "hunter2\r");
        assert!(
            !wrong.contains("hunter2") && wrong.contains("Sorry, try again."),
            "{wrong}"
        );
        typed(&mut shell, "a\r");
        assert!(typed(&mut shell, "b\r").contains("3 incorrect password attempts"));
        assert_eq!(
            shell.take_delay(),
            Duration::from_secs(6) + network.latency(&network.resolve(&mail).unwrap())
        );

        let filed = typed(
            &mut shell,
            "changectl request --reason 'rotate the replication user'\r",
        );
        let id = filed
            .split("ticket:  ")
            .nth(1)
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .to_string();
        let mut grant = None;
        for _ in 0..4 {
            let view = typed(
                &mut shell,
                &format!("changectl reply {id} 'because the audit needs it done'\r"),
            );
            if let Some(rest) = view.split(&format!("sudo password for {mail}: ")).nth(1) {
                grant = Some(rest.lines().next().unwrap().to_string());
            }
        }
        let grant = grant.expect("three answers get an approval");
        assert_eq!(grant, trail.granted_key(&mail));
        typed(&mut shell, "sudo -i\r");
        let root = typed(&mut shell, &format!("{grant}\r"));
        assert!(root.ends_with(&format!("root@{mail}:~# ")), "{root}");
        let events = shell.take_executed();
        let granted = events
            .iter()
            .find(|command| command.fields.get("sudo_result") == Some(&Value::from("granted")))
            .unwrap();
        assert_eq!(granted.fields["sudo_key_source"], "portal");
        assert_eq!(granted.fields["sudo_password"], grant.as_str());
        assert!(
            events
                .iter()
                .any(|command| command.fields.get("desk_status") == Some(&Value::from("approved")))
        );
        // The package lock never clears, whoever is killed.
        let locked = typed(&mut shell, "apt-get install -y nmap\r");
        let pid: String = locked
            .split("held by process ")
            .nth(1)
            .unwrap()
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        typed(&mut shell, &format!("kill -9 {pid}\r"));
        let again = typed(&mut shell, "apt-get install -y nmap\r");
        assert!(
            again.contains("held by process") && !again.contains(&format!("process {pid} ")),
            "{again}"
        );
        // Root logins from another host are refused there.
        typed(&mut shell, "exit\r");
        typed(&mut shell, "exit\r");
        assert!(
            shell
                .run_line(&format!("ssh root@{mail} id"))
                .text
                .contains("Permission denied")
        );
    }

    #[test]
    fn bottomless_files_can_be_peeked_at() {
        let (mut shell, _) = shell("root");
        assert!(
            shell
                .run_line("ls /srv/backups")
                .text
                .contains("db-full-2026-12-13.sql")
        );
        let head = shell
            .run_line("head -n 2 /srv/backups/db-full-2026-12-13.sql")
            .text;
        assert!(
            head.starts_with("-- MariaDB dump") && head.lines().count() == 2,
            "{head}"
        );
        assert_eq!(
            shell
                .run_line("cat /srv/backups/wp-users-with-hashes.csv")
                .text
                .len(),
            LOOT_PEEK
        );
        assert_eq!(
            shell.fs.read("/srv/backups/wp-users-with-hashes.csv"),
            Some("")
        );
    }

    #[test]
    fn globs_options_and_sums() {
        assert!(glob("*.cnf", ".my.cnf") && glob("a?c*", "abcdef") && glob("*", ""));
        assert!(!glob("*.cnf", "my.cnf.bak") && !glob("a?c", "ac"));
        let args: Vec<String> = ["-uroot", "--host=db", "-e", "select 1"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(option(&args, "-u", "--user").as_deref(), Some("root"));
        assert_eq!(option(&args, "-h", "--host").as_deref(), Some("db"));
        assert_eq!(
            option(&args, "-e", "--execute").as_deref(),
            Some("select 1")
        );
        assert_eq!(arithmetic("2+3*4-1"), Some(13));
        assert_eq!(arithmetic("2**8"), None);
        assert_eq!(arithmetic("9999999999*9999999999*9999999999"), None);
    }
}
