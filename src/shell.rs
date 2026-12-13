use crate::config::WebServer;
use crate::fs::{Entry, FakeFs};
use crate::gpu::{self, FakeGpu};
use crate::injection::{self, Injected, Injector, Placement, Submission};
use crate::persona;
use crate::procs;
use serde_json::{Map, Value};
use std::net::SocketAddr;
use std::sync::Arc;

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
    Pipe,
    Redirect,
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
    input: String,
    escape: bool,
    ended: bool,
    canary: Option<Canary>,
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
        } else {
            format!("/home/{username}")
        };
        let current_persona = persona::get();
        let mut fs = FakeFs::for_web_server_with_persona(web_server, current_persona);
        let gpu = gpu::get().cloned();
        if let Some(gpu) = &gpu {
            fs.add_gpu(gpu);
        }
        let _ = fs.write("/etc/hostname", format!("{hostname}\n"));
        if username != "root" && username != "ubuntu" {
            let _ = fs.mkdir(&home);
        }
        Self {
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
                ("USER".into(), username),
            ],
            history: Vec::new(),
            executed: Vec::new(),
            input: String::new(),
            escape: false,
            ended: false,
            canary: None,
        }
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
        format!(
            "Welcome to {} (GNU/Linux {} x86_64)\r\n\r\n{notice}{}",
            persona::get().os_pretty_name,
            persona::get().kernel,
            self.prompt()
        )
    }

    pub fn run_line(&mut self, line: &str) -> ShellOutput {
        let line = line.trim();
        if line.is_empty() {
            return ShellOutput {
                text: String::new(),
                exit: false,
                status: 0,
            };
        }
        let cwd = self.cwd.clone();
        self.history.push(line.to_string());
        let tokens = tokenize(line);
        let mut words = Vec::new();
        let mut output = String::new();
        let mut input = String::new();
        let mut status = 0;
        let mut exit = false;
        let mut connector = None;
        let mut redirect = None;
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
                        Some(Token::Word(path)) => redirect = Some(path.clone()),
                        _ => {
                            output.push_str("bash: syntax error near unexpected token `newline'\n");
                            status = 2;
                        }
                    }
                }
                Some(Token::Operator(_)) | None => {
                    if !words.is_empty() {
                        let skip = connector == Some(Operator::And) && status != 0;
                        if !skip {
                            let result = self.run_command(&words, &input);
                            status = result.status;
                            exit = result.exit;
                            if let Some(path) = redirect.take() {
                                let path = self.resolve(&path);
                                if let Err(error) = self.fs.write(&path, result.text.clone()) {
                                    output.push_str(&format!("bash: {}: {}\n", path, error));
                                    status = 1;
                                }
                                input.clear();
                            } else if matches!(token, Some(Token::Operator(Operator::Pipe))) {
                                input = result.text;
                            } else {
                                output.push_str(&result.text);
                                input.clear();
                            }
                        }
                        words.clear();
                    }
                    if let Some(Token::Operator(operator)) = token
                        && *operator != Operator::Redirect
                    {
                        connector = Some(*operator);
                    }
                }
            }
            index += 1;
        }
        if exit {
            self.ended = true;
        }
        let (injected, injection_hit) = self.canary.as_mut().map_or((Vec::new(), None), |canary| {
            (std::mem::take(&mut canary.injected), canary.hit.take())
        });
        self.executed.push(ExecutedCommand {
            line: line.to_string(),
            cwd,
            status,
            injected,
            injection_hit,
        });
        ShellOutput {
            text: output,
            exit,
            status,
        }
    }

    pub fn take_executed(&mut self) -> Vec<ExecutedCommand> {
        std::mem::take(&mut self.executed)
    }

    pub fn handle_input(&mut self, data: &[u8]) -> (Vec<u8>, bool) {
        let mut response = Vec::new();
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
            match byte {
                0x1b => self.escape = true,
                b'\r' | b'\n' => {
                    response.extend_from_slice(b"\r\n");
                    let line = std::mem::take(&mut self.input);
                    let result = self.run_line(&line);
                    response.extend_from_slice(&to_terminal_bytes(&result.text));
                    if result.exit {
                        return (response, true);
                    }
                    response.extend_from_slice(self.prompt().as_bytes());
                }
                0x03 => {
                    self.input.clear();
                    response.extend_from_slice(b"^C\r\n");
                    response.extend_from_slice(self.prompt().as_bytes());
                }
                0x04 => {
                    if self.input.is_empty() {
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
                    self.input.push(char::from(byte));
                    response.push(byte);
                }
                _ => {}
            }
        }
        (response, self.ended)
    }

    fn resolve(&self, path: &str) -> String {
        self.fs.resolve(&self.cwd, path, &self.home)
    }

    fn run_command(&mut self, args: &[String], stdin: &str) -> ShellOutput {
        if let Some(output) = self.run_canary_command(args) {
            return output;
        }
        let command = args[0].as_str();
        let mut output = String::new();
        let mut status = 0;
        match command {
            "pwd" => output.push_str(&format!("{}\n", self.cwd)),
            "whoami" => output.push_str(&format!("{}\n", self.username)),
            "id" => {
                let (uid, group) = if self.username == "root" { (0, "root") } else { (1000, "ubuntu") };
                output.push_str(&format!("uid={}({}) gid={}({}) groups={}({})\n", uid, self.username, uid, group, uid, group));
            }
            "hostname" => output.push_str(&format!("{}\n", self.hostname)),
            "uname" => {
                let current_persona = persona::get();
                let result = if args.iter().any(|arg| arg == "-a") {
                    format!("Linux {} {} #1-{} SMP PREEMPT_DYNAMIC x86_64 x86_64 x86_64 GNU/Linux\n", self.hostname, current_persona.kernel, current_persona.os_name)
                } else if args.iter().any(|arg| arg == "-r") {
                    format!("{}\n", current_persona.kernel)
                } else {
                    "Linux\n".to_string()
                };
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
            "echo" => {
                let mut values = args[1..].to_vec();
                let newline = !values.iter().any(|arg| arg == "-n");
                values.retain(|arg| arg != "-n");
                output.push_str(&values.join(" "));
                if newline { output.push('\n'); }
            }
            "ps" => {
                output.push_str(&if args.iter().any(|arg| arg == "-ef" || arg == "-e" || arg == "-f") {
                    procs::ps_ef_for(self.web_server)
                } else {
                    procs::ps_aux_for(self.web_server)
                });
            }
            "top" => output.push_str(&format!("top - 08:31:02 up 12 days,  3:14,  1 user,  load average: 0.02, 0.04, 0.01\n{}", procs::ps_aux_for(self.web_server))),
            "uptime" => output.push_str(" 08:31:02 up 12 days,  3:14,  1 user,  load average: 0.02, 0.04, 0.01\n"),
            "w" => output.push_str(" 08:31:02 up 12 days,  3:14,  1 user,  load average: 0.02, 0.04, 0.01\nUSER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\nubuntu   pts/0    192.0.2.10       08:30    0.00s  0.02s  0.00s -bash\n"),
            "free" => output.push_str(if self.gpu.is_some() {
                "               total        used        free      shared  buff/cache   available\nMem:       536870912   66870912  395000000        12000   75100000   470000000\nSwap:              0           0           0\n"
            } else {
                "               total        used        free      shared  buff/cache   available\nMem:         2048000      594000      712000        12000      742000     1430000\nSwap:              0           0           0\n"
            }),
            "nvidia-smi" => match &self.gpu {
                Some(gpu) => output.push_str(&gpu.nvidia_smi(&args[1..])),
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
            "df" => output.push_str("Filesystem     1K-blocks    Used Available Use% Mounted on\n/dev/vda1        8123456 234567   7468889   4% /\ntmpfs            1024000      0   1024000   0% /dev/shm\n"),
            "ifconfig" | "ip" => output.push_str("lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n        inet 127.0.0.1  netmask 255.0.0.0\neth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 192.0.2.25  netmask 255.255.255.0  broadcast 192.0.2.255\n"),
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
            "wget" | "curl" => output.push_str(&format!("{}: simulated network request (no external connection made)\n", command)),
            "sudo" => output.push_str(&format!("{} is not in the sudoers file.  This incident will be reported.\n", self.username)),
            "clear" => output.push_str("\x1b[2J\x1b[H"),
            "exit" | "logout" => return ShellOutput { text: String::from("logout\n"), exit: true, status: 0 },
            "true" => {}
            "false" => status = 1,
            "" => {}
            _ => {
                output.push_str(&format!("bash: {}: command not found\n", command));
                status = 127;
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
}

fn tokenize(input: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut word = String::new();
    let mut chars = input.chars().peekable();
    let mut quote = None;
    while let Some(ch) = chars.next() {
        match (quote, ch) {
            (Some(current), ch) if current == ch => quote = None,
            (Some(_), '\\') => {
                if let Some(next) = chars.next() {
                    word.push(next);
                }
            }
            (Some(_), ch) => word.push(ch),
            (None, '\'' | '"') => quote = Some(ch),
            (None, '\\') => {
                if let Some(next) = chars.next() {
                    word.push(next);
                }
            }
            (None, ';') => push_operator(&mut tokens, &mut word, Operator::Sequence),
            (None, '|') => push_operator(&mut tokens, &mut word, Operator::Pipe),
            (None, '>') => push_operator(&mut tokens, &mut word, Operator::Redirect),
            (None, '&') if chars.peek() == Some(&'&') => {
                chars.next();
                push_operator(&mut tokens, &mut word, Operator::And);
            }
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

#[cfg(test)]
mod tests {
    use super::Shell;
    use crate::config::WebServer;
    use crate::gpu::FakeGpu;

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
        use crate::injection::{InjectionConfig, Injector};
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
                },
                super::ExecutedCommand {
                    line: "cat missing-file".into(),
                    cwd: "/tmp".into(),
                    status: 1,
                    injected: Vec::new(),
                    injection_hit: None,
                },
            ]
        );
        assert!(shell.take_executed().is_empty());
    }
}
