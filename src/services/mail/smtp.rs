//! A Postfix-like ESMTP honeypot. It accepts mail for any recipient (an apparent
//! open relay), offers STARTTLS and AUTH PLAIN/LOGIN, and records every command,
//! credential and message body. Nothing is ever delivered.

use crate::persona;
use crate::services::mail::{
    self, LineError, MailSettings, auth_fields, base_fields, base64_decode, header_value,
    insert_body_fields, read_line, sasl_plain,
};
use rand::RngExt;
use serde_json::{Map, Value};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

const MAX_COMMAND_LINE: usize = 4096;
pub const MAX_MESSAGE_SIZE: usize = 1024 * 1024;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_RECIPIENTS: usize = 100;
const MAX_MESSAGES: usize = 10;
const MAX_ERRORS: usize = 20;

/// Which Postfix `master.cf` service a listener emulates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Port 25: STARTTLS offered, mail accepted for anyone (open relay).
    Smtp,
    /// Port 587: STARTTLS offered, relaying only after AUTH.
    Submission,
    /// Port 465: implicit TLS, relaying only after AUTH.
    Smtps,
}

impl Mode {
    pub(crate) fn service(self) -> &'static str {
        match self {
            Self::Smtp => "smtp",
            Self::Submission => "submission",
            Self::Smtps => "smtps",
        }
    }

    fn requires_auth(self) -> bool {
        self != Self::Smtp
    }
}

/// Serves one SMTP flavour. `Mode::Smtps` requires a TLS configuration; the
/// other modes offer STARTTLS when one is given.
pub async fn serve(
    listener: TcpListener,
    settings: MailSettings,
    tls_config: Option<Arc<rustls::ServerConfig>>,
    mode: Mode,
) -> io::Result<()> {
    let address = listener.local_addr()?;
    let acceptor = tls_config.map(TlsAcceptor::from);
    if mode == Mode::Smtps && acceptor.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SMTPS requires a TLS configuration",
        ));
    }
    log::info!(
        "{} honeypot listening on {address}",
        mode.service().to_ascii_uppercase()
    );
    loop {
        let (stream, peer) = listener.accept().await?;
        crate::rotation::note_accept(&stream);
        let Some(stream) = crate::central::admit(&settings.events, mode.service(), stream, peer)
        else {
            continue;
        };
        let settings = settings.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(crate::persona::inherit(async move {
            if let Err(error) = handle_connection(stream, peer, settings, acceptor, mode).await {
                log::debug!("{} connection from {peer} ended: {error}", mode.service());
            }
        }));
    }
}

struct Session {
    settings: MailSettings,
    peer: SocketAddr,
    mode: Mode,
    tls: bool,
    sni: Option<String>,
    helo: Option<String>,
    auth_user: Option<String>,
    mail_from: Option<String>,
    rcpt_to: Vec<String>,
    messages: usize,
    errors: usize,
}

impl Session {
    fn fields(&self) -> Map<String, Value> {
        let mut fields = base_fields(self.mode.service(), self.tls);
        if let Some(helo) = &self.helo {
            fields.insert("helo".into(), Value::String(helo.clone()));
        }
        if let Some(sni) = &self.sni {
            fields.insert("sni".into(), Value::String(sni.clone()));
        }
        fields
    }

    fn record(&self, kind: &str, detail: Option<&str>, extra: Map<String, Value>) {
        let mut fields = self.fields();
        fields.extend(extra);
        self.settings.events.record_with(
            kind,
            &self.peer.to_string(),
            self.auth_user.as_deref(),
            detail,
            fields,
        );
    }

    fn reset_transaction(&mut self) {
        self.mail_from = None;
        self.rcpt_to.clear();
    }
}

enum Flow {
    Continue,
    Close,
    StartTls,
}

pub(crate) async fn handle_connection<S>(
    stream: S,
    peer: SocketAddr,
    settings: MailSettings,
    acceptor: Option<TlsAcceptor>,
    mode: Mode,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    persona::jitter().await;
    let mut session = Session {
        settings,
        peer,
        mode,
        tls: false,
        sni: None,
        helo: None,
        auth_user: None,
        mail_from: None,
        rcpt_to: Vec::new(),
        messages: 0,
        errors: 0,
    };
    session.record("smtp_connect", None, Map::new());
    let result = async {
        if mode == Mode::Smtps {
            let Some(acceptor) = acceptor else {
                return Ok(());
            };
            let stream = acceptor.accept(stream).await?;
            session.tls = true;
            session.sni = stream.get_ref().1.server_name().map(str::to_string);
            run(stream, &mut session, false, true).await?;
            return Ok(());
        }
        let upgraded = run(stream, &mut session, acceptor.is_some(), true).await?;
        if let (Some(stream), Some(acceptor)) = (upgraded, acceptor) {
            let stream = acceptor.accept(stream).await?;
            session.tls = true;
            session.sni = stream.get_ref().1.server_name().map(str::to_string);
            // RFC 3207: forget everything learned before the TLS negotiation.
            session.helo = None;
            session.reset_transaction();
            session.record("smtp_starttls", None, Map::new());
            run(stream, &mut session, false, false).await?;
        }
        Ok(())
    }
    .await;
    session.record("smtp_disconnect", None, Map::new());
    result
}

/// Runs the command loop. Returns the raw stream when the client issued STARTTLS;
/// any input pipelined after STARTTLS is discarded with the buffer.
async fn run<S>(
    stream: S,
    session: &mut Session,
    starttls: bool,
    greet: bool,
) -> io::Result<Option<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(stream);
    let host = session.settings.hostname.clone();
    if greet {
        reply(
            &mut reader,
            &format!(
                "220 {host} ESMTP Postfix{}",
                persona::get().mail_tag_suffix()
            ),
        )
        .await?;
    }
    loop {
        let Some(line) = next_line(&mut reader, &host).await? else {
            return Ok(None);
        };
        let line = String::from_utf8_lossy(&line).into_owned();
        match command(&mut reader, session, &line, starttls).await? {
            Flow::Continue => {}
            Flow::Close => return Ok(None),
            Flow::StartTls => return Ok(Some(reader.into_inner())),
        }
        if session.errors >= MAX_ERRORS {
            reply(
                &mut reader,
                &format!("421 4.7.0 {host} Error: too many errors"),
            )
            .await?;
            return Ok(None);
        }
    }
}

async fn next_line<S>(reader: &mut BufReader<S>, host: &str) -> io::Result<Option<Vec<u8>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match timeout(COMMAND_TIMEOUT, read_line(reader, MAX_COMMAND_LINE)).await {
        Err(_) => {
            reply(reader, &format!("421 4.4.2 {host} Error: timeout exceeded")).await?;
            Ok(None)
        }
        Ok(Err(LineError::TooLong)) => {
            reply(reader, "500 5.5.0 Error: line too long").await?;
            Ok(None)
        }
        Ok(Err(LineError::Io(error))) => Err(error),
        Ok(Ok(line)) => Ok(line),
    }
}

async fn reply<S>(reader: &mut BufReader<S>, text: &str) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let stream = reader.get_mut();
    stream.write_all(text.as_bytes()).await?;
    stream.write_all(b"\r\n").await?;
    stream.flush().await
}

async fn command<S>(
    reader: &mut BufReader<S>,
    session: &mut Session,
    line: &str,
    starttls: bool,
) -> io::Result<Flow>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (verb, arg) = line
        .trim_end()
        .split_once(' ')
        .map_or((line.trim_end(), ""), |(verb, arg)| (verb, arg.trim()));
    let verb = verb.to_ascii_uppercase();
    if verb != "AUTH" {
        let fields = Map::from_iter([("command".to_string(), Value::String(line.into()))]);
        session.record("smtp_command", Some(line), fields);
    }
    let host = session.settings.hostname.clone();
    let response = match verb.as_str() {
        "HELO" | "EHLO" if arg.is_empty() => {
            session.errors += 1;
            format!("501 Syntax: {verb} hostname")
        }
        "HELO" => {
            session.helo = Some(arg.to_string());
            session.reset_transaction();
            format!("250 {host}")
        }
        "EHLO" => {
            session.helo = Some(arg.to_string());
            session.reset_transaction();
            let mut lines = vec![
                host.clone(),
                "PIPELINING".into(),
                format!("SIZE {MAX_MESSAGE_SIZE}"),
                "VRFY".into(),
                "ETRN".into(),
            ];
            if starttls && !session.tls {
                lines.push("STARTTLS".into());
            }
            lines.extend(
                [
                    "AUTH PLAIN LOGIN",
                    "ENHANCEDSTATUSCODES",
                    "8BITMIME",
                    "DSN",
                    "SMTPUTF8",
                ]
                .map(String::from),
            );
            let last = lines.len() - 1;
            lines
                .iter()
                .enumerate()
                .map(|(index, text)| format!("250{}{text}", if index == last { ' ' } else { '-' }))
                .collect::<Vec<_>>()
                .join("\r\n")
        }
        "STARTTLS" if session.tls => "554 5.5.1 Error: TLS already active".into(),
        "STARTTLS" if starttls => {
            if !arg.is_empty() {
                "501 5.5.4 Syntax: STARTTLS".into()
            } else {
                reply(reader, "220 2.0.0 Ready to start TLS").await?;
                return Ok(Flow::StartTls);
            }
        }
        "AUTH" => return auth(reader, session, arg).await,
        "MAIL" => mail_from(session, arg),
        "RCPT" => rcpt_to(session, arg),
        "DATA" if !arg.is_empty() => "501 5.5.4 Syntax: DATA".into(),
        "DATA" if session.mail_from.is_none() => "503 5.5.1 Error: need RCPT command".into(),
        "DATA" if session.rcpt_to.is_empty() => "554 5.5.1 Error: no valid recipients".into(),
        "DATA" => return data(reader, session).await,
        "RSET" if !arg.is_empty() => "501 5.5.4 Syntax: RSET".into(),
        "RSET" => {
            session.reset_transaction();
            "250 2.0.0 Ok".into()
        }
        "NOOP" => "250 2.0.0 Ok".into(),
        "VRFY" if arg.is_empty() => "501 5.5.4 Syntax: VRFY address".into(),
        "VRFY" => format!("252 2.0.0 {arg}"),
        "QUIT" => {
            reply(reader, "221 2.0.0 Bye").await?;
            return Ok(Flow::Close);
        }
        "" => {
            session.errors += 1;
            "500 5.5.2 Error: bad syntax".into()
        }
        _ => {
            session.errors += 1;
            "502 5.5.2 Error: command not recognized".into()
        }
    };
    reply(reader, &response).await?;
    Ok(Flow::Continue)
}

/// Splits `<address> PARAMS` (or a bare address) after a `FROM:`/`TO:` keyword.
fn parse_path<'a>(arg: &'a str, keyword: &str) -> Option<(&'a str, &'a str)> {
    let prefix = arg.get(..keyword.len())?;
    if !prefix.eq_ignore_ascii_case(keyword) {
        return None;
    }
    let rest = arg[keyword.len()..].trim_start();
    let (address, params) = if let Some(inner) = rest.strip_prefix('<') {
        let end = inner.find('>')?;
        (&inner[..end], inner[end + 1..].trim())
    } else {
        rest.split_once(' ')
            .map_or((rest, ""), |(address, params)| (address, params.trim()))
    };
    if address
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return None;
    }
    Some((address, params))
}

fn mail_from(session: &mut Session, arg: &str) -> String {
    if session.helo.is_none() {
        return "503 5.5.1 Error: send HELO/EHLO first".into();
    }
    if session.mail_from.is_some() {
        return "503 5.5.1 Error: nested MAIL command".into();
    }
    if session.messages >= MAX_MESSAGES {
        return "452 4.3.1 Insufficient system storage".into();
    }
    let Some((address, params)) = parse_path(arg, "FROM:") else {
        session.errors += 1;
        return "501 5.1.7 Bad sender address syntax".into();
    };
    let too_large = params.split_whitespace().any(|param| {
        param
            .split_once('=')
            .filter(|(name, _)| name.eq_ignore_ascii_case("SIZE"))
            .and_then(|(_, size)| size.parse::<usize>().ok())
            .is_some_and(|size| size > MAX_MESSAGE_SIZE)
    });
    if too_large {
        return "552 5.3.4 Message size exceeds fixed limit".into();
    }
    session.mail_from = Some(address.to_string());
    "250 2.1.0 Ok".into()
}

fn rcpt_to(session: &mut Session, arg: &str) -> String {
    if session.mail_from.is_none() {
        return "503 5.5.1 Error: need MAIL command".into();
    }
    match parse_path(arg, "TO:") {
        Some((address, _)) if !address.is_empty() => {
            if session.mode.requires_auth() && session.auth_user.is_none() {
                return format!("554 5.7.1 <{address}>: Relay access denied");
            }
            if session.rcpt_to.len() >= MAX_RECIPIENTS {
                return "452 4.5.3 Error: too many recipients".into();
            }
            session.rcpt_to.push(address.to_string());
            "250 2.1.5 Ok".into()
        }
        _ => {
            session.errors += 1;
            "501 5.1.3 Bad recipient address syntax".into()
        }
    }
}

async fn data<S>(reader: &mut BufReader<S>, session: &mut Session) -> io::Result<Flow>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    reply(reader, "354 End data with <CR><LF>.<CR><LF>").await?;
    let mut body = Vec::new();
    let mut truncated = false;
    let complete = loop {
        let line = match timeout(COMMAND_TIMEOUT, read_line(reader, MAX_MESSAGE_SIZE)).await {
            Ok(Ok(Some(line))) => line,
            Ok(Err(LineError::Io(error))) => return Err(error),
            Ok(Err(LineError::TooLong)) => {
                truncated = true;
                break false;
            }
            Ok(Ok(None)) | Err(_) => break false,
        };
        if line == b"." {
            break true;
        }
        let content = line.strip_prefix(b".").unwrap_or(&line);
        if body.len() + content.len() + 2 > MAX_MESSAGE_SIZE {
            truncated = true;
        } else if !truncated {
            body.extend_from_slice(content);
            body.extend_from_slice(b"\r\n");
        }
    };

    let queue_id = (complete && !truncated).then(|| {
        let mut bytes = [0u8; 5];
        rand::rng().fill(&mut bytes);
        bytes
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<String>()
    });
    let mut fields = Map::from_iter([
        (
            "mail_from".to_string(),
            Value::String(session.mail_from.clone().unwrap_or_default()),
        ),
        (
            "rcpt_to".to_string(),
            Value::Array(session.rcpt_to.iter().cloned().map(Value::String).collect()),
        ),
        ("complete".to_string(), Value::Bool(complete)),
        ("truncated".to_string(), Value::Bool(truncated)),
    ]);
    for (field, header) in [("subject", "Subject"), ("message_id", "Message-ID")] {
        if let Some(value) = header_value(&body, header) {
            fields.insert(field.into(), Value::String(value));
        }
    }
    if let Some(queue_id) = &queue_id {
        fields.insert("queue_id".into(), Value::String(queue_id.clone()));
    }
    insert_body_fields(&mut fields, &body);
    let detail = format!(
        "from=<{}> to=<{}> size={}",
        session.mail_from.as_deref().unwrap_or(""),
        session.rcpt_to.join(">,<"),
        body.len()
    );
    session.record("smtp_message", Some(&detail), fields);
    session.reset_transaction();

    if !complete {
        if truncated {
            reply(reader, "552 5.3.4 Message size exceeds fixed limit").await?;
        }
        return Ok(Flow::Close);
    }
    match queue_id {
        Some(queue_id) => {
            session.messages += 1;
            reply(reader, &format!("250 2.0.0 Ok: queued as {queue_id}")).await?;
        }
        None => reply(reader, "552 5.3.4 Message size exceeds fixed limit").await?,
    }
    Ok(Flow::Continue)
}

/// Reads one SASL response line after a `334` challenge.
async fn sasl_response<S>(
    reader: &mut BufReader<S>,
    session: &Session,
    challenge: &str,
) -> io::Result<Option<String>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    reply(reader, &format!("334 {challenge}")).await?;
    let host = session.settings.hostname.clone();
    Ok(next_line(reader, &host)
        .await?
        .map(|line| String::from_utf8_lossy(&line).trim().to_string()))
}

async fn auth<S>(reader: &mut BufReader<S>, session: &mut Session, arg: &str) -> io::Result<Flow>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let early = if session.helo.is_none() {
        Some("503 5.5.1 Error: send HELO/EHLO first")
    } else if session.auth_user.is_some() {
        Some("503 5.5.1 Error: already authenticated")
    } else if session.mail_from.is_some() {
        Some("503 5.5.1 Error: MAIL transaction in progress")
    } else {
        None
    };
    if let Some(response) = early {
        let fields =
            Map::from_iter([("command".to_string(), Value::String(format!("AUTH {arg}")))]);
        session.record("smtp_command", Some(&format!("AUTH {arg}")), fields);
        reply(reader, response).await?;
        return Ok(Flow::Continue);
    }

    let mut words = arg.split_whitespace();
    let mechanism = words.next().unwrap_or_default().to_ascii_uppercase();
    let initial = words.next().map(str::to_string);
    let mut raw = Vec::new();
    // Each step yields one decoded SASL token, or ends the exchange with a reply.
    macro_rules! step {
        ($initial:expr, $challenge:expr) => {{
            let response = match $initial {
                Some(response) => response,
                None => match sasl_response(reader, session, $challenge).await? {
                    Some(response) => response,
                    None => return Ok(Flow::Close),
                },
            };
            if response == "*" {
                reply(reader, "501 5.7.0 Authentication aborted").await?;
                return Ok(Flow::Continue);
            }
            raw.push(response.clone());
            let encoded = if response == "=" {
                ""
            } else {
                response.as_str()
            };
            match base64_decode(encoded.as_bytes()) {
                Some(decoded) => decoded,
                None => {
                    session.errors += 1;
                    reply(reader, "501 5.5.2 Cannot decode response").await?;
                    return Ok(Flow::Continue);
                }
            }
        }};
    }
    let credentials = match mechanism.as_str() {
        "PLAIN" => {
            let decoded = step!(initial, "");
            sasl_plain(&decoded)
        }
        "LOGIN" => {
            let username = step!(initial, "VXNlcm5hbWU6");
            let password = step!(None::<String>, "UGFzc3dvcmQ6");
            Some(mail::Credentials {
                username: String::from_utf8_lossy(&username).into_owned(),
                password: String::from_utf8_lossy(&password).into_owned(),
                authzid: None,
            })
        }
        "" => {
            reply(reader, "501 5.5.4 Syntax: AUTH mechanism").await?;
            return Ok(Flow::Continue);
        }
        _ => {
            session.errors += 1;
            reply(
                reader,
                "535 5.7.8 Error: authentication failed: Invalid authentication mechanism",
            )
            .await?;
            return Ok(Flow::Continue);
        }
    };

    let (username, password, authzid) = match credentials {
        Some(mail::Credentials {
            username,
            password,
            authzid,
        }) => (username, password, authzid),
        None => (String::new(), String::new(), None),
    };
    let accepted = !username.is_empty()
        && session
            .settings
            .password_accepted(session.peer.ip(), &password);
    let mut fields = auth_fields(
        session.mode.service(),
        session.tls,
        &mechanism,
        &password,
        accepted,
        authzid.as_deref(),
    );
    fields.extend(session.fields());
    fields.insert("auth_response".into(), Value::String(raw.join(" ")));
    session.settings.events.record_with(
        "smtp_auth",
        &session.peer.to_string(),
        Some(&username),
        Some(&format!("AUTH {mechanism} accepted={accepted}")),
        fields,
    );
    if accepted {
        session.auth_user = Some(username);
        reply(reader, "235 2.7.0 Authentication successful").await?;
    } else {
        session.errors += 1;
        reply(
            reader,
            "535 5.7.8 Error: authentication failed: authentication failure",
        )
        .await?;
    }
    Ok(Flow::Continue)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::LogFormat;
    use crate::events::EventLogger;
    use crate::services::mail::base64_encode;
    use tokio::io::{AsyncBufReadExt, DuplexStream};

    fn temp_log() -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "owl-smtp-{}-{}.jsonl",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn settings(path: &std::path::Path) -> MailSettings {
        MailSettings::new(
            EventLogger::new(Some(path), LogFormat::Vector, "mx".into(), None, None).unwrap(),
            "mx.example.test".into(),
        )
    }

    fn events(path: &std::path::Path) -> Vec<Value> {
        let events = std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let _ = std::fs::remove_file(path);
        events
    }

    struct Client {
        reader: BufReader<DuplexStream>,
    }

    impl Client {
        async fn read_reply(&mut self) -> String {
            let mut all = String::new();
            loop {
                let mut line = String::new();
                self.reader.read_line(&mut line).await.unwrap();
                all.push_str(&line);
                if line.len() < 4 || line.as_bytes()[3] != b'-' {
                    return all;
                }
            }
        }

        async fn send(&mut self, line: &str) -> String {
            self.reader
                .get_mut()
                .write_all(format!("{line}\r\n").as_bytes())
                .await
                .unwrap();
            self.read_reply().await
        }
    }

    async fn start(settings: MailSettings) -> (Client, tokio::task::JoinHandle<io::Result<()>>) {
        start_mode(settings, Mode::Smtp).await
    }

    async fn start_mode(
        settings: MailSettings,
        mode: Mode,
    ) -> (Client, tokio::task::JoinHandle<io::Result<()>>) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(handle_connection(
            server,
            "198.51.100.7:40000".parse().unwrap(),
            settings,
            None,
            mode,
        ));
        let mut client = Client {
            reader: BufReader::new(client),
        };
        assert_eq!(
            client.read_reply().await,
            "220 mx.example.test ESMTP Postfix (Ubuntu)\r\n"
        );
        (client, task)
    }

    #[test]
    fn parses_paths_with_and_without_brackets() {
        assert_eq!(
            parse_path("FROM:<a@b.test> SIZE=10", "FROM:"),
            Some(("a@b.test", "SIZE=10"))
        );
        assert_eq!(
            parse_path("from: a@b.test", "FROM:"),
            Some(("a@b.test", ""))
        );
        assert_eq!(parse_path("FROM:<>", "FROM:"), Some(("", "")));
        assert_eq!(parse_path("TO:<a@b", "TO:"), None);
        assert_eq!(parse_path("FROM:<a@b>", "TO:"), None);
    }

    #[tokio::test]
    async fn accepts_relay_mail_and_logs_the_message() {
        let path = temp_log();
        let (mut client, task) = start(settings(&path)).await;
        let ehlo = client.send("EHLO spammer.test").await;
        assert!(ehlo.starts_with("250-mx.example.test\r\n"));
        assert!(ehlo.contains("250-AUTH PLAIN LOGIN\r\n"));
        assert!(!ehlo.contains("STARTTLS"));
        assert!(ehlo.ends_with("250 SMTPUTF8\r\n"));
        assert!(client.send("RCPT TO:<x@y>").await.starts_with("503 "));
        assert!(
            client
                .send("MAIL FROM:<boss@spammer.test> SIZE=99999999")
                .await
                .starts_with("552 ")
        );
        assert_eq!(
            client.send("MAIL FROM:<boss@spammer.test>").await,
            "250 2.1.0 Ok\r\n"
        );
        assert_eq!(
            client.send("RCPT TO:<victim@elsewhere.test>").await,
            "250 2.1.5 Ok\r\n"
        );
        assert_eq!(
            client.send("RCPT TO:<second@elsewhere.test>").await,
            "250 2.1.5 Ok\r\n"
        );
        assert!(client.send("DATA").await.starts_with("354 "));
        let queued = client
            .send("Subject: Win big\r\nMessage-ID: <1@x>\r\n\r\n..leading dot\r\nbye\r\n.")
            .await;
        assert!(queued.starts_with("250 2.0.0 Ok: queued as "), "{queued}");
        assert_eq!(client.send("QUIT").await, "221 2.0.0 Bye\r\n");
        task.await.unwrap().unwrap();

        let events = events(&path);
        let message = events
            .iter()
            .find(|event| event["event_type"] == "smtp_message")
            .unwrap();
        assert_eq!(message["service"], "smtp");
        assert_eq!(message["src_ip"], "198.51.100.7");
        assert_eq!(message["helo"], "spammer.test");
        assert_eq!(message["mail_from"], "boss@spammer.test");
        assert_eq!(
            message["rcpt_to"],
            serde_json::json!(["victim@elsewhere.test", "second@elsewhere.test"])
        );
        assert_eq!(message["subject"], "Win big");
        assert_eq!(message["message_id"], "<1@x>");
        assert_eq!(
            message["body"],
            "Subject: Win big\r\nMessage-ID: <1@x>\r\n\r\n.leading dot\r\nbye\r\n"
        );
        assert_eq!(message["complete"], true);
        assert!(
            events
                .iter()
                .any(|event| event["event_type"] == "smtp_command" && event["command"] == "DATA")
        );
        assert_eq!(events.last().unwrap()["event_type"], "smtp_disconnect");
    }

    #[tokio::test]
    async fn auth_plain_and_login_capture_credentials() {
        let path = temp_log();
        let (mut client, task) = start(settings(&path)).await;
        assert!(
            client
                .send("AUTH PLAIN AHJvb3QAcm9vdA==")
                .await
                .starts_with("503 ")
        );
        client.send("EHLO c").await;
        let plain = base64_encode(b"\0alice\0wrong-1");
        assert!(
            client
                .send(&format!("AUTH PLAIN {plain}"))
                .await
                .starts_with("535 5.7.8")
        );
        assert_eq!(client.send("AUTH LOGIN").await, "334 VXNlcm5hbWU6\r\n");
        assert_eq!(
            client.send(&base64_encode(b"bob")).await,
            "334 UGFzc3dvcmQ6\r\n"
        );
        assert_eq!(
            client.send(&base64_encode(b"123456")).await,
            "235 2.7.0 Authentication successful\r\n"
        );
        assert!(client.send("AUTH PLAIN").await.starts_with("503 "));
        client.send("QUIT").await;
        task.await.unwrap().unwrap();

        let auths = events(&path)
            .into_iter()
            .filter(|event| event["event_type"] == "smtp_auth")
            .collect::<Vec<_>>();
        assert_eq!(auths.len(), 2);
        assert_eq!(auths[0]["username"], "alice");
        assert_eq!(auths[0]["password"], "wrong-1");
        assert_eq!(auths[0]["accepted"], false);
        assert_eq!(auths[0]["auth_mechanism"], "PLAIN");
        assert_eq!(auths[1]["username"], "bob");
        assert_eq!(auths[1]["password"], "123456");
        assert_eq!(auths[1]["accepted"], true);
        assert_eq!(auths[1]["auth_mechanism"], "LOGIN");
    }

    #[tokio::test]
    async fn sasl_cancel_and_bad_base64_are_rejected() {
        let path = temp_log();
        let (mut client, task) = start(settings(&path)).await;
        client.send("HELO c").await;
        assert_eq!(client.send("AUTH PLAIN").await, "334 \r\n");
        assert!(client.send("*").await.starts_with("501 5.7.0"));
        assert!(client.send("AUTH PLAIN !!!").await.starts_with("501 5.5.2"));
        assert!(client.send("AUTH CRAM-MD5").await.starts_with("535 "));
        client.send("QUIT").await;
        task.await.unwrap().unwrap();
        let _ = events(&path);
    }

    #[tokio::test]
    async fn oversized_messages_are_rejected_but_logged() {
        let path = temp_log();
        let (mut client, task) = start(settings(&path)).await;
        client.send("HELO c").await;
        client.send("MAIL FROM:<>").await;
        client.send("RCPT TO:<a@b>").await;
        client.send("DATA").await;
        let chunk = "x".repeat(1000);
        for _ in 0..(MAX_MESSAGE_SIZE / 1000 + 10) {
            client
                .reader
                .get_mut()
                .write_all(format!("{chunk}\r\n").as_bytes())
                .await
                .unwrap();
        }
        assert!(client.send(".").await.starts_with("552 5.3.4"));
        client.send("QUIT").await;
        task.await.unwrap().unwrap();
        let message = events(&path)
            .into_iter()
            .find(|event| event["event_type"] == "smtp_message")
            .unwrap();
        assert_eq!(message["truncated"], true);
        assert!(message.get("queue_id").is_none());
        assert!(message["body_length"].as_u64().unwrap() <= MAX_MESSAGE_SIZE as u64);
    }

    #[tokio::test]
    async fn starttls_upgrades_and_resets_the_session() {
        let config = crate::config::Config::parse_args(
            ["owl", "--hostname", "localhost"].map(str::to_string),
        )
        .unwrap();
        let (server_config, _, _, _) = crate::tls::configure(&config).await.unwrap();
        let path = temp_log();
        let (client, server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(handle_connection(
            server,
            "198.51.100.8:40001".parse().unwrap(),
            settings(&path),
            Some(TlsAcceptor::from(server_config)),
            Mode::Smtp,
        ));
        let mut client = Client {
            reader: BufReader::new(client),
        };
        client.read_reply().await;
        assert!(client.send("EHLO c").await.contains("250-STARTTLS\r\n"));
        // Pipelined input after STARTTLS must be discarded, not replayed into TLS.
        client
            .reader
            .get_mut()
            .write_all(b"STARTTLS\r\nRSET\r\n")
            .await
            .unwrap();
        assert_eq!(
            client.read_reply().await,
            "220 2.0.0 Ready to start TLS\r\n"
        );

        let stream = tls_client(client.reader.into_inner()).await;
        let mut reader = BufReader::new(stream);
        let mut send = async |line: &str| {
            reader
                .get_mut()
                .write_all(format!("{line}\r\n").as_bytes())
                .await
                .unwrap();
            let mut all = String::new();
            loop {
                let mut next = String::new();
                reader.read_line(&mut next).await.unwrap();
                all.push_str(&next);
                if next.as_bytes().get(3) != Some(&b'-') {
                    return all;
                }
            }
        };
        assert!(send("MAIL FROM:<a@b>").await.starts_with("503 5.5.1"));
        let ehlo = send("EHLO c").await;
        assert!(!ehlo.contains("STARTTLS"));
        assert!(send("STARTTLS").await.starts_with("554 "));
        assert_eq!(send("QUIT").await, "221 2.0.0 Bye\r\n");
        task.await.unwrap().unwrap();

        let events = events(&path);
        let commands = events
            .iter()
            .filter(|event| event["event_type"] == "smtp_command")
            .map(|event| event["command"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert!(!commands.contains(&"RSET"), "{commands:?}");
        let starttls = events
            .iter()
            .find(|event| event["event_type"] == "smtp_starttls")
            .unwrap();
        assert_eq!(starttls["tls"], true);
        assert_eq!(starttls["sni"], "localhost");
    }

    #[tokio::test]
    async fn submission_relays_only_after_authentication() {
        let path = temp_log();
        let (mut client, task) = start_mode(settings(&path), Mode::Submission).await;
        client.send("EHLO c").await;
        assert_eq!(
            client.send("MAIL FROM:<a@b.test>").await,
            "250 2.1.0 Ok\r\n"
        );
        assert_eq!(
            client.send("RCPT TO:<victim@elsewhere.test>").await,
            "554 5.7.1 <victim@elsewhere.test>: Relay access denied\r\n"
        );
        assert!(client.send("DATA").await.starts_with("554 5.5.1"));
        client.send("RSET").await;
        let plain = base64_encode(b"\0user\0password");
        assert!(
            client
                .send(&format!("AUTH PLAIN {plain}"))
                .await
                .starts_with("235 ")
        );
        client.send("MAIL FROM:<a@b.test>").await;
        assert_eq!(
            client.send("RCPT TO:<victim@elsewhere.test>").await,
            "250 2.1.5 Ok\r\n"
        );
        client.send("QUIT").await;
        task.await.unwrap().unwrap();
        let events = events(&path);
        assert!(events.iter().all(|event| event["service"] == "submission"));
        let auth = events
            .iter()
            .find(|event| event["event_type"] == "smtp_auth")
            .unwrap();
        assert_eq!(auth["username"], "user");
        assert_eq!(auth["accepted"], true);
    }

    #[tokio::test]
    async fn smtps_speaks_smtp_inside_implicit_tls() {
        let config = crate::config::Config::parse_args(
            ["owl", "--hostname", "localhost"].map(str::to_string),
        )
        .unwrap();
        let (server_config, _, _, _) = crate::tls::configure(&config).await.unwrap();
        let path = temp_log();
        let (client, server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(handle_connection(
            server,
            "198.51.100.9:40002".parse().unwrap(),
            settings(&path),
            Some(TlsAcceptor::from(server_config)),
            Mode::Smtps,
        ));
        let stream = tls_client(client).await;
        let mut reader = BufReader::new(stream);
        let mut greeting = String::new();
        reader.read_line(&mut greeting).await.unwrap();
        assert_eq!(greeting, "220 mx.example.test ESMTP Postfix (Ubuntu)\r\n");
        reader.get_mut().write_all(b"EHLO c\r\n").await.unwrap();
        let mut ehlo = String::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            ehlo.push_str(&line);
            if line.as_bytes().get(3) != Some(&b'-') {
                break;
            }
        }
        assert!(ehlo.contains("250-AUTH PLAIN LOGIN\r\n"));
        assert!(!ehlo.contains("STARTTLS"));
        reader.get_mut().write_all(b"QUIT\r\n").await.unwrap();
        let mut bye = String::new();
        reader.read_line(&mut bye).await.unwrap();
        assert_eq!(bye, "221 2.0.0 Bye\r\n");
        task.await.unwrap().unwrap();
        let events = events(&path);
        assert!(events.iter().all(|event| event["service"] == "smtps"));
        let ehlo = events
            .iter()
            .find(|event| event["command"] == "EHLO c")
            .unwrap();
        assert_eq!(ehlo["tls"], true);
        assert_eq!(ehlo["sni"], "localhost");
    }

    async fn tls_client(stream: DuplexStream) -> tokio_rustls::client::TlsStream<DuplexStream> {
        let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
        .with_no_client_auth();
        tokio_rustls::TlsConnector::from(Arc::new(client_config))
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                stream,
            )
            .await
            .unwrap()
    }

    #[derive(Debug)]
    struct AcceptAnyCert;

    impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
        fn verify_server_cert(
            &self,
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
}
