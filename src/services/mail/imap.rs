//! A Dovecot-like IMAP4rev1 honeypot for plain IMAP (with STARTTLS) and IMAPS.
//!
//! Any credentials are handled by the shared password policy. A logged-in client
//! sees a per-session fake mailstore with a few bait messages; it can list, select,
//! fetch, search, flag, copy, move, append and expunge, and every command,
//! credential and appended message is recorded. Changes last only for the session.

use crate::persona;
use crate::services::jupyter::{mix, seed_of};
use crate::services::mail::{
    LineError, MailSettings, auth_fields, base_fields, base64_decode, header_value, imap_date,
    insert_body_fields, read_line, rfc5322_date, sasl_plain, unix_now,
};
use serde_json::{Map, Value};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

const MAX_LINE: usize = 8 * 1024;
const MAX_LITERAL: usize = 1024 * 1024;
const MAX_COMMAND_SIZE: usize = MAX_LITERAL + 64 * 1024;
const MAX_SESSION_STORAGE: usize = 4 * 1024 * 1024;
const MAX_MAILBOXES: usize = 64;
// Names and LIST patterns can arrive as literals of up to MAX_LITERAL bytes.
// Bounding them keeps LIST matching (O(pattern × name) per mailbox) cheap.
const MAX_MAILBOX_NAME: usize = 255;
const MAX_LIST_PATTERN: usize = 1024;
const MAX_ERRORS: usize = 20;
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const SYSTEM_FLAGS: &str = r"\Answered \Flagged \Deleted \Seen \Draft";

pub async fn serve_imap(
    listener: TcpListener,
    settings: MailSettings,
    tls_config: Option<Arc<rustls::ServerConfig>>,
) -> io::Result<()> {
    let address = listener.local_addr()?;
    log::info!("IMAP honeypot listening on {address}");
    serve(listener, settings, tls_config.map(TlsAcceptor::from), false).await
}

pub async fn serve_imaps(
    listener: TcpListener,
    settings: MailSettings,
    tls_config: Arc<rustls::ServerConfig>,
) -> io::Result<()> {
    let address = listener.local_addr()?;
    log::info!("IMAPS honeypot listening on {address}");
    serve(
        listener,
        settings,
        Some(TlsAcceptor::from(tls_config)),
        true,
    )
    .await
}

async fn serve(
    listener: TcpListener,
    settings: MailSettings,
    acceptor: Option<TlsAcceptor>,
    implicit_tls: bool,
) -> io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        crate::rotation::note_accept(&stream);
        let service = if implicit_tls { "imaps" } else { "imap" };
        let Some(stream) = crate::central::admit(&settings.events, service, stream, peer) else {
            continue;
        };
        let settings = settings.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(crate::persona::inherit(async move {
            if let Err(error) =
                handle_connection(stream, peer, settings, acceptor, implicit_tls).await
            {
                log::debug!("IMAP connection from {peer} ended: {error}");
            }
        }));
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Text(Vec<u8>),
    Literal(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Arg {
    Atom(String),
    Str(Vec<u8>),
    List(String),
}

impl Arg {
    fn text(&self) -> String {
        match self {
            Self::Atom(text) | Self::List(text) => text.clone(),
            Self::Str(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        }
    }
}

#[derive(Debug, Clone)]
struct Message {
    uid: u32,
    flags: Vec<String>,
    internal_date: String,
    raw: Vec<u8>,
}

impl Message {
    fn has_flag(&self, flag: &str) -> bool {
        self.flags.iter().any(|f| f.eq_ignore_ascii_case(flag))
    }

    fn split(&self) -> (&[u8], &[u8]) {
        match crate::services::mail::find(&self.raw, b"\r\n\r\n") {
            Some(position) => self.raw.split_at(position + 4),
            None => (&self.raw[..], &[][..]),
        }
    }
}

#[derive(Debug, Clone)]
struct Mailbox {
    name: String,
    special: Option<&'static str>,
    subscribed: bool,
    uid_validity: u32,
    uid_next: u32,
    messages: Vec<Message>,
}

impl Mailbox {
    fn new(name: &str, special: Option<&'static str>, uid_validity: u32) -> Self {
        Self {
            name: name.to_string(),
            special,
            subscribed: true,
            uid_validity,
            uid_next: 1,
            messages: Vec::new(),
        }
    }

    fn add(&mut self, raw: Vec<u8>, flags: Vec<String>, internal_date: String) -> u32 {
        let uid = self.uid_next;
        self.uid_next += 1;
        self.messages.push(Message {
            uid,
            flags,
            internal_date,
            raw,
        });
        uid
    }

    fn unseen(&self) -> usize {
        self.messages
            .iter()
            .filter(|m| !m.has_flag(r"\Seen"))
            .count()
    }
}

struct Session {
    settings: MailSettings,
    peer: SocketAddr,
    service: &'static str,
    tls: bool,
    sni: Option<String>,
    user: Option<String>,
    mailboxes: Vec<Mailbox>,
    selected: Option<(String, bool)>,
    stored: usize,
    errors: usize,
    /// The reset mail already put in the inbox.
    delivered: std::collections::HashSet<String>,
}

impl Session {
    /// Puts the password-reset mail that has arrived for this user, at
    /// this address, into the inbox.
    fn deliver(&mut self) {
        let (Some(decoys), Some(user)) = (self.settings.decoys.clone(), self.user.clone()) else {
            return;
        };
        let domain = self.settings.domain();
        let mut added = 0;
        for mail in decoys.mail_for(self.peer.ip(), &user) {
            if !self.delivered.insert(mail.id.clone()) {
                continue;
            }
            let when = i64::try_from(mail.at).unwrap_or(0);
            let raw = format!(
                "Return-Path: <wordpress@{domain}>\r\nDate: {}\r\nFrom: WordPress <wordpress@{domain}>\r\nTo: {}@{domain}\r\nSubject: {}\r\nMessage-ID: <{}@{domain}>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n\r\n{}\r\n",
                rfc5322_date(when),
                mail.login,
                mail.subject,
                mail.id,
                mail.body.replace('\n', "\r\n"),
            );
            if let Some(inbox) = self.mailboxes.first_mut() {
                inbox.add(raw.into_bytes(), Vec::new(), imap_date(when));
                added += 1;
            }
        }
        if added > 0 {
            let mut fields = Map::new();
            fields.insert("decoy".into(), Value::from("reset"));
            fields.insert("messages".into(), Value::from(added));
            self.record("imap_reset_mail", None, fields);
        }
    }

    fn record(&self, kind: &str, detail: Option<&str>, extra: Map<String, Value>) {
        let mut fields = base_fields(self.service, self.tls);
        if let Some(sni) = &self.sni {
            fields.insert("sni".into(), Value::String(sni.clone()));
        }
        fields.extend(extra);
        self.settings.events.record_with(
            kind,
            &self.peer.to_string(),
            self.user.as_deref(),
            detail,
            fields,
        );
    }

    fn find(&self, name: &str) -> Option<usize> {
        self.mailboxes.iter().position(|mailbox| {
            if mailbox.name == "INBOX" {
                name.eq_ignore_ascii_case("INBOX")
            } else {
                mailbox.name == name
            }
        })
    }

    fn selected_index(&self) -> Option<usize> {
        self.selected.as_ref().and_then(|(name, _)| self.find(name))
    }

    fn read_only(&self) -> bool {
        self.selected
            .as_ref()
            .is_some_and(|(_, read_only)| *read_only)
    }

    fn capabilities(&self, starttls: bool) -> String {
        if self.user.is_some() {
            "IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+ NAMESPACE UIDPLUS CHILDREN SPECIAL-USE MOVE UNSELECT".into()
        } else {
            let mut capabilities =
                String::from("IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+");
            if starttls && !self.tls {
                capabilities.push_str(" STARTTLS");
            }
            capabilities.push_str(" AUTH=PLAIN AUTH=LOGIN");
            capabilities
        }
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
    implicit_tls: bool,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    persona::jitter().await;
    let mut session = Session {
        settings,
        peer,
        service: if implicit_tls { "imaps" } else { "imap" },
        tls: false,
        sni: None,
        user: None,
        mailboxes: Vec::new(),
        selected: None,
        stored: 0,
        errors: 0,
        delivered: std::collections::HashSet::new(),
    };
    session.record("imap_connect", None, Map::new());
    let result = async {
        match (acceptor, implicit_tls) {
            (Some(acceptor), true) => {
                let stream = acceptor.accept(stream).await?;
                session.tls = true;
                session.sni = stream.get_ref().1.server_name().map(str::to_string);
                run(stream, &mut session, false, true).await?;
            }
            (None, true) => {}
            (acceptor, false) => {
                let upgraded = run(stream, &mut session, acceptor.is_some(), true).await?;
                if let (Some(stream), Some(acceptor)) = (upgraded, acceptor) {
                    let stream = acceptor.accept(stream).await?;
                    session.tls = true;
                    session.sni = stream.get_ref().1.server_name().map(str::to_string);
                    session.record("imap_starttls", None, Map::new());
                    run(stream, &mut session, false, false).await?;
                }
            }
        }
        Ok(())
    }
    .await;
    session.record("imap_disconnect", None, Map::new());
    result
}

async fn write<S>(reader: &mut BufReader<S>, bytes: &[u8]) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let stream = reader.get_mut();
    stream.write_all(bytes).await?;
    stream.flush().await
}

#[derive(Debug)]
enum CommandError {
    TooLong,
    Io(io::Error),
}

impl From<io::Error> for CommandError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Finds a `{N}` or `{N+}` literal announcement at the end of a line.
fn literal_suffix(line: &[u8]) -> Option<(usize, bool, usize)> {
    let inner_end = line.len().checked_sub(1)?;
    if line.get(inner_end) != Some(&b'}') {
        return None;
    }
    let open = line[..inner_end].iter().rposition(|byte| *byte == b'{')?;
    let mut digits = &line[open + 1..inner_end];
    let nonsync = digits.last() == Some(&b'+');
    if nonsync {
        digits = &digits[..digits.len() - 1];
    }
    if digits.is_empty() || digits.len() > 10 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let size = std::str::from_utf8(digits).ok()?.parse().ok()?;
    Some((size, nonsync, open))
}

/// Reads one command, following literal continuations.
async fn read_command<S>(reader: &mut BufReader<S>) -> Result<Option<Vec<Part>>, CommandError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut parts = Vec::new();
    let mut total = 0;
    loop {
        let line = match read_line(reader, MAX_LINE).await {
            Ok(Some(line)) => line,
            Ok(None) if parts.is_empty() => return Ok(None),
            Ok(None) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
            Err(LineError::TooLong) => return Err(CommandError::TooLong),
            Err(LineError::Io(error)) => return Err(error.into()),
        };
        total += line.len();
        let Some((size, nonsync, start)) = literal_suffix(&line) else {
            parts.push(Part::Text(line));
            return Ok(Some(parts));
        };
        if size > MAX_LITERAL || total + size > MAX_COMMAND_SIZE {
            return Err(CommandError::TooLong);
        }
        parts.push(Part::Text(line[..start].to_vec()));
        if !nonsync {
            write(reader, b"+ OK\r\n").await?;
        }
        let mut literal = vec![0; size];
        reader.read_exact(&mut literal).await?;
        total += size;
        parts.push(Part::Literal(literal));
    }
}

fn tokenize(parts: &[Part]) -> Vec<Arg> {
    let mut args = Vec::new();
    for part in parts {
        match part {
            Part::Text(text) => tokenize_text(text, &mut args),
            Part::Literal(bytes) => args.push(Arg::Str(bytes.clone())),
        }
    }
    args
}

fn tokenize_text(text: &[u8], args: &mut Vec<Arg>) {
    let mut index = 0;
    while index < text.len() {
        match text[index] {
            b' ' => index += 1,
            b'"' => {
                index += 1;
                let mut value = Vec::new();
                while index < text.len() {
                    match text[index] {
                        b'\\' if index + 1 < text.len() => {
                            value.push(text[index + 1]);
                            index += 2;
                        }
                        b'"' => {
                            index += 1;
                            break;
                        }
                        byte => {
                            value.push(byte);
                            index += 1;
                        }
                    }
                }
                args.push(Arg::Str(value));
            }
            b'(' => {
                let start = index + 1;
                let mut depth = 0;
                let mut quoted = false;
                let mut end = text.len();
                while index < text.len() {
                    match text[index] {
                        b'\\' if quoted => index += 1,
                        b'"' => quoted = !quoted,
                        b'(' if !quoted => depth += 1,
                        b')' if !quoted => {
                            depth -= 1;
                            if depth == 0 {
                                end = index;
                                break;
                            }
                        }
                        _ => {}
                    }
                    index += 1;
                }
                args.push(Arg::List(
                    String::from_utf8_lossy(&text[start.min(end)..end]).into_owned(),
                ));
                index = end + 1;
            }
            _ => {
                let start = index;
                let mut brackets = 0usize;
                while index < text.len() {
                    match text[index] {
                        b'[' => brackets += 1,
                        b']' => brackets = brackets.saturating_sub(1),
                        b' ' if brackets == 0 => break,
                        _ => {}
                    }
                    index += 1;
                }
                args.push(Arg::Atom(
                    String::from_utf8_lossy(&text[start..index]).into_owned(),
                ));
            }
        }
    }
}

/// A printable rendering of a command for event logs; long or binary literals
/// are shown only as their size.
fn render(parts: &[Part]) -> String {
    let mut rendered = String::new();
    for part in parts {
        match part {
            Part::Text(text) => rendered.push_str(&String::from_utf8_lossy(text)),
            Part::Literal(bytes) => match std::str::from_utf8(bytes) {
                Ok(text) if bytes.len() <= 1024 && !text.contains(['\r', '\n']) => {
                    rendered.push_str(&format!("{text:?}"));
                }
                _ => rendered.push_str(&format!("{{{}}}", bytes.len())),
            },
        }
    }
    rendered
}

fn push_string(out: &mut Vec<u8>, bytes: &[u8]) {
    if bytes.len() < 1024 && bytes.iter().all(|byte| (0x20..0x7f).contains(byte)) {
        out.push(b'"');
        for &byte in bytes {
            if byte == b'"' || byte == b'\\' {
                out.push(b'\\');
            }
            out.push(byte);
        }
        out.push(b'"');
    } else {
        out.extend_from_slice(format!("{{{}}}\r\n", bytes.len()).as_bytes());
        out.extend_from_slice(bytes);
    }
}

fn push_nstring(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(value) => push_string(out, value.as_bytes()),
        None => out.extend_from_slice(b"NIL"),
    }
}

fn push_literal(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(format!("{{{}}}\r\n", bytes.len()).as_bytes());
    out.extend_from_slice(bytes);
}

fn mailbox_arg(arg: Option<&Arg>) -> Option<String> {
    arg.filter(|arg| !matches!(arg, Arg::List(_)))
        .map(Arg::text)
}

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
    if greet {
        let greeting = format!(
            "* OK [CAPABILITY {}] Dovecot{} ready.\r\n",
            session.capabilities(starttls),
            persona::get().mail_tag_suffix()
        );
        write(&mut reader, greeting.as_bytes()).await?;
    }
    loop {
        let parts = match timeout(IDLE_TIMEOUT, read_command(&mut reader)).await {
            Err(_) => {
                write(&mut reader, b"* BYE Disconnected for inactivity.\r\n").await?;
                return Ok(None);
            }
            Ok(Err(CommandError::TooLong)) => {
                write(&mut reader, b"* BYE Too long command line or literal.\r\n").await?;
                return Ok(None);
            }
            Ok(Err(CommandError::Io(error))) => return Err(error),
            Ok(Ok(None)) => return Ok(None),
            Ok(Ok(Some(parts))) => parts,
        };
        let mut args = tokenize(&parts).into_iter();
        let tag = match args.next() {
            Some(Arg::Atom(tag)) if !tag.contains(['*', '+', '%', '"', '{']) => tag,
            None => continue,
            Some(_) => {
                session.errors += 1;
                write(
                    &mut reader,
                    b"* BAD Error in IMAP command received by server.\r\n",
                )
                .await?;
                continue;
            }
        };
        let mut name = match args.next() {
            Some(Arg::Atom(name)) => name.to_ascii_uppercase(),
            _ => {
                session.errors += 1;
                let response = format!("{tag} BAD Error in IMAP command received by server.\r\n");
                write(&mut reader, response.as_bytes()).await?;
                continue;
            }
        };
        let mut args = args.collect::<Vec<_>>();
        let uid = name == "UID";
        if uid {
            if args.is_empty() {
                name = String::new();
            } else {
                name = args.remove(0).text().to_ascii_uppercase();
            }
        }
        let rendered = render(&parts);
        if !matches!(name.as_str(), "LOGIN" | "AUTHENTICATE") {
            let fields = Map::from_iter([("command".to_string(), Value::String(rendered.clone()))]);
            session.record("imap_command", Some(&rendered), fields);
        }
        match execute(&mut reader, session, &tag, &name, uid, &args, starttls).await? {
            Flow::Continue => {}
            Flow::Close => return Ok(None),
            Flow::StartTls => return Ok(Some(reader.into_inner())),
        }
        if session.errors >= MAX_ERRORS {
            write(&mut reader, b"* BYE Too many invalid IMAP commands.\r\n").await?;
            return Ok(None);
        }
    }
}

async fn execute<S>(
    reader: &mut BufReader<S>,
    session: &mut Session,
    tag: &str,
    name: &str,
    uid: bool,
    args: &[Arg],
    starttls: bool,
) -> io::Result<Flow>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    session.deliver();
    let mut out = Vec::new();
    let authenticated = session.user.is_some();
    let completion: String = match (name, authenticated) {
        ("CAPABILITY", _) => {
            out.extend_from_slice(
                format!("* CAPABILITY {}\r\n", session.capabilities(starttls)).as_bytes(),
            );
            if authenticated {
                "OK Capability completed.".into()
            } else {
                "OK Pre-login capabilities listed, post-login capabilities have more.".into()
            }
        }
        ("NOOP", _) => "OK NOOP completed.".into(),
        ("LOGOUT", _) => {
            let response = format!("* BYE Logging out\r\n{tag} OK Logout completed.\r\n");
            write(reader, response.as_bytes()).await?;
            return Ok(Flow::Close);
        }
        ("ID", _) => {
            out.extend_from_slice(b"* ID (\"name\" \"Dovecot\")\r\n");
            "OK ID completed.".into()
        }
        ("STARTTLS", false) if session.tls => "BAD TLS is already active.".into(),
        ("STARTTLS", false) if starttls => {
            write(
                reader,
                format!("{tag} OK Begin TLS negotiation now.\r\n").as_bytes(),
            )
            .await?;
            return Ok(Flow::StartTls);
        }
        ("LOGIN", false) => match (args.first(), args.get(1)) {
            (Some(user), Some(password)) => {
                let (user, password) = (user.text(), password.text());
                login(session, "LOGIN", user, password, None, None, starttls)
            }
            _ => "BAD Error in IMAP command LOGIN: Missing arguments.".into(),
        },
        ("AUTHENTICATE", false) => match authenticate(reader, session, args, starttls).await? {
            Some(completion) => completion,
            None => return Ok(Flow::Close),
        },
        ("ENABLE", true) => {
            out.extend_from_slice(b"* ENABLED\r\n");
            "OK Enabled.".into()
        }
        ("NAMESPACE", true) => {
            out.extend_from_slice(b"* NAMESPACE ((\"\" \".\")) NIL NIL\r\n");
            "OK Namespace completed.".into()
        }
        ("LIST" | "LSUB", true) => list(session, &mut out, name, args),
        ("STATUS", true) => status(session, &mut out, args),
        ("SELECT" | "EXAMINE", true) => select(session, &mut out, name == "EXAMINE", args),
        ("CREATE", true) => create(session, args),
        ("DELETE", true) => delete(session, args),
        ("RENAME", true) => rename(session, args),
        ("SUBSCRIBE" | "UNSUBSCRIBE", true) => {
            match mailbox_arg(args.first()).and_then(|name| session.find(&name)) {
                Some(index) => {
                    session.mailboxes[index].subscribed = name == "SUBSCRIBE";
                    format!("OK {} completed.", capitalize(name))
                }
                None => "NO Mailbox doesn't exist.".into(),
            }
        }
        ("APPEND", true) => append(session, &mut out, args),
        ("IDLE", true) => {
            write(reader, b"+ idling\r\n").await?;
            match timeout(IDLE_TIMEOUT, read_line(reader, MAX_LINE)).await {
                Ok(Ok(Some(line))) if line.eq_ignore_ascii_case(b"DONE") => {
                    "OK Idle completed (0.001 + 1.000 secs).".into()
                }
                Ok(Ok(Some(_))) => "BAD Expected DONE.".into(),
                Err(_) => {
                    write(reader, b"* BYE Disconnected for inactivity.\r\n").await?;
                    return Ok(Flow::Close);
                }
                _ => return Ok(Flow::Close),
            }
        }
        ("CHECK", true) if session.selected.is_some() => "OK Check completed.".into(),
        ("CLOSE" | "UNSELECT", true) if session.selected.is_some() => {
            if name == "CLOSE" && !session.read_only() {
                let mut ignored = Vec::new();
                expunge(session, &mut ignored, None);
            }
            session.selected = None;
            format!("OK {} completed.", capitalize(name))
        }
        ("EXPUNGE", true) if session.selected.is_some() => {
            if session.read_only() {
                "NO Mailbox is read-only.".into()
            } else if uid {
                match args.first() {
                    Some(set) => {
                        expunge(session, &mut out, Some(&set.text()));
                        "OK Expunge completed.".into()
                    }
                    None => "BAD Error in IMAP command UID EXPUNGE: Missing arguments.".into(),
                }
            } else {
                expunge(session, &mut out, None);
                "OK Expunge completed.".into()
            }
        }
        ("FETCH", true) if session.selected.is_some() => fetch(session, &mut out, uid, args),
        ("SEARCH", true) if session.selected.is_some() => search(session, &mut out, uid, args),
        ("STORE", true) if session.selected.is_some() => store(session, &mut out, uid, args),
        ("COPY" | "MOVE", true) if session.selected.is_some() => {
            copy(session, &mut out, uid, name == "MOVE", args)
        }
        (
            "CHECK" | "CLOSE" | "UNSELECT" | "EXPUNGE" | "FETCH" | "SEARCH" | "STORE" | "COPY"
            | "MOVE",
            true,
        ) => "BAD No mailbox selected.".into(),
        _ => {
            if authenticated || name.is_empty() {
                format!("BAD Error in IMAP command {name}: Unknown command.")
            } else {
                "BAD Error in IMAP command received by server.".into()
            }
        }
    };
    if completion.starts_with("BAD") {
        session.errors += 1;
    }
    out.extend_from_slice(format!("{tag} {completion}\r\n").as_bytes());
    write(reader, &out).await?;
    Ok(Flow::Continue)
}

fn capitalize(word: &str) -> String {
    let lower = word.to_ascii_lowercase();
    let mut characters = lower.chars();
    characters
        .next()
        .map(|first| first.to_ascii_uppercase().to_string() + characters.as_str())
        .unwrap_or_default()
}

fn login(
    session: &mut Session,
    mechanism: &str,
    username: String,
    password: String,
    authzid: Option<String>,
    raw: Option<String>,
    starttls: bool,
) -> String {
    let accepted = !username.is_empty()
        && session
            .settings
            .password_accepted(session.peer.ip(), &password);
    let mut fields = auth_fields(
        session.service,
        session.tls,
        mechanism,
        &password,
        accepted,
        authzid.as_deref(),
    );
    if let Some(sni) = &session.sni {
        fields.insert("sni".into(), Value::String(sni.clone()));
    }
    if let Some(raw) = raw {
        fields.insert("auth_response".into(), Value::String(raw));
    }
    session.settings.events.record_with(
        "imap_auth",
        &session.peer.to_string(),
        Some(&username),
        Some(&format!("{mechanism} accepted={accepted}")),
        fields,
    );
    if !accepted {
        return "NO [AUTHENTICATIONFAILED] Authentication failed.".into();
    }
    let domain = session.settings.domain();
    let address = mailbox_address(&username, &domain);
    let active_persona = persona::get();
    let seed = mailbox_seed(&session.settings.hostname, &active_persona, &address);
    session.mailboxes = default_mailboxes(&address, &domain, unix_now(), seed);
    session.user = Some(username);
    session.deliver();
    format!(
        "OK [CAPABILITY {}] Logged in",
        session.capabilities(starttls)
    )
}

/// Runs an AUTHENTICATE exchange. Returns `None` when the client went away.
async fn authenticate<S>(
    reader: &mut BufReader<S>,
    session: &mut Session,
    args: &[Arg],
    starttls: bool,
) -> io::Result<Option<String>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mechanism = args
        .first()
        .map(Arg::text)
        .unwrap_or_default()
        .to_ascii_uppercase();
    let mut initial = args.get(1).map(Arg::text);
    let steps: &[&str] = match mechanism.as_str() {
        "PLAIN" => &[""],
        "LOGIN" => &["VXNlcm5hbWU6", "UGFzc3dvcmQ6"],
        "" => {
            return Ok(Some(
                "BAD Error in IMAP command AUTHENTICATE: Missing arguments.".into(),
            ));
        }
        _ => return Ok(Some("NO Unsupported authentication mechanism.".into())),
    };
    let mut decoded = Vec::new();
    let mut raw = Vec::new();
    for challenge in steps {
        let response = match initial.take() {
            Some(response) => response,
            None => {
                write(reader, format!("+ {challenge}\r\n").as_bytes()).await?;
                match timeout(IDLE_TIMEOUT, read_line(reader, MAX_LINE)).await {
                    Ok(Ok(Some(line))) => String::from_utf8_lossy(&line).trim().to_string(),
                    Ok(Err(LineError::Io(error))) => return Err(error),
                    _ => return Ok(None),
                }
            }
        };
        if response == "*" {
            return Ok(Some("BAD Authentication aborted by client.".into()));
        }
        let encoded = if response == "=" {
            ""
        } else {
            response.as_str()
        };
        raw.push(response.clone());
        match base64_decode(encoded.as_bytes()) {
            Some(bytes) => decoded.push(bytes),
            None => return Ok(Some("BAD Invalid base64 data in continued response".into())),
        }
    }
    let (username, password, authzid) = if mechanism == "PLAIN" {
        match sasl_plain(&decoded[0]) {
            Some(credentials) => (
                credentials.username,
                credentials.password,
                credentials.authzid,
            ),
            None => (String::new(), String::new(), None),
        }
    } else {
        (
            String::from_utf8_lossy(&decoded[0]).into_owned(),
            String::from_utf8_lossy(&decoded[1]).into_owned(),
            None,
        )
    };
    Ok(Some(login(
        session,
        &mechanism,
        username,
        password,
        authzid,
        Some(raw.join(" ")),
        starttls,
    )))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MailboxContent {
    account_local: String,
    colleague_name: &'static str,
    colleague_email: String,
    access_kind: &'static str,
    access_subject: &'static str,
    access_label: &'static str,
    access_host: String,
    access_password: String,
    vendor: &'static str,
    vendor_email: &'static str,
    invoice_number: u32,
    invoice_amount: String,
    overdue_days: u8,
    cron_script: &'static str,
    databases: String,
    dump_size: &'static str,
    backup_host: String,
    backup_duration: u16,
    database_user: &'static str,
    credential_path: &'static str,
    ages: [i64; 5],
    message_ids: [String; 5],
}

const MAIL_COLLEAGUES: [(&str, &str); 12] = [
    ("Maya Chen", "maya.chen"),
    ("Dana Whitfield", "dana.whitfield"),
    ("Noah Patel", "noah.patel"),
    ("Olivia Brooks", "olivia.brooks"),
    ("Ethan Cole", "ethan.cole"),
    ("Sofia Reyes", "sofia.reyes"),
    ("Liam Carter", "liam.carter"),
    ("Ava Morgan", "ava.morgan"),
    ("Mason Lee", "mason.lee"),
    ("Isla Bennett", "isla.bennett"),
    ("Lucas Foster", "lucas.foster"),
    ("Zoe Kim", "zoe.kim"),
];

const ACCESS_TYPES: [(&str, &str, &str, &str, u8); 4] = [
    ("VPN", "Your VPN account is ready", "Gateway", "vpn", 0),
    ("SSO", "Your SSO enrollment is complete", "Portal", "sso", 1),
    ("jump host", "Jump host access details", "Host", "jump", 2),
    (
        "Wi-Fi",
        "Your office Wi-Fi access is ready",
        "Network",
        "wifi",
        3,
    ),
];

const MAIL_PASSWORD_WORDS: [&str; 12] = [
    "Cedar", "Quartz", "Harbor", "Meadow", "Copper", "Willow", "Comet", "Maple", "River", "Orchid",
    "Summit", "Amber",
];
const MAIL_PASSWORD_SYMBOLS: [&str; 6] = ["!", "#", "$", "%", "?", "*"];
const MAIL_VENDORS: [(&str, &str); 8] = [
    ("Northstar Office Supply", "accounts"),
    ("Blue Ridge Hosting", "billing"),
    ("Summit Data Services", "invoices"),
    ("Harbor Telecom", "ar"),
    ("Pioneer Business Systems", "payments"),
    ("Cedarworks Software", "billing"),
    ("Atlas Network Services", "accounts"),
    ("Brightline Logistics", "invoices"),
];
const BACKUP_SCRIPTS: [&str; 6] = [
    "/usr/local/bin/db-backup.sh",
    "/opt/ops/backup-mysql.sh",
    "/usr/local/sbin/backup-databases",
    "/usr/local/bin/nightly-sql-dump",
    "/opt/backup/bin/rotate-dumps.sh",
    "/usr/sbin/mysql-backup",
];
const MAIL_DATABASES: [&str; 8] = [
    "wordpress",
    "shop",
    "inventory",
    "billing",
    "support",
    "analytics",
    "crm",
    "orders",
];
const DUMP_SIZES: [&str; 6] = ["840M", "1.2G", "1.7G", "2.1G", "2.8G", "3.4G"];
const DATABASE_ACCOUNTS: [(&str, &str); 6] = [
    ("wp_admin", "/root/.my.cnf"),
    ("app_rw", "/etc/owl/app-db.cnf"),
    ("shop_admin", "/var/www/shop/.env"),
    ("wordpress", "/srv/wordpress/wp-config.php"),
    ("reporting", "/home/deploy/.db.cnf"),
    ("svc_orders", "/etc/mysql/credentials.cnf"),
];

fn pick_index(seed: u64, index: u64, length: usize) -> usize {
    let length = u64::try_from(length).unwrap_or(1).max(1);
    usize::try_from(mix(seed, index) % length).unwrap_or(0)
}

fn safe_mail_text(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_control() {
                '_'
            } else {
                character
            }
        })
        .collect()
}

fn mailbox_address(user: &str, domain: &str) -> String {
    let user = safe_mail_text(user);
    let domain = safe_mail_text(domain);
    if user.contains('@') {
        user
    } else {
        format!("{user}@{domain}")
    }
}

fn mailbox_seed(hostname: &str, persona: &persona::Persona, address: &str) -> u64 {
    let mac = persona
        .mac
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    seed_of(&format!(
        "imap\0{hostname}\0{}\0{mac}\0{address}",
        persona.netbios_name
    ))
}

fn mailbox_content(seed: u64, local: &str, domain: &str) -> MailboxContent {
    let local = safe_mail_text(local);
    let domain = safe_mail_text(domain);
    let (colleague_name, colleague_local) =
        MAIL_COLLEAGUES[pick_index(seed, 0, MAIL_COLLEAGUES.len())];
    let (access_kind, access_subject, access_label, access_prefix, password_pattern) =
        ACCESS_TYPES[pick_index(seed, 1, ACCESS_TYPES.len())];
    let first_word = MAIL_PASSWORD_WORDS[pick_index(seed, 2, MAIL_PASSWORD_WORDS.len())];
    let second_word = MAIL_PASSWORD_WORDS[pick_index(seed, 3, MAIL_PASSWORD_WORDS.len())];
    let password_number = 1000 + mix(seed, 4) % 9000;
    let password_symbol = MAIL_PASSWORD_SYMBOLS[pick_index(seed, 5, MAIL_PASSWORD_SYMBOLS.len())];
    let access_password = match password_pattern {
        0 => format!("{first_word}-{second_word}{password_number}{password_symbol}"),
        1 => format!("{first_word}{password_number}{password_symbol}{second_word}"),
        2 => format!("{first_word}{password_symbol}{password_number}-{second_word}"),
        _ => format!("{first_word}{second_word}-{password_number}{password_symbol}"),
    };
    let (vendor, vendor_email) = MAIL_VENDORS[pick_index(seed, 6, MAIL_VENDORS.len())];
    let invoice_number = 10_000 + u32::try_from(mix(seed, 7) % 90_000).unwrap_or(0);
    let amount_cents = 250_000 + mix(seed, 8) % 1_250_000;
    let overdue_days = 7 + u8::try_from(mix(seed, 9) % 24).unwrap_or(0);
    let cron_script = BACKUP_SCRIPTS[pick_index(seed, 10, BACKUP_SCRIPTS.len())];
    let first_database = pick_index(seed, 11, MAIL_DATABASES.len());
    let second_database = (first_database + 1 + pick_index(seed, 12, MAIL_DATABASES.len() - 1))
        % MAIL_DATABASES.len();
    let dump_size = DUMP_SIZES[pick_index(seed, 13, DUMP_SIZES.len())];
    let backup_host_number = 1 + mix(seed, 14) % 12;
    let backup_duration = 120 + u16::try_from(mix(seed, 15) % 781).unwrap_or(0);
    let (database_user, credential_path) =
        DATABASE_ACCOUNTS[pick_index(seed, 16, DATABASE_ACCOUNTS.len())];
    let database_age = 3 * 3_600 + i64::try_from(mix(seed, 17) % 1_801).unwrap_or(0);
    let sent_age = database_age + 1_800 + i64::try_from(mix(seed, 18) % 3_601).unwrap_or(0);
    let ages = [
        12 * 86_400 + i64::try_from(mix(seed, 19) % 86_400).unwrap_or(0),
        5 * 86_400 + i64::try_from(mix(seed, 20) % 86_400).unwrap_or(0),
        86_400 + i64::try_from(mix(seed, 21) % 43_200).unwrap_or(0),
        database_age,
        sent_age,
    ];
    let message_ids = [
        format!("vpn-{:05}", mix(seed, 22) % 100_000),
        format!("inv-{:05}", mix(seed, 23) % 100_000),
        format!("cron-{:05}", mix(seed, 24) % 100_000),
        format!("db-{:05}", mix(seed, 25) % 100_000),
        format!("sent-{:05}", mix(seed, 26) % 100_000),
    ];

    MailboxContent {
        account_local: local,
        colleague_name,
        colleague_email: format!("{colleague_local}@{domain}"),
        access_kind,
        access_subject,
        access_label,
        access_host: format!("{access_prefix}.{domain}"),
        access_password,
        vendor,
        vendor_email,
        invoice_number,
        invoice_amount: format!("USD {}.{:02}", amount_cents / 100, amount_cents % 100),
        overdue_days,
        cron_script,
        databases: format!(
            "{}, {}",
            MAIL_DATABASES[first_database], MAIL_DATABASES[second_database]
        ),
        dump_size,
        backup_host: format!("backup{backup_host_number:02}.{domain}"),
        backup_duration,
        database_user,
        credential_path,
        ages,
        message_ids,
    }
}

fn default_mailboxes(user: &str, domain: &str, now: i64, seed: u64) -> Vec<Mailbox> {
    let validity = (now - 90 * 86_400).max(1) as u32;
    let domain = safe_mail_text(domain);
    let address = mailbox_address(user, &domain);
    let local = address.split('@').next().unwrap_or(&address).to_string();
    let content = mailbox_content(seed, &local, &domain);
    let message = |from: &str, to: &str, subject: &str, age: i64, id: &str, body: &str| {
        let when = now - age;
        let text = format!(
            "Return-Path: <{}>\r\nDate: {}\r\nFrom: {from}\r\nTo: {to}\r\nSubject: {subject}\r\nMessage-ID: <{id}@{domain}>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n\r\n{}\r\n",
            from.rsplit('<')
                .next()
                .unwrap_or(from)
                .trim_end_matches('>'),
            rfc5322_date(when),
            body.replace('\n', "\r\n"),
        );
        (text.into_bytes(), imap_date(when))
    };
    let seen = || vec![r"\Seen".to_string()];

    let mut inbox = Mailbox::new("INBOX", None, validity);
    let (raw, date) = message(
        &format!("IT Support <it-support@{domain}>"),
        &address,
        content.access_subject,
        content.ages[0],
        &content.message_ids[0],
        &format!(
            "Hi {account_local},\n\nYour {} access has been provisioned.\n\n  {}:  {}\n  Username: {account_local}\n  Password: {}\n\nPlease change the temporary password after your first login.\n\nThanks,\nIT Support",
            content.access_kind,
            content.access_label,
            content.access_host,
            content.access_password,
            account_local = content.account_local
        ),
    );
    inbox.add(raw, seen(), date);
    let (raw, date) = message(
        &format!("{} <{}@{domain}>", content.vendor, content.vendor_email),
        &address,
        &format!("Invoice {} is overdue", content.invoice_number),
        content.ages[1],
        &content.message_ids[1],
        &format!(
            "Hello,\n\nOur records show that invoice {} ({}) is {} days overdue.\nThe remittance details are unchanged. Please confirm the payment date.\n\nRegards,\n{}",
            content.invoice_number, content.invoice_amount, content.overdue_days, content.vendor
        ),
    );
    inbox.add(raw, Vec::new(), date);
    let (raw, date) = message(
        &format!("Cron Daemon <root@{domain}>"),
        &format!("root@{domain}"),
        &format!("Cron <root@backup> {}", content.cron_script),
        content.ages[2],
        &content.message_ids[2],
        &format!(
            "db-backup: dumped {} ({}) to /var/backups/mysql/\ndb-backup: rsync to {}:/srv/backups ok\ndb-backup: finished in {}s",
            content.databases, content.dump_size, content.backup_host, content.backup_duration
        ),
    );
    inbox.add(raw, seen(), date);
    let (raw, date) = message(
        &format!("{} <{}>", content.colleague_name, content.colleague_email),
        &address,
        "Re: database access",
        content.ages[3],
        &content.message_ids[3],
        &format!(
            "The production DB user is {}; the password is in {} on the web\nserver. Please don't paste it into the ticket this time.\n\n{}",
            content.database_user, content.credential_path, content.colleague_name
        ),
    );
    inbox.add(raw, Vec::new(), date);

    let mut sent = Mailbox::new("Sent", Some(r"\Sent"), validity);
    let (raw, date) = message(
        &address,
        &format!("{} <{}>", content.colleague_name, content.colleague_email),
        "database access",
        content.ages[4],
        &content.message_ids[4],
        &format!(
            "Hi {}, which account should I use for the production database?",
            content.colleague_name
        ),
    );
    sent.add(raw, seen(), date);

    vec![
        inbox,
        Mailbox::new("Drafts", Some(r"\Drafts"), validity),
        sent,
        Mailbox::new("Junk", Some(r"\Junk"), validity),
        Mailbox::new("Trash", Some(r"\Trash"), validity),
    ]
}

/// IMAP LIST wildcard matching: `*` matches anything, `%` anything but the delimiter.
///
/// Runs in O(pattern × name) time. Backtracking is exponential in the number of
/// wildcards: fuzzing found that `LIST "" "*%%%…"` pinned a tokio worker
/// indefinitely, so this tracks the set of name prefixes the pattern so far can
/// match instead.
fn wildcard_match(pattern: &[u8], name: &[u8]) -> bool {
    // matched[j]: the pattern consumed so far matches name[..j] exactly.
    let mut matched = vec![false; name.len() + 1];
    matched[0] = true;
    let mut next = vec![false; name.len() + 1];
    for &symbol in pattern {
        match symbol {
            b'*' | b'%' => {
                // Extend any matched prefix by any run of bytes; `%` runs stop
                // at the hierarchy delimiter.
                let mut open = false;
                for j in 0..=name.len() {
                    open |= matched[j];
                    next[j] = open;
                    if symbol == b'%' && name.get(j) == Some(&b'.') {
                        open = false;
                    }
                }
            }
            byte => {
                next[0] = false;
                for j in 0..name.len() {
                    next[j + 1] = matched[j] && name[j] == byte;
                }
            }
        }
        std::mem::swap(&mut matched, &mut next);
        if !matched.contains(&true) {
            return false;
        }
    }
    matched[name.len()]
}

fn list(session: &Session, out: &mut Vec<u8>, name: &str, args: &[Arg]) -> String {
    let mut plain = args.iter().filter(|arg| !matches!(arg, Arg::List(_)));
    let (Some(reference), Some(pattern)) = (plain.next(), plain.next()) else {
        return format!("BAD Error in IMAP command {name}: Missing arguments.");
    };
    let mut pattern_text = reference.text();
    pattern_text.push_str(&pattern.text());
    let pattern = pattern_text;
    if pattern.len() > MAX_LIST_PATTERN {
        return format!("BAD Error in IMAP command {name}: Mailbox pattern too long.");
    }
    if pattern.is_empty() {
        out.extend_from_slice(b"* LIST (\\Noselect) \".\" \"\"\r\n");
    } else {
        for mailbox in &session.mailboxes {
            if name == "LSUB" && !mailbox.subscribed {
                continue;
            }
            let matches = if mailbox.name == "INBOX" {
                wildcard_match(pattern.to_ascii_uppercase().as_bytes(), b"INBOX")
            } else {
                wildcard_match(pattern.as_bytes(), mailbox.name.as_bytes())
            };
            if matches {
                let children = if session
                    .mailboxes
                    .iter()
                    .any(|other| other.name.starts_with(&format!("{}.", mailbox.name)))
                {
                    r"\HasChildren"
                } else {
                    r"\HasNoChildren"
                };
                let attributes = match mailbox.special {
                    Some(special) => format!("{children} {special}"),
                    None => children.to_string(),
                };
                out.extend_from_slice(format!("* {name} ({attributes}) \".\" ").as_bytes());
                push_string(out, mailbox.name.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
        }
    }
    format!("OK {} completed (0.001 + 0.000 secs).", capitalize(name))
}

fn status(session: &Session, out: &mut Vec<u8>, args: &[Arg]) -> String {
    let (Some(name), Some(Arg::List(items))) = (mailbox_arg(args.first()), args.get(1)) else {
        return "BAD Error in IMAP command STATUS: Invalid arguments.".into();
    };
    let Some(index) = session.find(&name) else {
        return format!("NO Mailbox doesn't exist: {name}");
    };
    let mailbox = &session.mailboxes[index];
    let mut values = Vec::new();
    for item in items.split_whitespace() {
        let item = item.to_ascii_uppercase();
        let value = match item.as_str() {
            "MESSAGES" => mailbox.messages.len(),
            "RECENT" => 0,
            "UIDNEXT" => mailbox.uid_next as usize,
            "UIDVALIDITY" => mailbox.uid_validity as usize,
            "UNSEEN" => mailbox.unseen(),
            _ => return "BAD Error in IMAP command STATUS: Invalid status item.".into(),
        };
        values.push(format!("{item} {value}"));
    }
    out.extend_from_slice(b"* STATUS ");
    push_string(out, mailbox.name.as_bytes());
    out.extend_from_slice(format!(" ({})\r\n", values.join(" ")).as_bytes());
    "OK Status completed (0.001 + 0.000 secs).".into()
}

fn select(session: &mut Session, out: &mut Vec<u8>, read_only: bool, args: &[Arg]) -> String {
    session.selected = None;
    let Some(name) = mailbox_arg(args.first()) else {
        return "BAD Error in IMAP command SELECT: Missing arguments.".into();
    };
    let Some(index) = session.find(&name) else {
        return format!("NO Mailbox doesn't exist: {name}");
    };
    let mailbox = &session.mailboxes[index];
    out.extend_from_slice(format!("* FLAGS ({SYSTEM_FLAGS})\r\n").as_bytes());
    if read_only {
        out.extend_from_slice(b"* OK [PERMANENTFLAGS ()] Read-only mailbox.\r\n");
    } else {
        out.extend_from_slice(
            format!("* OK [PERMANENTFLAGS ({SYSTEM_FLAGS} \\*)] Flags permitted.\r\n").as_bytes(),
        );
    }
    out.extend_from_slice(
        format!("* {} EXISTS\r\n* 0 RECENT\r\n", mailbox.messages.len()).as_bytes(),
    );
    if let Some(first) = mailbox.messages.iter().position(|m| !m.has_flag(r"\Seen")) {
        out.extend_from_slice(format!("* OK [UNSEEN {}] First unseen.\r\n", first + 1).as_bytes());
    }
    out.extend_from_slice(
        format!(
            "* OK [UIDVALIDITY {}] UIDs valid\r\n* OK [UIDNEXT {}] Predicted next UID\r\n",
            mailbox.uid_validity, mailbox.uid_next
        )
        .as_bytes(),
    );
    session.selected = Some((mailbox.name.clone(), read_only));
    if read_only {
        "OK [READ-ONLY] Examine completed (0.001 + 0.000 secs).".into()
    } else {
        "OK [READ-WRITE] Select completed (0.001 + 0.000 secs).".into()
    }
}

fn valid_new_name(name: &str) -> bool {
    !name.is_empty()
        && !name.eq_ignore_ascii_case("INBOX")
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.contains(['*', '%'])
        && !name.chars().any(char::is_control)
}

fn create(session: &mut Session, args: &[Arg]) -> String {
    let Some(name) = mailbox_arg(args.first()) else {
        return "BAD Error in IMAP command CREATE: Missing arguments.".into();
    };
    let name = name.trim_end_matches('.').to_string();
    if session.find(&name).is_some() {
        return "NO Mailbox already exists".into();
    }
    if name.len() > MAX_MAILBOX_NAME {
        return "NO [CANNOT] Mailbox name too long".into();
    }
    if !valid_new_name(&name) {
        return "NO Invalid mailbox name".into();
    }
    if session.mailboxes.len() >= MAX_MAILBOXES {
        return "NO [LIMIT] Mailbox limit exceeded".into();
    }
    let validity = session.mailboxes.first().map_or(1, |m| m.uid_validity);
    session.mailboxes.push(Mailbox::new(&name, None, validity));
    "OK Create completed.".into()
}

fn delete(session: &mut Session, args: &[Arg]) -> String {
    let Some(name) = mailbox_arg(args.first()) else {
        return "BAD Error in IMAP command DELETE: Missing arguments.".into();
    };
    if name.eq_ignore_ascii_case("INBOX") {
        return "NO INBOX can't be deleted.".into();
    }
    let Some(index) = session.find(&name) else {
        return format!("NO Mailbox doesn't exist: {name}");
    };
    if session.selected_index() == Some(index) {
        session.selected = None;
    }
    session.mailboxes.remove(index);
    "OK Delete completed.".into()
}

fn rename(session: &mut Session, args: &[Arg]) -> String {
    let (Some(from), Some(to)) = (mailbox_arg(args.first()), mailbox_arg(args.get(1))) else {
        return "BAD Error in IMAP command RENAME: Missing arguments.".into();
    };
    let Some(index) = session.find(&from) else {
        return format!("NO Mailbox doesn't exist: {from}");
    };
    if session.find(&to).is_some() {
        return "NO Target mailbox already exists".into();
    }
    if to.len() > MAX_MAILBOX_NAME {
        return "NO [CANNOT] Mailbox name too long".into();
    }
    if !valid_new_name(&to) || from.eq_ignore_ascii_case("INBOX") {
        return "NO Invalid mailbox name".into();
    }
    if session.selected_index() == Some(index) {
        session.selected = None;
    }
    session.mailboxes[index].name = to;
    "OK Rename completed.".into()
}

fn parse_flags(text: &str) -> Vec<String> {
    let mut flags: Vec<String> = Vec::new();
    for flag in text.split_whitespace() {
        let flag = flag.strip_prefix('\\').map_or_else(
            || flag.to_string(),
            |name| format!("\\{}", capitalize(name)),
        );
        if flag != r"\Recent" && !flags.iter().any(|f| f.eq_ignore_ascii_case(&flag)) {
            flags.push(flag);
        }
    }
    flags.truncate(32);
    flags
}

fn append(session: &mut Session, out: &mut Vec<u8>, args: &[Arg]) -> String {
    let (Some(name), Some(Arg::Str(raw))) = (mailbox_arg(args.first()), args.last()) else {
        return "BAD Error in IMAP command APPEND: Invalid arguments.".into();
    };
    if args.len() < 2 {
        return "BAD Error in IMAP command APPEND: Invalid arguments.".into();
    }
    let middle = &args[1..args.len() - 1];
    let flags = middle
        .iter()
        .find_map(|arg| match arg {
            Arg::List(flags) => Some(parse_flags(flags)),
            _ => None,
        })
        .unwrap_or_default();
    let date = middle
        .iter()
        .find_map(|arg| match arg {
            Arg::Str(date) => Some(String::from_utf8_lossy(date).into_owned()),
            _ => None,
        })
        .unwrap_or_else(|| imap_date(unix_now()));

    let index = session.find(&name);
    let mut fields = Map::from_iter([
        ("mailbox".to_string(), Value::String(name.clone())),
        (
            "flags".to_string(),
            Value::Array(flags.iter().cloned().map(Value::String).collect()),
        ),
        ("stored".to_string(), Value::Bool(index.is_some())),
    ]);
    for (field, header) in [("subject", "Subject"), ("message_id", "Message-ID")] {
        if let Some(value) = header_value(raw, header) {
            fields.insert(field.into(), Value::String(value));
        }
    }
    insert_body_fields(&mut fields, raw);
    session.record(
        "imap_append",
        Some(&format!("APPEND {name} size={}", raw.len())),
        fields,
    );

    let Some(index) = index else {
        return format!("NO [TRYCREATE] Mailbox doesn't exist: {name}");
    };
    if session.stored + raw.len() > MAX_SESSION_STORAGE {
        return "NO [OVERQUOTA] Quota exceeded (mailbox for user is full)".into();
    }
    session.stored += raw.len();
    let selected = session.selected_index() == Some(index);
    let mailbox = &mut session.mailboxes[index];
    let uid = mailbox.add(raw.clone(), flags, date);
    if selected {
        out.extend_from_slice(format!("* {} EXISTS\r\n", mailbox.messages.len()).as_bytes());
    }
    format!(
        "OK [APPENDUID {} {uid}] Append completed.",
        mailbox.uid_validity
    )
}

/// Parses a sequence set into inclusive ranges, with `*` meaning `max`.
fn parse_sequence_set(text: &str, max: u32) -> Option<Vec<(u32, u32)>> {
    let number = |value: &str| -> Option<u32> {
        if value == "*" {
            Some(max)
        } else {
            value.parse::<u32>().ok().filter(|n| *n > 0)
        }
    };
    text.split(',')
        .map(|range| {
            let (start, end) = match range.split_once(':') {
                Some((start, end)) => (number(start)?, number(end)?),
                None => {
                    let value = number(range)?;
                    (value, value)
                }
            };
            Some((start.min(end), start.max(end)))
        })
        .collect()
}

fn select_messages(mailbox: &Mailbox, set: &str, uid: bool) -> Option<Vec<usize>> {
    let max = if uid {
        mailbox.messages.last().map_or(0, |m| m.uid)
    } else {
        mailbox.messages.len() as u32
    };
    let ranges = parse_sequence_set(set, max)?;
    Some(
        mailbox
            .messages
            .iter()
            .enumerate()
            .filter(|(index, message)| {
                let id = if uid { message.uid } else { *index as u32 + 1 };
                ranges
                    .iter()
                    .any(|(start, end)| (*start..=*end).contains(&id))
            })
            .map(|(index, _)| index)
            .collect(),
    )
}

fn expunge(session: &mut Session, out: &mut Vec<u8>, uid_set: Option<&str>) {
    let Some(index) = session.selected_index() else {
        return;
    };
    let mailbox = &mut session.mailboxes[index];
    let allowed = uid_set.map(|set| select_messages(mailbox, set, true).unwrap_or_default());
    for position in (0..mailbox.messages.len()).rev() {
        if mailbox.messages[position].has_flag(r"\Deleted")
            && allowed
                .as_ref()
                .is_none_or(|allowed| allowed.contains(&position))
        {
            mailbox.messages.remove(position);
            out.extend_from_slice(format!("* {} EXPUNGE\r\n", position + 1).as_bytes());
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Section {
    Full,
    Header,
    Text,
    Fields(Vec<String>, bool),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FetchItem {
    Flags,
    Uid,
    InternalDate,
    Size,
    Envelope,
    BodyStructure,
    Body,
    Rfc822,
    Rfc822Header,
    Rfc822Text,
    Section {
        label: String,
        section: Section,
        peek: bool,
        partial: Option<(usize, usize)>,
    },
}

impl FetchItem {
    fn marks_seen(&self) -> bool {
        matches!(
            self,
            Self::Rfc822 | Self::Rfc822Text | Self::Section { peek: false, .. }
        )
    }
}

/// Splits a FETCH attribute list at top-level spaces.
fn split_items(text: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut current = String::new();
    let mut depth = 0i32;
    for character in text.chars() {
        match character {
            '[' | '(' => depth += 1,
            ']' | ')' => depth -= 1,
            ' ' if depth == 0 => {
                if !current.is_empty() {
                    items.push(std::mem::take(&mut current));
                }
                continue;
            }
            _ => {}
        }
        current.push(character);
    }
    if !current.is_empty() {
        items.push(current);
    }
    items
}

fn parse_fetch_items(args: &[Arg]) -> Option<Vec<FetchItem>> {
    let text = args.iter().map(Arg::text).collect::<Vec<_>>().join(" ");
    let mut items = Vec::new();
    for item in split_items(&text) {
        let upper = item.to_ascii_uppercase();
        match upper.as_str() {
            "ALL" => items.extend([
                FetchItem::Flags,
                FetchItem::InternalDate,
                FetchItem::Size,
                FetchItem::Envelope,
            ]),
            "FAST" => items.extend([FetchItem::Flags, FetchItem::InternalDate, FetchItem::Size]),
            "FULL" => items.extend([
                FetchItem::Flags,
                FetchItem::InternalDate,
                FetchItem::Size,
                FetchItem::Envelope,
                FetchItem::Body,
            ]),
            "FLAGS" => items.push(FetchItem::Flags),
            "UID" => items.push(FetchItem::Uid),
            "INTERNALDATE" => items.push(FetchItem::InternalDate),
            "RFC822.SIZE" => items.push(FetchItem::Size),
            "ENVELOPE" => items.push(FetchItem::Envelope),
            "BODYSTRUCTURE" => items.push(FetchItem::BodyStructure),
            "BODY" => items.push(FetchItem::Body),
            "RFC822" => items.push(FetchItem::Rfc822),
            "RFC822.HEADER" => items.push(FetchItem::Rfc822Header),
            "RFC822.TEXT" => items.push(FetchItem::Rfc822Text),
            _ => {
                let (prefix, peek) = if upper.starts_with("BODY.PEEK[") {
                    (10, true)
                } else if upper.starts_with("BODY[") {
                    (5, false)
                } else {
                    return None;
                };
                let close = item.rfind(']')?;
                let inner = item.get(prefix..close)?;
                let rest = &item[close + 1..];
                let partial = if rest.is_empty() {
                    None
                } else {
                    let (start, length) =
                        rest.strip_prefix('<')?.strip_suffix('>')?.split_once('.')?;
                    Some((start.parse().ok()?, length.parse().ok()?))
                };
                let inner_upper = inner.to_ascii_uppercase();
                let section = match inner_upper.split_once(' ') {
                    None if inner.is_empty() => Section::Full,
                    None if inner_upper == "HEADER" || inner_upper == "MIME" => Section::Header,
                    None if inner_upper == "TEXT" || inner_upper == "1" => Section::Text,
                    Some((keyword, names))
                        if keyword == "HEADER.FIELDS" || keyword == "HEADER.FIELDS.NOT" =>
                    {
                        let names = names.trim().trim_start_matches('(').trim_end_matches(')');
                        Section::Fields(
                            names.split_whitespace().map(str::to_string).collect(),
                            keyword.ends_with(".NOT"),
                        )
                    }
                    _ => Section::Fields(Vec::new(), false),
                };
                let mut label = format!("BODY[{inner}]");
                if let Some((start, _)) = partial {
                    label.push_str(&format!("<{start}>"));
                }
                items.push(FetchItem::Section {
                    label,
                    section,
                    peek,
                    partial,
                });
            }
        }
    }
    (!items.is_empty()).then_some(items)
}

fn header_fields(header: &[u8], names: &[String], not: bool) -> Vec<u8> {
    let mut selected = Vec::new();
    let mut include = false;
    for line in header.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        if !line.starts_with(b" ") && !line.starts_with(b"\t") {
            let name = line.split(|byte| *byte == b':').next().unwrap_or_default();
            let listed = names
                .iter()
                .any(|wanted| wanted.as_bytes().eq_ignore_ascii_case(name));
            include = listed != not;
        }
        if include {
            selected.extend_from_slice(line);
            selected.extend_from_slice(b"\r\n");
        }
    }
    selected.extend_from_slice(b"\r\n");
    selected
}

fn push_addresses(out: &mut Vec<u8>, value: Option<&str>) {
    let Some(value) = value.filter(|value| !value.trim().is_empty()) else {
        out.extend_from_slice(b"NIL");
        return;
    };
    let mut entries = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for character in value.chars() {
        match character {
            '"' => quoted = !quoted,
            ',' if !quoted => {
                entries.push(std::mem::take(&mut current));
                continue;
            }
            _ => {}
        }
        current.push(character);
    }
    entries.push(current);
    out.push(b'(');
    for entry in entries
        .iter()
        .map(|entry| entry.trim())
        .filter(|e| !e.is_empty())
    {
        let (name, address) = match (entry.rfind('<'), entry.rfind('>')) {
            (Some(open), Some(close)) if open < close => {
                let name = entry[..open].trim().trim_matches('"').trim();
                ((!name.is_empty()).then_some(name), &entry[open + 1..close])
            }
            _ => (None, entry),
        };
        let (mailbox, host) = address.split_once('@').unwrap_or((address, ""));
        out.push(b'(');
        push_nstring(out, name);
        out.extend_from_slice(b" NIL ");
        push_string(out, mailbox.as_bytes());
        out.push(b' ');
        push_string(out, host.as_bytes());
        out.push(b')');
    }
    out.push(b')');
}

fn push_envelope(out: &mut Vec<u8>, raw: &[u8]) {
    let header = |name| header_value(raw, name);
    let from = header("From");
    out.push(b'(');
    push_nstring(out, header("Date").as_deref());
    out.push(b' ');
    push_nstring(out, header("Subject").as_deref());
    out.push(b' ');
    push_addresses(out, from.as_deref());
    out.push(b' ');
    push_addresses(out, header("Sender").or_else(|| from.clone()).as_deref());
    out.push(b' ');
    push_addresses(out, header("Reply-To").or(from).as_deref());
    for name in ["To", "Cc", "Bcc"] {
        out.push(b' ');
        push_addresses(out, header(name).as_deref());
    }
    out.push(b' ');
    push_nstring(out, header("In-Reply-To").as_deref());
    out.push(b' ');
    push_nstring(out, header("Message-ID").as_deref());
    out.push(b')');
}

fn push_fetch_item(out: &mut Vec<u8>, message: &Message, item: &FetchItem) {
    let (header, text) = message.split();
    let structure = |extended: bool| {
        format!(
            "(\"text\" \"plain\" (\"charset\" \"utf-8\") NIL NIL \"7bit\" {} {}{})",
            text.len(),
            text.iter().filter(|byte| **byte == b'\n').count(),
            if extended { " NIL NIL NIL NIL" } else { "" }
        )
    };
    match item {
        FetchItem::Flags => {
            out.extend_from_slice(format!("FLAGS ({})", message.flags.join(" ")).as_bytes());
        }
        FetchItem::Uid => out.extend_from_slice(format!("UID {}", message.uid).as_bytes()),
        FetchItem::InternalDate => out.extend_from_slice(
            format!(
                "INTERNALDATE \"{}\"",
                message.internal_date.replace('"', "")
            )
            .as_bytes(),
        ),
        FetchItem::Size => {
            out.extend_from_slice(format!("RFC822.SIZE {}", message.raw.len()).as_bytes());
        }
        FetchItem::Envelope => {
            out.extend_from_slice(b"ENVELOPE ");
            push_envelope(out, &message.raw);
        }
        FetchItem::BodyStructure => {
            out.extend_from_slice(format!("BODYSTRUCTURE {}", structure(true)).as_bytes());
        }
        FetchItem::Body => out.extend_from_slice(format!("BODY {}", structure(false)).as_bytes()),
        FetchItem::Rfc822 => {
            out.extend_from_slice(b"RFC822 ");
            push_literal(out, &message.raw);
        }
        FetchItem::Rfc822Header => {
            out.extend_from_slice(b"RFC822.HEADER ");
            push_literal(out, header);
        }
        FetchItem::Rfc822Text => {
            out.extend_from_slice(b"RFC822.TEXT ");
            push_literal(out, text);
        }
        FetchItem::Section {
            label,
            section,
            partial,
            ..
        } => {
            let content = match section {
                Section::Full => message.raw.clone(),
                Section::Header => header.to_vec(),
                Section::Text => text.to_vec(),
                Section::Fields(names, not) => header_fields(header, names, *not),
            };
            let content = match partial {
                Some((start, length)) => {
                    let start = (*start).min(content.len());
                    let end = start.saturating_add(*length).min(content.len());
                    content[start..end].to_vec()
                }
                None => content,
            };
            out.extend_from_slice(label.as_bytes());
            out.push(b' ');
            push_literal(out, &content);
        }
    }
}

fn fetch(session: &mut Session, out: &mut Vec<u8>, uid: bool, args: &[Arg]) -> String {
    let command = if uid { "UID FETCH" } else { "FETCH" };
    let (Some(set), Some(mut items)) = (args.first(), args.get(1..).and_then(parse_fetch_items))
    else {
        return format!("BAD Error in IMAP command {command}: Invalid arguments.");
    };
    if uid && !items.contains(&FetchItem::Uid) {
        items.insert(0, FetchItem::Uid);
    }
    let read_only = session.read_only();
    let Some(index) = session.selected_index() else {
        return "BAD No mailbox selected.".into();
    };
    let mailbox = &mut session.mailboxes[index];
    let Some(selected) = select_messages(mailbox, &set.text(), uid) else {
        return format!("BAD Error in IMAP command {command}: Invalid messageset");
    };
    let marks_seen = !read_only && items.iter().any(FetchItem::marks_seen);
    for position in selected {
        let message = &mut mailbox.messages[position];
        let newly_seen = marks_seen && !message.has_flag(r"\Seen");
        if newly_seen {
            message.flags.push(r"\Seen".into());
        }
        out.extend_from_slice(format!("* {} FETCH (", position + 1).as_bytes());
        for (number, item) in items.iter().enumerate() {
            if number > 0 {
                out.push(b' ');
            }
            push_fetch_item(out, message, item);
        }
        if newly_seen && !items.contains(&FetchItem::Flags) {
            out.push(b' ');
            push_fetch_item(out, message, &FetchItem::Flags);
        }
        out.extend_from_slice(b")\r\n");
    }
    "OK Fetch completed (0.001 + 0.000 secs).".into()
}

#[derive(Debug)]
enum SearchKey {
    All,
    Flag(&'static str, bool),
    Uid(String),
    Sequence(String),
    Header(String, String),
    Text(bool, String),
    Larger(usize),
    Smaller(usize),
    Not(Box<SearchKey>),
    Or(Box<SearchKey>, Box<SearchKey>),
    And(Vec<SearchKey>),
}

fn parse_search_key(args: &[Arg], position: &mut usize) -> Option<SearchKey> {
    let arg = args.get(*position)?;
    *position += 1;
    let next = |position: &mut usize| {
        let value = args.get(*position).map(Arg::text);
        *position += 1;
        value
    };
    if let Arg::List(inner) = arg {
        let mut nested = Vec::new();
        tokenize_text(inner.as_bytes(), &mut nested);
        let mut index = 0;
        let mut keys = Vec::new();
        while index < nested.len() {
            keys.push(parse_search_key(&nested, &mut index)?);
        }
        return Some(SearchKey::And(keys));
    }
    let word = arg.text().to_ascii_uppercase();
    let flag = |name: &'static str, present: bool| Some(SearchKey::Flag(name, present));
    match word.as_str() {
        "ALL" | "OLD" => Some(SearchKey::All),
        "SEEN" => flag(r"\Seen", true),
        "UNSEEN" | "NEW" => flag(r"\Seen", false),
        "DELETED" => flag(r"\Deleted", true),
        "UNDELETED" => flag(r"\Deleted", false),
        "FLAGGED" => flag(r"\Flagged", true),
        "UNFLAGGED" => flag(r"\Flagged", false),
        "ANSWERED" => flag(r"\Answered", true),
        "UNANSWERED" => flag(r"\Answered", false),
        "DRAFT" => flag(r"\Draft", true),
        "UNDRAFT" => flag(r"\Draft", false),
        "RECENT" => flag(r"\Recent", true),
        "UID" => next(position).map(SearchKey::Uid),
        "SUBJECT" | "FROM" | "TO" | "CC" | "BCC" => {
            next(position).map(|value| SearchKey::Header(word.clone(), value))
        }
        "HEADER" => {
            let name = next(position)?;
            next(position).map(|value| SearchKey::Header(name, value))
        }
        "BODY" | "TEXT" => next(position).map(|value| SearchKey::Text(word == "TEXT", value)),
        "LARGER" => next(position)?.parse().ok().map(SearchKey::Larger),
        "SMALLER" => next(position)?.parse().ok().map(SearchKey::Smaller),
        "BEFORE" | "ON" | "SINCE" | "SENTBEFORE" | "SENTON" | "SENTSINCE" | "KEYWORD"
        | "UNKEYWORD" => next(position).map(|_| SearchKey::All),
        "NOT" => parse_search_key(args, position).map(|key| SearchKey::Not(Box::new(key))),
        "OR" => {
            let left = parse_search_key(args, position)?;
            let right = parse_search_key(args, position)?;
            Some(SearchKey::Or(Box::new(left), Box::new(right)))
        }
        _ if !word.is_empty()
            && word
                .bytes()
                .all(|byte| byte.is_ascii_digit() || b":,*".contains(&byte)) =>
        {
            Some(SearchKey::Sequence(word))
        }
        _ => None,
    }
}

fn search_matches(key: &SearchKey, mailbox: &Mailbox, position: usize) -> bool {
    let message = &mailbox.messages[position];
    let contains = |haystack: &[u8], needle: &str| {
        String::from_utf8_lossy(haystack)
            .to_lowercase()
            .contains(&needle.to_lowercase())
    };
    match key {
        SearchKey::All => true,
        SearchKey::Flag(flag, present) => message.has_flag(flag) == *present,
        SearchKey::Uid(set) => {
            select_messages(mailbox, set, true).is_some_and(|selected| selected.contains(&position))
        }
        SearchKey::Sequence(set) => select_messages(mailbox, set, false)
            .is_some_and(|selected| selected.contains(&position)),
        SearchKey::Header(name, value) => header_value(&message.raw, name)
            .is_some_and(|header| contains(header.as_bytes(), value)),
        SearchKey::Text(whole, value) => {
            let (_, text) = message.split();
            contains(if *whole { &message.raw } else { text }, value)
        }
        SearchKey::Larger(size) => message.raw.len() > *size,
        SearchKey::Smaller(size) => message.raw.len() < *size,
        SearchKey::Not(key) => !search_matches(key, mailbox, position),
        SearchKey::Or(left, right) => {
            search_matches(left, mailbox, position) || search_matches(right, mailbox, position)
        }
        SearchKey::And(keys) => keys
            .iter()
            .all(|key| search_matches(key, mailbox, position)),
    }
}

fn search(session: &mut Session, out: &mut Vec<u8>, uid: bool, args: &[Arg]) -> String {
    let command = if uid { "UID SEARCH" } else { "SEARCH" };
    let mut position = 0;
    if args
        .first()
        .is_some_and(|arg| arg.text().eq_ignore_ascii_case("CHARSET"))
    {
        position = 2;
    }
    let mut keys = Vec::new();
    while position < args.len() {
        match parse_search_key(args, &mut position) {
            Some(key) => keys.push(key),
            None => return format!("BAD Error in IMAP command {command}: Unknown search key."),
        }
    }
    if keys.is_empty() {
        return format!("BAD Error in IMAP command {command}: Missing search parameters.");
    }
    let key = SearchKey::And(keys);
    let Some(index) = session.selected_index() else {
        return "BAD No mailbox selected.".into();
    };
    let mailbox = &session.mailboxes[index];
    out.extend_from_slice(b"* SEARCH");
    for position in 0..mailbox.messages.len() {
        if search_matches(&key, mailbox, position) {
            let id = if uid {
                mailbox.messages[position].uid
            } else {
                position as u32 + 1
            };
            out.extend_from_slice(format!(" {id}").as_bytes());
        }
    }
    out.extend_from_slice(b"\r\n");
    "OK Search completed (0.001 + 0.000 secs).".into()
}

fn store(session: &mut Session, out: &mut Vec<u8>, uid: bool, args: &[Arg]) -> String {
    let command = if uid { "UID STORE" } else { "STORE" };
    let (Some(set), Some(operation)) = (args.first(), args.get(1)) else {
        return format!("BAD Error in IMAP command {command}: Missing arguments.");
    };
    let operation = operation.text().to_ascii_uppercase();
    let silent = operation.ends_with(".SILENT");
    let mode = match operation.trim_end_matches(".SILENT") {
        "FLAGS" => 0,
        "+FLAGS" => 1,
        "-FLAGS" => -1,
        _ => return format!("BAD Error in IMAP command {command}: Invalid arguments."),
    };
    let flags = parse_flags(
        &args[2..]
            .iter()
            .map(Arg::text)
            .collect::<Vec<_>>()
            .join(" "),
    );
    if session.read_only() {
        return "NO Mailbox is read-only.".into();
    }
    let Some(index) = session.selected_index() else {
        return "BAD No mailbox selected.".into();
    };
    let mailbox = &mut session.mailboxes[index];
    let Some(selected) = select_messages(mailbox, &set.text(), uid) else {
        return format!("BAD Error in IMAP command {command}: Invalid messageset");
    };
    for position in selected {
        let message = &mut mailbox.messages[position];
        match mode {
            0 => message.flags = flags.clone(),
            1 => {
                for flag in &flags {
                    if !message.has_flag(flag) {
                        message.flags.push(flag.clone());
                    }
                }
            }
            _ => message
                .flags
                .retain(|existing| !flags.iter().any(|f| f.eq_ignore_ascii_case(existing))),
        }
        if !silent {
            out.extend_from_slice(format!("* {} FETCH (", position + 1).as_bytes());
            if uid {
                out.extend_from_slice(format!("UID {} ", message.uid).as_bytes());
            }
            push_fetch_item(out, message, &FetchItem::Flags);
            out.extend_from_slice(b")\r\n");
        }
    }
    "OK Store completed.".into()
}

fn copy(session: &mut Session, out: &mut Vec<u8>, uid: bool, remove: bool, args: &[Arg]) -> String {
    let verb = if remove { "MOVE" } else { "COPY" };
    let (Some(set), Some(target)) = (args.first(), mailbox_arg(args.get(1))) else {
        return format!("BAD Error in IMAP command {verb}: Missing arguments.");
    };
    if remove && session.read_only() {
        return "NO Mailbox is read-only.".into();
    }
    let Some(source) = session.selected_index() else {
        return "BAD No mailbox selected.".into();
    };
    let Some(selected) = select_messages(&session.mailboxes[source], &set.text(), uid) else {
        return format!("BAD Error in IMAP command {verb}: Invalid messageset");
    };
    let Some(destination) = session.find(&target) else {
        return format!("NO [TRYCREATE] Mailbox doesn't exist: {target}");
    };
    let messages = selected
        .iter()
        .map(|position| session.mailboxes[source].messages[*position].clone())
        .collect::<Vec<_>>();
    let size = messages
        .iter()
        .map(|message| message.raw.len())
        .sum::<usize>();
    if session.stored + size > MAX_SESSION_STORAGE {
        return "NO [OVERQUOTA] Quota exceeded (mailbox for user is full)".into();
    }
    session.stored += size;
    let mut source_uids = Vec::new();
    let mut destination_uids = Vec::new();
    for message in messages {
        source_uids.push(message.uid.to_string());
        let uid =
            session.mailboxes[destination].add(message.raw, message.flags, message.internal_date);
        destination_uids.push(uid.to_string());
    }
    let validity = session.mailboxes[destination].uid_validity;
    let code = if source_uids.is_empty() {
        String::new()
    } else {
        format!(
            "[COPYUID {validity} {} {}] ",
            source_uids.join(","),
            destination_uids.join(",")
        )
    };
    if remove {
        // RFC 6851: COPYUID goes in an untagged OK before the expunges.
        if !code.is_empty() {
            out.extend_from_slice(format!("* OK {code}Moved UIDs.\r\n").as_bytes());
        }
        let mailbox = &mut session.mailboxes[source];
        for position in selected.into_iter().rev() {
            mailbox.messages.remove(position);
            out.extend_from_slice(format!("* {} EXPUNGE\r\n", position + 1).as_bytes());
        }
        "OK Move completed.".into()
    } else {
        format!("OK {code}Copy completed.")
    }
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
            "owl-imap-{}-{}.jsonl",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn settings(path: &std::path::Path) -> MailSettings {
        MailSettings::new(
            EventLogger::new(Some(path), LogFormat::Vector, "mx".into(), None, None).unwrap(),
            "mail".into(),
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
        async fn line(&mut self) -> String {
            let mut line = String::new();
            self.reader.read_line(&mut line).await.unwrap();
            line
        }

        /// Sends a tagged command and returns everything up to its completion.
        async fn send(&mut self, tag: &str, command: &str) -> String {
            self.write(&format!("{tag} {command}\r\n")).await;
            self.until(tag).await
        }

        async fn write(&mut self, text: &str) {
            self.reader
                .get_mut()
                .write_all(text.as_bytes())
                .await
                .unwrap();
        }

        async fn until(&mut self, tag: &str) -> String {
            let mut all = String::new();
            loop {
                let line = self.line().await;
                assert!(!line.is_empty(), "connection closed: {all}");
                all.push_str(&line);
                if line.starts_with(&format!("{tag} ")) {
                    return all;
                }
                // Read literal payloads verbatim so their lines are not mistaken
                // for tagged completions.
                if let Some((size, _, _)) = literal_suffix(line.trim_end().as_bytes()) {
                    let mut literal = vec![0; size];
                    self.reader.read_exact(&mut literal).await.unwrap();
                    all.push_str(&String::from_utf8_lossy(&literal));
                }
            }
        }
    }

    async fn start(path: &std::path::Path) -> (Client, tokio::task::JoinHandle<io::Result<()>>) {
        let (client, server) = tokio::io::duplex(256 * 1024);
        let task = tokio::spawn(handle_connection(
            server,
            "203.0.113.9:50000".parse().unwrap(),
            settings(path),
            None,
            false,
        ));
        let mut client = Client {
            reader: BufReader::new(client),
        };
        let greeting = client.line().await;
        assert!(
            greeting.starts_with("* OK [CAPABILITY IMAP4rev1 "),
            "{greeting}"
        );
        assert!(greeting.contains("AUTH=PLAIN"));
        assert!(!greeting.contains("STARTTLS"));
        assert!(greeting.ends_with("] Dovecot (Ubuntu) ready.\r\n"));
        (client, task)
    }

    #[test]
    fn tokenizer_handles_quotes_lists_brackets_and_literals() {
        let parts = vec![
            Part::Text(br#"a1 LOGIN "us\"er" "#.to_vec()),
            Part::Literal(b"p w".to_vec()),
            Part::Text(b" (\\Seen \\Draft) BODY.PEEK[HEADER.FIELDS (FROM TO)]<0.10>".to_vec()),
        ];
        assert_eq!(
            tokenize(&parts),
            vec![
                Arg::Atom("a1".into()),
                Arg::Atom("LOGIN".into()),
                Arg::Str(b"us\"er".to_vec()),
                Arg::Str(b"p w".to_vec()),
                Arg::List("\\Seen \\Draft".into()),
                Arg::Atom("BODY.PEEK[HEADER.FIELDS (FROM TO)]<0.10>".into()),
            ]
        );
        assert_eq!(
            render(&parts),
            "a1 LOGIN \"us\\\"er\" \"p w\" (\\Seen \\Draft) BODY.PEEK[HEADER.FIELDS (FROM TO)]<0.10>"
        );
    }

    #[test]
    fn literal_suffixes_and_sequence_sets_parse() {
        assert_eq!(literal_suffix(b"a LOGIN {5}"), Some((5, false, 8)));
        assert_eq!(
            literal_suffix(b"a APPEND INBOX {12+}"),
            Some((12, true, 15))
        );
        assert_eq!(literal_suffix(b"a NOOP"), None);
        assert_eq!(literal_suffix(b"a {x}"), None);
        assert_eq!(
            parse_sequence_set("1:3,5,*", 9),
            Some(vec![(1, 3), (5, 5), (9, 9)])
        );
        assert_eq!(parse_sequence_set("4:*", 2), Some(vec![(2, 4)]));
        assert_eq!(parse_sequence_set("0", 2), None);
        assert!(wildcard_match(b"*", b"Sent"));
        assert!(wildcard_match(b"S%", b"Sent"));
        assert!(!wildcard_match(b"%", b"Archive.2024"));
        assert!(wildcard_match(b"Archive.*", b"Archive.2024"));
    }

    /// The old backtracking matcher, kept as an oracle: correct, but
    /// exponential in the number of wildcards.
    fn backtracking_match(pattern: &[u8], name: &[u8]) -> bool {
        match pattern.split_first() {
            None => name.is_empty(),
            Some((b'*', rest)) => {
                (0..=name.len()).any(|skip| backtracking_match(rest, &name[skip..]))
            }
            Some((b'%', rest)) => {
                let limit = name.iter().position(|b| *b == b'.').unwrap_or(name.len());
                (0..=limit).any(|skip| backtracking_match(rest, &name[skip..]))
            }
            Some((byte, rest)) => {
                name.first() == Some(byte) && backtracking_match(rest, &name[1..])
            }
        }
    }

    #[test]
    fn wildcard_matcher_agrees_with_backtracking_on_every_small_case() {
        // Every pattern over {a, ., *, %} up to length 5 against every name
        // over {a, b, .} up to length 4.
        fn all(alphabet: &[u8], max: usize) -> Vec<Vec<u8>> {
            let mut out = vec![Vec::new()];
            let mut frontier = vec![Vec::new()];
            for _ in 0..max {
                frontier = frontier
                    .iter()
                    .flat_map(|prefix: &Vec<u8>| {
                        alphabet
                            .iter()
                            .map(move |b| [prefix.as_slice(), &[*b]].concat())
                    })
                    .collect();
                out.extend(frontier.iter().cloned());
            }
            out
        }
        let names = all(b"ab.", 4);
        for pattern in all(b"a.*%", 5) {
            for name in &names {
                assert_eq!(
                    wildcard_match(&pattern, name),
                    backtracking_match(&pattern, name),
                    "pattern {:?} name {:?}",
                    String::from_utf8_lossy(&pattern),
                    String::from_utf8_lossy(name)
                );
            }
        }
    }

    #[test]
    fn pathological_list_patterns_are_fast() {
        // Found by fuzzing: this pinned a worker with the backtracking matcher.
        let pattern = format!("*{}x", "%".repeat(MAX_LIST_PATTERN - 2));
        let name = "a".repeat(MAX_MAILBOX_NAME);
        let started = std::time::Instant::now();
        assert!(!wildcard_match(pattern.as_bytes(), name.as_bytes()));
        assert!(started.elapsed() < std::time::Duration::from_millis(200));
    }

    #[tokio::test]
    async fn oversized_mailbox_names_and_patterns_are_refused() {
        let path = temp_log();
        let (mut client, task) = start(&path).await;
        client.send("a1", "LOGIN root toor").await;
        let long = "x".repeat(MAX_MAILBOX_NAME + 1);
        assert!(
            client
                .send("a2", &format!("CREATE {long}"))
                .await
                .starts_with("a2 NO [CANNOT]")
        );
        assert!(
            client
                .send("a3", &format!("RENAME Junk {long}"))
                .await
                .starts_with("a3 NO [CANNOT]")
        );
        let pattern = "%".repeat(MAX_LIST_PATTERN + 1);
        assert!(
            client
                .send("a4", &format!("LIST \"\" {pattern}"))
                .await
                .starts_with("a4 BAD ")
        );
        client.send("z", "LOGOUT").await;
        task.await.unwrap().unwrap();
        let _ = events(&path);
    }

    #[test]
    fn fetch_items_parse_macros_sections_and_partials() {
        let items = parse_fetch_items(&[Arg::List(
            "FAST UID BODY.PEEK[HEADER.FIELDS (From Subject)] BODY[]<0.10>".into(),
        )])
        .unwrap();
        assert_eq!(items.len(), 6);
        assert_eq!(
            items[4],
            FetchItem::Section {
                label: "BODY[HEADER.FIELDS (From Subject)]".into(),
                section: Section::Fields(vec!["FROM".into(), "SUBJECT".into()], false),
                peek: true,
                partial: None,
            }
        );
        assert!(items[5].marks_seen());
        assert!(parse_fetch_items(&[Arg::Atom("BOGUS".into())]).is_none());
    }

    #[test]
    fn mailbox_content_is_stable_except_for_current_dates() {
        fn raw_mailboxes(mailboxes: &[Mailbox]) -> Vec<Vec<Vec<u8>>> {
            mailboxes
                .iter()
                .map(|mailbox| {
                    mailbox
                        .messages
                        .iter()
                        .map(|message| message.raw.clone())
                        .collect()
                })
                .collect()
        }

        fn without_dates(mailboxes: &[Mailbox]) -> Vec<Vec<Vec<Vec<u8>>>> {
            mailboxes
                .iter()
                .map(|mailbox| {
                    mailbox
                        .messages
                        .iter()
                        .map(|message| {
                            message
                                .raw
                                .split(|byte| *byte == b'\n')
                                .filter(|line| !line.starts_with(b"Date:"))
                                .map(<[u8]>::to_vec)
                                .collect()
                        })
                        .collect()
                })
                .collect()
        }

        let now = 1_800_000_000;
        let first = default_mailboxes("analyst", "mail.localdomain", now, 0x1234_5678);
        let same = default_mailboxes("analyst", "mail.localdomain", now, 0x1234_5678);
        assert_eq!(raw_mailboxes(&first), raw_mailboxes(&same));

        let later = default_mailboxes("analyst", "mail.localdomain", now + 3_600, 0x1234_5678);
        assert_eq!(without_dates(&first), without_dates(&later));
        assert_ne!(
            first[0].messages[0].internal_date,
            later[0].messages[0].internal_date
        );
    }

    #[test]
    fn mailbox_content_changes_with_host_and_login_address() {
        let active_persona = persona::get();
        let alice = mailbox_address("alice", "mail.localdomain");
        let original_seed = mailbox_seed("mx-1", &active_persona, &alice);
        let other_host_seed = mailbox_seed("mx-2", &active_persona, &alice);
        let bob = mailbox_address("bob", "mail.localdomain");
        let other_user_seed = mailbox_seed("mx-1", &active_persona, &bob);

        let original = mailbox_content(original_seed, "alice", "mail.localdomain");
        let other_host = mailbox_content(other_host_seed, "alice", "mail.localdomain");
        assert_ne!(original, other_host);
        assert_ne!(original.message_ids, other_host.message_ids);
        let other_user = mailbox_content(other_user_seed, "bob", "mail.localdomain");
        assert_ne!(original, other_user);
        assert_ne!(original.message_ids, other_user.message_ids);
    }

    #[test]
    fn mailbox_variants_are_reachable_and_keep_the_existing_layout() {
        let mut access_kinds = std::collections::HashSet::new();
        let mut colleagues = std::collections::HashSet::new();

        for seed in 0..10_000 {
            let content = mailbox_content(seed, "analyst", "mail.localdomain");
            access_kinds.insert(content.access_kind);
            colleagues.insert(content.colleague_name);

            let mailboxes = default_mailboxes("analyst", "mail.localdomain", 1_800_000_000, seed);
            assert_eq!(mailboxes.len(), 5);
            assert_eq!(mailboxes[0].name, "INBOX");
            assert_eq!(mailboxes[0].messages.len(), 4);
            assert_eq!(
                mailboxes[0]
                    .messages
                    .iter()
                    .map(|message| message.has_flag(r"\Seen"))
                    .collect::<Vec<_>>(),
                vec![true, false, true, false]
            );
            assert!(mailboxes[1].messages.is_empty());
            assert_eq!(mailboxes[2].name, "Sent");
            assert_eq!(mailboxes[2].messages.len(), 1);
            assert!(
                mailboxes[3..]
                    .iter()
                    .all(|mailbox| mailbox.messages.is_empty())
            );
        }

        assert_eq!(access_kinds.len(), ACCESS_TYPES.len());
        assert_eq!(colleagues.len(), MAIL_COLLEAGUES.len());
    }

    #[test]
    fn attacker_username_cannot_inject_mail_headers() {
        let mailboxes = default_mailboxes(
            "analyst\r\nBcc: victim@example.test",
            "mail.localdomain",
            1_800_000_000,
            42,
        );

        for message in mailboxes.iter().flat_map(|mailbox| &mailbox.messages) {
            let headers = String::from_utf8_lossy(&message.raw)
                .split("\r\n\r\n")
                .next()
                .unwrap_or_default()
                .to_string();
            assert_eq!(
                headers
                    .lines()
                    .filter(|line| line.starts_with("To:"))
                    .count(),
                1
            );
            assert!(!headers.lines().any(|line| line.starts_with("Bcc:")));
        }
    }

    #[test]
    fn envelopes_quote_addresses() {
        let raw = b"Date: x\r\nSubject: Hi \"there\"\r\nFrom: \"Doe, Jane\" <jane@example.test>\r\nTo: a@b.test, Bob <bob@c.test>\r\n\r\nbody";
        let mut out = Vec::new();
        push_envelope(&mut out, raw);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            r#"("x" "Hi \"there\"" (("Doe, Jane" NIL "jane" "example.test")) (("Doe, Jane" NIL "jane" "example.test")) (("Doe, Jane" NIL "jane" "example.test")) ((NIL NIL "a" "b.test")("Bob" NIL "bob" "c.test")) NIL NIL NIL NIL)"#
        );
    }

    #[tokio::test]
    async fn login_list_select_fetch_and_logout() {
        let path = temp_log();
        let test_settings = settings(&path);
        let domain = test_settings.domain();
        let address = mailbox_address("admin", &domain);
        let active_persona = persona::get();
        let seed = mailbox_seed(&test_settings.hostname, &active_persona, &address);
        let content = mailbox_content(seed, "admin", &domain);
        let (mut client, task) = start(&path).await;
        assert!(
            client
                .send("a0", "SELECT INBOX")
                .await
                .starts_with("a0 BAD ")
        );
        assert!(
            client
                .send("a1", "LOGIN admin hunter2")
                .await
                .starts_with("a1 NO [AUTHENTICATIONFAILED]")
        );
        // Literal password exercising the synchronizing continuation.
        client.write("a2 LOGIN admin {8}\r\n").await;
        assert_eq!(client.line().await, "+ OK\r\n");
        client.write("password\r\n").await;
        let login = client.until("a2").await;
        assert!(login.starts_with("a2 OK [CAPABILITY IMAP4rev1 "), "{login}");

        let list = client.send("a3", "LIST \"\" \"*\"").await;
        assert!(list.contains("* LIST (\\HasNoChildren) \".\" \"INBOX\"\r\n"));
        assert!(list.contains("* LIST (\\HasNoChildren \\Sent) \".\" \"Sent\"\r\n"));
        let status = client
            .send("a4", "STATUS INBOX (MESSAGES UNSEEN UIDNEXT)")
            .await;
        assert!(status.starts_with("* STATUS \"INBOX\" (MESSAGES 4 UNSEEN 2 UIDNEXT 5)\r\n"));
        let select = client.send("a5", "SELECT inbox").await;
        assert!(select.contains("* 4 EXISTS\r\n"));
        assert!(select.contains("* OK [UNSEEN 2] First unseen.\r\n"));
        assert!(select.ends_with("a5 OK [READ-WRITE] Select completed (0.001 + 0.000 secs).\r\n"));

        let fetch = client
            .send(
                "a6",
                "FETCH 1:* (UID FLAGS BODY.PEEK[HEADER.FIELDS (SUBJECT)])",
            )
            .await;
        assert!(fetch.contains("* 1 FETCH (UID 1 FLAGS (\\Seen) BODY[HEADER.FIELDS (SUBJECT)] {"));
        assert!(fetch.contains(&format!("Subject: {}\r\n\r\n", content.access_subject)));
        assert!(fetch.contains("* 4 FETCH (UID 4 FLAGS () "));
        let body = client.send("a7", "UID FETCH 2 (BODY[TEXT])").await;
        assert!(body.starts_with("* 2 FETCH (UID 2 BODY[TEXT] {"), "{body}");
        assert!(body.contains("FLAGS (\\Seen))\r\n"));
        let search = client.send("a8", "SEARCH UNSEEN").await;
        assert_eq!(
            search,
            "* SEARCH 4\r\na8 OK Search completed (0.001 + 0.000 secs).\r\n"
        );
        let search = client
            .send(
                "a9",
                &format!(
                    "UID SEARCH OR SUBJECT invoice FROM {}",
                    content.colleague_email.split_once('@').unwrap().0
                ),
            )
            .await;
        assert!(search.starts_with("* SEARCH 2 4\r\n"), "{search}");
        let envelope = client.send("b1", "FETCH 4 (ENVELOPE BODYSTRUCTURE)").await;
        let (colleague_local, colleague_domain) = content.colleague_email.split_once('@').unwrap();
        assert!(envelope.contains(&format!(
            "(\"{}\" NIL \"{}\" \"{}\")",
            content.colleague_name, colleague_local, colleague_domain
        )));
        assert!(envelope.contains("BODYSTRUCTURE (\"text\" \"plain\""));

        let logout = client.send("z", "LOGOUT").await;
        assert_eq!(logout, "* BYE Logging out\r\nz OK Logout completed.\r\n");
        task.await.unwrap().unwrap();

        let events = events(&path);
        let auths = events
            .iter()
            .filter(|event| event["event_type"] == "imap_auth")
            .collect::<Vec<_>>();
        assert_eq!(auths.len(), 2);
        assert_eq!(auths[0]["password"], "hunter2");
        assert_eq!(auths[0]["accepted"], false);
        assert_eq!(auths[1]["password"], "password");
        assert_eq!(auths[1]["accepted"], true);
        assert_eq!(auths[1]["service"], "imap");
        assert!(!events.iter().any(|event| {
            event["command"]
                .as_str()
                .is_some_and(|c| c.contains("LOGIN"))
        }));
        assert!(
            events
                .iter()
                .any(|event| event["event_type"] == "imap_command"
                    && event["command"] == "a5 SELECT inbox"
                    && event["username"] == "admin")
        );
        assert_eq!(events.last().unwrap()["event_type"], "imap_disconnect");
    }

    #[tokio::test]
    async fn authenticate_append_store_move_and_expunge() {
        let path = temp_log();
        let (mut client, task) = start(&path).await;
        client.write("a0 AUTHENTICATE PLAIN\r\n").await;
        assert_eq!(client.line().await, "+ \r\n");
        client.write("*\r\n").await;
        assert!(
            client
                .until("a0")
                .await
                .starts_with("a0 BAD Authentication aborted")
        );
        let plain = base64_encode(b"\0root\0toor");
        let auth = client
            .send("a1", &format!("AUTHENTICATE PLAIN {plain}"))
            .await;
        assert!(auth.starts_with("a1 OK [CAPABILITY "), "{auth}");

        client
            .write("a2 APPEND INBOX (\\Flagged) {24+}\r\nSubject: dropped\r\n\r\nhi\r\n\r\n")
            .await;
        let append = client.until("a2").await;
        assert_eq!(append.lines().count(), 1, "{append}");
        assert!(append.starts_with("a2 OK [APPENDUID "), "{append}");
        let append = client.send("a3", "APPEND Nowhere {1+}\r\nx").await;
        assert!(append.starts_with("a3 NO [TRYCREATE]"));

        client.send("a4", "SELECT INBOX").await;
        let store = client.send("a5", "STORE 1,5 +FLAGS (\\Deleted)").await;
        assert!(store.contains("* 1 FETCH (FLAGS (\\Seen \\Deleted))\r\n"));
        assert!(store.contains("* 5 FETCH (FLAGS (\\Flagged \\Deleted))\r\n"));
        let moved = client.send("a6", "UID MOVE 2 Trash").await;
        assert!(moved.starts_with("* OK [COPYUID "), "{moved}");
        assert!(moved.contains("\r\n* 2 EXPUNGE\r\n"), "{moved}");
        assert!(moved.ends_with("a6 OK Move completed.\r\n"));
        let expunge = client.send("a7", "EXPUNGE").await;
        assert_eq!(
            expunge,
            "* 4 EXPUNGE\r\n* 1 EXPUNGE\r\na7 OK Expunge completed.\r\n"
        );
        let status = client.send("a8", "STATUS Trash (MESSAGES)").await;
        assert!(status.starts_with("* STATUS \"Trash\" (MESSAGES 1)"));
        assert!(
            client
                .send("a9", "CREATE Archive")
                .await
                .starts_with("a9 OK")
        );
        assert!(
            client
                .send("b1", "LIST \"\" Arch%")
                .await
                .contains("\"Archive\"")
        );
        client.write("b2 IDLE\r\n").await;
        assert_eq!(client.line().await, "+ idling\r\n");
        client.write("DONE\r\n").await;
        assert!(client.until("b2").await.starts_with("b2 OK Idle completed"));
        client.send("z", "LOGOUT").await;
        task.await.unwrap().unwrap();

        let events = events(&path);
        let auth = events
            .iter()
            .find(|event| event["event_type"] == "imap_auth" && event["accepted"] == true)
            .unwrap();
        assert_eq!(auth["username"], "root");
        assert_eq!(auth["password"], "toor");
        assert_eq!(auth["auth_mechanism"], "PLAIN");
        let append = events
            .iter()
            .find(|event| event["event_type"] == "imap_append")
            .unwrap();
        assert_eq!(append["mailbox"], "INBOX");
        assert_eq!(append["subject"], "dropped");
        assert_eq!(append["body"], "Subject: dropped\r\n\r\nhi\r\n");
        assert!(
            events
                .iter()
                .any(|event| event["event_type"] == "imap_command"
                    && event["command"] == "a2 APPEND INBOX (\\Flagged) {24}")
        );
    }

    #[tokio::test]
    async fn authenticate_login_mechanism_uses_continuations() {
        let path = temp_log();
        let (mut client, task) = start(&path).await;
        client.write("a1 AUTHENTICATE LOGIN\r\n").await;
        assert_eq!(client.line().await, "+ VXNlcm5hbWU6\r\n");
        client
            .write(&format!("{}\r\n", base64_encode(b"ubuntu")))
            .await;
        assert_eq!(client.line().await, "+ UGFzc3dvcmQ6\r\n");
        client
            .write(&format!("{}\r\n", base64_encode(b"ubuntu")))
            .await;
        assert!(client.until("a1").await.starts_with("a1 OK "));
        client.write("a2 AUTHENTICATE PLAIN\r\n").await;
        // Already authenticated: AUTHENTICATE is no longer valid.
        assert!(client.until("a2").await.starts_with("a2 BAD "));
        client.write("a3 LOGOUT\r\n").await;
        client.until("a3").await;
        task.await.unwrap().unwrap();
        let events = events(&path);
        let auth = events
            .iter()
            .find(|event| event["event_type"] == "imap_auth")
            .unwrap();
        assert_eq!(auth["username"], "ubuntu");
        assert_eq!(auth["auth_mechanism"], "LOGIN");
        assert_eq!(auth["accepted"], true);
    }

    #[tokio::test]
    async fn oversized_literals_close_the_connection() {
        let path = temp_log();
        let (mut client, task) = start(&path).await;
        client
            .write(&format!("a1 APPEND INBOX {{{}}}\r\n", MAX_LITERAL + 1))
            .await;
        assert_eq!(
            client.line().await,
            "* BYE Too long command line or literal.\r\n"
        );
        task.await.unwrap().unwrap();
        let _ = events(&path);
    }
}
