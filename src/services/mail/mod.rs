//! Helpers shared by the IMAP and SMTP honeypots: line framing, SASL decoding,
//! the password acceptance policy, message bodies in events, and RFC 5322 dates.

pub(crate) mod imap;
pub(crate) mod smtp;

use crate::events::EventLogger;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

/// Password attempts per source address, shared by every connection to a service.
pub type Attempts = Arc<Mutex<HashMap<IpAddr, usize>>>;

#[derive(Clone)]
pub struct MailSettings {
    pub events: EventLogger,
    pub hostname: String,
    pub attempts: Attempts,
    /// Where password-reset mail for the mailboxes comes from.
    pub decoys: Option<Arc<crate::lures::decoys::Decoys>>,
}

impl MailSettings {
    pub fn new(events: EventLogger, hostname: String) -> Self {
        Self {
            events,
            hostname,
            attempts: Arc::new(Mutex::new(HashMap::new())),
            decoys: None,
        }
    }

    pub fn with_decoys(mut self, decoys: Option<Arc<crate::lures::decoys::Decoys>>) -> Self {
        self.decoys = decoys.filter(|decoys| decoys.has("reset"));
        self
    }

    /// Applies the honeypot password policy: weak passwords are accepted at once
    /// and any password is accepted on the third attempt from the same address.
    pub fn password_accepted(&self, ip: IpAddr, password: &str) -> bool {
        let attempts = self.attempts.lock().map_or(1, |mut map| {
            let count = map.entry(ip).or_default();
            *count += 1;
            *count
        });
        crate::services::ssh::password_accepted(password, attempts)
    }

    /// The domain used in fake addresses and greetings.
    pub fn domain(&self) -> String {
        if self.hostname.contains('.') {
            self.hostname.clone()
        } else {
            format!("{}.localdomain", self.hostname)
        }
    }
}

#[derive(Debug)]
pub enum LineError {
    TooLong,
    Io(io::Error),
}

impl From<io::Error> for LineError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Reads one line without its CRLF/LF terminator. Returns `None` at a clean EOF;
/// a final unterminated line is returned as is.
pub async fn read_line<R>(reader: &mut R, max: usize) -> Result<Option<Vec<u8>>, LineError>
where
    R: AsyncBufRead + Unpin,
{
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok((!line.is_empty()).then_some(line));
        }
        let (count, done) = match available.iter().position(|byte| *byte == b'\n') {
            Some(position) => (position + 1, true),
            None => (available.len(), false),
        };
        if line.len() + count > max + 2 {
            return Err(LineError::TooLong);
        }
        line.extend_from_slice(&available[..count]);
        reader.consume(count);
        if done {
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(Some(line));
        }
    }
}

pub fn base64_decode(input: &[u8]) -> Option<Vec<u8>> {
    let mut output = Vec::with_capacity(input.len() / 4 * 3);
    let mut buffer = 0u32;
    let mut bits = 0;
    let mut padding = 0;
    for &byte in input {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                padding += 1;
                continue;
            }
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => return None,
        };
        if padding > 0 {
            return None;
        }
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    (padding <= 2 && bits < 6).then_some(output)
}

pub fn base64_encode(input: &[u8]) -> String {
    crate::services::web::base64_encode(input)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Credentials {
    pub username: String,
    pub password: String,
    pub authzid: Option<String>,
}

/// Decodes a SASL PLAIN message (`authzid NUL authcid NUL passwd`, RFC 4616).
pub fn sasl_plain(decoded: &[u8]) -> Option<Credentials> {
    let mut pieces = decoded.split(|byte| *byte == 0);
    let authzid = pieces.next()?;
    let username = pieces.next()?;
    let password = pieces.next()?;
    if pieces.next().is_some() {
        return None;
    }
    Some(Credentials {
        username: String::from_utf8_lossy(username).into_owned(),
        password: String::from_utf8_lossy(password).into_owned(),
        authzid: (!authzid.is_empty()).then(|| String::from_utf8_lossy(authzid).into_owned()),
    })
}

/// Event fields for a successful or failed password authentication.
pub fn auth_fields(
    service: &str,
    tls: bool,
    mechanism: &str,
    password: &str,
    accepted: bool,
    authzid: Option<&str>,
) -> Map<String, Value> {
    let mut fields = base_fields(service, tls);
    fields.insert("auth_mechanism".into(), Value::String(mechanism.into()));
    fields.insert("password".into(), Value::String(password.into()));
    fields.insert("accepted".into(), Value::Bool(accepted));
    if let Some(authzid) = authzid {
        fields.insert("authzid".into(), Value::String(authzid.into()));
    }
    fields
}

pub fn base_fields(service: &str, tls: bool) -> Map<String, Value> {
    Map::from_iter([
        ("service".to_string(), Value::String(service.to_string())),
        ("tls".to_string(), Value::Bool(tls)),
    ])
}

/// Adds the length, SHA-256 and content of a message body to event fields.
pub fn insert_body_fields(fields: &mut Map<String, Value>, body: &[u8]) {
    fields.insert("body_length".into(), Value::from(body.len()));
    let digest = ring::digest::digest(&ring::digest::SHA256, body);
    fields.insert(
        "body_sha256".into(),
        Value::String(digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()),
    );
    match std::str::from_utf8(body) {
        Ok(text) => fields.insert("body".into(), Value::String(text.into())),
        Err(_) => fields.insert("body_base64".into(), Value::String(base64_encode(body))),
    };
}

/// Returns the unfolded value of the first header named `name` in a message.
pub fn header_value(message: &[u8], name: &str) -> Option<String> {
    let header_end = find(message, b"\r\n\r\n")
        .or_else(|| find(message, b"\n\n"))
        .unwrap_or(message.len());
    let headers = String::from_utf8_lossy(&message[..header_end]);
    let mut found: Option<String> = None;
    for line in headers.lines() {
        if line.starts_with([' ', '\t']) {
            if let Some(value) = found.as_mut() {
                value.push(' ');
                value.push_str(line.trim());
            }
            continue;
        }
        if found.is_some() {
            break;
        }
        if let Some((field, value)) = line.split_once(':')
            && field.trim().eq_ignore_ascii_case(name)
        {
            found = Some(value.trim().to_string());
        }
    }
    found
}

pub fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as i64)
}

const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

struct Civil {
    year: i64,
    month: usize,
    day: i64,
    weekday: usize,
    hour: i64,
    minute: i64,
    second: i64,
}

fn civil(seconds: i64) -> Civil {
    let days = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    let (year, month, day) = crate::events::civil_from_days(days);
    Civil {
        year,
        month: (month - 1) as usize,
        day,
        weekday: days.rem_euclid(7) as usize,
        hour: day_seconds / 3_600,
        minute: day_seconds % 3_600 / 60,
        second: day_seconds % 60,
    }
}

/// RFC 5322 date, e.g. `Mon, 30 Nov 2026 14:03:09 +0000`.
pub fn rfc5322_date(seconds: i64) -> String {
    let c = civil(seconds);
    format!(
        "{}, {} {} {} {:02}:{:02}:{:02} +0000",
        WEEKDAYS[c.weekday], c.day, MONTHS[c.month], c.year, c.hour, c.minute, c.second
    )
}

/// IMAP INTERNALDATE, e.g. `30-Nov-2026 14:03:09 +0000`.
pub fn imap_date(seconds: i64) -> String {
    let c = civil(seconds);
    format!(
        "{:02}-{}-{} {:02}:{:02}:{:02} +0000",
        c.day, MONTHS[c.month], c.year, c.hour, c.minute, c.second
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    #[test]
    fn base64_round_trips_and_rejects_garbage() {
        for input in [&b""[..], b"f", b"fo", b"foo", b"\0user\0pass"] {
            assert_eq!(
                base64_decode(base64_encode(input).as_bytes()).unwrap(),
                input
            );
        }
        assert_eq!(base64_decode(b"dXNlcg").unwrap(), b"user");
        assert!(base64_decode(b"not base64!").is_none());
        assert!(base64_decode(b"dX=Nl").is_none());
    }

    #[test]
    fn sasl_plain_splits_identities() {
        assert_eq!(
            sasl_plain(b"\0root\0toor").unwrap(),
            Credentials {
                username: "root".into(),
                password: "toor".into(),
                authzid: None,
            }
        );
        assert_eq!(
            sasl_plain(b"admin\0bob\0pw").unwrap().authzid.as_deref(),
            Some("admin")
        );
        assert!(sasl_plain(b"only-one-field").is_none());
    }

    #[test]
    fn header_lookup_unfolds_and_ignores_body() {
        let message = b"From: a@b\r\nSubject: hello\r\n world\r\nTo: c@d\r\n\r\nSubject: body\r\n";
        assert_eq!(header_value(message, "subject").unwrap(), "hello world");
        assert_eq!(header_value(message, "To").unwrap(), "c@d");
        assert!(header_value(message, "Cc").is_none());
    }

    #[test]
    fn dates_use_rfc5322_and_imap_layouts() {
        assert_eq!(rfc5322_date(0), "Thu, 1 Jan 1970 00:00:00 +0000");
        assert_eq!(imap_date(1_700_000_000), "14-Nov-2023 22:13:20 +0000");
        assert_eq!(
            rfc5322_date(1_700_000_000),
            "Tue, 14 Nov 2023 22:13:20 +0000"
        );
    }

    #[test]
    fn password_policy_counts_attempts_per_address() {
        let settings = MailSettings::new(
            EventLogger::new(
                None,
                crate::config::LogFormat::Legacy,
                "h".into(),
                None,
                None,
            )
            .unwrap(),
            "mail".into(),
        );
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert!(!settings.password_accepted(ip, "s3cret-1"));
        assert!(settings.password_accepted("192.0.2.2".parse().unwrap(), "123456"));
        assert!(!settings.password_accepted(ip, "s3cret-2"));
        assert!(settings.password_accepted(ip, "s3cret-3"));
        assert_eq!(settings.domain(), "mail.localdomain");
    }

    #[tokio::test]
    async fn line_reader_strips_terminators_and_bounds_length() {
        let mut reader = BufReader::new(&b"one\r\ntwo\nthree"[..]);
        assert_eq!(read_line(&mut reader, 16).await.unwrap().unwrap(), b"one");
        assert_eq!(read_line(&mut reader, 16).await.unwrap().unwrap(), b"two");
        assert_eq!(read_line(&mut reader, 16).await.unwrap().unwrap(), b"three");
        assert!(read_line(&mut reader, 16).await.unwrap().is_none());
        let mut reader = BufReader::new(&b"0123456789\r\n"[..]);
        assert!(matches!(
            read_line(&mut reader, 4).await,
            Err(LineError::TooLong)
        ));
    }
}
