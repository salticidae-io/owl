use crate::config::LogFormat;
use serde::Serialize;
use serde_json::{Map, Value};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Serialize)]
pub struct Event<'a> {
    pub timestamp: u64,
    pub kind: &'a str,
    pub peer: &'a str,
    pub username: Option<&'a str>,
    pub detail: Option<&'a str>,
}

#[derive(Clone)]
pub struct EventLogger {
    output: Arc<Mutex<Output>>,
    format: LogFormat,
    hostname: Arc<str>,
    vector_sender: Option<SyncSender<Vec<u8>>>,
}

enum Output {
    File(File),
    Stderr,
}

impl EventLogger {
    pub fn new(
        path: Option<&Path>,
        format: LogFormat,
        hostname: String,
        vector_addr: Option<String>,
    ) -> io::Result<Self> {
        let output = match path {
            Some(path) => Output::File(OpenOptions::new().create(true).append(true).open(path)?),
            None => Output::Stderr,
        };
        let vector_sender = vector_addr.map(|address| {
            let (sender, receiver) = mpsc::sync_channel(1024);
            thread::spawn(move || run_vector_sink(address, receiver));
            sender
        });
        Ok(Self {
            output: Arc::new(Mutex::new(output)),
            format,
            hostname: Arc::from(hostname),
            vector_sender,
        })
    }

    pub fn record(&self, kind: &str, peer: &str, username: Option<&str>, detail: Option<&str>) {
        self.record_with(kind, peer, username, detail, Map::new());
    }

    pub fn record_with(
        &self,
        kind: &str,
        peer: &str,
        username: Option<&str>,
        detail: Option<&str>,
        fields: Map<String, Value>,
    ) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let timestamp = now.as_secs();
        let vector_line =
            (self.format == LogFormat::Vector || self.vector_sender.is_some()).then(|| {
                vector_event_line(
                    now.as_millis(),
                    kind,
                    peer,
                    username,
                    detail,
                    fields,
                    &self.hostname,
                )
            });
        let line = match self.format {
            LogFormat::Legacy => {
                let event = Event {
                    timestamp,
                    kind,
                    peer,
                    username,
                    detail,
                };
                serde_json::to_vec(&event).unwrap_or_else(|_| b"{}".to_vec())
            }
            LogFormat::Vector => vector_line.clone().unwrap_or_else(|| b"{}".to_vec()),
        };
        let mut line = line;
        line.push(b'\n');

        if let Ok(mut output) = self.output.lock() {
            match &mut *output {
                Output::File(file) => {
                    let _ = file.write_all(&line);
                    let _ = file.flush();
                }
                Output::Stderr => {
                    let _ = io::stderr().write_all(&line);
                }
            }
        }

        if let (Some(sender), Some(mut vector_line)) = (&self.vector_sender, vector_line) {
            vector_line.push(b'\n');
            if let Err(TrySendError::Full(_)) = sender.try_send(vector_line) {
                log::warn!("dropping Vector event because the output queue is full");
            }
        }
    }
}

fn vector_event_line(
    timestamp_millis: u128,
    kind: &str,
    peer: &str,
    username: Option<&str>,
    detail: Option<&str>,
    mut fields: Map<String, Value>,
    hostname: &str,
) -> Vec<u8> {
    if let Ok(address) = peer.parse::<SocketAddr>() {
        fields.insert(
            "src_ip".to_string(),
            Value::String(address.ip().to_string()),
        );
        fields.insert("src_port".to_string(), Value::from(address.port()));
    } else if let Ok(address) = peer.parse::<std::net::IpAddr>() {
        fields.insert("src_ip".to_string(), Value::String(address.to_string()));
    }
    fields.insert(
        "timestamp".to_string(),
        Value::String(format_timestamp(timestamp_millis)),
    );
    fields.insert(
        "message".to_string(),
        Value::String(detail.unwrap_or(kind).to_string()),
    );
    fields.insert("host".to_string(), Value::String(hostname.to_string()));
    fields.insert(
        "service".to_string(),
        Value::String(
            if kind.starts_with("mysql_") {
                "mysql"
            } else if kind.starts_with("http_") {
                if fields.get("tls").and_then(Value::as_bool) == Some(true) {
                    "https"
                } else {
                    "http"
                }
            } else {
                "ssh"
            }
            .to_string(),
        ),
    );
    fields.insert("event_type".to_string(), Value::String(kind.to_string()));
    if let Some(username) = username {
        fields.insert("username".to_string(), Value::String(username.to_string()));
    }
    serde_json::to_vec(&Value::Object(fields)).unwrap_or_else(|_| b"{}".to_vec())
}

fn format_timestamp(timestamp_millis: u128) -> String {
    let seconds = (timestamp_millis / 1000).min(i64::MAX as u128) as i64;
    let millis = timestamp_millis % 1000;
    let days = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = day_seconds / 3_600;
    let minute = (day_seconds % 3_600) / 60;
    let second = day_seconds % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

fn civil_from_days(days_since_epoch: i64) -> (i64, i64, i64) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    (year, month, day)
}

fn run_vector_sink(address: String, receiver: Receiver<Vec<u8>>) {
    let mut stream: Option<TcpStream> = None;
    let mut backoff = Duration::from_millis(100);
    while let Ok(line) = receiver.recv() {
        while stream.is_none() {
            match connect_vector(&address) {
                Ok(connection) => {
                    stream = Some(connection);
                    backoff = Duration::from_millis(100);
                }
                Err(error) => {
                    log::debug!("cannot connect to Vector at {address}: {error}");
                    thread::sleep(backoff);
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            }
        }
        if let Some(connection) = &mut stream
            && let Err(error) = connection.write_all(&line)
        {
            log::debug!("cannot write event to Vector at {address}: {error}");
            stream = None;
            thread::sleep(backoff);
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }
}

fn connect_vector(address: &str) -> io::Result<TcpStream> {
    let mut last_error = None;
    for socket_address in address.to_socket_addrs()? {
        match TcpStream::connect_timeout(&socket_address, Duration::from_secs(2)) {
            Ok(stream) => {
                stream.set_write_timeout(Some(Duration::from_secs(2)))?;
                return Ok(stream);
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Vector address resolved to no endpoints",
        )
    }))
}

#[cfg(test)]
mod tests {
    use super::{Event, EventLogger, format_timestamp};
    use crate::config::LogFormat;
    use serde_json::{Map, Value};
    use std::io::BufRead;
    use std::net::TcpListener;

    #[test]
    fn formats_epoch_as_rfc3339() {
        assert_eq!(format_timestamp(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_timestamp(1_700_000_000_123),
            "2023-11-14T22:13:20.123Z"
        );
    }

    #[test]
    fn vector_event_contains_expected_fields() {
        let mut fields = Map::new();
        fields.insert("accepted".to_string(), Value::Bool(true));
        let event = super::vector_event_line(
            0,
            "mysql_auth",
            "192.0.2.1:3306",
            Some("root"),
            Some("authentication"),
            fields,
            "db01",
        );
        let event: Value = serde_json::from_slice(&event).unwrap();
        assert_eq!(event["timestamp"], "1970-01-01T00:00:00.000Z");
        assert_eq!(event["message"], "authentication");
        assert_eq!(event["host"], "db01");
        assert_eq!(event["service"], "mysql");
        assert_eq!(event["event_type"], "mysql_auth");
        assert_eq!(event["src_ip"], "192.0.2.1");
        assert_eq!(event["src_port"], 3306);
        assert_eq!(event["username"], "root");
        assert_eq!(event["accepted"], true);
    }

    #[test]
    fn http_service_label_tracks_tls() {
        for (tls, expected) in [(false, "http"), (true, "https")] {
            let fields = Map::from_iter([("tls".to_string(), Value::Bool(tls))]);
            let event: Value = serde_json::from_slice(&super::vector_event_line(
                0,
                "http_request",
                "127.0.0.1:8080",
                None,
                None,
                fields,
                "webhost",
            ))
            .unwrap();
            assert_eq!(event["service"], expected);
        }
    }

    #[test]
    fn legacy_event_shape_is_unchanged() {
        let event = Event {
            timestamp: 1,
            kind: "ssh_connect",
            peer: "127.0.0.1:22",
            username: None,
            detail: None,
        };
        let value = serde_json::to_value(event).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 5);
        assert_eq!(value["timestamp"], 1);
        assert_eq!(value["kind"], "ssh_connect");
        assert_eq!(value["peer"], "127.0.0.1:22");
    }

    #[test]
    fn vector_sink_sends_a_json_line_over_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let receiver = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            std::io::BufReader::new(stream)
                .read_line(&mut line)
                .unwrap();
            line
        });
        let logger = EventLogger::new(
            None,
            LogFormat::Vector,
            "test-host".to_string(),
            Some(address.to_string()),
        )
        .unwrap();
        logger.record("ssh_connect", "127.0.0.1:12345", None, None);
        drop(logger);
        let line = receiver.join().unwrap();
        let event: Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(event["event_type"], "ssh_connect");
        assert_eq!(event["service"], "ssh");
        assert_eq!(event["src_port"], 12345);
    }
}
