use crate::events::EventLogger;
use crate::persona;
use crate::services::ssh::weak_passwords;
use crate::shell::fs::FakeFs;
use rand::RngExt;
use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::timeout;

const MAX_PACKET_SIZE: usize = 16 * 1024 * 1024;
const CLIENT_LONG_PASSWORD: u32 = 0x0000_0001;
const CLIENT_FOUND_ROWS: u32 = 0x0000_0002;
const CLIENT_LONG_FLAG: u32 = 0x0000_0004;
const CLIENT_CONNECT_WITH_DB: u32 = 0x0000_0008;
const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
const CLIENT_TRANSACTIONS: u32 = 0x0000_2000;
const CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
const CLIENT_MULTI_STATEMENTS: u32 = 0x0001_0000;
const CLIENT_MULTI_RESULTS: u32 = 0x0002_0000;
const CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;
const CLIENT_CONNECT_ATTRS: u32 = 0x0010_0000;
const SERVER_STATUS_AUTOCOMMIT: u16 = 0x0002;
const SERVER_MORE_RESULTS_EXISTS: u16 = 0x0008;
const CAPABILITIES: u32 = CLIENT_LONG_PASSWORD
    | CLIENT_FOUND_ROWS
    | CLIENT_LONG_FLAG
    | CLIENT_CONNECT_WITH_DB
    | CLIENT_PROTOCOL_41
    | CLIENT_TRANSACTIONS
    | CLIENT_SECURE_CONNECTION
    | CLIENT_MULTI_STATEMENTS
    | CLIENT_MULTI_RESULTS
    | CLIENT_PLUGIN_AUTH
    | CLIENT_CONNECT_ATTRS;

pub(crate) type Attempts = Arc<Mutex<HashMap<IpAddr, usize>>>;

/// Results being sent slowly at once; past this they go at full speed.
const MAX_SLOW_STREAMS: usize = 256;
static SLOW_STREAMS: std::sync::OnceLock<Arc<Semaphore>> = std::sync::OnceLock::new();

pub async fn serve(
    listener: TcpListener,
    events: EventLogger,
    hostname: String,
    extras: Arc<DbExtras>,
) -> io::Result<()> {
    let address = listener.local_addr()?;
    log::info!("MariaDB honeypot listening on {address}");
    let server_port = address.port();
    let attempts = Arc::new(Mutex::new(HashMap::new()));
    loop {
        let (stream, peer) = listener.accept().await?;
        crate::rotation::note_accept(&stream);
        let Some(stream) = crate::central::admit(&events, "mysql", stream, peer) else {
            continue;
        };
        let events = events.clone();
        let hostname = hostname.clone();
        let attempts = attempts.clone();
        let extras = extras.clone();
        tokio::spawn(crate::persona::inherit(async move {
            if let Err(error) = handle_client(
                stream,
                peer,
                events,
                hostname,
                server_port,
                attempts,
                extras,
            )
            .await
            {
                log::debug!("MariaDB client {peer} disconnected: {error}");
            }
        }));
    }
}

pub(crate) async fn handle_client<S>(
    mut stream: S,
    peer: SocketAddr,
    events: EventLogger,
    hostname: String,
    server_port: u16,
    attempts: Attempts,
    extras: Arc<DbExtras>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    persona::jitter().await;
    let sleep_hostname = hostname.clone();
    let peer_text = peer.ip().to_string();
    let mut scramble = [0u8; 20];
    rand::rng().fill(&mut scramble);
    write_packet(&mut stream, 0, &handshake_packet(&scramble)).await?;
    let (auth_seq, auth_packet) = read_packet(&mut stream).await?;
    let response = match parse_handshake_response(&auth_packet) {
        Some(response) => response,
        None => {
            write_error(&mut stream, auth_seq.wrapping_add(1), 1043, "Bad handshake").await?;
            return Ok(());
        }
    };
    let mut auth_data = response.auth_data.clone();
    let mut plugin = response
        .plugin
        .clone()
        .unwrap_or_else(|| "mysql_native_password".to_string());
    let mut response_seq = auth_seq.wrapping_add(1);
    if plugin != "mysql_native_password" {
        plugin = "mysql_native_password".to_string();
        let mut switch = vec![0xfe];
        switch.extend_from_slice(plugin.as_bytes());
        switch.push(0);
        switch.extend_from_slice(&scramble);
        switch.push(0);
        write_packet(&mut stream, response_seq, &switch).await?;
        let (seq, packet) = read_packet(&mut stream).await?;
        response_seq = seq.wrapping_add(1);
        auth_data = packet;
    }

    let cracked = extras.crack_password(peer.ip(), &scramble, &auth_data);
    let attempts_for_peer = attempts.lock().map_or(0, |mut map| {
        if map.len() >= 65_536 && !map.contains_key(&peer.ip()) {
            map.clear();
        }
        let count = map.entry(peer.ip()).or_default();
        *count += 1;
        *count
    });
    let accepted = cracked.is_some() || attempts_for_peer >= 3;
    let attrs = response
        .attrs
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(",");
    let client_attrs = response
        .attrs
        .iter()
        .map(|(key, value)| (key.clone(), Value::String(value.clone())))
        .collect::<Map<_, _>>();
    let detail = format!(
        "db={} plugin={} attrs={} response={} cracked_password={} accepted={accepted}",
        response.database.as_deref().unwrap_or(""),
        plugin,
        attrs,
        hex(&auth_data),
        cracked.as_deref().unwrap_or("")
    );
    let mut auth_fields = Map::new();
    auth_fields.insert(
        "database".to_string(),
        Value::String(response.database.clone().unwrap_or_default()),
    );
    auth_fields.insert("plugin".to_string(), Value::String(plugin.clone()));
    auth_fields.insert("client_attrs".to_string(), Value::Object(client_attrs));
    auth_fields.insert("auth_response".to_string(), Value::String(hex(&auth_data)));
    auth_fields.insert(
        "cracked_password".to_string(),
        cracked.clone().map_or(Value::Null, Value::String),
    );
    auth_fields.insert("accepted".to_string(), Value::Bool(accepted));
    auth_fields.insert("src_ip".to_string(), Value::String(peer.ip().to_string()));
    auth_fields.insert("src_port".to_string(), Value::from(peer.port()));
    events.record_with(
        "mysql_auth",
        &peer_text,
        Some(&response.username),
        Some(&detail),
        auth_fields,
    );
    if !accepted {
        let message = format!(
            "Access denied for user '{}'@'{}' (using password: {})",
            response.username,
            peer.ip(),
            if auth_data.is_empty() { "NO" } else { "YES" }
        );
        write_error(&mut stream, response_seq, 1045, &message).await?;
        events.record_with(
            "mysql_disconnect",
            &peer_text,
            Some(&response.username),
            None,
            peer_fields(peer),
        );
        return Ok(());
    }
    write_packet(
        &mut stream,
        response_seq,
        &ok_packet(0, 0, SERVER_STATUS_AUTOCOMMIT, 0),
    )
    .await?;
    let mut connect_fields = peer_fields(peer);
    connect_fields.insert(
        "database".to_string(),
        Value::String(response.database.clone().unwrap_or_default()),
    );
    events.record_with(
        "mysql_connect",
        &peer_text,
        Some(&response.username),
        Some(&format!(
            "db={}",
            response.database.as_deref().unwrap_or("")
        )),
        connect_fields,
    );

    let mut engine = QueryEngine::with_catalog(
        extras.seed_name.as_deref().unwrap_or(&hostname),
        hostname.clone(),
        server_port,
        extras.handover.clone(),
    );
    engine.current_db = response.database;
    let mut disconnected = false;
    loop {
        let packet = match timeout(Duration::from_secs(300), read_packet(&mut stream)).await {
            Ok(Ok((_, packet))) => packet,
            Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => break,
            Ok(Err(error)) => return Err(error),
            Err(_) => break,
        };
        if packet.is_empty() {
            continue;
        }
        let sequence = 1;
        match packet[0] {
            0x01 => {
                disconnected = true;
                break;
            }
            0x02 => {
                let db = String::from_utf8_lossy(&packet[1..]).to_string();
                match engine.use_database(&db) {
                    Ok(()) => {
                        write_packet(
                            &mut stream,
                            sequence,
                            &ok_packet(0, 0, SERVER_STATUS_AUTOCOMMIT, 0),
                        )
                        .await?
                    }
                    Err(error) => {
                        write_error(&mut stream, sequence, error.code, &error.message).await?
                    }
                }
            }
            0x03 => {
                let query = String::from_utf8_lossy(&packet[1..]).to_string();
                let mut fields = peer_fields(peer);
                fields.insert("query".to_string(), Value::String(query.clone()));
                events.record_with(
                    "mysql_query",
                    &peer_text,
                    Some(&response.username),
                    Some(&query),
                    fields,
                );
                let results = engine.execute(&query);
                // SLEEP() and BENCHMARK() take as long as they would on a
                // real server, so timing attacks on the database work.
                let delay = crate::lures::sqli::statement_delay(&query, &sleep_hostname);
                if !delay.is_zero() && !cfg!(any(test, feature = "fuzzing")) {
                    tokio::time::sleep(delay).await;
                }
                let mut sequence = 1;
                for (index, result) in results.iter().enumerate() {
                    let more = index + 1 < results.len();
                    match result {
                        Ok(result) => {
                            let slow = events.agents().is_agent(peer.ip());
                            sequence =
                                write_result(&mut stream, sequence, result, more, &engine, slow)
                                    .await?;
                        }
                        Err(error) => {
                            write_error(&mut stream, sequence, error.code, &error.message).await?;
                            break;
                        }
                    }
                }
            }
            0x0e => {
                write_packet(
                    &mut stream,
                    sequence,
                    &ok_packet(0, 0, SERVER_STATUS_AUTOCOMMIT, 0),
                )
                .await?
            }
            0x04 => {
                let request = String::from_utf8_lossy(&packet[1..]);
                let table_name = request.split('\0').next().unwrap_or_default();
                let (db, table_name) = table_name.split_once('.').map_or_else(
                    || {
                        (
                            engine.current_db.clone().unwrap_or_default(),
                            table_name.to_string(),
                        )
                    },
                    |(db, table)| (db.to_string(), table.to_string()),
                );
                match engine.table_data(&db, &table_name.to_ascii_lowercase()) {
                    Some(table) => {
                        let mut field_sequence = sequence;
                        for column in &table.columns {
                            write_packet(&mut stream, field_sequence, &column_packet(column))
                                .await?;
                            field_sequence = field_sequence.wrapping_add(1);
                        }
                        write_packet(&mut stream, field_sequence, &eof_packet(false)).await?;
                    }
                    None => {
                        write_error(
                            &mut stream,
                            sequence,
                            1146,
                            &format!("Table '{db}.{table_name}' doesn't exist"),
                        )
                        .await?;
                    }
                }
            }
            0x09 => {
                let text = format!(
                    "{} {} {} {}",
                    server_version(),
                    hostname,
                    server_port,
                    "Uptime: 86400  Threads: 1  Questions: 42"
                );
                write_packet(&mut stream, sequence, text.as_bytes()).await?;
            }
            _ => write_error(&mut stream, sequence, 1047, "Unknown command").await?,
        }
    }
    let _ = disconnected;
    events.record_with(
        "mysql_disconnect",
        &peer_text,
        Some(&response.username),
        None,
        peer_fields(peer),
    );
    Ok(())
}

/// The database as the fake shell's `mysql` client sees it.
pub(crate) struct Console {
    engine: QueryEngine,
}

impl Console {
    /// `seed_name` picks the generated data: the sensor's hostname for its
    /// own database, so the shell, port 3306 and the SQL injection mimic
    /// all show the same rows.
    pub fn new(seed_name: &str, hostname: &str, handover: Vec<Vec<String>>) -> Self {
        Self {
            engine: QueryEngine::with_catalog(seed_name, hostname.to_string(), 3306, handover),
        }
    }

    pub fn database(&self) -> Option<&str> {
        self.engine.current_db.as_deref()
    }

    pub fn use_database(&mut self, database: &str) -> Result<(), String> {
        self.engine
            .use_database(database)
            .map_err(|error| format!("ERROR {} (42000): {}", error.code, error.message))
    }

    /// Runs statements and prints their results as the client would: boxed
    /// tables when `table`, tab-separated otherwise. Returns the text,
    /// whether everything succeeded, and how long it should seem to take.
    /// A result too long to hold ends with a lost connection, later for a
    /// client that `slow` says to keep waiting.
    pub fn run(&mut self, sql: &str, table: bool, slow: bool) -> (String, bool, Duration) {
        let mut text = String::new();
        let mut pause = Duration::ZERO;
        let mut ok = true;
        let bare = sql.trim().trim_end_matches(';').trim().to_ascii_lowercase();
        for result in self.engine.execute(sql) {
            match result {
                Err(error) => {
                    let state = match error.code {
                        1045 => "28000",
                        1049 | 1064 | 1046 => "42000",
                        1146 => "42S02",
                        1054 => "42S22",
                        _ => "HY000",
                    };
                    text.push_str(&format!(
                        "ERROR {} ({state}){}: {}\n",
                        error.code,
                        if table { "" } else { " at line 1" },
                        error.message
                    ));
                    ok = false;
                }
                Ok(result) if result.columns.is_empty() => {
                    if table && bare.starts_with("use ") {
                        text.push_str("Database changed\n");
                    } else if table {
                        text.push_str(&format!(
                            "Query OK, {} row{} affected (0.00 sec)\n",
                            result.affected,
                            if result.affected == 1 { "" } else { "s" }
                        ));
                    }
                }
                Ok(result) => {
                    let cells: Vec<Vec<String>> = result
                        .rows
                        .iter()
                        .map(|row| {
                            row.iter()
                                .map(|cell| cell.clone().unwrap_or_else(|| "NULL".to_string()))
                                .collect()
                        })
                        .collect();
                    if table {
                        let widths: Vec<usize> = result
                            .columns
                            .iter()
                            .enumerate()
                            .map(|(index, column)| {
                                cells
                                    .iter()
                                    .filter_map(|row| row.get(index))
                                    .map(|cell| cell.chars().count())
                                    .chain([column.chars().count()])
                                    .max()
                                    .unwrap_or(0)
                            })
                            .collect();
                        let rule: String = widths
                            .iter()
                            .map(|width| format!("+{}", "-".repeat(width + 2)))
                            .collect::<String>()
                            + "+\n";
                        let line = |row: &[String]| {
                            widths
                                .iter()
                                .enumerate()
                                .map(|(index, width)| {
                                    let cell = row.get(index).map_or("", String::as_str);
                                    format!(
                                        "| {cell}{} ",
                                        " ".repeat(width - cell.chars().count().min(*width))
                                    )
                                })
                                .collect::<String>()
                                + "|\n"
                        };
                        if cells.is_empty() {
                            text.push_str("Empty set (0.00 sec)\n");
                        } else {
                            text.push_str(&rule);
                            text.push_str(&line(&result.columns));
                            text.push_str(&rule);
                            for row in &cells {
                                text.push_str(&line(row));
                            }
                            text.push_str(&rule);
                        }
                    } else {
                        text.push_str(&result.columns.join("\t"));
                        text.push('\n');
                        for row in &cells {
                            text.push_str(&row.join("\t"));
                            text.push('\n');
                        }
                    }
                    if result.tail.is_some() {
                        text.push_str(&format!(
                            "ERROR 2013 (HY000){}: Lost connection to server during query\n",
                            if table { "" } else { " at line 1" }
                        ));
                        ok = false;
                        if slow {
                            pause += Duration::from_secs(8);
                        }
                    } else if table && !cells.is_empty() {
                        text.push_str(&format!(
                            "{} row{} in set (0.00 sec)\n",
                            cells.len(),
                            if cells.len() == 1 { "" } else { "s" }
                        ));
                    }
                }
            }
        }
        (text, ok, pause)
    }
}

fn peer_fields(peer: SocketAddr) -> Map<String, Value> {
    Map::from_iter([
        ("src_ip".to_string(), Value::String(peer.ip().to_string())),
        ("src_port".to_string(), Value::from(peer.port())),
    ])
}

fn handshake_packet(scramble: &[u8; 20]) -> Vec<u8> {
    let mut packet = vec![10];
    packet.extend_from_slice(server_version().as_bytes());
    packet.push(0);
    packet.extend_from_slice(&1u32.to_le_bytes());
    packet.extend_from_slice(&scramble[..8]);
    packet.push(0);
    packet.extend_from_slice(&(CAPABILITIES as u16).to_le_bytes());
    packet.push(33);
    packet.extend_from_slice(&SERVER_STATUS_AUTOCOMMIT.to_le_bytes());
    packet.extend_from_slice(&((CAPABILITIES >> 16) as u16).to_le_bytes());
    packet.push(21);
    packet.extend_from_slice(&[0; 10]);
    packet.extend_from_slice(&scramble[8..]);
    packet.push(0);
    packet.extend_from_slice(b"mysql_native_password\0");
    packet
}

fn server_version() -> String {
    persona::get().mariadb_version.clone()
}

#[derive(Debug)]
struct HandshakeResponse {
    username: String,
    auth_data: Vec<u8>,
    database: Option<String>,
    plugin: Option<String>,
    attrs: Vec<(String, String)>,
}

fn parse_handshake_response(packet: &[u8]) -> Option<HandshakeResponse> {
    if packet.len() < 32 {
        return None;
    }
    let caps = u32::from_le_bytes(packet.get(0..4)?.try_into().ok()?);
    if caps & CLIENT_PROTOCOL_41 == 0 {
        return None;
    }
    let mut cursor = 32;
    let username = read_nul_string(packet, &mut cursor)?;
    let auth_data = if caps & CLIENT_SECURE_CONNECTION != 0 {
        let length = *packet.get(cursor)? as usize;
        cursor += 1;
        take(packet, &mut cursor, length)?.to_vec()
    } else {
        let value = read_nul_bytes(packet, &mut cursor)?;
        value.to_vec()
    };
    let database = if caps & CLIENT_CONNECT_WITH_DB != 0 {
        Some(read_nul_string(packet, &mut cursor)?)
    } else {
        None
    };
    let plugin = if caps & CLIENT_PLUGIN_AUTH != 0 && cursor < packet.len() {
        Some(read_nul_string(packet, &mut cursor)?)
    } else {
        None
    };
    let mut attrs = Vec::new();
    if caps & CLIENT_CONNECT_ATTRS != 0
        && cursor < packet.len()
        && let Some(length) = read_lenenc(packet, &mut cursor)
    {
        let end = cursor.saturating_add(length as usize).min(packet.len());
        while cursor < end {
            let key_len = read_lenenc(packet, &mut cursor)? as usize;
            let key = String::from_utf8_lossy(take(packet, &mut cursor, key_len)?).into_owned();
            let value_len = read_lenenc(packet, &mut cursor)? as usize;
            let value = String::from_utf8_lossy(take(packet, &mut cursor, value_len)?).into_owned();
            attrs.push((key, value));
        }
    }
    Some(HandshakeResponse {
        username,
        auth_data,
        database,
        plugin,
        attrs,
    })
}

fn read_nul_bytes<'a>(packet: &'a [u8], cursor: &mut usize) -> Option<&'a [u8]> {
    let rest = packet.get(*cursor..)?;
    let length = rest.iter().position(|byte| *byte == 0)?;
    let result = &rest[..length];
    *cursor += length + 1;
    Some(result)
}

fn read_nul_string(packet: &[u8], cursor: &mut usize) -> Option<String> {
    Some(String::from_utf8_lossy(read_nul_bytes(packet, cursor)?).into_owned())
}

fn take<'a>(packet: &'a [u8], cursor: &mut usize, length: usize) -> Option<&'a [u8]> {
    let end = cursor.checked_add(length)?;
    let value = packet.get(*cursor..end)?;
    *cursor = end;
    Some(value)
}

fn read_lenenc(packet: &[u8], cursor: &mut usize) -> Option<u64> {
    let first = *packet.get(*cursor)?;
    *cursor += 1;
    match first {
        0..=250 => Some(u64::from(first)),
        0xfc => Some(u64::from(u16::from_le_bytes(
            take(packet, cursor, 2)?.try_into().ok()?,
        ))),
        0xfd => {
            let bytes = take(packet, cursor, 3)?;
            Some(u64::from(bytes[0]) | (u64::from(bytes[1]) << 8) | (u64::from(bytes[2]) << 16))
        }
        0xfe => Some(u64::from_le_bytes(
            take(packet, cursor, 8)?.try_into().ok()?,
        )),
        _ => None,
    }
}

fn crack_native_password(scramble: &[u8; 20], response: &[u8], known: &[String]) -> Option<String> {
    if response.is_empty() {
        return Some(String::new());
    }
    for password in weak_passwords()
        .iter()
        .copied()
        .chain(std::iter::once(""))
        .chain(known.iter().map(String::as_str))
    {
        if native_password_response(password.as_bytes(), scramble).as_slice() == response {
            return Some(password.to_string());
        }
    }
    None
}

fn native_password_response(password: &[u8], scramble: &[u8; 20]) -> [u8; 20] {
    if password.is_empty() {
        return [0; 20];
    }
    let stage1 = digest(&SHA1_FOR_LEGACY_USE_ONLY, password);
    let stage2 = digest(&SHA1_FOR_LEGACY_USE_ONLY, stage1.as_ref());
    let mut combined = Vec::with_capacity(scramble.len() + stage2.as_ref().len());
    combined.extend_from_slice(scramble);
    combined.extend_from_slice(stage2.as_ref());
    let stage3 = digest(&SHA1_FOR_LEGACY_USE_ONLY, &combined);
    let mut response = [0; 20];
    for (index, byte) in response.iter_mut().enumerate() {
        *byte = stage1.as_ref()[index] ^ stage3.as_ref()[index];
    }
    response
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

async fn read_packet<S>(stream: &mut S) -> io::Result<(u8, Vec<u8>)>
where
    S: AsyncRead + Unpin,
{
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    let length =
        usize::from(header[0]) | (usize::from(header[1]) << 8) | (usize::from(header[2]) << 16);
    if length > MAX_PACKET_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "MariaDB packet exceeds 16 MiB",
        ));
    }
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).await?;
    Ok((header[3], payload))
}

async fn write_packet<S>(stream: &mut S, sequence: u8, payload: &[u8]) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    if payload.len() > MAX_PACKET_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MariaDB response exceeds 16 MiB",
        ));
    }
    let length = payload.len();
    let header = [
        length as u8,
        (length >> 8) as u8,
        (length >> 16) as u8,
        sequence,
    ];
    stream.write_all(&header).await?;
    stream.write_all(payload).await?;
    stream.flush().await
}

fn lenenc(value: u64, output: &mut Vec<u8>) {
    match value {
        0..=250 => output.push(value as u8),
        251..=65_535 => {
            output.push(0xfc);
            output.extend_from_slice(&(value as u16).to_le_bytes());
        }
        65_536..=0xff_ffff => {
            output.push(0xfd);
            output.extend_from_slice(&[
                (value & 0xff) as u8,
                ((value >> 8) & 0xff) as u8,
                ((value >> 16) & 0xff) as u8,
            ]);
        }
        _ => {
            output.push(0xfe);
            output.extend_from_slice(&value.to_le_bytes());
        }
    }
}

fn lenenc_bytes(bytes: &[u8], output: &mut Vec<u8>) {
    lenenc(bytes.len() as u64, output);
    output.extend_from_slice(bytes);
}

fn ok_packet(affected: u64, last_id: u64, status: u16, warnings: u16) -> Vec<u8> {
    let mut packet = vec![0];
    lenenc(affected, &mut packet);
    lenenc(last_id, &mut packet);
    packet.extend_from_slice(&status.to_le_bytes());
    packet.extend_from_slice(&warnings.to_le_bytes());
    packet
}

async fn write_error<S>(stream: &mut S, sequence: u8, code: u16, message: &str) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let mut packet = vec![0xff];
    packet.extend_from_slice(&code.to_le_bytes());
    packet.extend_from_slice(b"#HY000");
    packet.extend_from_slice(message.as_bytes());
    write_packet(stream, sequence, &packet).await
}

#[derive(Debug, Clone)]
struct DbError {
    code: u16,
    message: String,
}

impl DbError {
    fn new(code: u16, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone)]
struct ResultSet {
    columns: Vec<String>,
    rows: Vec<Vec<Option<String>>>,
    affected: u64,
    tail: Option<Tail>,
}

impl ResultSet {
    fn rows(columns: Vec<String>, rows: Vec<Vec<String>>) -> Self {
        Self {
            columns,
            rows: rows
                .into_iter()
                .map(|row| row.into_iter().map(Some).collect())
                .collect(),
            affected: 0,
            tail: None,
        }
    }

    fn ok(affected: u64) -> Self {
        Self {
            columns: Vec::new(),
            rows: Vec::new(),
            affected,
            tail: None,
        }
    }
}

async fn write_result<S>(
    stream: &mut S,
    sequence: u8,
    result: &ResultSet,
    more: bool,
    engine: &QueryEngine,
    slow: bool,
) -> io::Result<u8>
where
    S: AsyncWrite + Unpin,
{
    if result.columns.is_empty() {
        write_packet(
            stream,
            sequence,
            &ok_packet(result.affected, 0, status(more), 0),
        )
        .await?;
        return Ok(sequence.wrapping_add(1));
    }
    let mut seq = sequence;
    let mut count = Vec::new();
    lenenc(result.columns.len() as u64, &mut count);
    write_packet(stream, seq, &count).await?;
    seq = seq.wrapping_add(1);
    for column in &result.columns {
        write_packet(stream, seq, &column_packet(column)).await?;
        seq = seq.wrapping_add(1);
    }
    write_packet(stream, seq, &eof_packet(more)).await?;
    seq = seq.wrapping_add(1);
    for row in &result.rows {
        let mut packet = Vec::new();
        for value in row {
            match value {
                Some(value) => lenenc_bytes(value.as_bytes(), &mut packet),
                None => packet.push(0xfb),
            }
        }
        write_packet(stream, seq, &packet).await?;
        seq = seq.wrapping_add(1);
    }
    // The rest of a generated table, made a batch at a time. A client taken
    // for an agent gets it slowly, as long as there is room to hold it.
    let mut tail = result.tail.clone();
    let held = (slow && tail.is_some())
        .then(|| SLOW_STREAMS.get_or_init(|| Arc::new(Semaphore::new(MAX_SLOW_STREAMS))))
        .and_then(|streams| streams.clone().try_acquire_owned().ok());
    while let Some(rest) = tail.as_mut() {
        let rows = engine.tail_rows(rest, SLOW_BATCH);
        if rows.is_empty() {
            break;
        }
        for row in rows {
            let mut packet = Vec::new();
            for value in &row {
                match value {
                    Some(value) => lenenc_bytes(value.as_bytes(), &mut packet),
                    None => packet.push(0xfb),
                }
            }
            write_packet(stream, seq, &packet).await?;
            seq = seq.wrapping_add(1);
        }
        if held.is_some() && !cfg!(any(test, feature = "fuzzing")) {
            stream.flush().await?;
            tokio::time::sleep(SLOW_PAUSE).await;
        }
    }
    write_packet(stream, seq, &eof_packet(more)).await?;
    Ok(seq.wrapping_add(1))
}

fn status(more: bool) -> u16 {
    SERVER_STATUS_AUTOCOMMIT | if more { SERVER_MORE_RESULTS_EXISTS } else { 0 }
}

fn eof_packet(more: bool) -> Vec<u8> {
    let mut packet = vec![0xfe, 0, 0];
    packet.extend_from_slice(&status(more).to_le_bytes());
    packet
}

fn column_packet(name: &str) -> Vec<u8> {
    let mut packet = Vec::new();
    for value in ["def", "", "", "", name, name] {
        lenenc_bytes(value.as_bytes(), &mut packet);
    }
    lenenc(0x0c, &mut packet);
    packet.extend_from_slice(&33u16.to_le_bytes());
    packet.extend_from_slice(&1024u32.to_le_bytes());
    packet.push(0xfd);
    packet.extend_from_slice(&0u16.to_le_bytes());
    packet.push(0);
    packet.extend_from_slice(&[0, 0]);
    packet
}

#[derive(Debug, Clone, Default)]
struct Table {
    columns: Vec<String>,
    rows: Vec<Vec<String>>,
    /// The generated table these rows were added to: its database, name
    /// and row count.
    generated: Option<(String, String, u64)>,
}

/// The rows of a result that are generated while it is sent.
#[derive(Debug, Clone)]
struct Tail {
    database: String,
    table: String,
    /// The generated table's columns to send, in order.
    columns: Vec<String>,
    filters: Vec<(String, String)>,
    next: u64,
    end: u64,
    /// Rows still to send.
    remaining: u64,
}

/// What the services around the database know that it should honour.
#[derive(Debug, Clone, Default)]
pub struct DbExtras {
    /// Passwords accepted besides the weak ones.
    pub passwords: Vec<String>,
    /// Passwords issued by the source-specific Git decoy.
    pub live_passwords: Option<crate::lures::decoys::LivePasswords>,
    /// Mints the passwords in the leaked files served over HTTP, so a login
    /// with the one an address was given is accepted and reported.
    pub leak_keys: Option<LeakKeys>,
    /// Rows of `ops.handover`, if there is to be one.
    pub handover: Vec<Vec<String>>,
    /// What seeds the generated tables when it is not the hostname: the
    /// databases of internal hosts have their own.
    pub seed_name: Option<String>,
}

/// The keys that mint leaked-file passwords. The login exchange never shows
/// the password itself, so the service has to know which ones to try.
#[derive(Clone)]
pub struct LeakKeys(pub Arc<crate::lures::games::Games>);

impl std::fmt::Debug for LeakKeys {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("LeakKeys")
    }
}

impl DbExtras {
    fn crack_password(&self, peer: IpAddr, scramble: &[u8; 20], response: &[u8]) -> Option<String> {
        if self.live_passwords.is_none() && self.leak_keys.is_none() {
            return crack_native_password(scramble, response, &self.passwords);
        }
        let mut known = self.passwords.clone();
        if let Some(live_passwords) = &self.live_passwords {
            known.extend(
                live_passwords
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .iter()
                    .cloned(),
            );
        }
        if let Some(LeakKeys(keys)) = &self.leak_keys {
            known.extend(crate::lures::leaks::db_passwords(keys, peer));
        }
        crack_native_password(scramble, response, &known)
    }
}

/// Rows of a generated table held in memory for one result; the rest are
/// made while the result is written.
const MAX_HELD_ROWS: usize = 1000;
/// Rows written between pauses to a client being slowed, and the pause.
const SLOW_BATCH: u64 = 200;
const SLOW_PAUSE: Duration = Duration::from_secs(1);

#[derive(Debug)]
struct QueryEngine {
    catalog: crate::lures::sqli::Catalog,
    hostname: String,
    port: u16,
    current_db: Option<String>,
    databases: BTreeMap<String, BTreeMap<String, Table>>,
    fs: FakeFs,
    next_connection_id: u64,
}

impl QueryEngine {
    #[cfg(test)]
    fn new(hostname: String, port: u16) -> Self {
        Self::with_catalog(&hostname.clone(), hostname, port, Vec::new())
    }

    /// An engine whose generated tables are seeded by `seed_name`, with an
    /// `ops.handover` table when there are rows for one.
    fn with_catalog(
        seed_name: &str,
        hostname: String,
        port: u16,
        handover: Vec<Vec<String>>,
    ) -> Self {
        let mut databases = BTreeMap::new();
        if !handover.is_empty() {
            databases.insert(
                "ops".to_string(),
                BTreeMap::from([(
                    "handover".to_string(),
                    Table {
                        columns: ["id", "service", "host", "login", "secret", "note"]
                            .iter()
                            .map(|column| (*column).to_string())
                            .collect(),
                        rows: handover,
                        generated: None,
                    },
                )]),
            );
        }
        databases.insert("information_schema".into(), BTreeMap::new());
        let mut performance = BTreeMap::new();
        performance.insert(
            "threads".into(),
            Table {
                generated: None,
                columns: vec![
                    "THREAD_ID".into(),
                    "NAME".into(),
                    "PROCESSLIST_USER".into(),
                    "PROCESSLIST_HOST".into(),
                    "PROCESSLIST_DB".into(),
                    "PROCESSLIST_COMMAND".into(),
                    "PROCESSLIST_INFO".into(),
                ],
                rows: vec![vec![
                    "1402".into(),
                    "thread/sql/one_connection".into(),
                    "root".into(),
                    "localhost".into(),
                    "wordpress".into(),
                    "Query".into(),
                    "SELECT 1".into(),
                ]],
            },
        );
        databases.insert("performance_schema".into(), performance);
        let mut sys = BTreeMap::new();
        sys.insert(
            "version".into(),
            Table {
                generated: None,
                columns: vec!["sys_version".into(), "mysql_version".into()],
                rows: vec![vec!["2.1.2".into(), server_version()]],
            },
        );
        databases.insert("sys".into(), sys);
        let mut mysql = BTreeMap::new();
        mysql.insert(
            "user".into(),
            Table {
                generated: None,
                columns: vec![
                    "Host".into(),
                    "User".into(),
                    "Password".into(),
                    "plugin".into(),
                ],
                rows: vec![
                    vec![
                        "%".into(),
                        "root".into(),
                        "*4ACFE3202A5FF5CF467898FC58AAB1D615029441".into(),
                        "mysql_native_password".into(),
                    ],
                    vec![
                        "localhost".into(),
                        "debian-sys-maint".into(),
                        "*A4B6157319038724E3560894F7F932C8886EBFCF".into(),
                        "mysql_native_password".into(),
                    ],
                    vec![
                        "localhost".into(),
                        "wp_user".into(),
                        "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19".into(),
                        "mysql_native_password".into(),
                    ],
                ],
            },
        );
        databases.insert("mysql".into(), mysql);
        // Their tables are the catalog's, generated as they are read; rows
        // a client inserts are kept here.
        databases.insert("wordpress".into(), BTreeMap::new());
        databases.insert("shop".into(), BTreeMap::new());
        Self {
            catalog: crate::lures::sqli::Catalog::new(seed_name),
            hostname,
            port,
            current_db: None,
            databases,
            fs: FakeFs::default(),
            next_connection_id: u64::from(persona::get().mysql_connection_id_base),
        }
    }

    fn use_database(&mut self, db: &str) -> Result<(), DbError> {
        if self.databases.contains_key(&db.to_ascii_lowercase()) {
            self.current_db = Some(db.to_ascii_lowercase());
            Ok(())
        } else {
            Err(DbError::new(1049, format!("Unknown database '{db}'")))
        }
    }

    fn execute(&mut self, query: &str) -> Vec<Result<ResultSet, DbError>> {
        let statements = split_statements(query);
        if statements.is_empty() {
            return vec![Ok(ResultSet::ok(0))];
        }
        let mut results = Vec::new();
        for statement in statements {
            let result = self.execute_one(statement.trim());
            let failed = result.is_err();
            results.push(result);
            if failed {
                break;
            }
        }
        results
    }

    fn execute_one(&mut self, query: &str) -> Result<ResultSet, DbError> {
        let tokens = tokenize(query).ok_or_else(|| DbError::new(1064, syntax_error()))?;
        if query.to_ascii_lowercase().contains("into outfile") {
            return Err(DbError::new(
                1290,
                "The MariaDB server is running with the --secure-file-priv option so it cannot execute this statement",
            ));
        }
        let first = tokens
            .first()
            .map_or_else(String::new, |token| token.text.to_ascii_lowercase());
        match first.as_str() {
            "select" => self.select(&tokens),
            "show" => self.show(&tokens),
            "use" => {
                let db = tokens
                    .get(1)
                    .ok_or_else(|| DbError::new(1064, syntax_error()))?
                    .text
                    .clone();
                self.use_database(&db)?;
                Ok(ResultSet::ok(0))
            }
            "describe" | "desc" => self.describe(&tokens),
            "create" if query.to_ascii_lowercase().contains("soname") => Err(DbError::new(
                1126,
                "Can't open shared library (errno: 2, cannot open shared object file)",
            )),
            "create" => self.create(&tokens),
            "drop" => self.drop_database(&tokens),
            "insert" | "replace" => self.insert(&tokens),
            "update" | "delete" => Ok(ResultSet::ok(1)),
            "set" | "begin" | "start" | "commit" | "rollback" | "explain" => Ok(ResultSet::ok(0)),
            "flush" | "lock" | "unlock" => Ok(ResultSet::ok(0)),
            "grant" => Ok(ResultSet::ok(0)),
            "call" => Err(DbError::new(
                1305,
                format!(
                    "PROCEDURE {} does not exist",
                    tokens.get(1).map_or("unknown", |token| token.text.as_str())
                ),
            )),
            _ => Err(DbError::new(1064, syntax_error())),
        }
    }

    fn select(&mut self, tokens: &[SqlToken]) -> Result<ResultSet, DbError> {
        let from = tokens.iter().position(|token| token.is_word("from"));
        let expressions_end = from.unwrap_or(tokens.len());
        let start = usize::from(tokens.first().is_some_and(|token| token.is_word("select")));
        let expression_groups = split_token_groups(&tokens[start..expressions_end], ",");
        if let Some(from_index) = from {
            let (db, table_name) = self.table_name_at(tokens, from_index + 1)?;
            if table_name == "dual" {
                let columns = expression_groups
                    .iter()
                    .map(|group| expression_label(group))
                    .collect::<Vec<_>>();
                let row = expression_groups
                    .iter()
                    .map(|group| self.eval_expression(group).map(Some))
                    .collect::<Result<Vec<_>, _>>()?;
                return Ok(ResultSet {
                    columns,
                    rows: vec![row],
                    affected: 0,
                    tail: None,
                });
            }
            let table = self.table_data(&db, &table_name).ok_or_else(|| {
                DbError::new(1146, format!("Table '{db}.{table_name}' doesn't exist"))
            })?;
            let where_index = tokens.iter().position(|token| token.is_word("where"));
            let limit_index = tokens.iter().position(|token| token.is_word("limit"));
            let filters = where_index
                .map(|index| parse_filters(&tokens[index + 1..limit_index.unwrap_or(tokens.len())]))
                .unwrap_or_default();
            let number = |index: usize| {
                tokens
                    .get(index)
                    .and_then(|token| token.text.parse::<usize>().ok())
            };
            // `LIMIT n`, `LIMIT skip, n` and `LIMIT n OFFSET skip`.
            let (skip, limit) = match limit_index {
                Some(index) if tokens.get(index + 2).is_some_and(|token| token.text == ",") => (
                    number(index + 1).unwrap_or(0),
                    number(index + 3).unwrap_or(usize::MAX),
                ),
                Some(index)
                    if tokens
                        .get(index + 2)
                        .is_some_and(|token| token.is_word("offset")) =>
                {
                    (
                        number(index + 3).unwrap_or(0),
                        number(index + 1).unwrap_or(usize::MAX),
                    )
                }
                Some(index) => (0, number(index + 1).unwrap_or(usize::MAX)),
                None => (0, usize::MAX),
            };
            if expression_groups.len() == 1
                && expression_groups[0]
                    .first()
                    .is_some_and(|token| token.is_word("count"))
                && expression_groups[0].iter().any(|token| token.text == "*")
            {
                let mut count = table
                    .rows
                    .iter()
                    .filter(|row| row_matches(&table, row, &filters))
                    .count() as u64;
                if let Some((database, name, rows)) = &table.generated {
                    let mut all = Tail {
                        database: database.clone(),
                        table: name.clone(),
                        columns: Vec::new(),
                        filters: filters.clone(),
                        next: 0,
                        end: *rows,
                        remaining: u64::MAX,
                    };
                    count += if filters.is_empty() {
                        *rows
                    } else {
                        self.tail_rows(&mut all, u64::MAX).len() as u64
                    };
                }
                return Ok(ResultSet::rows(
                    vec!["COUNT(*)".into()],
                    vec![vec![count.to_string()]],
                ));
            }
            let indices = if expression_groups.len() == 1
                && expression_groups[0].len() == 1
                && expression_groups[0][0].text == "*"
            {
                (0..table.columns.len()).collect::<Vec<_>>()
            } else {
                expression_groups
                    .iter()
                    .map(|group| {
                        let name = group
                            .first()
                            .map_or("", |token| token.text.trim_matches('`'));
                        table
                            .columns
                            .iter()
                            .position(|column| column.eq_ignore_ascii_case(name))
                            .ok_or_else(|| {
                                DbError::new(
                                    1054,
                                    format!("Unknown column '{name}' in 'field list'"),
                                )
                            })
                    })
                    .collect::<Result<Vec<_>, _>>()?
            };
            let columns = indices
                .iter()
                .enumerate()
                .map(|(position, index)| {
                    expression_groups
                        .get(position)
                        .map(|group| expression_label(group))
                        .filter(|label| label != "*" && !label.is_empty())
                        .unwrap_or_else(|| table.columns[*index].clone())
                })
                .collect();
            let matched = table
                .rows
                .iter()
                .filter(|row| row_matches(&table, row, &filters))
                .count();
            let kept: Vec<Vec<String>> = table
                .rows
                .iter()
                .filter(|row| row_matches(&table, row, &filters))
                .skip(skip)
                .take(limit)
                .map(|row| {
                    indices
                        .iter()
                        .map(|index| row.get(*index).cloned().unwrap_or_default())
                        .collect()
                })
                .collect();
            let mut result = ResultSet::rows(columns, kept);
            if let Some((database, name, count)) = table.generated {
                // Rows a client added come first; the generated ones follow,
                // the first of them now and the rest as the result is sent.
                let wanted = limit.saturating_sub(result.rows.len()) as u64;
                let skipped = skip.saturating_sub(matched) as u64;
                let mut tail = Tail {
                    database,
                    table: name,
                    columns: indices
                        .iter()
                        .map(|index| table.columns[*index].clone())
                        .collect(),
                    filters,
                    next: 0,
                    end: count,
                    remaining: wanted,
                };
                if skipped > 0 && tail.filters.is_empty() {
                    tail.next = skipped.min(count);
                } else if skipped > 0 {
                    tail.remaining = skipped;
                    let passed = self.tail_rows(&mut tail, skipped).len() as u64;
                    tail.remaining = if passed < skipped { 0 } else { wanted };
                }
                let room = MAX_HELD_ROWS.saturating_sub(result.rows.len()) as u64;
                result.rows.extend(self.tail_rows(&mut tail, room));
                if tail.next < tail.end && tail.remaining > 0 {
                    result.tail = Some(tail);
                }
            }
            return Ok(result);
        }
        let mut columns = Vec::new();
        let mut row = Vec::new();
        for group in expression_groups {
            columns.push(expression_label(&group));
            row.push(Some(self.eval_expression(&group)?));
        }
        Ok(ResultSet {
            columns,
            rows: vec![row],
            affected: 0,
            tail: None,
        })
    }

    fn eval_expression(&self, tokens: &[SqlToken]) -> Result<String, DbError> {
        let tokens = tokens
            .iter()
            .position(|token| token.is_word("as"))
            .map_or(tokens, |index| &tokens[..index]);
        let raw = tokens
            .iter()
            .map(|token| token.text.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        let expression = raw.trim();
        let compact = expression
            .chars()
            .filter(|character| !character.is_whitespace())
            .collect::<String>()
            .to_ascii_uppercase();
        if tokens.len() == 1 && tokens[0].kind == TokenKind::String {
            return Ok(tokens[0].text.clone());
        }
        if let Ok(number) = expression.parse::<i64>() {
            return Ok(number.to_string());
        }
        let upper = expression.to_ascii_uppercase();
        let system_variable = Self::system_variable(&compact);
        let value = match upper.as_str() {
            "VERSION ( )" | "VERSION()" | "@@VERSION" => server_version().to_string(),
            "@@VERSION_COMMENT" => "MariaDB Server".to_string(),
            "DATABASE ( )" | "DATABASE()" => self.current_db.clone().unwrap_or_default(),
            "USER ( )" | "USER()" | "CURRENT_USER ( )" | "CURRENT_USER()" => "root@%".to_string(),
            "NOW ( )" | "NOW()" | "CURRENT_TIMESTAMP ( )" | "CURRENT_TIMESTAMP()" => {
                let now = time::OffsetDateTime::now_utc();
                format!(
                    "{}-{:02}-{:02} {:02}:{:02}:{:02}",
                    now.year(),
                    u8::from(now.month()),
                    now.day(),
                    now.hour(),
                    now.minute(),
                    now.second()
                )
            }
            "CONNECTION_ID ( )" | "CONNECTION_ID()" => self.next_connection_id.to_string(),
            "@@HOSTNAME" => self.hostname.clone(),
            "@@PORT" => self.port.to_string(),
            "@@DATADIR" => "/var/lib/mysql/".into(),
            _ if system_variable.is_some() => system_variable.unwrap_or_default().to_string(),
            _ if upper.starts_with("LOAD_FILE") => {
                let path = tokens
                    .iter()
                    .find(|token| token.kind == TokenKind::String)
                    .map_or("", |token| token.text.as_str());
                self.fs.read(path).unwrap_or("").to_string()
            }
            _ if upper.starts_with("SLEEP") || upper.starts_with("BENCHMARK") => "0".to_string(),
            _ if upper.contains('(') => {
                return Err(DbError::new(
                    1305,
                    format!(
                        "FUNCTION {} does not exist",
                        expression.split('(').next().unwrap_or(expression)
                    ),
                ));
            }
            _ if expression.starts_with('\'') || expression.starts_with('"') => {
                expression.trim_matches(['\'', '"']).to_string()
            }
            _ => {
                return Err(DbError::new(
                    1054,
                    format!("Unknown column '{expression}' in 'field list'"),
                ));
            }
        };
        Ok(value)
    }

    fn system_variable(expression: &str) -> Option<&'static str> {
        let name = expression.strip_prefix("@@")?;
        let name = name
            .strip_prefix("GLOBAL.")
            .or_else(|| name.strip_prefix("SESSION."))
            .unwrap_or(name);
        Some(match name {
            "MAX_ALLOWED_PACKET" => "16777216",
            "SQL_MODE" => {
                "STRICT_TRANS_TABLES,ERROR_FOR_DIVISION_BY_ZERO,NO_AUTO_CREATE_USER,NO_ENGINE_SUBSTITUTION"
            }
            "AUTOCOMMIT" => "1",
            "TRANSACTION_ISOLATION" | "TX_ISOLATION" => "REPEATABLE-READ",
            "CHARACTER_SET_CLIENT"
            | "CHARACTER_SET_CONNECTION"
            | "CHARACTER_SET_DATABASE"
            | "CHARACTER_SET_RESULTS"
            | "CHARACTER_SET_SERVER" => "utf8mb4",
            "CHARACTER_SET_FILESYSTEM" => "binary",
            "CHARACTER_SET_SYSTEM" => "utf8mb3",
            "COLLATION_CONNECTION" | "COLLATION_DATABASE" | "COLLATION_SERVER" => {
                "utf8mb4_general_ci"
            }
            "TIME_ZONE" => "SYSTEM",
            "SYSTEM_TIME_ZONE" => "UTC",
            "LOWER_CASE_TABLE_NAMES" => "0",
            "WAIT_TIMEOUT" | "INTERACTIVE_TIMEOUT" => "28800",
            "NET_READ_TIMEOUT" => "30",
            "NET_WRITE_TIMEOUT" => "60",
            _ => return None,
        })
    }

    fn table_data(&self, db: &str, table: &str) -> Option<Table> {
        if db == "information_schema" {
            return match table {
                "schemata" => Some(Table {
                    columns: vec![
                        "CATALOG_NAME".into(),
                        "SCHEMA_NAME".into(),
                        "DEFAULT_CHARACTER_SET_NAME".into(),
                        "DEFAULT_COLLATION_NAME".into(),
                    ],
                    rows: self
                        .databases
                        .keys()
                        .map(|name| {
                            vec![
                                "def".into(),
                                name.clone(),
                                "utf8mb4".into(),
                                "utf8mb4_general_ci".into(),
                            ]
                        })
                        .collect(),
                    generated: None,
                }),
                "tables" => {
                    let rows = self
                        .databases
                        .keys()
                        .flat_map(|schema| {
                            self.table_names(schema).into_iter().map(move |name| {
                                let count = self.table_data(schema, &name).map_or(0, |table| {
                                    table.rows.len() as u64
                                        + table.generated.map_or(0, |(_, _, count)| count)
                                });
                                vec![
                                    "def".into(),
                                    schema.clone(),
                                    name,
                                    "BASE TABLE".into(),
                                    "InnoDB".into(),
                                    count.to_string(),
                                ]
                            })
                        })
                        .collect();
                    Some(Table {
                        columns: vec![
                            "TABLE_CATALOG".into(),
                            "TABLE_SCHEMA".into(),
                            "TABLE_NAME".into(),
                            "TABLE_TYPE".into(),
                            "ENGINE".into(),
                            "TABLE_ROWS".into(),
                        ],
                        rows,
                        generated: None,
                    })
                }
                _ => None,
            };
        }
        let kept = self.databases.get(db).and_then(|tables| tables.get(table));
        match self.catalog.data_table(db, table) {
            Some((columns, count)) => Some(Table {
                columns,
                rows: kept.map(|table| table.rows.clone()).unwrap_or_default(),
                generated: Some((db.to_string(), table.to_string(), count)),
            }),
            None => kept.cloned(),
        }
    }

    /// Every table of `db`: the generated ones and those clients made.
    fn table_names(&self, db: &str) -> Vec<String> {
        let mut names = self.catalog.table_names(db);
        if db == "mysql" {
            names.clear();
        }
        if let Some(tables) = self.databases.get(db) {
            names.extend(tables.keys().cloned());
        }
        names.sort();
        names.dedup();
        names
    }

    /// Row `index` of a generated table, if it passes the tail's filters.
    fn generated_row(&self, tail: &Tail, index: u64) -> Option<Vec<Option<String>>> {
        let cell = |column: &str| {
            self.catalog.text(
                &tail.database,
                &tail.table,
                &column.to_ascii_lowercase(),
                index,
            )
        };
        let passes = tail
            .filters
            .iter()
            .all(|(column, value)| cell(column).eq_ignore_ascii_case(value));
        passes.then(|| {
            tail.columns
                .iter()
                .map(|column| Some(cell(column)))
                .collect()
        })
    }

    /// The next rows of a tail, at most `batch` of them.
    fn tail_rows(&self, tail: &mut Tail, batch: u64) -> Vec<Vec<Option<String>>> {
        let mut rows = Vec::new();
        while tail.next < tail.end && tail.remaining > 0 && (rows.len() as u64) < batch {
            if let Some(row) = self.generated_row(tail, tail.next) {
                rows.push(row);
                tail.remaining -= 1;
            }
            tail.next += 1;
        }
        rows
    }

    fn show(&self, tokens: &[SqlToken]) -> Result<ResultSet, DbError> {
        let kind = tokens
            .get(1)
            .map_or_else(String::new, |token| token.text.to_ascii_lowercase());
        match kind.as_str() {
            "databases" | "schemas" => Ok(ResultSet::rows(vec!["Database".into()], self.databases.keys().map(|db| vec![db.clone()]).collect())),
            "tables" => {
                let db = tokens.iter().position(|token| token.is_word("from") || token.is_word("in")).and_then(|index| tokens.get(index + 1)).map(|token| token.text.to_ascii_lowercase()).or_else(|| self.current_db.clone()).ok_or_else(|| DbError::new(1046, "No database selected"))?;
                if !self.databases.contains_key(&db) {
                    return Err(DbError::new(1049, format!("Unknown database '{db}'")));
                }
                Ok(ResultSet::rows(vec![format!("Tables_in_{db}")], self.table_names(&db).into_iter().map(|table| vec![table]).collect()))
            }
            "variables" | "global" | "session" => {
                let variables = vec![
                    vec!["basedir".into(), "/usr/".into()],
                    vec!["datadir".into(), "/var/lib/mysql/".into()],
                    vec!["hostname".into(), self.hostname.clone()],
                    vec!["port".into(), self.port.to_string()],
                    vec!["version".into(), server_version()],
                    vec!["version_comment".into(), "MariaDB Server".into()],
                    vec!["secure_file_priv".into(), "/var/lib/mysql-files/".into()],
                ];
                let pattern = tokens.iter().position(|token| token.is_word("like")).and_then(|index| tokens.get(index + 1)).map(|token| token.text.trim_matches(['\'', '"']).to_ascii_lowercase());
                Ok(ResultSet::rows(vec!["Variable_name".into(), "Value".into()], variables.into_iter().filter(|row| pattern.as_ref().is_none_or(|pattern| row[0].to_ascii_lowercase().contains(&pattern.replace('%', "")))).collect()))
            }
            "processlist" => Ok(ResultSet::rows(vec!["Id".into(), "User".into(), "Host".into(), "db".into(), "Command".into(), "Time".into(), "State".into(), "Info".into()], vec![vec![self.next_connection_id.to_string(), "root".into(), "localhost".into(), self.current_db.clone().unwrap_or_default(), "Query".into(), "0".into(), "init".into(), "SHOW PROCESSLIST".into()]])),
            "grants" => Ok(ResultSet::rows(vec!["Grants for root@%".into()], vec![vec!["GRANT ALL PRIVILEGES ON *.* TO `root`@`%` IDENTIFIED BY PASSWORD '*4ACFE3202A5FF5CF467898FC58AAB1D615029441' WITH GRANT OPTION".into()]])),
            "warnings" => Ok(ResultSet::rows(vec!["Level".into(), "Code".into(), "Message".into()], Vec::new())),
            "status" => Ok(ResultSet::rows(vec!["Variable_name".into(), "Value".into()], vec![vec!["Uptime".into(), "86400".into()], vec!["Threads".into(), "1".into()], vec!["Questions".into(), "42".into()]])),
            "columns" | "fields" => self.describe(tokens),
            _ => Err(DbError::new(1064, syntax_error())),
        }
    }

    fn describe(&self, tokens: &[SqlToken]) -> Result<ResultSet, DbError> {
        let table_index = tokens
            .iter()
            .position(|token| token.is_word("from"))
            .map_or(1, |index| index + 1);
        let (db, table_name) = self.table_name_at(tokens, table_index)?;
        let table = self.table_data(&db, &table_name).ok_or_else(|| {
            DbError::new(1146, format!("Table '{db}.{table_name}' doesn't exist"))
        })?;
        let rows = table
            .columns
            .iter()
            .map(|column| {
                vec![
                    column.clone(),
                    "varchar(255)".into(),
                    "YES".into(),
                    "".into(),
                    "NULL".into(),
                    "".into(),
                ]
            })
            .collect();
        Ok(ResultSet::rows(
            vec![
                "Field".into(),
                "Type".into(),
                "Null".into(),
                "Key".into(),
                "Default".into(),
                "Extra".into(),
            ],
            rows,
        ))
    }

    fn table_name_at(
        &self,
        tokens: &[SqlToken],
        index: usize,
    ) -> Result<(String, String), DbError> {
        let name = tokens
            .get(index)
            .ok_or_else(|| DbError::new(1064, syntax_error()))?
            .text
            .trim_matches('`')
            .to_ascii_lowercase();
        if tokens.get(index + 1).is_some_and(|token| token.text == ".") {
            let table = tokens
                .get(index + 2)
                .ok_or_else(|| DbError::new(1064, syntax_error()))?
                .text
                .trim_matches('`')
                .to_ascii_lowercase();
            Ok((name, table))
        } else if let Some((db, table)) = name.split_once('.') {
            Ok((db.into(), table.into()))
        } else {
            Ok((
                self.current_db
                    .clone()
                    .ok_or_else(|| DbError::new(1046, "No database selected"))?,
                name,
            ))
        }
    }

    fn create(&mut self, tokens: &[SqlToken]) -> Result<ResultSet, DbError> {
        let object = tokens
            .get(1)
            .map_or_else(String::new, |token| token.text.to_ascii_lowercase());
        let if_not_exists = tokens.windows(3).any(|window| {
            window[0].is_word("if") && window[1].is_word("not") && window[2].is_word("exists")
        });
        let name_index = if if_not_exists { 5 } else { 2 };
        let name = tokens
            .get(name_index)
            .ok_or_else(|| DbError::new(1064, syntax_error()))?
            .text
            .trim_matches('`')
            .to_ascii_lowercase();
        match object.as_str() {
            "database" | "schema" => {
                if self.databases.contains_key(&name) && !if_not_exists {
                    return Err(DbError::new(
                        1007,
                        format!("Can't create database '{name}'; database exists"),
                    ));
                }
                self.databases.entry(name).or_default();
                Ok(ResultSet::ok(1))
            }
            "table" => {
                let (db, table_name) = self.table_name_at(tokens, name_index)?;
                if self
                    .databases
                    .get(&db)
                    .is_some_and(|tables| tables.contains_key(&table_name))
                {
                    if if_not_exists {
                        return Ok(ResultSet::ok(0));
                    }
                    return Err(DbError::new(
                        1050,
                        format!("Table '{table_name}' already exists"),
                    ));
                }
                let open = tokens
                    .iter()
                    .position(|token| token.text == "(")
                    .ok_or_else(|| DbError::new(1064, syntax_error()))?;
                let groups = split_token_groups(&tokens[open + 1..], ",");
                let columns = groups
                    .into_iter()
                    .filter_map(|group| group.first().map(|token| token.text.clone()))
                    .filter(|column| {
                        !["primary", "key", "unique", "index", "constraint", "foreign"]
                            .contains(&column.to_ascii_lowercase().as_str())
                    })
                    .map(|column| column.trim_matches('`').to_string())
                    .collect::<Vec<_>>();
                self.databases.entry(db).or_default().insert(
                    table_name,
                    Table {
                        columns,
                        ..Table::default()
                    },
                );
                Ok(ResultSet::ok(0))
            }
            _ => {
                if tokens.iter().any(|token| token.is_word("soname")) {
                    Err(DbError::new(
                        1126,
                        "Can't open shared library (errno: 2, cannot open shared object file)",
                    ))
                } else {
                    Err(DbError::new(1064, syntax_error()))
                }
            }
        }
    }

    fn drop_database(&mut self, tokens: &[SqlToken]) -> Result<ResultSet, DbError> {
        let object = tokens
            .get(1)
            .map_or_else(String::new, |token| token.text.to_ascii_lowercase());
        if object != "database" && object != "schema" {
            return Err(DbError::new(1064, syntax_error()));
        }
        let name = tokens
            .last()
            .ok_or_else(|| DbError::new(1064, syntax_error()))?
            .text
            .trim_matches('`')
            .to_ascii_lowercase();
        if self.databases.remove(&name).is_none() {
            return Err(DbError::new(
                1008,
                format!("Can't drop database '{name}'; database doesn't exist"),
            ));
        }
        if self.current_db.as_deref() == Some(name.as_str()) {
            self.current_db = None;
        }
        Ok(ResultSet::ok(0))
    }

    fn insert(&mut self, tokens: &[SqlToken]) -> Result<ResultSet, DbError> {
        let (db, table_name) = self.table_name_at(tokens, 2)?;
        if let Some((columns, _)) = self.catalog.data_table(&db, &table_name) {
            self.databases
                .entry(db.clone())
                .or_default()
                .entry(table_name.clone())
                .or_insert_with(|| Table {
                    columns,
                    ..Table::default()
                });
        }
        let table = self
            .databases
            .get_mut(&db)
            .and_then(|tables| tables.get_mut(&table_name))
            .ok_or_else(|| {
                DbError::new(1146, format!("Table '{db}.{table_name}' doesn't exist"))
            })?;
        let values_index = tokens
            .iter()
            .position(|token| token.is_word("values") || token.is_word("value"))
            .ok_or_else(|| DbError::new(1064, syntax_error()))?;
        let open = tokens
            .iter()
            .enumerate()
            .skip(values_index + 1)
            .find(|(_, token)| token.text == "(")
            .map(|(index, _)| index)
            .ok_or_else(|| DbError::new(1064, syntax_error()))?;
        let close = tokens
            .iter()
            .enumerate()
            .skip(open + 1)
            .find(|(_, token)| token.text == ")")
            .map(|(index, _)| index)
            .unwrap_or(tokens.len());
        let groups = split_token_groups(&tokens[open + 1..close], ",");
        let values = groups
            .iter()
            .map(|group| {
                group
                    .iter()
                    .map(|token| token.text.trim_matches(['\'', '"']).to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect::<Vec<_>>();
        let columns = tokens
            .iter()
            .position(|token| token.text == "(")
            .filter(|index| *index < values_index)
            .map(|open| {
                let close = tokens
                    .iter()
                    .enumerate()
                    .skip(open + 1)
                    .find(|(_, token)| token.text == ")")
                    .map(|(index, _)| index)
                    .unwrap_or(open + 1);
                tokens[open + 1..close]
                    .iter()
                    .filter(|token| token.text != ",")
                    .map(|token| token.text.trim_matches('`').to_string())
                    .collect::<Vec<_>>()
            });
        let mut row = vec![String::new(); table.columns.len()];
        if let Some(columns) = columns {
            for (column, value) in columns.iter().zip(values.iter()) {
                if let Some(index) = table
                    .columns
                    .iter()
                    .position(|candidate| candidate.eq_ignore_ascii_case(column))
                {
                    row[index] = value.clone();
                }
            }
        } else {
            for (slot, value) in row.iter_mut().zip(values) {
                *slot = value;
            }
        }
        table.rows.push(row);
        Ok(ResultSet::ok(1))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    Word,
    String,
}

#[derive(Debug, Clone)]
struct SqlToken {
    text: String,
    kind: TokenKind,
}

impl SqlToken {
    fn is_word(&self, word: &str) -> bool {
        self.kind == TokenKind::Word && self.text.eq_ignore_ascii_case(word)
    }
}

fn tokenize(query: &str) -> Option<Vec<SqlToken>> {
    let chars = query.chars().collect::<Vec<_>>();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        if chars[index].is_whitespace() {
            index += 1;
            continue;
        }
        if chars[index] == '-' && chars.get(index + 1) == Some(&'-') {
            while index < chars.len() && chars[index] != '\n' {
                index += 1;
            }
            continue;
        }
        if chars[index] == '/' && chars.get(index + 1) == Some(&'*') {
            index += 2;
            while index + 1 < chars.len() && !(chars[index] == '*' && chars[index + 1] == '/') {
                index += 1;
            }
            if index + 1 >= chars.len() {
                return None;
            }
            index += 2;
            continue;
        }
        if matches!(chars[index], '\'' | '"') {
            let quote = chars[index];
            index += 1;
            let mut value = String::new();
            while index < chars.len() {
                if chars[index] == '\\' && index + 1 < chars.len() {
                    index += 1;
                    value.push(chars[index]);
                    index += 1;
                    continue;
                }
                if chars[index] == quote {
                    if chars.get(index + 1) == Some(&quote) {
                        value.push(quote);
                        index += 2;
                        continue;
                    }
                    index += 1;
                    break;
                }
                value.push(chars[index]);
                index += 1;
            }
            if index > chars.len() || (index == chars.len() && chars.last() != Some(&quote)) {
                return None;
            }
            tokens.push(SqlToken {
                text: value,
                kind: TokenKind::String,
            });
            continue;
        }
        if chars[index] == '`' {
            index += 1;
            let start = index;
            while index < chars.len() && chars[index] != '`' {
                index += 1;
            }
            if index >= chars.len() {
                return None;
            }
            tokens.push(SqlToken {
                text: chars[start..index].iter().collect(),
                kind: TokenKind::Word,
            });
            index += 1;
            continue;
        }
        if matches!(
            chars[index],
            ',' | '(' | ')' | '.' | '*' | '=' | ';' | '<' | '>' | '!'
        ) {
            tokens.push(SqlToken {
                text: chars[index].to_string(),
                kind: TokenKind::Word,
            });
            index += 1;
            continue;
        }
        let start = index;
        while index < chars.len()
            && !chars[index].is_whitespace()
            && !matches!(
                chars[index],
                ',' | '(' | ')' | '.' | '*' | '=' | ';' | '<' | '>' | '!' | '\'' | '"' | '`'
            )
        {
            index += 1;
        }
        tokens.push(SqlToken {
            text: chars[start..index].iter().collect(),
            kind: TokenKind::Word,
        });
    }
    Some(tokens)
}

fn split_statements(query: &str) -> Vec<String> {
    let mut statements = Vec::new();
    let mut quote = None;
    let mut escaped = false;
    let mut start = 0;
    for (index, character) in query.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if character == '\\' && quote.is_some() {
            escaped = true;
            continue;
        }
        if matches!(character, '\'' | '"') {
            if quote == Some(character) {
                quote = None;
            } else if quote.is_none() {
                quote = Some(character);
            }
        }
        if character == ';' && quote.is_none() {
            if !query[start..index].trim().is_empty() {
                statements.push(query[start..index].to_string());
            }
            start = index + 1;
        }
    }
    if !query[start..].trim().is_empty() {
        statements.push(query[start..].to_string());
    }
    statements
}

fn split_token_groups(tokens: &[SqlToken], separator: &str) -> Vec<Vec<SqlToken>> {
    let mut groups = vec![Vec::new()];
    let mut depth = 0i32;
    for token in tokens {
        if token.text == "(" {
            depth += 1;
        }
        if token.text == ")" {
            depth -= 1;
        }
        if token.text == separator && depth == 0 {
            groups.push(Vec::new());
        } else {
            groups.last_mut().expect("group exists").push(token.clone());
        }
    }
    groups
}

fn expression_label(tokens: &[SqlToken]) -> String {
    let label = tokens
        .iter()
        .map(|token| token.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    if let Some(index) = tokens.iter().position(|token| token.is_word("as")) {
        tokens
            .get(index + 1)
            .map_or(label, |token| token.text.clone())
    } else {
        label
    }
}

fn parse_filters(tokens: &[SqlToken]) -> Vec<(String, String)> {
    let mut filters = Vec::new();
    for group in tokens.split(|token| token.is_word("and")) {
        if let Some(index) = group.iter().position(|token| token.text == "=")
            && let (Some(column), Some(value)) =
                (group.get(index.wrapping_sub(1)), group.get(index + 1))
        {
            filters.push((
                column.text.trim_matches('`').to_string(),
                value.text.clone(),
            ));
        }
    }
    filters
}

fn row_matches(table: &Table, row: &[String], filters: &[(String, String)]) -> bool {
    filters.iter().all(|(column, value)| {
        table
            .columns
            .iter()
            .position(|candidate| candidate.eq_ignore_ascii_case(column))
            .and_then(|index| row.get(index))
            .is_some_and(|candidate| candidate.eq_ignore_ascii_case(value))
    })
}

fn syntax_error() -> &'static str {
    "You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version for the right syntax to use near '' at line 1"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn centos_mariadb_version_is_advertised_verbatim() {
        let persona = crate::persona::Persona::for_kind(
            crate::persona::PersonaKind::CentOs7,
            b"centos-mysql-test",
        );
        crate::persona::scope(Some(std::sync::Arc::new(persona)), async {
            let version = "5.5.68-MariaDB";
            let packet = handshake_packet(&[0; 20]);
            assert_eq!(&packet[1..1 + version.len()], version.as_bytes());
            assert_eq!(packet[1 + version.len()], 0);

            let mut engine = QueryEngine::new("centos".into(), 3306);
            let result = engine.execute("SELECT VERSION()");
            assert_eq!(
                result[0].as_ref().unwrap().rows[0][0].as_deref(),
                Some(version)
            );
        })
        .await;
    }

    #[test]
    fn common_startup_system_variables_are_available() {
        let mut engine = QueryEngine::new("dbhost".into(), 3306);
        let packet_size = engine.execute("SELECT @@max_allowed_packet");
        assert_eq!(
            packet_size[0].as_ref().unwrap().rows[0][0].as_deref(),
            Some("16777216")
        );
        let autocommit = engine.execute("SELECT @@session.autocommit");
        assert_eq!(
            autocommit[0].as_ref().unwrap().rows[0][0].as_deref(),
            Some("1")
        );
    }

    #[test]
    fn verifies_mysql_native_password_scrambles() {
        let scramble = [7u8; 20];
        let response = native_password_response(b"password", &scramble);
        assert_eq!(
            crack_native_password(&scramble, &response, &[]).as_deref(),
            Some("password")
        );
        assert_eq!(
            crack_native_password(&scramble, &[0; 20], &[]).as_deref(),
            Some("")
        );
        assert_eq!(crack_native_password(&scramble, &[1; 20], &[]), None);
    }

    #[test]
    fn accepts_a_git_db_canary_from_the_live_password_registry() {
        let games = Arc::new(crate::lures::games::Games::new("web01", Duration::ZERO));
        let decoys = crate::lures::decoys::Decoys::new(
            "web01",
            &["git".into()],
            1,
            Duration::ZERO,
            Some(games),
        );
        decoys.git_head("203.0.113.11".parse().unwrap());
        let password = decoys
            .live_passwords()
            .lock()
            .unwrap()
            .front()
            .cloned()
            .unwrap();
        let extras = DbExtras {
            live_passwords: Some(decoys.live_passwords()),
            ..DbExtras::default()
        };
        let scramble = [7u8; 20];
        let response = native_password_response(password.as_bytes(), &scramble);
        assert_eq!(
            extras
                .crack_password("203.0.113.11".parse().unwrap(), &scramble, &response)
                .as_deref(),
            Some(password.as_str())
        );
    }

    #[test]
    fn accepts_a_leaked_file_password_only_from_the_address_it_was_given_to() {
        let keys = Arc::new(crate::lures::games::Games::new("web01", Duration::ZERO));
        let given: IpAddr = "203.0.113.11".parse().unwrap();
        let extras = DbExtras {
            leak_keys: Some(LeakKeys(keys.clone())),
            ..DbExtras::default()
        };
        let scramble = [7u8; 20];
        for password in crate::lures::leaks::db_passwords(&keys, given) {
            let response = native_password_response(password.as_bytes(), &scramble);
            assert_eq!(
                extras
                    .crack_password(given, &scramble, &response)
                    .as_deref(),
                Some(password.as_str())
            );
            assert_eq!(
                extras.crack_password("203.0.113.12".parse().unwrap(), &scramble, &response),
                None
            );
            // The event log recognises it, so its use is reported.
            assert!(keys.check(&password).is_some());
        }
        assert_eq!(
            crate::lures::leaks::db_passwords(&keys, given)[0],
            crate::lures::leaks::db_password(&keys, given)
        );
    }

    #[test]
    fn query_engine_serves_bait_and_mutable_tables() {
        let mut engine = QueryEngine::new("dbhost".into(), 3306);
        assert!(
            engine.execute("SELECT VERSION()")[0].as_ref().unwrap().rows[0][0]
                .as_deref()
                .unwrap()
                .contains("10.11.8-MariaDB")
        );
        let show_databases = engine.execute("SHOW DATABASES");
        let databases = show_databases[0].as_ref().unwrap();
        assert!(
            databases
                .rows
                .iter()
                .any(|row| row[0].as_deref() == Some("wordpress"))
        );
        engine.use_database("wordpress").unwrap();
        let select_users = engine.execute("SELECT user_login FROM wp_users WHERE ID = '1' LIMIT 1");
        let users = select_users[0].as_ref().unwrap();
        assert_eq!(users.rows[0][0].as_deref(), Some("admin"));
        let missing_db = engine.execute("USE missing");
        let error = missing_db[0].as_ref().unwrap_err();
        assert_eq!(error.code, 1049);
        engine.execute("INSERT INTO wp_users (ID, user_login) VALUES (3, 'newuser')");
        let select_insert = engine.execute("SELECT user_login FROM wp_users WHERE ID = 3");
        let inserted = select_insert[0].as_ref().unwrap();
        assert_eq!(inserted.rows[0][0].as_deref(), Some("newuser"));

        let count = engine.execute("SELECT COUNT(*) FROM wp_users");
        let generated = engine
            .catalog
            .data_table("wordpress", "wp_users")
            .unwrap()
            .1;
        assert_eq!(
            count[0].as_ref().unwrap().rows[0][0].as_deref(),
            Some((generated + 1).to_string().as_str())
        );
        let schemas = engine.execute(
            "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = 'wordpress'",
        );
        assert_eq!(
            schemas[0].as_ref().unwrap().rows[0][0].as_deref(),
            Some("wordpress")
        );
        let columns = engine.execute("SHOW COLUMNS FROM wp_users");
        assert!(
            columns[0]
                .as_ref()
                .unwrap()
                .rows
                .iter()
                .any(|row| row[0].as_deref() == Some("user_login"))
        );
        let load_file = engine.execute("SELECT LOAD_FILE('/etc/hostname')");
        assert_eq!(
            load_file[0].as_ref().unwrap().rows[0][0].as_deref(),
            Some("ubuntu\n")
        );
        let multiple = engine.execute("SELECT VERSION(); SELECT @@hostname");
        assert_eq!(multiple.len(), 2);
        assert!(status(true) & SERVER_MORE_RESULTS_EXISTS != 0);

        engine.execute("CREATE DATABASE scratch");
        engine.execute("CREATE TABLE scratch.notes (id INT, body TEXT)");
        engine.execute("INSERT INTO scratch.notes (id, body) VALUES (1, 'bait')");
        let note = engine.execute("SELECT body FROM scratch.notes WHERE id = 1");
        assert_eq!(
            note[0].as_ref().unwrap().rows[0][0].as_deref(),
            Some("bait")
        );
    }

    #[tokio::test]
    async fn protocol_handshake_auth_query_and_quit_round_trip() {
        let (mut client, server) = tokio::io::duplex(8192);
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let server_task = tokio::spawn(async move {
            handle_client(
                server,
                peer,
                EventLogger::new(
                    None,
                    crate::config::LogFormat::Legacy,
                    "dbhost".into(),
                    None,
                    None,
                )
                .unwrap(),
                "dbhost".into(),
                3306,
                Arc::new(Mutex::new(HashMap::new())),
                Arc::new(DbExtras::default()),
            )
            .await
            .unwrap();
        });
        let (_, greeting) = read_packet(&mut client).await.unwrap();
        assert_eq!(greeting[0], 10);
        let scramble = extract_scramble(&greeting);
        let mut auth = Vec::new();
        auth.extend_from_slice(&CAPABILITIES.to_le_bytes());
        auth.extend_from_slice(&(MAX_PACKET_SIZE as u32).to_le_bytes());
        auth.push(33);
        auth.extend_from_slice(&[0; 23]);
        auth.extend_from_slice(b"root\0");
        auth.push(20);
        auth.extend_from_slice(&native_password_response(b"password", &scramble));
        auth.extend_from_slice(b"wordpress\0mysql_native_password\0");
        lenenc(0, &mut auth);
        write_packet(&mut client, 1, &auth).await.unwrap();
        let (_, auth_ok) = read_packet(&mut client).await.unwrap();
        assert_eq!(auth_ok[0], 0);
        let mut query = vec![3];
        query.extend_from_slice(b"SELECT VERSION()");
        write_packet(&mut client, 0, &query).await.unwrap();
        let (_, count) = read_packet(&mut client).await.unwrap();
        assert_eq!(count, vec![1]);
        let _ = read_packet(&mut client).await.unwrap();
        let _ = read_packet(&mut client).await.unwrap();
        let (_, row) = read_packet(&mut client).await.unwrap();
        assert!(String::from_utf8_lossy(&row).contains("10.11.8-MariaDB"));
        let _ = read_packet(&mut client).await.unwrap();
        write_packet(&mut client, 0, &[1]).await.unwrap();
        server_task.await.unwrap();
    }

    fn extract_scramble(greeting: &[u8]) -> [u8; 20] {
        let version_end = greeting.iter().position(|byte| *byte == 0).unwrap();
        let first_start = version_end + 1 + 4;
        let mut result = [0; 20];
        result[..8].copy_from_slice(&greeting[first_start..first_start + 8]);
        let second_start = first_start + 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
        result[8..].copy_from_slice(&greeting[second_start..second_start + 12]);
        result
    }
}
