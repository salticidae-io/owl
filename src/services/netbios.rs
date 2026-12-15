use crate::events::EventLogger;
use crate::persona;
use serde_json::{Map, Value};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;

const MAX_NBNS_PACKET: usize = 1500;
const MAX_SESSION_REQUEST: usize = 1024;
const MAX_SMB_PACKET: usize = 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
struct Name {
    text: String,
    suffix: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Query {
    transaction_id: [u8; 2],
    flags: u16,
    name: Name,
    question_type: u16,
    question_class: u16,
    question_end: usize,
}

pub async fn serve_ns(socket: UdpSocket, events: EventLogger) -> io::Result<()> {
    let address = socket.local_addr()?;
    log::info!("NetBIOS name service listening on {address}");
    let mut buffer = [0; MAX_NBNS_PACKET];
    loop {
        let (length, peer) = socket.recv_from(&mut buffer).await?;
        if !events.admits_datagram(peer) {
            continue;
        }
        let packet = &buffer[..length];
        let Some(query) = parse_query(packet) else {
            continue;
        };
        let peer_text = peer.to_string();
        let mut fields = Map::from_iter([
            ("name".into(), Value::String(query.name.text.clone())),
            ("suffix".into(), Value::from(query.name.suffix)),
            ("query_type".into(), Value::from(query.question_type)),
        ]);
        if query.question_type == 0x21 {
            fields.insert("query_kind".into(), Value::String("node_status".into()));
        } else {
            fields.insert("query_kind".into(), Value::String("name".into()));
        }
        events.record_with(
            "netbios_ns_query",
            &peer_text,
            None,
            Some(&format!(
                "{} type={:#06x}",
                query.name.text, query.question_type
            )),
            fields,
        );
        persona::jitter().await;
        if let Some(response) = build_response(packet, &query, address, peer) {
            socket.send_to(&response, peer).await?;
        }
    }
}

pub async fn serve_session(listener: TcpListener, events: EventLogger) -> io::Result<()> {
    let address = listener.local_addr()?;
    log::info!("NetBIOS session service listening on {address}");
    loop {
        let (stream, peer) = listener.accept().await?;
        crate::rotation::note_accept(&stream);
        let Some(stream) = crate::central::admit(&events, "netbios", stream, peer) else {
            continue;
        };
        let events = events.clone();
        tokio::spawn(crate::persona::inherit(async move {
            if let Err(error) = handle_session(stream, peer, events).await {
                log::debug!("NetBIOS session from {peer} ended: {error}");
            }
        }));
    }
}

async fn handle_session<S>(mut stream: S, peer: SocketAddr, events: EventLogger) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    persona::jitter().await;
    let mut header = [0; 4];
    read_exact(&mut stream, &mut header).await?;
    if header[0] != 0x81 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected NetBIOS session request",
        ));
    }
    let request_length = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if request_length > MAX_SESSION_REQUEST {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "NetBIOS session request is too large",
        ));
    }
    let mut request = vec![0; request_length];
    read_exact(&mut stream, &mut request).await?;
    let (called_name, calling_name) = parse_session_request(&request);
    stream.write_all(&[0x82, 0, 0, 0]).await?;
    stream.flush().await?;
    let peer_text = peer.to_string();
    let mut fields = Map::new();
    if let Some(name) = &called_name {
        fields.insert("called_name".into(), Value::String(name.clone()));
    }
    if let Some(name) = &calling_name {
        fields.insert("calling_name".into(), Value::String(name.clone()));
    }
    events.record_with(
        "netbios_session",
        &peer_text,
        None,
        Some(&format!(
            "called={} calling={}",
            called_name.as_deref().unwrap_or("?"),
            calling_name.as_deref().unwrap_or("?")
        )),
        fields,
    );

    let mut smb_header = [0; 4];
    match timeout(IO_TIMEOUT, stream.read_exact(&mut smb_header)).await {
        Ok(Ok(_)) => {}
        Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
        Ok(Err(error)) => return Err(error),
        Err(_) => return Ok(()),
    }
    if smb_header[0] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected SMB session message",
        ));
    }
    let smb_length = (usize::from(smb_header[1]) << 16)
        | (usize::from(smb_header[2]) << 8)
        | usize::from(smb_header[3]);
    if smb_length == 0 || smb_length > MAX_SMB_PACKET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SMB packet length is invalid",
        ));
    }
    let mut smb = vec![0; smb_length];
    read_exact(&mut stream, &mut smb).await?;
    let dialects = parse_dialects(&smb);
    let mut fields = Map::from_iter([(
        "dialects".into(),
        Value::Array(dialects.iter().cloned().map(Value::String).collect()),
    )]);
    fields.insert("protocol".into(), Value::String(smb_protocol(&smb).into()));
    events.record_with(
        "netbios_smb_negotiate",
        &peer_text,
        None,
        Some(&dialects.join(", ")),
        fields,
    );
    Ok(())
}

async fn read_exact<S: AsyncRead + Unpin>(stream: &mut S, bytes: &mut [u8]) -> io::Result<()> {
    match timeout(IO_TIMEOUT, stream.read_exact(bytes)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "NetBIOS read timed out",
        )),
    }
}

fn parse_query(packet: &[u8]) -> Option<Query> {
    if packet.len() < 12 || u16::from_be_bytes([packet[4], packet[5]]) != 1 {
        return None;
    }
    let mut cursor = 12;
    let name = parse_encoded_name(packet, &mut cursor)?;
    let question_type = read_u16(packet, cursor)?;
    let question_class = read_u16(packet, cursor + 2)?;
    let question_end = cursor.checked_add(4)?;
    if question_end > packet.len() || question_class != 1 {
        return None;
    }
    Some(Query {
        transaction_id: [packet[0], packet[1]],
        flags: u16::from_be_bytes([packet[2], packet[3]]),
        name,
        question_type,
        question_class,
        question_end,
    })
}

fn parse_encoded_name(packet: &[u8], cursor: &mut usize) -> Option<Name> {
    let label_length = usize::from(*packet.get(*cursor)?);
    if label_length != 32 {
        return None;
    }
    *cursor = cursor.checked_add(1)?;
    let encoded = packet.get(*cursor..cursor.checked_add(32)?)?;
    *cursor = cursor.checked_add(32)?;
    let mut decoded = [0; 16];
    for (index, pair) in encoded.as_chunks::<2>().0.iter().enumerate() {
        let high = pair[0].checked_sub(b'A')?;
        let low = pair[1].checked_sub(b'A')?;
        if high > 15 || low > 15 {
            return None;
        }
        decoded[index] = (high << 4) | low;
    }
    if packet.get(*cursor) != Some(&0) {
        return None;
    }
    *cursor = cursor.checked_add(1)?;
    let text = String::from_utf8_lossy(&decoded[..15]).trim().to_string();
    Some(Name {
        text,
        suffix: decoded[15],
    })
}

fn read_u16(packet: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes([
        *packet.get(offset)?,
        *packet.get(offset.checked_add(1)?)?,
    ]))
}

fn build_response(
    packet: &[u8],
    query: &Query,
    address: SocketAddr,
    peer: SocketAddr,
) -> Option<Vec<u8>> {
    let current = persona::get();
    let is_status = query.question_type == 0x21;
    let matches_name =
        query.name.text.eq_ignore_ascii_case(&current.netbios_name) || query.name.text == "*";
    if !is_status && query.question_type != 0x20 || !is_status && !matches_name {
        return None;
    }
    let mut response = Vec::with_capacity(query.question_end + 80);
    response.extend_from_slice(&query.transaction_id);
    let response_flags = (query.flags & 0x0100) | 0x8400;
    response.extend_from_slice(&response_flags.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(packet.get(12..query.question_end)?);
    response.extend_from_slice(packet.get(12..query.question_end - 4)?);
    response.extend_from_slice(&query.question_type.to_be_bytes());
    response.extend_from_slice(&query.question_class.to_be_bytes());
    response.extend_from_slice(&0u32.to_be_bytes());
    let mut data = Vec::new();
    if is_status {
        data.push(2);
        push_nbstat_name(&mut data, &current.netbios_name, 0x20, false);
        push_nbstat_name(&mut data, &current.workgroup, 0x00, true);
        data.extend_from_slice(&current.mac);
        data.extend_from_slice(&[0; 46]);
    } else {
        data.extend_from_slice(&0u16.to_be_bytes());
        let ip = match address.ip() {
            IpAddr::V4(ip) if !ip.is_unspecified() => ip,
            IpAddr::V6(ip) if !ip.is_unspecified() => ip
                .to_ipv4_mapped()
                .unwrap_or(std::net::Ipv4Addr::new(192, 0, 2, 10)),
            _ => match peer.ip() {
                IpAddr::V4(ip) => ip,
                IpAddr::V6(_) => std::net::Ipv4Addr::new(192, 0, 2, 10),
            },
        };
        data.extend_from_slice(&ip.octets());
    }
    let data_length = u16::try_from(data.len()).ok()?;
    response.extend_from_slice(&data_length.to_be_bytes());
    response.extend_from_slice(&data);
    Some(response)
}

fn push_nbstat_name(output: &mut Vec<u8>, name: &str, suffix: u8, group: bool) {
    let mut encoded = [b' '; 15];
    for (target, source) in encoded.iter_mut().zip(name.bytes().take(15)) {
        *target = source.to_ascii_uppercase();
    }
    output.extend_from_slice(&encoded);
    output.push(suffix);
    output.extend_from_slice(&(if group { 0x8000u16 } else { 0 }).to_le_bytes());
}

fn parse_session_request(request: &[u8]) -> (Option<String>, Option<String>) {
    let mut cursor = 0;
    let called = parse_encoded_name(request, &mut cursor).map(|name| name.text);
    let calling = parse_encoded_name(request, &mut cursor).map(|name| name.text);
    (called, calling)
}

fn smb_protocol(packet: &[u8]) -> &'static str {
    match packet.get(..4) {
        Some([0xff, b'S', b'M', b'B']) => "SMB1",
        Some([0xfe, b'S', b'M', b'B']) => "SMB2",
        _ => "unknown",
    }
}

fn parse_dialects(packet: &[u8]) -> Vec<String> {
    let mut dialects = Vec::new();
    for dialect in [
        b"NT LM 0.12".as_slice(),
        b"SMB 2.002".as_slice(),
        b"SMB 2.???".as_slice(),
        b"SMB 2.1".as_slice(),
    ] {
        if packet
            .windows(dialect.len())
            .any(|window| window == dialect)
        {
            dialects.push(String::from_utf8_lossy(dialect).into_owned());
        }
    }
    if smb_protocol(packet) == "SMB2" && packet.len() >= 100 {
        let count = usize::from(u16::from_le_bytes([packet[66], packet[67]])).min(64);
        for dialect in packet
            .get(100..100usize.saturating_add(count.saturating_mul(2)))
            .unwrap_or_default()
            .as_chunks::<2>()
            .0
        {
            let id = u16::from_le_bytes(*dialect);
            let name = match id {
                0x0202 => "SMB 2.0.2",
                0x0210 => "SMB 2.1",
                0x0300 => "SMB 3.0",
                0x0302 => "SMB 3.0.2",
                0x0311 => "SMB 3.1.1",
                _ => continue,
            };
            if !dialects.iter().any(|existing| existing == name) {
                dialects.push(name.into());
            }
        }
    }
    dialects
}

#[cfg(test)]
mod tests {
    use super::{handle_session, parse_encoded_name, parse_query};
    use crate::config::LogFormat;
    use crate::events::EventLogger;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn encoded_name(name: &[u8; 15], suffix: u8) -> Vec<u8> {
        let mut raw = [b' '; 16];
        raw[..15].copy_from_slice(name);
        raw[15] = suffix;
        let mut result = vec![32];
        for byte in raw {
            result.push(b'A' + (byte >> 4));
            result.push(b'A' + (byte & 0x0f));
        }
        result.push(0);
        result
    }

    #[test]
    fn decodes_first_level_encoded_names() {
        let mut input = encoded_name(b"SERVER         ", 0x20);
        let mut offset = 0;
        let name = parse_encoded_name(&input, &mut offset).unwrap();
        assert_eq!(name.text, "SERVER");
        assert_eq!(name.suffix, 0x20);
        input[1] = b'Z';
        assert!(parse_encoded_name(&input, &mut 0).is_none());
    }

    #[test]
    fn parses_nbns_node_status_questions() {
        let mut packet = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        packet.extend(encoded_name(b"SERVER         ", 0x20));
        packet.extend_from_slice(&[0, 0x21, 0, 1]);
        let query = parse_query(&packet).unwrap();
        assert_eq!(query.transaction_id, [0x12, 0x34]);
        assert_eq!(query.name.text, "SERVER");
        assert_eq!(query.question_type, 0x21);
    }

    #[test]
    fn node_status_response_contains_persona_names_mac_and_statistics() {
        let mut packet = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        packet.extend(encoded_name(b"*              ", 0x00));
        packet.extend_from_slice(&[0, 0x21, 0, 1]);
        let query = parse_query(&packet).unwrap();
        let response = super::build_response(
            &packet,
            &query,
            "127.0.0.1:1137".parse().unwrap(),
            "127.0.0.1:2222".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(&response[..2], &[0x12, 0x34]);
        assert_eq!(&response[6..8], &[0, 1]);
        assert_eq!(&response[response.len() - 46..], &[0; 46]);
        assert_eq!(response.len(), query.question_end + 34 + 10 + 89);
    }

    #[tokio::test]
    async fn accepts_session_request_and_logs_smb_dialects() {
        let path = std::env::temp_dir().join(format!("owl-netbios-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let events =
            EventLogger::new(Some(&path), LogFormat::Vector, "test".into(), None, None).unwrap();
        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn(handle_session(
            server,
            "127.0.0.1:1234".parse().unwrap(),
            events,
        ));
        let mut request = vec![0x81, 0, 0, 0];
        let mut names = encoded_name(b"SERVER         ", 0x20);
        names.extend(encoded_name(b"CLIENT         ", 0x00));
        request[2..].copy_from_slice(&u16::try_from(names.len()).unwrap().to_be_bytes());
        request.extend(names);
        client.write_all(&request).await.unwrap();
        let mut confirm = [0; 4];
        client.read_exact(&mut confirm).await.unwrap();
        assert_eq!(confirm, [0x82, 0, 0, 0]);
        let smb = b"\xffSMB\x72\x00NT LM 0.12";
        let mut framed = vec![0, 0, 0, u8::try_from(smb.len()).unwrap()];
        framed.extend_from_slice(smb);
        client.write_all(&framed).await.unwrap();
        drop(client);
        task.await.unwrap().unwrap();
        let output = std::fs::read_to_string(&path).unwrap();
        assert!(output.contains("netbios_session"));
        assert!(output.contains("NT LM 0.12"));
        let _ = std::fs::remove_file(path);
    }
}
