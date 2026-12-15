use crate::events::EventLogger;
use crate::persona;
use serde_json::{Map, Value};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

const MAX_TPKT_SIZE: usize = 64 * 1024;
const MAX_COOKIE_SIZE: usize = 256;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const PROTOCOL_SSL: u32 = 0x0000_0001;
const PROTOCOL_HYBRID: u32 = 0x0000_0002;
const SSL_REQUIRED: u32 = 0x0000_0005;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConnectionRequest {
    cookie: Option<String>,
    requested_protocols: u32,
}

pub async fn serve(
    listener: TcpListener,
    events: EventLogger,
    tls_config: Arc<rustls::ServerConfig>,
) -> io::Result<()> {
    let address = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(tls_config);
    log::info!("RDP honeypot listening on {address}");
    loop {
        let (stream, peer) = listener.accept().await?;
        crate::rotation::note_accept(&stream);
        let Some(stream) = crate::central::admit(&events, "rdp", stream, peer) else {
            continue;
        };
        let acceptor = acceptor.clone();
        let events = events.clone();
        tokio::spawn(crate::persona::inherit(async move {
            if let Err(error) = handle_connection(stream, peer, events, acceptor).await {
                log::debug!("RDP connection from {peer} ended: {error}");
            }
        }));
    }
}

async fn handle_connection<S>(
    mut stream: S,
    peer: SocketAddr,
    events: EventLogger,
    acceptor: TlsAcceptor,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    persona::jitter().await;
    let request_packet = read_tpkt(&mut stream).await?;
    let request = parse_connection_request(&request_packet).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed RDP connection request",
        )
    })?;
    let current = persona::get();
    let selected_protocol = select_protocol(request.requested_protocols, current.rdp_nla);
    let peer_text = peer.to_string();
    let mut fields = Map::from_iter([
        (
            "requested_protocols".into(),
            Value::from(request.requested_protocols),
        ),
        (
            "selected_protocol".into(),
            Value::String(selected_protocol.map_or("failure", protocol_name).into()),
        ),
        ("product".into(), Value::String(current.rdp_product.clone())),
        (
            "product_version".into(),
            Value::String(current.rdp_version.clone()),
        ),
        ("nla_enabled".into(), Value::Bool(current.rdp_nla)),
    ]);
    if let Some(username) = &request.cookie {
        fields.insert("username".into(), Value::String(username.clone()));
    }
    events.record_with(
        "rdp_connect",
        &peer_text,
        request.cookie.as_deref(),
        Some(&format!(
            "requested={:#x} selected={}",
            request.requested_protocols,
            selected_protocol.map_or("failure", protocol_name)
        )),
        fields,
    );
    let response = connection_confirm(selected_protocol);
    stream.write_all(&response).await?;
    stream.flush().await?;
    let Some(protocol) = selected_protocol else {
        return Ok(());
    };

    let tls_stream = match timeout(IO_TIMEOUT, acceptor.accept(stream)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            return Err(io::Error::other(format!(
                "RDP TLS handshake failed: {error}"
            )));
        }
        Err(_) => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "RDP TLS handshake timed out",
            ));
        }
    };
    let mut tls_stream = tls_stream;
    let initial = match read_post_tls_message(&mut tls_stream).await {
        Ok(packet) => packet,
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
        Err(error) => return Err(error),
    };
    if protocol == PROTOCOL_HYBRID {
        let ntlm_type = find_ntlm_message_type(&initial);
        let mut fields = Map::from_iter([(
            "message_type".into(),
            ntlm_type.map_or(Value::Null, Value::from),
        )]);
        fields.insert(
            "cookie_username".into(),
            request.cookie.clone().map_or(Value::Null, Value::String),
        );
        fields.insert("ntlmssp_present".into(), Value::Bool(ntlm_type.is_some()));
        events.record_with(
            "rdp_credssp",
            &peer_text,
            request.cookie.as_deref(),
            Some(if ntlm_type.is_some() {
                "CredSSP NTLMSSP metadata observed"
            } else {
                "CredSSP exchange observed"
            }),
            fields,
        );
    } else if let Some(info) = parse_client_core(&initial) {
        let mut fields = Map::from_iter([
            (
                "client_name".into(),
                Value::String(info.client_name.clone()),
            ),
            ("client_build".into(), Value::from(info.client_build)),
            ("width".into(), Value::from(info.width)),
            ("height".into(), Value::from(info.height)),
            ("keyboard_layout".into(), Value::from(info.keyboard_layout)),
        ]);
        fields.insert(
            "cookie_username".into(),
            request.cookie.clone().map_or(Value::Null, Value::String),
        );
        events.record_with(
            "rdp_client_info",
            &peer_text,
            request.cookie.as_deref(),
            Some(&format!("{} build={}", info.client_name, info.client_build)),
            fields,
        );
    }
    Ok(())
}

async fn read_tpkt<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    let mut header = [0; 4];
    read_exact(stream, &mut header).await?;
    let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if header[0] != 3 || !(4..=MAX_TPKT_SIZE).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid RDP TPKT header",
        ));
    }
    let mut packet = vec![0; length];
    packet[..4].copy_from_slice(&header);
    read_exact(stream, &mut packet[4..]).await?;
    Ok(packet)
}

async fn read_post_tls_message<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    let mut prefix = [0; 4];
    read_exact(stream, &mut prefix).await?;
    if prefix[0] == 3 {
        let length = usize::from(u16::from_be_bytes([prefix[2], prefix[3]]));
        if !(4..=MAX_TPKT_SIZE).contains(&length) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid RDP TPKT header",
            ));
        }
        let mut packet = vec![0; length];
        packet[..4].copy_from_slice(&prefix);
        read_exact(stream, &mut packet[4..]).await?;
        return Ok(packet);
    }
    if prefix[0] != 0x30 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid RDP TLS application message",
        ));
    }
    let length_prefix_bytes = if prefix[1] & 0x80 == 0 {
        0
    } else {
        usize::from(prefix[1] & 0x7f)
    };
    if length_prefix_bytes > 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "CredSSP length field is too wide",
        ));
    }
    let mut packet = prefix.to_vec();
    if length_prefix_bytes > 2 {
        let mut rest = vec![0; length_prefix_bytes - 2];
        read_exact(stream, &mut rest).await?;
        packet.extend_from_slice(&rest);
    }
    let content_length = if length_prefix_bytes == 0 {
        usize::from(prefix[1])
    } else {
        let length_start = 2;
        let length_end = length_start + length_prefix_bytes;
        packet
            .get(length_start..length_end)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated CredSSP length"))?
            .iter()
            .fold(0usize, |length, byte| {
                length
                    .saturating_mul(256)
                    .saturating_add(usize::from(*byte))
            })
    };
    let total_length = 2usize
        .saturating_add(length_prefix_bytes)
        .saturating_add(content_length);
    let already_read = packet.len();
    if total_length > MAX_TPKT_SIZE || total_length < already_read {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "CredSSP message is too large",
        ));
    }
    packet.resize(total_length, 0);
    if already_read < total_length {
        read_exact(stream, &mut packet[already_read..]).await?;
    }
    Ok(packet)
}

async fn read_exact<S: AsyncRead + Unpin>(stream: &mut S, bytes: &mut [u8]) -> io::Result<()> {
    match timeout(IO_TIMEOUT, stream.read_exact(bytes)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "RDP read timed out",
        )),
    }
}

fn parse_connection_request(packet: &[u8]) -> Option<ConnectionRequest> {
    if packet.len() < 11 || packet[0] != 3 || packet.get(5) != Some(&0xe0) {
        return None;
    }
    let declared_length = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if declared_length != packet.len() || usize::from(packet[4]).checked_add(5)? > packet.len() {
        return None;
    }
    let payload = &packet[11..];
    let cookie = payload
        .windows(b"Cookie: mstshash=".len())
        .position(|window| window == b"Cookie: mstshash=")
        .map(|start| {
            let start = start + b"Cookie: mstshash=".len();
            let end = payload[start..]
                .windows(2)
                .position(|window| window == b"\r\n")
                .map_or_else(
                    || payload.len().min(start.saturating_add(MAX_COOKIE_SIZE)),
                    |end| start + end,
                );
            String::from_utf8_lossy(&payload[start..end])
                .trim()
                .to_string()
        });
    let negotiation = payload
        .windows(4)
        .position(|window| window[0] == 1 && window[1] == 8);
    let requested_protocols = negotiation
        .and_then(|offset| payload.get(offset + 4..offset + 8))
        .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        .unwrap_or(0);
    Some(ConnectionRequest {
        cookie,
        requested_protocols,
    })
}

fn select_protocol(requested: u32, nla_enabled: bool) -> Option<u32> {
    if nla_enabled && requested & PROTOCOL_HYBRID != 0 {
        Some(PROTOCOL_HYBRID)
    } else if requested & PROTOCOL_SSL != 0 {
        Some(PROTOCOL_SSL)
    } else {
        None
    }
}

fn protocol_name(protocol: u32) -> &'static str {
    match protocol {
        PROTOCOL_SSL => "ssl",
        PROTOCOL_HYBRID => "hybrid",
        _ => "unknown",
    }
}

fn connection_confirm(protocol: Option<u32>) -> Vec<u8> {
    let negotiation = match protocol {
        Some(protocol) => {
            let mut response = vec![2, 8, 0, 0];
            response.extend_from_slice(&protocol.to_le_bytes());
            response
        }
        None => {
            let mut response = vec![3, 8, 0, 0];
            response.extend_from_slice(&SSL_REQUIRED.to_le_bytes());
            response
        }
    };
    let x224_length = 6 + negotiation.len();
    let tpkt_length = 5 + x224_length;
    let mut response = vec![
        3,
        0,
        u8::try_from(tpkt_length >> 8).unwrap_or_default(),
        u8::try_from(tpkt_length & 0xff).unwrap_or_default(),
        u8::try_from(x224_length).unwrap_or_default(),
        0xd0,
        0,
        0,
        0,
        0,
        0,
    ];
    response.extend(negotiation);
    response
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClientCore {
    client_name: String,
    client_build: u32,
    width: u16,
    height: u16,
    keyboard_layout: u32,
}

fn parse_client_core(packet: &[u8]) -> Option<ClientCore> {
    let start = packet.windows(2).position(|bytes| bytes == [0x01, 0xc0])?;
    let length = usize::from(u16::from_le_bytes([
        *packet.get(start.checked_add(2)?)?,
        *packet.get(start.checked_add(3)?)?,
    ]));
    let end = start.checked_add(length)?;
    let core = packet.get(start..end)?;
    if length < 56 {
        return None;
    }
    let read_u16_le = |offset: usize| {
        Some(u16::from_le_bytes([
            *core.get(offset)?,
            *core.get(offset + 1)?,
        ]))
    };
    let read_u32_le = |offset: usize| {
        Some(u32::from_le_bytes([
            *core.get(offset)?,
            *core.get(offset + 1)?,
            *core.get(offset + 2)?,
            *core.get(offset + 3)?,
        ]))
    };
    let client_name = core.get(24..56)?;
    let wide = client_name
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|unit| *unit != 0)
        .collect::<Vec<_>>();
    Some(ClientCore {
        client_name: String::from_utf16_lossy(&wide),
        client_build: read_u32_le(20)?,
        width: read_u16_le(8)?,
        height: read_u16_le(10)?,
        keyboard_layout: read_u32_le(16)?,
    })
}

fn find_ntlm_message_type(packet: &[u8]) -> Option<u32> {
    let start = packet
        .windows(8)
        .position(|window| window == b"NTLMSSP\0")?;
    let bytes = packet.get(start.checked_add(8)?..start.checked_add(12)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

#[cfg(test)]
mod tests {
    use super::{
        connection_confirm, parse_client_core, parse_connection_request, read_post_tls_message,
        select_protocol,
    };
    use tokio::io::AsyncWriteExt;

    fn connection_request(protocols: u32, cookie: &str) -> Vec<u8> {
        let mut x224 = vec![0xe0, 0, 0, 0, 0, 0];
        x224.extend_from_slice(format!("Cookie: mstshash={cookie}\r\n").as_bytes());
        x224.extend_from_slice(&[1, 8, 0, 0]);
        x224.extend_from_slice(&protocols.to_le_bytes());
        let length = 4 + 1 + x224.len();
        let mut packet = vec![
            3,
            0,
            u8::try_from(length >> 8).unwrap(),
            u8::try_from(length & 255).unwrap(),
            u8::try_from(x224.len()).unwrap(),
        ];
        packet.extend(x224);
        packet
    }

    #[test]
    fn parses_cookie_and_tls_capabilities_and_returns_negotiation_response() {
        let request = parse_connection_request(&connection_request(3, "scanner")).unwrap();
        assert_eq!(request.cookie.as_deref(), Some("scanner"));
        assert_eq!(request.requested_protocols, 3);
        assert_eq!(select_protocol(request.requested_protocols, true), Some(2));
        let response = connection_confirm(Some(2));
        assert_eq!(&response[..6], &[3, 0, 0, 19, 14, 0xd0]);
        assert_eq!(&response[11..], &[2, 8, 0, 0, 2, 0, 0, 0]);
    }

    #[test]
    fn standard_rdp_without_tls_is_rejected_with_ssl_required() {
        assert_eq!(select_protocol(0, true), None);
        let response = connection_confirm(None);
        assert_eq!(&response[11..], &[3, 8, 0, 0, 5, 0, 0, 0]);
    }

    #[test]
    fn extracts_client_core_fields_from_mcs_user_data() {
        let mut packet = vec![0; 56];
        packet[..4].copy_from_slice(&[1, 0xc0, 56, 0]);
        packet[8..10].copy_from_slice(&1280u16.to_le_bytes());
        packet[10..12].copy_from_slice(&720u16.to_le_bytes());
        packet[16..20].copy_from_slice(&0x409u32.to_le_bytes());
        packet[20..24].copy_from_slice(&19045u32.to_le_bytes());
        for (pair, code) in packet[24..56]
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip("RDPCLIENT".encode_utf16())
        {
            pair.copy_from_slice(&code.to_le_bytes());
        }
        let info = parse_client_core(&packet).unwrap();
        assert_eq!(info.client_name, "RDPCLIENT");
        assert_eq!(info.client_build, 19045);
        assert_eq!(info.width, 1280);
        assert_eq!(info.height, 720);
        assert_eq!(info.keyboard_layout, 0x409);
    }

    #[tokio::test]
    async fn reads_der_framed_credssp_payloads_with_short_and_long_lengths() {
        for bytes in [vec![0x30, 2, 0x02, 0], vec![0x30, 0x81, 4, 0x02, 0, 0, 0]] {
            let (mut client, mut server) = tokio::io::duplex(64);
            client.write_all(&bytes).await.unwrap();
            let packet = read_post_tls_message(&mut server).await.unwrap();
            assert_eq!(packet, bytes);
        }
    }
}
