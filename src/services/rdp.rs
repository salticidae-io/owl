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
/// Most MCS PDUs read after the Connect Response before giving up.
const MAX_STANDARD_PDUS: usize = 64;
/// Most static virtual channels a client may request.
const MAX_CHANNELS: usize = 31;
const MCS_IO_CHANNEL: u16 = 1003;
const SEC_EXCHANGE_PKT: u16 = 0x0001;
const SEC_ENCRYPT: u16 = 0x0008;
const SEC_INFO_PKT: u16 = 0x0040;
const ENCRYPTION_40BIT: u32 = 0x0000_0001;
const ENCRYPTION_128BIT: u32 = 0x0000_0002;
const ENCRYPTION_56BIT: u32 = 0x0000_0008;
const ENCRYPTION_FIPS: u32 = 0x0000_0010;
/// ENCRYPTION_LEVEL_CLIENT_COMPATIBLE: never "none", so the client always
/// encrypts its Info PDU.
const ENCRYPTION_LEVEL: u32 = 2;
/// MCS domain parameters a Windows server answers with.
const DOMAIN_PARAMETERS: [u8; 28] = [
    0x30, 0x1a, 0x02, 0x01, 0x22, 0x02, 0x01, 0x03, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01, 0x02, 0x01,
    0x00, 0x02, 0x01, 0x01, 0x02, 0x03, 0x00, 0xff, 0xf8, 0x02, 0x01, 0x02,
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConnectionRequest {
    cookie: Option<String>,
    requested_protocols: u32,
    negotiated: bool,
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
    let standard = request.requested_protocols == 0;
    let selected_name = if standard {
        "rdp"
    } else {
        selected_protocol.map_or("failure", protocol_name)
    };
    let peer_text = peer.to_string();
    let mut fields = Map::from_iter([
        (
            "requested_protocols".into(),
            Value::from(request.requested_protocols),
        ),
        (
            "selected_protocol".into(),
            Value::String(selected_name.into()),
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
            "requested={:#x} selected={selected_name}",
            request.requested_protocols
        )),
        fields,
    );
    if standard {
        stream
            .write_all(&standard_connection_confirm(request.negotiated))
            .await?;
        stream.flush().await?;
        return standard_security(&mut stream, &peer_text, &events, &request).await;
    }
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
        record_client_info(&events, &peer_text, &request, &info);
    }
    Ok(())
}

fn record_client_info(
    events: &EventLogger,
    peer_text: &str,
    request: &ConnectionRequest,
    info: &ClientCore,
) {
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
        peer_text,
        request.cookie.as_deref(),
        Some(&format!("{} build={}", info.client_name, info.client_build)),
        fields,
    );
}

/// What a standard-security client revealed about itself. Credential contents
/// are never part of this: the Info PDU is neither decrypted nor kept.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct StandardSession {
    encryption_methods: u32,
    ext_encryption_methods: u32,
    selected_method: u32,
    channels: Vec<String>,
    channels_joined: usize,
    security_exchange: bool,
    credentials_packet: bool,
    credentials_encrypted: bool,
    stage: &'static str,
}

/// Standard RDP security (no TLS): run the MCS handshake far enough to see
/// the client's capabilities and whether it sends a credentials packet, then
/// disconnect. owl holds no key able to decrypt that packet; it only notes
/// the packet arrived and discards it.
async fn standard_security<S>(
    stream: &mut S,
    peer_text: &str,
    events: &EventLogger,
    request: &ConnectionRequest,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut session = StandardSession {
        stage: "connection_confirm",
        ..StandardSession::default()
    };
    let result = run_standard_security(stream, peer_text, events, request, &mut session).await;
    let fields = Map::from_iter([
        ("stage".into(), Value::from(session.stage)),
        (
            "encryption_methods".into(),
            Value::from(session.encryption_methods),
        ),
        (
            "ext_encryption_methods".into(),
            Value::from(session.ext_encryption_methods),
        ),
        (
            "selected_encryption".into(),
            Value::from(encryption_name(session.selected_method)),
        ),
        ("channels".into(), Value::from(session.channels.clone())),
        (
            "channels_joined".into(),
            Value::from(session.channels_joined),
        ),
        (
            "security_exchange".into(),
            Value::Bool(session.security_exchange),
        ),
        (
            "credentials_packet".into(),
            Value::Bool(session.credentials_packet),
        ),
        (
            "credentials_encrypted".into(),
            Value::Bool(session.credentials_encrypted),
        ),
        (
            "cookie_username".into(),
            request.cookie.clone().map_or(Value::Null, Value::String),
        ),
    ]);
    events.record_with(
        "rdp_standard_security",
        peer_text,
        request.cookie.as_deref(),
        Some(&format!(
            "stage={} encryption={} credentials_packet={}",
            session.stage,
            encryption_name(session.selected_method),
            session.credentials_packet
        )),
        fields,
    );
    match result {
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(()),
        other => other,
    }
}

async fn run_standard_security<S>(
    stream: &mut S,
    peer_text: &str,
    events: &EventLogger,
    request: &ConnectionRequest,
    session: &mut StandardSession,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let invalid = |message: &str| io::Error::new(io::ErrorKind::InvalidData, message.to_string());
    let packet = read_tpkt(stream).await?;
    let mcs = x224_data(&packet).ok_or_else(|| invalid("expected X.224 data"))?;
    if !mcs.starts_with(&[0x7f, 0x65]) {
        return Err(invalid("expected MCS Connect Initial"));
    }
    let blocks = client_data_blocks(mcs);
    if let Some(info) = blocks
        .iter()
        .find(|(kind, _)| *kind == 0xc001)
        .and_then(|(_, block)| parse_core_block(block))
    {
        record_client_info(events, peer_text, request, &info);
    }
    if let Some((_, block)) = blocks.iter().find(|(kind, _)| *kind == 0xc002) {
        session.encryption_methods = read_u32_le(block, 4).unwrap_or_default();
        session.ext_encryption_methods = read_u32_le(block, 8).unwrap_or_default();
    }
    if let Some((_, block)) = blocks.iter().find(|(kind, _)| *kind == 0xc003) {
        session.channels = parse_channel_names(block);
    }
    session.selected_method =
        select_encryption_method(session.encryption_methods, session.ext_encryption_methods);
    session.stage = "connect_initial";

    let response = connect_response(
        request.requested_protocols,
        session.selected_method,
        session.channels.len(),
        &rand::random::<[u8; 32]>(),
        &proprietary_certificate(),
    );
    stream.write_all(&x224_data_packet(&response)).await?;
    stream.flush().await?;
    session.stage = "connect_response";

    for _ in 0..MAX_STANDARD_PDUS {
        let mut packet = read_tpkt(stream).await?;
        let reply = {
            let mcs = x224_data(&packet).ok_or_else(|| invalid("expected X.224 data"))?;
            match mcs.first().map(|byte| byte >> 2) {
                Some(1) => {
                    session.stage = "erect_domain";
                    None
                }
                Some(8) => return Ok(()),
                Some(10) => {
                    session.stage = "attach_user";
                    Some(vec![0x2e, 0x00, 0x00, 0x01])
                }
                Some(14) => {
                    let channel = mcs
                        .get(3..5)
                        .ok_or_else(|| invalid("truncated channel join"))?;
                    session.channels_joined += 1;
                    session.stage = "channel_join";
                    Some(vec![
                        0x3e, 0x00, 0x00, 0x01, channel[0], channel[1], channel[0], channel[1],
                    ])
                }
                Some(25) => {
                    let flags = send_data_payload(mcs)
                        .and_then(|data| data.get(..2))
                        .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
                        .unwrap_or_default();
                    if flags & SEC_INFO_PKT != 0 {
                        session.credentials_packet = true;
                        session.credentials_encrypted = flags & SEC_ENCRYPT != 0;
                        session.stage = "client_info";
                    } else if flags & SEC_EXCHANGE_PKT != 0 {
                        session.security_exchange = true;
                        session.stage = "security_exchange";
                    }
                    None
                }
                _ => None,
            }
        };
        if session.credentials_packet {
            // The Info PDU carries the client's credentials: wipe it unread.
            packet.fill(0);
            drop(packet);
            stream.write_all(&x224_data_packet(&[0x21, 0x80])).await?;
            stream.flush().await?;
            return Ok(());
        }
        if let Some(reply) = reply {
            stream.write_all(&x224_data_packet(&reply)).await?;
            stream.flush().await?;
        }
    }
    Ok(())
}

fn x224_data(packet: &[u8]) -> Option<&[u8]> {
    if packet.get(4..7)? != [2, 0xf0, 0x80] {
        return None;
    }
    packet.get(7..)
}

fn x224_data_packet(data: &[u8]) -> Vec<u8> {
    let length = 7 + data.len();
    let mut packet = vec![
        3,
        0,
        u8::try_from(length >> 8).unwrap_or(u8::MAX),
        u8::try_from(length & 0xff).unwrap_or_default(),
        2,
        0xf0,
        0x80,
    ];
    packet.extend_from_slice(data);
    packet
}

/// The user data of an MCS Send Data Request.
fn send_data_payload(mcs: &[u8]) -> Option<&[u8]> {
    let first = *mcs.get(6)?;
    let (length, start): (usize, usize) = if first & 0x80 == 0 {
        (usize::from(first), 7)
    } else {
        (
            (usize::from(first & 0x7f) << 8) | usize::from(*mcs.get(7)?),
            8,
        )
    };
    mcs.get(start..start.checked_add(length)?)
}

fn standard_connection_confirm(negotiated: bool) -> Vec<u8> {
    if negotiated {
        connection_confirm(Some(0))
    } else {
        vec![3, 0, 0, 11, 6, 0xd0, 0, 0, 0, 0, 0]
    }
}

fn select_encryption_method(methods: u32, ext_methods: u32) -> u32 {
    let offered = if methods == 0 { ext_methods } else { methods };
    [
        ENCRYPTION_128BIT,
        ENCRYPTION_56BIT,
        ENCRYPTION_40BIT,
        ENCRYPTION_FIPS,
    ]
    .into_iter()
    .find(|method| offered & method != 0)
    .unwrap_or(ENCRYPTION_128BIT)
}

fn encryption_name(method: u32) -> &'static str {
    match method {
        ENCRYPTION_40BIT => "40bit",
        ENCRYPTION_128BIT => "128bit",
        ENCRYPTION_56BIT => "56bit",
        ENCRYPTION_FIPS => "fips",
        _ => "none",
    }
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let bytes = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn parse_channel_names(block: &[u8]) -> Vec<String> {
    let count = read_u32_le(block, 4)
        .and_then(|count| usize::try_from(count).ok())
        .unwrap_or_default()
        .min(MAX_CHANNELS);
    (0..count)
        .map_while(|index| block.get(8 + index * 12..8 + index * 12 + 8))
        .map(|name| {
            name.iter()
                .take_while(|byte| **byte != 0)
                .filter(|byte| byte.is_ascii_graphic())
                .map(|byte| char::from(*byte))
                .collect()
        })
        .collect()
}

/// A proprietary server certificate with a throwaway 512-bit public key.
/// Its signature is random, not made with the Terminal Services signing key,
/// so owl cannot impersonate a real server and holds no private key for the
/// modulus: whatever a client encrypts to it cannot be read.
fn proprietary_certificate() -> Vec<u8> {
    let mut modulus = rand::random::<[u8; 64]>();
    modulus[0] |= 1;
    modulus[63] |= 0x80;
    let signature = rand::random::<[u8; 64]>();
    let mut certificate = Vec::with_capacity(184);
    for value in [1u32, 1, 1] {
        certificate.extend_from_slice(&value.to_le_bytes());
    }
    certificate.extend_from_slice(&6u16.to_le_bytes());
    certificate.extend_from_slice(&92u16.to_le_bytes());
    certificate.extend_from_slice(b"RSA1");
    for value in [72u32, 512, 63, 65_537] {
        certificate.extend_from_slice(&value.to_le_bytes());
    }
    certificate.extend_from_slice(&modulus);
    certificate.extend_from_slice(&[0; 8]);
    certificate.extend_from_slice(&8u16.to_le_bytes());
    certificate.extend_from_slice(&72u16.to_le_bytes());
    certificate.extend_from_slice(&signature);
    certificate.extend_from_slice(&[0; 8]);
    certificate
}

fn ber_length(output: &mut Vec<u8>, length: usize) {
    if length < 0x80 {
        output.push(u8::try_from(length).unwrap_or_default());
    } else if length < 0x100 {
        output.extend_from_slice(&[0x81, u8::try_from(length).unwrap_or_default()]);
    } else {
        let length = u16::try_from(length).unwrap_or(u16::MAX);
        output.push(0x82);
        output.extend_from_slice(&length.to_be_bytes());
    }
}

fn per_length(output: &mut Vec<u8>, length: usize) {
    if length < 0x80 {
        output.push(u8::try_from(length).unwrap_or_default());
    } else {
        let length = u16::try_from(length.min(0x7fff)).unwrap_or(0x7fff) | 0x8000;
        output.extend_from_slice(&length.to_be_bytes());
    }
}

/// MCS Connect Response carrying the GCC Conference Create Response with
/// SC_CORE, SC_SECURITY and SC_NET server data blocks.
fn connect_response(
    requested_protocols: u32,
    method: u32,
    channel_count: usize,
    server_random: &[u8; 32],
    certificate: &[u8],
) -> Vec<u8> {
    let mut user = Vec::new();
    let block_header = |user: &mut Vec<u8>, kind: u16, length: usize| {
        user.extend_from_slice(&kind.to_le_bytes());
        user.extend_from_slice(&u16::try_from(length).unwrap_or(u16::MAX).to_le_bytes());
    };
    block_header(&mut user, 0x0c01, 12);
    user.extend_from_slice(&0x0008_0004u32.to_le_bytes());
    user.extend_from_slice(&requested_protocols.to_le_bytes());

    block_header(
        &mut user,
        0x0c02,
        20 + server_random.len() + certificate.len(),
    );
    for value in [
        method,
        ENCRYPTION_LEVEL,
        u32::try_from(server_random.len()).unwrap_or_default(),
        u32::try_from(certificate.len()).unwrap_or_default(),
    ] {
        user.extend_from_slice(&value.to_le_bytes());
    }
    user.extend_from_slice(server_random);
    user.extend_from_slice(certificate);

    let count = channel_count.min(MAX_CHANNELS);
    let padding = (count % 2) * 2;
    block_header(&mut user, 0x0c03, 8 + count * 2 + padding);
    user.extend_from_slice(&MCS_IO_CHANNEL.to_le_bytes());
    user.extend_from_slice(&u16::try_from(count).unwrap_or_default().to_le_bytes());
    for index in 0..count {
        let id = MCS_IO_CHANNEL + 1 + u16::try_from(index).unwrap_or_default();
        user.extend_from_slice(&id.to_le_bytes());
    }
    user.extend(std::iter::repeat_n(0, padding));

    let mut create_response = vec![
        0x14, 0x76, 0x0a, 0x01, 0x01, 0x00, 0x01, 0xc0, 0x00, b'M', b'c', b'D', b'n',
    ];
    per_length(&mut create_response, user.len());
    create_response.extend(user);
    let mut gcc = vec![0x00, 0x05, 0x00, 0x14, 0x7c, 0x00, 0x01];
    per_length(&mut gcc, create_response.len());
    gcc.extend(create_response);

    let mut body = vec![0x0a, 0x01, 0x00, 0x02, 0x01, 0x00];
    body.extend_from_slice(&DOMAIN_PARAMETERS);
    body.push(0x04);
    ber_length(&mut body, gcc.len());
    body.extend(gcc);
    let mut response = vec![0x7f, 0x66];
    ber_length(&mut response, body.len());
    response.extend(body);
    response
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
        negotiated: negotiation.is_some(),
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

/// GCC client data blocks (type, whole block) of an MCS Connect Initial.
/// Blocks follow the "Duca" H.221 key and its PER length; without that key
/// the first CS_CORE header marks the start.
fn client_data_blocks(packet: &[u8]) -> Vec<(u16, &[u8])> {
    let start = packet
        .windows(4)
        .position(|window| window == b"Duca")
        .and_then(|key| {
            let first = *packet.get(key + 4)?;
            Some(if first & 0x80 == 0 { key + 5 } else { key + 6 })
        })
        .or_else(|| packet.windows(2).position(|bytes| bytes == [0x01, 0xc0]));
    let mut blocks = Vec::new();
    let Some(mut cursor) = start else {
        return blocks;
    };
    while blocks.len() < 16 {
        let Some(header) = packet.get(cursor..cursor.saturating_add(4)) else {
            break;
        };
        let kind = u16::from_le_bytes([header[0], header[1]]);
        let length = usize::from(u16::from_le_bytes([header[2], header[3]]));
        let Some(block) = (length >= 4)
            .then(|| packet.get(cursor..cursor + length))
            .flatten()
        else {
            break;
        };
        blocks.push((kind, block));
        cursor += length;
    }
    blocks
}

fn parse_client_core(packet: &[u8]) -> Option<ClientCore> {
    client_data_blocks(packet)
        .into_iter()
        .find(|(kind, _)| *kind == 0xc001)
        .and_then(|(_, block)| parse_core_block(block))
}

fn parse_core_block(core: &[u8]) -> Option<ClientCore> {
    if core.len() < 56 {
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
        client_data_blocks, connect_response, connection_confirm, handle_connection,
        parse_channel_names, parse_client_core, parse_connection_request, proprietary_certificate,
        read_post_tls_message, read_tpkt, select_encryption_method, select_protocol,
        standard_connection_confirm, x224_data_packet,
    };
    use crate::config::LogFormat;
    use crate::events::EventLogger;
    use serde_json::Value;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
    fn unsupported_protocols_without_tls_are_rejected_with_ssl_required() {
        assert_eq!(select_protocol(8, true), None);
        let response = connection_confirm(None);
        assert_eq!(&response[11..], &[3, 8, 0, 0, 5, 0, 0, 0]);
    }

    #[test]
    fn standard_rdp_is_confirmed_with_or_without_negotiation_data() {
        let request = parse_connection_request(&connection_request(0, "admin")).unwrap();
        assert!(request.negotiated);
        assert_eq!(request.requested_protocols, 0);
        let negotiated = standard_connection_confirm(true);
        assert_eq!(&negotiated[11..], &[2, 8, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            standard_connection_confirm(false),
            [3, 0, 0, 11, 6, 0xd0, 0, 0, 0, 0, 0]
        );
        let mut legacy = vec![0xe0, 0, 0, 0, 0, 0];
        legacy.extend_from_slice(b"Cookie: mstshash=admin\r\n");
        let mut packet = vec![3, 0, 0, u8::try_from(5 + legacy.len()).unwrap()];
        packet.push(u8::try_from(legacy.len()).unwrap());
        packet.extend(legacy);
        let request = parse_connection_request(&packet).unwrap();
        assert!(!request.negotiated);
        assert_eq!(request.requested_protocols, 0);
    }

    #[test]
    fn encryption_prefers_strongest_offered_method() {
        assert_eq!(select_encryption_method(0x0b, 0), 0x02);
        assert_eq!(select_encryption_method(0x09, 0), 0x08);
        assert_eq!(select_encryption_method(0, 0x01), 0x01);
        assert_eq!(select_encryption_method(0, 0), 0x02);
    }

    #[test]
    fn proprietary_certificate_is_a_throwaway_unsigned_512_bit_key() {
        let first = proprietary_certificate();
        let second = proprietary_certificate();
        assert_eq!(first.len(), 184);
        assert_eq!(&first[16..20], b"RSA1");
        assert_eq!(u32::from_le_bytes(first[24..28].try_into().unwrap()), 512);
        assert_eq!(
            u32::from_le_bytes(first[32..36].try_into().unwrap()),
            65_537
        );
        assert_eq!(first[36] & 1, 1);
        assert_eq!(first[99] & 0x80, 0x80);
        assert_ne!(first[36..100], second[36..100]);
        assert_ne!(first[112..176], second[112..176]);
    }

    #[test]
    fn connect_response_carries_server_data_blocks() {
        let random = [7u8; 32];
        let certificate = proprietary_certificate();
        let response = connect_response(0, 0x02, 3, &random, &certificate);
        assert_eq!(&response[..2], &[0x7f, 0x66]);
        let declared = match response[2] {
            0x82 => usize::from(u16::from_be_bytes([response[3], response[4]])) + 5,
            0x81 => usize::from(response[3]) + 4,
            length => usize::from(length) + 3,
        };
        assert_eq!(declared, response.len());
        let key = response
            .windows(4)
            .position(|window| window == b"McDn")
            .unwrap();
        let start = if response[key + 4] & 0x80 == 0 {
            key + 5
        } else {
            key + 6
        };
        let mut cursor = start;
        let mut kinds = Vec::new();
        while cursor < response.len() {
            let kind = u16::from_le_bytes([response[cursor], response[cursor + 1]]);
            let length = usize::from(u16::from_le_bytes([
                response[cursor + 2],
                response[cursor + 3],
            ]));
            let block = &response[cursor..cursor + length];
            match kind {
                0x0c02 => {
                    assert_eq!(u32::from_le_bytes(block[4..8].try_into().unwrap()), 2);
                    assert_eq!(u32::from_le_bytes(block[8..12].try_into().unwrap()), 2);
                    assert_eq!(&block[20..52], &random);
                    assert_eq!(&block[52..], certificate.as_slice());
                }
                0x0c03 => {
                    assert_eq!(u16::from_le_bytes([block[4], block[5]]), 1003);
                    assert_eq!(u16::from_le_bytes([block[6], block[7]]), 3);
                    assert_eq!(u16::from_le_bytes([block[12], block[13]]), 1006);
                    assert_eq!(block.len(), 16);
                }
                _ => {}
            }
            kinds.push(kind);
            cursor += length;
        }
        assert_eq!(cursor, response.len());
        assert_eq!(kinds, [0x0c01, 0x0c02, 0x0c03]);
    }

    fn client_core_block() -> Vec<u8> {
        let mut core = vec![0; 56];
        core[..4].copy_from_slice(&[1, 0xc0, 56, 0]);
        core[8..10].copy_from_slice(&1024u16.to_le_bytes());
        core[10..12].copy_from_slice(&768u16.to_le_bytes());
        core[16..20].copy_from_slice(&0x409u32.to_le_bytes());
        core[20..24].copy_from_slice(&2600u32.to_le_bytes());
        for (pair, code) in core[24..56]
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip("SPRAYER".encode_utf16())
        {
            pair.copy_from_slice(&code.to_le_bytes());
        }
        core
    }

    /// An MCS Connect Initial shaped like a real client's, with the GCC
    /// header's own `01 c0` bytes ahead of the client data blocks.
    fn connect_initial(channels: &[&str]) -> Vec<u8> {
        let mut blocks = client_core_block();
        blocks.extend_from_slice(&[2, 0xc0, 12, 0]);
        blocks.extend_from_slice(&0x0bu32.to_le_bytes());
        blocks.extend_from_slice(&0u32.to_le_bytes());
        let net_length = 8 + channels.len() * 12;
        blocks.extend_from_slice(&[3, 0xc0]);
        blocks.extend_from_slice(&u16::try_from(net_length).unwrap().to_le_bytes());
        blocks.extend_from_slice(&u32::try_from(channels.len()).unwrap().to_le_bytes());
        for channel in channels {
            let mut name = [0u8; 8];
            name[..channel.len()].copy_from_slice(channel.as_bytes());
            blocks.extend_from_slice(&name);
            blocks.extend_from_slice(&0x8000_0000u32.to_le_bytes());
        }
        let mut gcc = vec![
            0x00, 0x05, 0x00, 0x14, 0x7c, 0x00, 0x01, 0x81, 0x2a, 0x00, 0x08, 0x00, 0x10, 0x00,
            0x01, 0xc0, 0x00, b'D', b'u', b'c', b'a',
        ];
        let length = u16::try_from(blocks.len()).unwrap() | 0x8000;
        gcc.extend_from_slice(&length.to_be_bytes());
        gcc.extend(blocks);
        let mut body = vec![0x04, 0x01, 0x01, 0x04, 0x01, 0x01, 0x01, 0x01, 0xff];
        body.push(0x04);
        body.extend_from_slice(&[0x82]);
        body.extend_from_slice(&u16::try_from(gcc.len()).unwrap().to_be_bytes());
        body.extend(gcc);
        let mut mcs = vec![0x7f, 0x65, 0x82];
        mcs.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        mcs.extend(body);
        mcs
    }

    #[test]
    fn client_data_blocks_skip_the_gcc_header() {
        let initial = connect_initial(&["rdpdr", "cliprdr"]);
        let kinds = client_data_blocks(&initial)
            .into_iter()
            .map(|(kind, _)| kind)
            .collect::<Vec<_>>();
        assert_eq!(kinds, [0xc001, 0xc002, 0xc003]);
        let info = parse_client_core(&initial).unwrap();
        assert_eq!(info.client_name, "SPRAYER");
        assert_eq!(info.client_build, 2600);
        let (_, net) = client_data_blocks(&initial)[2];
        assert_eq!(parse_channel_names(net), ["rdpdr", "cliprdr"]);
    }

    fn send_data(channel: u16, payload: &[u8]) -> Vec<u8> {
        let mut mcs = vec![0x64, 0x00, 0x01];
        mcs.extend_from_slice(&channel.to_be_bytes());
        mcs.push(0x70);
        let length = u16::try_from(payload.len()).unwrap() | 0x8000;
        mcs.extend_from_slice(&length.to_be_bytes());
        mcs.extend_from_slice(payload);
        x224_data_packet(&mcs)
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect()
    }

    #[tokio::test]
    async fn standard_security_handshake_records_metadata_but_never_credentials() {
        for encrypted in [true, false] {
            let log_path = std::env::temp_dir().join(format!(
                "owl-rdp-standard-{}-{encrypted}.jsonl",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&log_path);
            let events = EventLogger::new(
                Some(&log_path),
                LogFormat::Vector,
                "sensor".into(),
                None,
                None,
            )
            .unwrap();
            let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
                rustls::pki_types::PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()),
            );
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![generated.cert.der().clone()], key)
            .unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            let (mut client, server) = tokio::io::duplex(64 * 1024);
            let peer = "198.51.100.20:50000".parse().unwrap();
            let task = tokio::spawn(handle_connection(server, peer, events, acceptor));

            client
                .write_all(&connection_request(0, "Administrator"))
                .await
                .unwrap();
            let confirm = read_tpkt(&mut client).await.unwrap();
            assert_eq!(&confirm[11..], &[2, 8, 0, 0, 0, 0, 0, 0]);
            client
                .write_all(&x224_data_packet(&connect_initial(&["rdpdr", "cliprdr"])))
                .await
                .unwrap();
            let response = read_tpkt(&mut client).await.unwrap();
            assert_eq!(&response[7..9], &[0x7f, 0x66]);
            assert!(response.windows(4).any(|window| window == b"RSA1"));

            client
                .write_all(&x224_data_packet(&[0x04, 0x01, 0x00, 0x01, 0x00]))
                .await
                .unwrap();
            client.write_all(&x224_data_packet(&[0x28])).await.unwrap();
            let attach = read_tpkt(&mut client).await.unwrap();
            assert_eq!(&attach[7..], &[0x2e, 0x00, 0x00, 0x01]);
            for channel in [1002u16, 1003, 1004, 1005] {
                let mut join = vec![0x38, 0x00, 0x01];
                join.extend_from_slice(&channel.to_be_bytes());
                client.write_all(&x224_data_packet(&join)).await.unwrap();
                let confirm = read_tpkt(&mut client).await.unwrap();
                assert_eq!(confirm[7], 0x3e);
                assert_eq!(&confirm[11..13], &channel.to_be_bytes());
            }
            let mut exchange = vec![0x01, 0x00, 0x00, 0x00];
            exchange.extend_from_slice(&72u32.to_le_bytes());
            exchange.extend_from_slice(&[0x5a; 72]);
            client.write_all(&send_data(1003, &exchange)).await.unwrap();

            // Worst case for leakage: the secret appears in the clear.
            let flags: u16 = if encrypted { 0x0048 } else { 0x0040 };
            let mut info = flags.to_le_bytes().to_vec();
            info.extend_from_slice(&[0, 0]);
            info.extend_from_slice(&[0; 8]);
            info.extend_from_slice(&utf16("CORP\0Administrator\0hunter2-secret\0"));
            info.extend_from_slice(b"hunter2-secret");
            client.write_all(&send_data(1003, &info)).await.unwrap();
            let ultimatum = read_tpkt(&mut client).await.unwrap();
            assert_eq!(&ultimatum[7..], &[0x21, 0x80]);
            let mut rest = Vec::new();
            client.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty());
            task.await.unwrap().unwrap();

            let records = std::fs::read_to_string(&log_path).unwrap();
            let _ = std::fs::remove_file(&log_path);
            assert!(!records.contains("hunter2"), "{records}");
            assert!(!records.contains("CORP"), "{records}");
            let values: Vec<Value> = records
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            let connect = values
                .iter()
                .find(|event| event["event_type"] == "rdp_connect")
                .unwrap();
            assert_eq!(connect["selected_protocol"], "rdp");
            let client_info = values
                .iter()
                .find(|event| event["event_type"] == "rdp_client_info")
                .unwrap();
            assert_eq!(client_info["client_name"], "SPRAYER");
            let event = values
                .iter()
                .find(|event| event["event_type"] == "rdp_standard_security")
                .unwrap();
            assert_eq!(event["stage"], "client_info");
            assert_eq!(event["selected_encryption"], "128bit");
            assert_eq!(event["encryption_methods"], 0x0b);
            assert_eq!(
                event["channels"],
                Value::from(vec!["rdpdr".to_string(), "cliprdr".to_string()])
            );
            assert_eq!(event["channels_joined"], 4);
            assert_eq!(event["security_exchange"], true);
            assert_eq!(event["credentials_packet"], true);
            assert_eq!(event["credentials_encrypted"], encrypted);
            assert_eq!(event["username"], "Administrator");
            assert!(event.get("password").is_none());
        }
    }

    #[tokio::test]
    async fn standard_security_records_the_stage_reached_when_client_leaves() {
        let log_path =
            std::env::temp_dir().join(format!("owl-rdp-standard-eof-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&log_path);
        let events = EventLogger::new(
            Some(&log_path),
            LogFormat::Vector,
            "sensor".into(),
            None,
            None,
        )
        .unwrap();
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let request = parse_connection_request(&connection_request(0, "user")).unwrap();
        let task = tokio::spawn(async move {
            super::standard_security(&mut server, "198.51.100.21:1", &events, &request).await
        });
        client
            .write_all(&x224_data_packet(&connect_initial(&[])))
            .await
            .unwrap();
        let _ = read_tpkt(&mut client).await.unwrap();
        drop(client);
        task.await.unwrap().unwrap();
        let records = std::fs::read_to_string(&log_path).unwrap();
        let _ = std::fs::remove_file(&log_path);
        let event: Value = records
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .find(|event| event["event_type"] == "rdp_standard_security")
            .unwrap();
        assert_eq!(event["stage"], "connect_response");
        assert_eq!(event["credentials_packet"], false);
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
