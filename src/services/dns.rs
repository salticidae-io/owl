use crate::events::EventLogger;
use crate::services::jupyter::{mix, seed_of};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::timeout;

const HEADER_LEN: usize = 12;
const MAX_UDP_QUERY: usize = 4096;
const MAX_DNS_MESSAGE: usize = 65_535;
const MAX_NAME_POINTERS: usize = 32;
const MAX_TCP_QUERIES: usize = 32;
const MAX_TCP_CONNECTIONS: usize = 256;
const UDP_RATE_BURST: f64 = 10.0;
const UDP_RATE_PER_SECOND: f64 = 1.0;
const MAX_RATE_LIMIT_IPS: usize = 4096;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const UDP_MAX_SIZE: u16 = 1232;

const TYPE_A: u16 = 1;
const TYPE_NS: u16 = 2;
const TYPE_HINFO: u16 = 13;
const TYPE_SOA: u16 = 6;
const TYPE_MX: u16 = 15;
const TYPE_TXT: u16 = 16;
const TYPE_OPT: u16 = 41;
const TYPE_IXFR: u16 = 251;
const TYPE_AXFR: u16 = 252;
const TYPE_ANY: u16 = 255;
const CLASS_IN: u16 = 1;
const CLASS_CH: u16 = 3;

#[derive(Clone)]
pub(crate) struct Zone {
    apex: String,
    seed: u64,
    public_ip: Ipv4Addr,
    routeros: bool,
    version: String,
    verification_token: String,
    serial: u32,
}

impl Zone {
    pub(crate) fn new(
        apex: &str,
        bind_ip: IpAddr,
        os_id: &str,
        os_name: &str,
        os_version: &str,
    ) -> Self {
        let apex = apex.trim_end_matches('.').to_ascii_lowercase();
        let seed = seed_of(&apex);
        let public_ip = match bind_ip {
            IpAddr::V4(address) if !address.is_unspecified() => address,
            _ => Ipv4Addr::new(
                203,
                0,
                113,
                u8::try_from(mix(seed, 0) % 254 + 1).unwrap_or(1),
            ),
        };
        let version = match os_id {
            "ubuntu" => format!("BIND 9.18.24 (Ubuntu {os_version})"),
            "debian" => format!("BIND 9.18.24 (Debian {os_version})"),
            "rhel" | "centos" => format!("BIND 9.16.23 ({os_name} {os_version})"),
            "arch" => "BIND 9.20.4 (Arch Linux)".into(),
            _ => format!("BIND 9.18.24 ({os_name})"),
        };
        Self {
            apex,
            seed,
            public_ip,
            routeros: os_id == "routeros",
            version,
            verification_token: format!("owl-{:08x}", mix(seed, 1) as u32),
            serial: mix(seed, 2) as u32,
        }
    }

    fn owner(&self, label: &str) -> String {
        if label.is_empty() {
            self.apex.clone()
        } else {
            format!("{label}.{}", self.apex)
        }
    }

    fn in_zone(&self, name: &str) -> bool {
        name == self.apex
            || name
                .strip_suffix(&self.apex)
                .is_some_and(|prefix| prefix.ends_with('.'))
    }

    fn known_owner(&self, name: &str) -> bool {
        name == self.apex
            || [
                "www", "mail", "ns1", "ns2", "vpn", "sso", "jump", "git", "jenkins", "db",
                "backup01", "intranet", "dev",
            ]
            .iter()
            .any(|label| name == self.owner(label))
    }

    fn internal_ip(&self, index: u64) -> Ipv4Addr {
        let host = mix(self.seed, index) % 0x00ff_fffe + 1;
        Ipv4Addr::new(
            10,
            u8::try_from((host >> 16) & 0xff).unwrap_or(0),
            u8::try_from((host >> 8) & 0xff).unwrap_or(0),
            u8::try_from(host & 0xff).unwrap_or(1),
        )
    }

    fn address(&self, name: &str) -> Option<Ipv4Addr> {
        match name {
            name if name == self.apex => Some(self.public_ip),
            name if name == self.owner("www") || name == self.owner("mail") => Some(self.public_ip),
            name if name == self.owner("ns1") => Some(self.public_ip),
            name if name == self.owner("ns2") => Some(self.internal_ip(3)),
            name if name == self.owner("vpn") => Some(self.internal_ip(4)),
            name if name == self.owner("sso") => Some(self.internal_ip(5)),
            name if name == self.owner("jump") => Some(self.internal_ip(6)),
            name if name == self.owner("git") => Some(self.internal_ip(7)),
            name if name == self.owner("jenkins") => Some(self.internal_ip(8)),
            name if name == self.owner("db") => Some(self.internal_ip(9)),
            name if name == self.owner("backup01") => Some(self.internal_ip(10)),
            name if name == self.owner("intranet") => Some(self.internal_ip(11)),
            name if name == self.owner("dev") => Some(self.internal_ip(12)),
            _ => None,
        }
    }

    fn soa(&self) -> Record {
        let mut rdata = Vec::new();
        encode_name(&self.owner("ns1"), &mut rdata);
        encode_name(&self.owner("hostmaster"), &mut rdata);
        rdata.extend_from_slice(&self.serial.to_be_bytes());
        rdata.extend_from_slice(&3600u32.to_be_bytes());
        rdata.extend_from_slice(&600u32.to_be_bytes());
        rdata.extend_from_slice(&604_800u32.to_be_bytes());
        rdata.extend_from_slice(&300u32.to_be_bytes());
        Record::new(&self.apex, TYPE_SOA, CLASS_IN, 3600, rdata)
    }

    fn zone_records(&self) -> Vec<Record> {
        let mut records = vec![self.soa()];
        records.extend(["ns1", "ns2"].map(|label| {
            let mut rdata = Vec::new();
            encode_name(&self.owner(label), &mut rdata);
            Record::new(&self.apex, TYPE_NS, CLASS_IN, 3600, rdata)
        }));
        let mut mx = 10u16.to_be_bytes().to_vec();
        encode_name(&self.owner("mail"), &mut mx);
        records.push(Record::new(&self.apex, TYPE_MX, CLASS_IN, 3600, mx));
        for text in [
            "v=spf1 mx a ~all".to_string(),
            format!("google-site-verification={}", self.verification_token),
        ] {
            records.push(Record::new(
                &self.apex,
                TYPE_TXT,
                CLASS_IN,
                3600,
                encode_txt(&[text.as_str()]),
            ));
        }
        for label in [
            "", "www", "mail", "ns1", "ns2", "vpn", "sso", "jump", "git", "jenkins", "db",
            "backup01", "intranet", "dev",
        ] {
            if let Some(address) = self.address(&self.owner(label)) {
                records.push(Record::new(
                    &self.owner(label),
                    TYPE_A,
                    CLASS_IN,
                    300,
                    address.octets().to_vec(),
                ));
            }
        }
        records
    }

    fn transfer_records(&self) -> Vec<Record> {
        let mut transfer = vec![self.soa()];
        transfer.extend(
            self.zone_records()
                .into_iter()
                .filter(|record| record.rr_type != TYPE_SOA),
        );
        transfer.push(self.soa());
        transfer
    }
}

#[derive(Clone)]
pub(crate) struct Settings {
    zone: Arc<Zone>,
    events: EventLogger,
}

impl Settings {
    pub(crate) fn new(zone: Zone, events: EventLogger) -> Self {
        Self {
            zone: Arc::new(zone),
            events,
        }
    }
}

pub(crate) async fn bind(address: SocketAddr) -> io::Result<(UdpSocket, TcpListener)> {
    let tcp = TcpListener::bind(address).await?;
    let udp = UdpSocket::bind(tcp.local_addr()?).await?;
    Ok((udp, tcp))
}

pub async fn serve(udp: UdpSocket, tcp: TcpListener, settings: Settings) -> io::Result<()> {
    log::info!(
        "authoritative DNS for {} listening on UDP {} and TCP {}",
        settings.zone.apex,
        udp.local_addr()?,
        tcp.local_addr()?
    );
    tokio::try_join!(serve_udp(udp, settings.clone()), serve_tcp(tcp, settings))?;
    Ok(())
}

#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn fuzz(data: &[u8]) {
    let zone = Zone::new(
        "fuzz.example.test",
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        "ubuntu",
        "Ubuntu",
        "24.04",
    );
    let _ = process_message(data, &zone, Transport::Udp);
    let _ = process_message(data, &zone, Transport::Tcp);
}

async fn serve_udp(socket: UdpSocket, settings: Settings) -> io::Result<()> {
    let mut buffer = [0u8; MAX_UDP_QUERY];
    let mut limiter = UdpRateLimiter::default();
    loop {
        let (length, peer) = socket.recv_from(&mut buffer).await?;
        if !settings.events.admits_datagram(peer) || !limiter.admit(peer.ip(), Instant::now()) {
            continue;
        }
        let processed = process_message(&buffer[..length], &settings.zone, Transport::Udp);
        record_query(&settings.events, peer, &processed.log);
        if let Some(response) = processed.response {
            match timeout(IO_TIMEOUT, socket.send_to(&response, peer)).await {
                Ok(Ok(_)) => {}
                Ok(Err(error)) => return Err(error),
                Err(_) => log::debug!("timed out sending DNS response to {peer}"),
            }
        }
    }
}

async fn serve_tcp(listener: TcpListener, settings: Settings) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));
    loop {
        let (stream, peer) = listener.accept().await?;
        let Some(stream) = crate::central::admit(&settings.events, "dns", stream, peer) else {
            continue;
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            log::debug!("dropping DNS TCP connection from {peer}: connection limit reached");
            continue;
        };
        let settings = settings.clone();
        tokio::spawn(crate::persona::inherit(async move {
            let _permit = permit;
            if let Err(error) = handle_tcp_connection(stream, peer, settings).await {
                log::debug!("DNS TCP connection from {peer} ended: {error}");
            }
        }));
    }
}

async fn handle_tcp_connection<S>(
    mut stream: S,
    peer: SocketAddr,
    settings: Settings,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    for _ in 0..MAX_TCP_QUERIES {
        let mut length_bytes = [0u8; 2];
        match timeout(IO_TIMEOUT, stream.read_exact(&mut length_bytes)).await {
            Err(_) => return Ok(()),
            Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(Err(error)) => return Err(error),
            Ok(Ok(_)) => {}
        }
        let length = usize::from(u16::from_be_bytes(length_bytes));
        if !(HEADER_LEN..=MAX_DNS_MESSAGE).contains(&length) {
            return Ok(());
        }
        let mut request = vec![0u8; length];
        match timeout(IO_TIMEOUT, stream.read_exact(&mut request)).await {
            Err(_) => return Ok(()),
            Ok(Err(error)) => return Err(error),
            Ok(Ok(_)) => {}
        }
        let processed = process_message(&request, &settings.zone, Transport::Tcp);
        record_query(&settings.events, peer, &processed.log);
        if let Some(response) = processed.response {
            let response_len = u16::try_from(response.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "DNS TCP response is too large")
            })?;
            let mut frame = Vec::with_capacity(response.len() + 2);
            frame.extend_from_slice(&response_len.to_be_bytes());
            frame.extend_from_slice(&response);
            match timeout(IO_TIMEOUT, stream.write_all(&frame)).await {
                Err(_) => return Ok(()),
                Ok(Err(error)) => return Err(error),
                Ok(Ok(())) => {}
            }
        }
    }
    Ok(())
}

fn record_query(events: &EventLogger, peer: SocketAddr, log: &Option<QueryLog>) {
    let Some(query) = log else {
        return;
    };
    let fields = Map::from_iter([
        ("qname".into(), Value::String(query.qname.clone())),
        ("qtype".into(), Value::from(query.qtype)),
        ("qclass".into(), Value::from(query.qclass)),
        (
            "transport".into(),
            Value::String(query.transport.as_str().into()),
        ),
        (
            "rcode".into(),
            Value::String(rcode_name(query.rcode).into()),
        ),
        ("answers".into(), Value::from(query.answers)),
        ("rd".into(), Value::Bool(query.rd)),
        ("edns".into(), Value::Bool(query.edns)),
    ]);
    let name = if query.qname.is_empty() {
        "<malformed>"
    } else {
        query.qname.as_str()
    };
    let detail = format!(
        "{name} type={} class={} {} {}",
        query.qtype,
        query.qclass,
        query.transport.as_str(),
        rcode_name(query.rcode)
    );
    events.record_with(
        query.event_kind,
        &peer.to_string(),
        None,
        Some(&detail),
        fields,
    );
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Transport {
    Udp,
    Tcp,
}

impl Transport {
    fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }
}

#[derive(Debug, Clone)]
struct Query {
    id: u16,
    flags: u16,
    qname: String,
    qtype: u16,
    qclass: u16,
    question: Vec<u8>,
    edns_size: Option<u16>,
}

struct QueryLog {
    qname: String,
    qtype: u16,
    qclass: u16,
    transport: Transport,
    rcode: u8,
    answers: usize,
    rd: bool,
    edns: bool,
    event_kind: &'static str,
}

struct Processed {
    response: Option<Vec<u8>>,
    log: Option<QueryLog>,
}

#[derive(Clone)]
struct Record {
    owner: String,
    rr_type: u16,
    class: u16,
    ttl: u32,
    rdata: Vec<u8>,
}

impl Record {
    fn new(owner: &str, rr_type: u16, class: u16, ttl: u32, rdata: Vec<u8>) -> Self {
        Self {
            owner: owner.to_string(),
            rr_type,
            class,
            ttl,
            rdata,
        }
    }

    fn encode(&self, output: &mut Vec<u8>) {
        encode_name(&self.owner, output);
        output.extend_from_slice(&self.rr_type.to_be_bytes());
        output.extend_from_slice(&self.class.to_be_bytes());
        output.extend_from_slice(&self.ttl.to_be_bytes());
        output.extend_from_slice(
            &u16::try_from(self.rdata.len())
                .unwrap_or(u16::MAX)
                .to_be_bytes(),
        );
        output.extend_from_slice(&self.rdata);
    }
}

#[derive(Default)]
struct UdpRateLimiter {
    buckets: HashMap<IpAddr, Bucket>,
}

struct Bucket {
    tokens: f64,
    updated: Instant,
}

impl UdpRateLimiter {
    fn admit(&mut self, ip: IpAddr, now: Instant) -> bool {
        if !self.buckets.contains_key(&ip)
            && self.buckets.len() >= MAX_RATE_LIMIT_IPS
            && let Some(oldest) = self
                .buckets
                .iter()
                .min_by_key(|(_, bucket)| bucket.updated)
                .map(|(ip, _)| *ip)
        {
            self.buckets.remove(&oldest);
        }
        let bucket = self.buckets.entry(ip).or_insert(Bucket {
            tokens: UDP_RATE_BURST,
            updated: now,
        });
        let elapsed = now.saturating_duration_since(bucket.updated).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * UDP_RATE_PER_SECOND).min(UDP_RATE_BURST);
        bucket.updated = now;
        if bucket.tokens < 1.0 {
            return false;
        }
        bucket.tokens -= 1.0;
        true
    }
}

fn process_message(packet: &[u8], zone: &Zone, transport: Transport) -> Processed {
    let query = match parse_message(packet) {
        Ok(query) => query,
        Err(()) => {
            if packet.len() < 4 {
                return Processed {
                    response: None,
                    log: Some(QueryLog {
                        qname: String::new(),
                        qtype: 0,
                        qclass: 0,
                        transport,
                        rcode: 1,
                        answers: 0,
                        rd: false,
                        edns: false,
                        event_kind: "dns_query",
                    }),
                };
            }
            let id = u16::from_be_bytes([packet[0], packet[1]]);
            let request_flags = u16::from_be_bytes([packet[2], packet[3]]);
            let query = Query {
                id,
                flags: request_flags,
                qname: String::new(),
                qtype: 0,
                qclass: 0,
                question: Vec::new(),
                edns_size: None,
            };
            return response_result(&query, zone, transport, 1, Vec::new(), false, "dns_query");
        }
    };
    if query.flags & 0x8000 != 0 {
        return response_result(&query, zone, transport, 1, Vec::new(), false, "dns_query");
    }

    let opcode = (query.flags >> 11) & 0x0f;
    if opcode != 0 {
        return response_result(&query, zone, transport, 4, Vec::new(), false, "dns_query");
    }

    if query.qclass == CLASS_CH && !zone.routeros {
        let lower_name = query.qname.to_ascii_lowercase();
        if matches!(lower_name.as_str(), "version.bind" | "hostname.bind") {
            let answer = Record::new(
                &query.qname,
                TYPE_TXT,
                CLASS_CH,
                0,
                encode_txt(&[zone.version.as_str()]),
            );
            return response_result(&query, zone, transport, 0, vec![answer], true, "dns_query");
        }
    }

    if query.qtype == TYPE_AXFR || query.qtype == TYPE_IXFR {
        if transport != Transport::Tcp || !zone.in_zone(&query.qname) {
            return response_result(&query, zone, transport, 5, Vec::new(), false, "dns_axfr");
        }
        let answers = zone.transfer_records();
        return response_result(&query, zone, transport, 0, answers, true, "dns_axfr");
    }

    if query.qclass != CLASS_IN {
        return response_result(&query, zone, transport, 5, Vec::new(), false, "dns_query");
    }
    if !zone.in_zone(&query.qname) {
        return response_result(&query, zone, transport, 5, Vec::new(), false, "dns_query");
    }

    if query.qtype == TYPE_ANY {
        let answer = Record::new(
            &query.qname,
            TYPE_HINFO,
            CLASS_IN,
            300,
            encode_txt(&["RFC8482", ""]),
        );
        return response_result(&query, zone, transport, 0, vec![answer], true, "dns_query");
    }

    let mut answers = Vec::new();
    for record in zone.zone_records() {
        if record.owner == query.qname && (record.rr_type == query.qtype || query.qtype == TYPE_ANY)
        {
            answers.push(record);
        }
    }
    // A name can exist without having a record of the requested type.
    if answers.is_empty() && zone.known_owner(&query.qname) {
        return response_result(&query, zone, transport, 0, Vec::new(), true, "dns_query");
    }
    if answers.is_empty() {
        return response_result_with_authority(
            &query,
            transport,
            3,
            Vec::new(),
            vec![zone.soa()],
            true,
            "dns_query",
        );
    }
    response_result(&query, zone, transport, 0, answers, true, "dns_query")
}

fn response_result(
    query: &Query,
    _zone: &Zone,
    transport: Transport,
    rcode: u8,
    answers: Vec<Record>,
    authoritative: bool,
    event_kind: &'static str,
) -> Processed {
    response_result_with_authority(
        query,
        transport,
        rcode,
        answers,
        Vec::new(),
        authoritative,
        event_kind,
    )
}

fn response_result_with_authority(
    query: &Query,
    transport: Transport,
    rcode: u8,
    answers: Vec<Record>,
    authority: Vec<Record>,
    authoritative: bool,
    event_kind: &'static str,
) -> Processed {
    let (response, answer_count) =
        build_response(query, transport, rcode, answers, authority, authoritative);
    Processed {
        response: Some(response),
        log: Some(QueryLog {
            qname: query.qname.clone(),
            qtype: query.qtype,
            qclass: query.qclass,
            transport,
            rcode,
            answers: answer_count,
            rd: query.flags & 0x0100 != 0,
            edns: query.edns_size.is_some(),
            event_kind,
        }),
    }
}

fn parse_message(packet: &[u8]) -> Result<Query, ()> {
    if packet.len() < HEADER_LEN || packet.len() > MAX_DNS_MESSAGE {
        return Err(());
    }
    let id = read_u16(packet, 0)?;
    let flags = read_u16(packet, 2)?;
    let qdcount = usize::from(read_u16(packet, 4)?);
    let ancount = usize::from(read_u16(packet, 6)?);
    let nscount = usize::from(read_u16(packet, 8)?);
    let arcount = usize::from(read_u16(packet, 10)?);
    if qdcount != 1 || ancount > 0 || nscount > 0 || arcount > 1 {
        return Err(());
    }
    let (qname, mut cursor) = decode_name(packet, HEADER_LEN)?;
    let qtype = read_u16(packet, cursor)?;
    let qclass = read_u16(packet, cursor + 2)?;
    cursor += 4;
    let mut question = Vec::new();
    encode_name(&qname, &mut question);
    question.extend_from_slice(&qtype.to_be_bytes());
    question.extend_from_slice(&qclass.to_be_bytes());
    let mut edns_size = None;
    if arcount == 1 {
        let (owner, name_end) = decode_name(packet, cursor)?;
        cursor = name_end;
        let rr_type = read_u16(packet, cursor)?;
        let class = read_u16(packet, cursor + 2)?;
        let _ttl = read_u32(packet, cursor + 4)?;
        let length = usize::from(read_u16(packet, cursor + 8)?);
        cursor += 10;
        let end = cursor.checked_add(length).ok_or(())?;
        if end > packet.len() || rr_type != TYPE_OPT || !owner.is_empty() {
            return Err(());
        }
        cursor = end;
        edns_size = Some(class.max(512));
    }
    if cursor != packet.len() {
        return Err(());
    }
    Ok(Query {
        id,
        flags,
        qname,
        qtype,
        qclass,
        question,
        edns_size,
    })
}

fn decode_name(packet: &[u8], start: usize) -> Result<(String, usize), ()> {
    if start >= packet.len() {
        return Err(());
    }
    let mut cursor = start;
    let mut next = None;
    let mut labels = Vec::new();
    let mut visited = HashSet::new();
    let mut jumps = 0;
    let mut wire_length = 1usize;
    loop {
        let length = *packet.get(cursor).ok_or(())?;
        if length & 0xc0 == 0xc0 {
            let second = *packet.get(cursor + 1).ok_or(())?;
            let target = usize::from(u16::from_be_bytes([length & 0x3f, second]));
            if target >= packet.len() || !visited.insert(target) || jumps >= MAX_NAME_POINTERS {
                return Err(());
            }
            next.get_or_insert(cursor + 2);
            cursor = target;
            jumps += 1;
            continue;
        }
        if length & 0xc0 != 0 {
            return Err(());
        }
        cursor += 1;
        if length == 0 {
            let name = labels.join(".").to_ascii_lowercase();
            return Ok((name, next.unwrap_or(cursor)));
        }
        let length = usize::from(length);
        wire_length = wire_length.checked_add(length + 1).ok_or(())?;
        if wire_length > 255 || length > 63 {
            return Err(());
        }
        let end = cursor.checked_add(length).ok_or(())?;
        let label = packet.get(cursor..end).ok_or(())?;
        if !label
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(());
        }
        labels.push(std::str::from_utf8(label).map_err(|_| ())?.to_string());
        cursor = end;
    }
}

fn build_response(
    query: &Query,
    transport: Transport,
    rcode: u8,
    answers: Vec<Record>,
    authority: Vec<Record>,
    authoritative: bool,
) -> (Vec<u8>, usize) {
    let mut output = vec![0u8; HEADER_LEN];
    output[..2].copy_from_slice(&query.id.to_be_bytes());
    let mut flags = 0x8000 | (query.flags & 0x7900) | u16::from(rcode & 0x0f);
    if authoritative {
        flags |= 0x0400;
    }
    output[2..4].copy_from_slice(&flags.to_be_bytes());
    output[4..6].copy_from_slice(&u16::from(!query.question.is_empty()).to_be_bytes());
    output.extend_from_slice(&query.question);

    let max_size = match transport {
        Transport::Tcp => MAX_DNS_MESSAGE,
        Transport::Udp => {
            usize::from(query.edns_size.unwrap_or(512)).min(usize::from(UDP_MAX_SIZE))
        }
    };
    let mut answer_count = 0u16;
    let mut authority_count = 0u16;
    let mut additional_count = 0u16;
    let mut truncated = false;
    for record in answers {
        let mut encoded = Vec::new();
        record.encode(&mut encoded);
        if output.len() + encoded.len() > max_size {
            truncated = true;
            break;
        }
        output.extend_from_slice(&encoded);
        answer_count += 1;
    }
    if !truncated {
        for record in authority {
            let mut encoded = Vec::new();
            record.encode(&mut encoded);
            if output.len() + encoded.len() > max_size {
                truncated = true;
                break;
            }
            output.extend_from_slice(&encoded);
            authority_count += 1;
        }
    }
    if query.edns_size.is_some() {
        let opt_size = 11;
        if output.len() + opt_size <= max_size {
            output.push(0);
            output.extend_from_slice(&TYPE_OPT.to_be_bytes());
            output.extend_from_slice(&UDP_MAX_SIZE.to_be_bytes());
            output.extend_from_slice(&0u32.to_be_bytes());
            output.extend_from_slice(&0u16.to_be_bytes());
            additional_count = 1;
        }
    }
    if truncated {
        flags |= 0x0200;
        output[2..4].copy_from_slice(&flags.to_be_bytes());
    }
    output[6..8].copy_from_slice(&answer_count.to_be_bytes());
    output[8..10].copy_from_slice(&authority_count.to_be_bytes());
    output[10..12].copy_from_slice(&additional_count.to_be_bytes());
    (output, usize::from(answer_count))
}

fn encode_name(name: &str, output: &mut Vec<u8>) {
    for label in name.split('.').filter(|label| !label.is_empty()) {
        let bytes = label.as_bytes();
        if bytes.len() > 63 {
            return;
        }
        output.push(u8::try_from(bytes.len()).unwrap_or(0));
        output.extend_from_slice(bytes);
    }
    output.push(0);
}

fn encode_txt(chunks: &[&str]) -> Vec<u8> {
    let mut data = Vec::new();
    for chunk in chunks {
        let bytes = chunk.as_bytes();
        for part in bytes.chunks(255) {
            data.push(u8::try_from(part.len()).unwrap_or(255));
            data.extend_from_slice(part);
        }
    }
    data
}

fn read_u16(packet: &[u8], offset: usize) -> Result<u16, ()> {
    let bytes = packet.get(offset..offset + 2).ok_or(())?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u32(packet: &[u8], offset: usize) -> Result<u32, ()> {
    let bytes = packet.get(offset..offset + 4).ok_or(())?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn rcode_name(rcode: u8) -> &'static str {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "UNKNOWN",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use tokio::io::AsyncReadExt;

    fn zone() -> Zone {
        Zone::new(
            "example.test",
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            "ubuntu",
            "Ubuntu",
            "24.04",
        )
    }

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        query_with_class(name, qtype, CLASS_IN, false)
    }

    fn query_with_class(name: &str, qtype: u16, qclass: u16, edns: bool) -> Vec<u8> {
        let mut packet = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, u8::from(edns)];
        encode_name(name, &mut packet);
        packet.extend_from_slice(&qtype.to_be_bytes());
        packet.extend_from_slice(&qclass.to_be_bytes());
        if edns {
            packet.push(0);
            packet.extend_from_slice(&TYPE_OPT.to_be_bytes());
            packet.extend_from_slice(&4096u16.to_be_bytes());
            packet.extend_from_slice(&0u32.to_be_bytes());
            packet.extend_from_slice(&0u16.to_be_bytes());
        }
        packet
    }

    fn answer(packet: &[u8], zone: &Zone) -> Vec<u8> {
        process_message(packet, zone, Transport::Udp)
            .response
            .expect("parseable query should receive a response")
    }

    fn assert_well_formed_opt_response(packet: &[u8]) {
        let question_count = usize::from(read_u16(packet, 4).unwrap());
        let counts = [
            usize::from(read_u16(packet, 6).unwrap()),
            usize::from(read_u16(packet, 8).unwrap()),
            usize::from(read_u16(packet, 10).unwrap()),
        ];
        let mut cursor = HEADER_LEN;
        for _ in 0..question_count {
            let (_, end) = decode_name(packet, cursor).unwrap();
            cursor = end + 4;
        }

        let mut opt = None;
        for (section, count) in counts.into_iter().enumerate() {
            for _ in 0..count {
                let record_start = cursor;
                let (_, name_end) = decode_name(packet, cursor).unwrap();
                let rr_type = read_u16(packet, name_end).unwrap();
                let class = read_u16(packet, name_end + 2).unwrap();
                let ttl = read_u32(packet, name_end + 4).unwrap();
                let rdlength = usize::from(read_u16(packet, name_end + 8).unwrap());
                cursor = name_end + 10 + rdlength;
                assert!(cursor <= packet.len());
                if section == 2 && rr_type == TYPE_OPT {
                    opt = Some((record_start, cursor, class, ttl, rdlength));
                }
            }
        }

        assert_eq!(cursor, packet.len(), "DNS response has trailing bytes");
        let (start, end, payload_size, ttl, rdlength) = opt.expect("additional OPT record");
        assert_eq!(end - start, 11);
        assert_eq!(payload_size, 1232);
        assert_eq!(ttl, 0);
        assert_eq!(rdlength, 0);
    }

    fn rdata(packet: &[u8], section_index: usize) -> &[u8] {
        let (owner, mut cursor) = decode_name(packet, HEADER_LEN).unwrap();
        assert!(!owner.is_empty());
        cursor += 4;
        for _ in 0..section_index {
            let (_, end) = decode_name(packet, cursor).unwrap();
            cursor = end + 8;
            let length = usize::from(read_u16(packet, cursor).unwrap());
            cursor += 2 + length;
        }
        let (_, end) = decode_name(packet, cursor).unwrap();
        cursor = end + 8;
        let length = usize::from(read_u16(packet, cursor).unwrap());
        &packet[cursor + 2..cursor + 2 + length]
    }

    #[test]
    fn serves_fake_a_mx_txt_and_soa_records() {
        let zone = zone();
        let a = answer(&query("www.example.test", TYPE_A), &zone);
        assert_eq!(u16::from_be_bytes([a[6], a[7]]), 1);
        assert_eq!(rdata(&a, 0), zone.public_ip.octets());

        for (name, qtype) in [
            ("example.test", TYPE_MX),
            ("example.test", TYPE_TXT),
            ("example.test", TYPE_SOA),
        ] {
            let response = answer(&query(name, qtype), &zone);
            assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x000f, 0);
            let expected = if qtype == TYPE_TXT { 2 } else { 1 };
            assert_eq!(u16::from_be_bytes([response[6], response[7]]), expected);
        }
        let txt = answer(&query("example.test", TYPE_TXT), &zone);
        assert!(rdata(&txt, 0).windows(3).any(|window| window == b"spf"));
    }

    #[test]
    fn unknown_in_zone_name_is_nxdomain_with_soa_authority() {
        let response = answer(&query("missing.example.test", TYPE_A), &zone());
        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x000f, 3);
        assert_eq!(u16::from_be_bytes([response[8], response[9]]), 1);
    }

    #[test]
    fn out_of_zone_is_refused_without_recursion() {
        let response = answer(&query("example.org", TYPE_A), &zone());
        let flags = u16::from_be_bytes([response[2], response[3]]);
        assert_eq!(flags & 0x000f, 5);
        assert_eq!(flags & 0x0080, 0);
        assert_eq!(flags & 0x0400, 0);
    }

    #[test]
    fn edns_opt_record_is_well_formed_for_answers_and_refusals() {
        let zone = zone();
        for (name, expected_rcode, expected_answers) in
            [("www.example.test", 0, 1), ("dreamhost.com", 5, 0)]
        {
            let request = query_with_class(name, TYPE_A, CLASS_IN, true);
            let response = answer(&request, &zone);
            assert_eq!(read_u16(&response, 2).unwrap() & 0x000f, expected_rcode);
            assert_eq!(read_u16(&response, 6).unwrap(), expected_answers);
            assert_well_formed_opt_response(&response);
        }
    }

    #[test]
    fn any_returns_a_minimal_hinfo_record() {
        let response = answer(&query("example.test", TYPE_ANY), &zone());
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
        let (_, question_end) = decode_name(&response, HEADER_LEN).unwrap();
        let (_, answer_start) = decode_name(&response, question_end + 4).unwrap();
        assert_eq!(read_u16(&response, answer_start).unwrap(), TYPE_HINFO);
        assert!(response.windows(7).any(|window| window == b"RFC8482"));
    }

    #[test]
    fn version_bind_is_persona_specific_and_routeros_refuses_it() {
        let request = query_with_class("version.bind", TYPE_TXT, CLASS_CH, false);
        let response = process_message(&request, &zone(), Transport::Udp)
            .response
            .unwrap();
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
        assert!(response.windows(4).any(|window| window == b"BIND"));

        let routeros = Zone::new(
            "example.test",
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            "routeros",
            "MikroTik",
            "7.16",
        );
        let response = answer(&request, &routeros);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
    }

    #[test]
    fn udp_truncates_to_512_and_honors_edns_cap() {
        let query = parse_message(&query("example.test", TYPE_A)).unwrap();
        let huge = Record::new("example.test", TYPE_TXT, CLASS_IN, 300, vec![b'x'; 2000]);
        let (response, answers) = build_response(
            &query,
            Transport::Udp,
            0,
            vec![huge.clone()],
            Vec::new(),
            true,
        );
        assert!(u16::from_be_bytes([response[2], response[3]]) & 0x0200 != 0);
        assert_eq!(answers, 0);
        assert!(response.len() <= 512);

        let edns_query =
            parse_message(&query_with_class("example.test", TYPE_A, CLASS_IN, true)).unwrap();
        let (response, _) =
            build_response(&edns_query, Transport::Udp, 0, vec![huge], Vec::new(), true);
        assert!(response.len() <= usize::from(UDP_MAX_SIZE));
        assert_ne!(u16::from_be_bytes([response[2], response[3]]) & 0x0200, 0);
        assert_eq!(u16::from_be_bytes([response[10], response[11]]), 1);
    }

    #[test]
    fn compression_pointer_loop_and_malformed_short_queries_are_rejected_safely() {
        let mut looped = vec![
            0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1,
        ];
        assert!(parse_message(&looped).is_err());
        looped.truncate(3);
        let malformed = process_message(&looped, &zone(), Transport::Udp);
        assert!(malformed.response.is_none());
        assert!(malformed.log.is_some());
        looped.resize(12, 0);
        let response = process_message(&looped, &zone(), Transport::Udp)
            .response
            .unwrap();
        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x000f, 1);
    }

    #[test]
    fn unsupported_opcode_is_notimp_and_is_echoed() {
        let mut request = query("example.test", TYPE_A);
        request[2] |= 0x08;
        let response = answer(&request, &zone());
        let flags = u16::from_be_bytes([response[2], response[3]]);
        assert_eq!(flags & 0x7800, 0x0800);
        assert_eq!(flags & 0x000f, 4);
    }

    #[test]
    fn axfr_is_only_answered_over_tcp_and_rate_limiter_is_bounded() {
        let zone = zone();
        let request = query("example.test", TYPE_AXFR);
        assert_eq!(
            u16::from_be_bytes(
                process_message(&request, &zone, Transport::Udp)
                    .response
                    .unwrap()[2..4]
                    .try_into()
                    .unwrap()
            ) & 0x000f,
            5
        );
        let response = process_message(&request, &zone, Transport::Tcp)
            .response
            .unwrap();
        assert!(u16::from_be_bytes([response[6], response[7]]) > 2);

        let mut limiter = UdpRateLimiter::default();
        let now = Instant::now();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        for _ in 0..10 {
            assert!(limiter.admit(ip, now));
        }
        assert!(!limiter.admit(ip, now));
        assert!(limiter.admit(ip, now + Duration::from_secs(2)));
        for index in 0..MAX_RATE_LIMIT_IPS + 2 {
            let ip = IpAddr::V4(Ipv4Addr::from(index as u32));
            let _ = limiter.admit(ip, now);
        }
        assert!(limiter.buckets.len() <= MAX_RATE_LIMIT_IPS);
    }

    #[tokio::test]
    async fn axfr_tcp_framing_round_trips_over_duplex_stream() {
        let (mut client, server) = tokio::io::duplex(16 * 1024);
        let settings = Settings::new(
            zone(),
            EventLogger::discard(crate::config::LogFormat::Vector),
        );
        let peer: SocketAddr = "192.0.2.1:53000".parse().unwrap();
        let task = tokio::spawn(handle_tcp_connection(server, peer, settings));
        let request = query("example.test", TYPE_AXFR);
        client
            .write_all(&(request.len() as u16).to_be_bytes())
            .await
            .unwrap();
        client.write_all(&request).await.unwrap();
        let length = client.read_u16().await.unwrap() as usize;
        let mut response = vec![0u8; length];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 21);
        drop(client);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn real_udp_socket_answers_authoritatively() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let settings = Settings::new(
            zone(),
            EventLogger::discard(crate::config::LogFormat::Vector),
        );
        let task = tokio::spawn(serve_udp(socket, settings));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&query("www.example.test", TYPE_A), address)
            .await
            .unwrap();
        let mut response = [0u8; 512];
        let (length, _) = timeout(IO_TIMEOUT, client.recv_from(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            u16::from_be_bytes([response[2], response[3]]) & 0x0400,
            0x0400
        );
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
        assert!(length > HEADER_LEN);
        task.abort();
    }

    #[tokio::test]
    async fn port_zero_binds_udp_and_tcp_to_the_same_port() {
        let address: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (udp, tcp) = bind(address).await.unwrap();
        assert_eq!(
            udp.local_addr().unwrap().port(),
            tcp.local_addr().unwrap().port()
        );
    }
}
