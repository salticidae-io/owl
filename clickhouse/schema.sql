CREATE DATABASE IF NOT EXISTS owl;

CREATE TABLE IF NOT EXISTS owl.events
(
    timestamp DateTime64(3, 'UTC'),
    host LowCardinality(String),
    service LowCardinality(String),
    event_type LowCardinality(String),
    message String,
    src_ip String,
    src_ip_v6 IPv6 MATERIALIZED toIPv6OrDefault(src_ip),
    src_port UInt16,
    username String,

    password String,
    accepted Nullable(Bool),
    fingerprint String,
    key_algorithm String,

    command String,
    command_mode LowCardinality(String),
    cwd String,
    exit_status UInt32,
    channel String,

    `database` String,
    plugin String,
    client_attrs Map(String, String),
    auth_response String,
    cracked_password Nullable(String),
    query String,

    method String,
    path String,
    headers Map(String, String),
    header_list Array(Tuple(name String, value String)),
    header_count UInt64,
    tls Bool,
    sni String,
    status UInt16,
    user_agent String,
    body_length UInt64,
    body_sha256 String,
    content_type String,
    body String,
    body_base64 String,
    form String
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(timestamp)
ORDER BY (service, event_type, timestamp);

-- Optional retention policy; uncomment and choose an appropriate duration.
-- ALTER TABLE owl.events MODIFY TTL timestamp + INTERVAL 90 DAY;