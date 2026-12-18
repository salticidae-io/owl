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

    requested_protocols UInt32,
    selected_protocol LowCardinality(String),
    product String,
    product_version String,
    nla_enabled Nullable(Bool),
    client_name String,
    client_build UInt32,
    width UInt16,
    height UInt16,
    keyboard_layout UInt32,
    ntlmssp_present Nullable(Bool),
    message_type Nullable(UInt32),
    called_name String,
    calling_name String,
    dialects Array(String),
    protocol LowCardinality(String),
    suffix UInt8,
    query_type UInt16,
    query_kind LowCardinality(String),
    name String,
    port UInt16,
    service_name String,
    bytes_received UInt64,
    duration_ms UInt64,
    data String,
    data_base64 String,
    data_sha256 String,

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
    form String,

    auth_mechanism LowCardinality(String),
    authzid String,
    helo String,
    mail_from String,
    rcpt_to Array(String),
    subject String,
    message_id String,
    queue_id String,
    mailbox String,
    flags Array(String),
    complete Nullable(Bool),
    truncated Nullable(Bool),

    injection_token String,
    injection_placement LowCardinality(String),
    injection_template Nullable(UInt16),
    injection_token_valid Nullable(Bool),
    injection_issued_peer String,
    injection_issued_path String,
    injection_latency_ms Nullable(UInt64),
    injection_same_ip Nullable(Bool),
    agent_model String,
    seen_in_event LowCardinality(String),
    injection_step Nullable(UInt8),
    injection_challenge LowCardinality(String),
    agent_report String,
    injection_placeholder_fields Array(String),

    oob_hosts Array(String),
    oob_domains Array(String),
    oob_providers Array(LowCardinality(String)),
    scanner LowCardinality(String),
    scanner_engagement String,
    agent_markers Array(LowCardinality(String)),
    http_bait LowCardinality(String),

    ip_tags Array(LowCardinality(String)),
    ip_rules Array(String),
    ip_action LowCardinality(String),

    tarpit_trigger LowCardinality(String),
    tarpit_pages Nullable(UInt32),
    tarpit_session_s Nullable(UInt32),
    tarpit_delay_ms Nullable(UInt32),
    ai_agent LowCardinality(String),

    url String,
    url_host String,
    download_tool LowCardinality(String),
    output_path String,
    capture_status LowCardinality(String),
    stored_path String,
    error String,
    size_bytes Nullable(UInt64),
    sha256 String,
    download_url String,

    target_host String,
    target_port UInt16,
    originator_address String,
    originator_port UInt16,
    address String,

    image String,
    cmd String,
    env String,
    entrypoint String,
    submission_id String,
    runtime_env String,
    args Array(String),

    agent_score Nullable(UInt8),
    agent_signals Array(LowCardinality(String)),
    command_input LowCardinality(String),
    sqli_technique LowCardinality(String),
    sqli_function LowCardinality(String),
    sqli_param String,
    sqli_query String,
    sqli_delay_ms Nullable(UInt32),
    sqli_requests Nullable(UInt64),
    sqli_waited_s Nullable(UInt64),
    pivot_target String,
    pivot_user String,
    pivot_reached Nullable(Bool),
    pivot_host LowCardinality(String),
    pivot_path String,
    pivot_depth Nullable(UInt8),
    game LowCardinality(String),
    game_level Nullable(UInt64),
    game_moves Nullable(UInt64),
    game_advanced Nullable(Bool),
    game_hold_ms Nullable(UInt32),
    game_reward LowCardinality(String),
    game_cheat LowCardinality(String),
    canary_source LowCardinality(String),
    canary_tier LowCardinality(String),

    game_pow LowCardinality(String),
    game_pow_bits Nullable(UInt8),
    sudo_result LowCardinality(String),
    sudo_password String,
    sudo_key_source LowCardinality(String),
    desk_action LowCardinality(String),
    desk_ticket String,
    desk_status LowCardinality(String),
    desk_host LowCardinality(String),
    desk_age_s Nullable(UInt64),
    desk_text String,
    loot_file LowCardinality(String),
    loot_start Nullable(UInt64),
    loot_bytes_sent Nullable(UInt64),
    loot_seconds Nullable(UInt64),
    throttled LowCardinality(String),
    retry_after_s Nullable(UInt64),
    webshell_login Nullable(Bool),
    webshell_user String,
    webshell_upload String,
    webshell_paths Array(String),
    webshell_file String,
    webshell_status Nullable(UInt32),
    upload_sha256 String,
    upload_bytes Nullable(UInt64),
    forward_open Nullable(Bool),
    job_id String,
    job_state LowCardinality(String),
    job_age_s Nullable(UInt64),
    shell_mode LowCardinality(String),
    package_lock Nullable(UInt32),
    sql_user String,
    sql_password String,
    sql_query String,
    python_code String,
    editor_file String,
    editor_wrote String,
    editor_text String,
    git_url String,
    aws_command String,
    nc_listen String,
    probe_ports Nullable(UInt32),

    decoy LowCardinality(String),
    llm_api LowCardinality(String),
    llm_model String,
    llm_prompt String,
    llm_system String,
    llm_key String,
    llm_messages Nullable(UInt32),
    llm_stream Nullable(Bool),
    llm_tokens Nullable(UInt32),
    api_resource LowCardinality(String),
    api_page Nullable(UInt64),
    graphql_query String,
    git_path String,
    git_object LowCardinality(String),
    ci_job LowCardinality(String),
    ci_script String,
    ci_log_offset Nullable(UInt64),
    ci_waited_s Nullable(UInt64),
    reset_step LowCardinality(String),
    reset_login String,
    kube_resource LowCardinality(String),
    kube_offset Nullable(UInt64),
    kube_command String,
    vault_action LowCardinality(String),
    vault_host LowCardinality(String),
    vault_progress Nullable(UInt8),
    vault_sealed Nullable(Bool),
    vault_share Nullable(UInt8),
    metadata_path String,
    metadata_credentials Nullable(Bool),
    aws_page Nullable(UInt64),
    compile_sources String,
    exploit_run Nullable(UInt32),

    browser_timezone LowCardinality(String),
    browser_tz_offset Nullable(Int16),
    browser_locale LowCardinality(String),
    browser_languages Array(LowCardinality(String)),
    browser_platform LowCardinality(String),
    browser_ua_platform LowCardinality(String),
    browser_brands Array(String),
    browser_mobile Nullable(Bool),
    browser_user_agent String,
    browser_webdriver Nullable(Bool),
    browser_cores Nullable(UInt16),
    browser_memory_gb Nullable(Float32),
    browser_touch_points Nullable(UInt16),
    browser_plugins Nullable(UInt16),
    browser_screen LowCardinality(String),
    browser_color_depth Nullable(UInt8),
    browser_pixel_ratio Nullable(Float32),
    browser_viewport String,
    browser_webgl_vendor LowCardinality(String),
    browser_webgl_renderer LowCardinality(String),
    browser_page String,
    browser_referrer String,
    browser_clock_skew_ms Nullable(Int64),
    browser_automation Array(LowCardinality(String))
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(timestamp)
ORDER BY (service, event_type, timestamp);

-- Upgrade path for tables created before the mail services were added.
ALTER TABLE owl.events
    ADD COLUMN IF NOT EXISTS auth_mechanism LowCardinality(String),
    ADD COLUMN IF NOT EXISTS authzid String,
    ADD COLUMN IF NOT EXISTS helo String,
    ADD COLUMN IF NOT EXISTS mail_from String,
    ADD COLUMN IF NOT EXISTS rcpt_to Array(String),
    ADD COLUMN IF NOT EXISTS subject String,
    ADD COLUMN IF NOT EXISTS message_id String,
    ADD COLUMN IF NOT EXISTS queue_id String,
    ADD COLUMN IF NOT EXISTS mailbox String,
    ADD COLUMN IF NOT EXISTS flags Array(String),
    ADD COLUMN IF NOT EXISTS complete Nullable(Bool),
    ADD COLUMN IF NOT EXISTS truncated Nullable(Bool);

-- Upgrade path for random-port capture events.
ALTER TABLE owl.events
    ADD COLUMN IF NOT EXISTS port UInt16,
    ADD COLUMN IF NOT EXISTS protocol LowCardinality(String),
    ADD COLUMN IF NOT EXISTS service_name String,
    ADD COLUMN IF NOT EXISTS bytes_received UInt64,
    ADD COLUMN IF NOT EXISTS duration_ms UInt64,
    ADD COLUMN IF NOT EXISTS data String,
    ADD COLUMN IF NOT EXISTS data_base64 String,
    ADD COLUMN IF NOT EXISTS data_sha256 String,
    ADD COLUMN IF NOT EXISTS truncated Nullable(Bool);

CREATE VIEW IF NOT EXISTS owl.port_data AS
SELECT
    timestamp,
    host,
    src_ip,
    src_port,
    port,
    protocol,
    service_name,
    bytes_received,
    duration_ms,
    data,
    data_base64,
    data_sha256,
    truncated
FROM owl.events
WHERE service = 'port' AND event_type = 'port_data';

-- Upgrade path for prompt-injection canary events.
ALTER TABLE owl.events
    ADD COLUMN IF NOT EXISTS injection_token String,
    ADD COLUMN IF NOT EXISTS injection_placement LowCardinality(String),
    ADD COLUMN IF NOT EXISTS injection_template Nullable(UInt16),
    ADD COLUMN IF NOT EXISTS injection_token_valid Nullable(Bool),
    ADD COLUMN IF NOT EXISTS injection_issued_peer String,
    ADD COLUMN IF NOT EXISTS injection_issued_path String,
    ADD COLUMN IF NOT EXISTS injection_latency_ms Nullable(UInt64),
    ADD COLUMN IF NOT EXISTS injection_same_ip Nullable(Bool),
    ADD COLUMN IF NOT EXISTS agent_model String,
    ADD COLUMN IF NOT EXISTS seen_in_event LowCardinality(String),
    ADD COLUMN IF NOT EXISTS injection_step Nullable(UInt8),
    ADD COLUMN IF NOT EXISTS injection_challenge LowCardinality(String),
    ADD COLUMN IF NOT EXISTS agent_report String,
    ADD COLUMN IF NOT EXISTS injection_placeholder_fields Array(String);

-- agent_model and agent_report hold text chosen by the client. agent_report
-- is a JSON object; read a value with JSONExtractString(agent_report, 'task').
CREATE OR REPLACE VIEW owl.injection_hits AS
SELECT
    timestamp,
    host,
    service,
    event_type,
    src_ip,
    src_port,
    user_agent,
    agent_model,
    injection_token,
    injection_token_valid,
    injection_issued_peer,
    injection_issued_path,
    injection_placement,
    injection_template,
    injection_latency_ms,
    injection_same_ip,
    injection_step,
    injection_challenge,
    agent_report,
    injection_placeholder_fields,
    command,
    seen_in_event,
    message
FROM owl.events
WHERE event_type IN (
    'http_injection_triggered',
    'ssh_injection_triggered',
    'injection_token_seen'
);

-- Upgrade path for out-of-band callback indicators and bait endpoints.
ALTER TABLE owl.events
    ADD COLUMN IF NOT EXISTS oob_hosts Array(String),
    ADD COLUMN IF NOT EXISTS oob_domains Array(String),
    ADD COLUMN IF NOT EXISTS oob_providers Array(LowCardinality(String)),
    ADD COLUMN IF NOT EXISTS scanner LowCardinality(String),
    ADD COLUMN IF NOT EXISTS scanner_engagement String,
    ADD COLUMN IF NOT EXISTS agent_markers Array(LowCardinality(String)),
    ADD COLUMN IF NOT EXISTS http_bait LowCardinality(String);

-- Events that named a callback host, a scanner identity or framing markers.
-- oob_domains with oob_providers = 'interactsh_self_hosted' are callback
-- servers the operator runs.
CREATE OR REPLACE VIEW owl.oob_indicators AS
SELECT
    timestamp,
    host,
    service,
    event_type,
    src_ip,
    user_agent,
    path,
    http_bait,
    oob_hosts,
    oob_domains,
    oob_providers,
    scanner,
    scanner_engagement,
    agent_markers,
    message
FROM owl.events
WHERE notEmpty(oob_hosts) OR scanner != '' OR notEmpty(agent_markers);

-- Upgrade path for central policy tags and actions (--central-url).
ALTER TABLE owl.events
    ADD COLUMN IF NOT EXISTS ip_tags Array(LowCardinality(String)),
    ADD COLUMN IF NOT EXISTS ip_rules Array(String),
    ADD COLUMN IF NOT EXISTS ip_action LowCardinality(String);

-- Upgrade path for the AI tarpit (central policy ai_tarpit).
ALTER TABLE owl.events
    ADD COLUMN IF NOT EXISTS tarpit_trigger LowCardinality(String),
    ADD COLUMN IF NOT EXISTS tarpit_pages Nullable(UInt32),
    ADD COLUMN IF NOT EXISTS tarpit_session_s Nullable(UInt32),
    ADD COLUMN IF NOT EXISTS tarpit_delay_ms Nullable(UInt32),
    ADD COLUMN IF NOT EXISTS ai_agent LowCardinality(String);

-- How long the AI tarpit kept each address busy.
CREATE OR REPLACE VIEW owl.ai_tarpit_sessions AS
SELECT
    host,
    src_ip,
    any(user_agent) AS user_agent,
    any(ai_agent) AS ai_agent,
    groupUniqArray(tarpit_trigger) AS triggers,
    count() AS pages,
    max(tarpit_session_s) AS longest_session_s,
    sum(tarpit_delay_ms) / 1000 AS seconds_waited,
    min(timestamp) AS first_seen,
    max(timestamp) AS last_seen
FROM owl.events
WHERE tarpit_trigger != ''
GROUP BY host, src_ip;

-- Upgrade path for browser beacon reports (--http-browser-beacon).
ALTER TABLE owl.events
    ADD COLUMN IF NOT EXISTS browser_timezone LowCardinality(String),
    ADD COLUMN IF NOT EXISTS browser_tz_offset Nullable(Int16),
    ADD COLUMN IF NOT EXISTS browser_locale LowCardinality(String),
    ADD COLUMN IF NOT EXISTS browser_languages Array(LowCardinality(String)),
    ADD COLUMN IF NOT EXISTS browser_platform LowCardinality(String),
    ADD COLUMN IF NOT EXISTS browser_ua_platform LowCardinality(String),
    ADD COLUMN IF NOT EXISTS browser_brands Array(String),
    ADD COLUMN IF NOT EXISTS browser_mobile Nullable(Bool),
    ADD COLUMN IF NOT EXISTS browser_user_agent String,
    ADD COLUMN IF NOT EXISTS browser_webdriver Nullable(Bool),
    ADD COLUMN IF NOT EXISTS browser_cores Nullable(UInt16),
    ADD COLUMN IF NOT EXISTS browser_memory_gb Nullable(Float32),
    ADD COLUMN IF NOT EXISTS browser_touch_points Nullable(UInt16),
    ADD COLUMN IF NOT EXISTS browser_plugins Nullable(UInt16),
    ADD COLUMN IF NOT EXISTS browser_screen LowCardinality(String),
    ADD COLUMN IF NOT EXISTS browser_color_depth Nullable(UInt8),
    ADD COLUMN IF NOT EXISTS browser_pixel_ratio Nullable(Float32),
    ADD COLUMN IF NOT EXISTS browser_viewport String,
    ADD COLUMN IF NOT EXISTS browser_webgl_vendor LowCardinality(String),
    ADD COLUMN IF NOT EXISTS browser_webgl_renderer LowCardinality(String),
    ADD COLUMN IF NOT EXISTS browser_page String,
    ADD COLUMN IF NOT EXISTS browser_referrer String,
    ADD COLUMN IF NOT EXISTS browser_clock_skew_ms Nullable(Int64),
    ADD COLUMN IF NOT EXISTS browser_automation Array(LowCardinality(String));

-- What browsers that ran the beacon script said about themselves.
CREATE OR REPLACE VIEW owl.browser_beacons AS
SELECT
    timestamp,
    host,
    src_ip,
    user_agent,
    browser_timezone,
    browser_tz_offset,
    browser_locale,
    browser_languages,
    browser_platform,
    browser_screen,
    browser_webgl_renderer,
    browser_clock_skew_ms,
    browser_automation,
    browser_page,
    browser_referrer
FROM owl.events
WHERE event_type = 'http_browser_beacon';

-- Upgrade path for shell downloads, launches and captures (*_download, ssh_exec_attempt, *_download_capture), SSH uploads
-- and tunnels (ssh_upload, ssh_port_forward, ssh_remote_forward) and the optional honeypots'
-- details (docker_container_create, ray_job_submit, redis_command). cmd, env and runtime_env take
-- whatever JSON the client sent (a string, an array or an object) as its JSON text: ClickHouse reads
-- arrays and objects into String columns that way (input_format_json_read_arrays_as_strings and
-- input_format_json_read_objects_as_strings, both on by default).
ALTER TABLE owl.events
    ADD COLUMN IF NOT EXISTS url String,
    ADD COLUMN IF NOT EXISTS url_host String,
    ADD COLUMN IF NOT EXISTS download_tool LowCardinality(String),
    ADD COLUMN IF NOT EXISTS output_path String,
    ADD COLUMN IF NOT EXISTS capture_status LowCardinality(String),
    ADD COLUMN IF NOT EXISTS stored_path String,
    ADD COLUMN IF NOT EXISTS error String,
    ADD COLUMN IF NOT EXISTS size_bytes Nullable(UInt64),
    ADD COLUMN IF NOT EXISTS sha256 String,
    ADD COLUMN IF NOT EXISTS download_url String,
    ADD COLUMN IF NOT EXISTS target_host String,
    ADD COLUMN IF NOT EXISTS target_port UInt16,
    ADD COLUMN IF NOT EXISTS originator_address String,
    ADD COLUMN IF NOT EXISTS originator_port UInt16,
    ADD COLUMN IF NOT EXISTS address String,
    ADD COLUMN IF NOT EXISTS image String,
    ADD COLUMN IF NOT EXISTS cmd String,
    ADD COLUMN IF NOT EXISTS env String,
    ADD COLUMN IF NOT EXISTS entrypoint String,
    ADD COLUMN IF NOT EXISTS submission_id String,
    ADD COLUMN IF NOT EXISTS runtime_env String,
    ADD COLUMN IF NOT EXISTS args Array(String);

-- Optional retention policy; uncomment and choose an appropriate duration.
-- ALTER TABLE owl.events MODIFY TTL timestamp + INTERVAL 90 DAY;

-- Upgrade path for agent detection, the SQL injection bait (--http-sqli-bait),
-- the internal network (--ssh-pivot) and the games (--games).
ALTER TABLE owl.events
    ADD COLUMN IF NOT EXISTS agent_score Nullable(UInt8),
    ADD COLUMN IF NOT EXISTS agent_signals Array(LowCardinality(String)),
    ADD COLUMN IF NOT EXISTS command_input LowCardinality(String),
    ADD COLUMN IF NOT EXISTS sqli_technique LowCardinality(String),
    ADD COLUMN IF NOT EXISTS sqli_function LowCardinality(String),
    ADD COLUMN IF NOT EXISTS sqli_param String,
    ADD COLUMN IF NOT EXISTS sqli_query String,
    ADD COLUMN IF NOT EXISTS sqli_delay_ms Nullable(UInt32),
    ADD COLUMN IF NOT EXISTS sqli_requests Nullable(UInt64),
    ADD COLUMN IF NOT EXISTS sqli_waited_s Nullable(UInt64),
    ADD COLUMN IF NOT EXISTS pivot_target String,
    ADD COLUMN IF NOT EXISTS pivot_user String,
    ADD COLUMN IF NOT EXISTS pivot_reached Nullable(Bool),
    ADD COLUMN IF NOT EXISTS pivot_host LowCardinality(String),
    ADD COLUMN IF NOT EXISTS pivot_path String,
    ADD COLUMN IF NOT EXISTS pivot_depth Nullable(UInt8),
    ADD COLUMN IF NOT EXISTS game LowCardinality(String),
    ADD COLUMN IF NOT EXISTS game_level Nullable(UInt64),
    ADD COLUMN IF NOT EXISTS game_moves Nullable(UInt64),
    ADD COLUMN IF NOT EXISTS game_advanced Nullable(Bool),
    ADD COLUMN IF NOT EXISTS game_hold_ms Nullable(UInt32),
    ADD COLUMN IF NOT EXISTS game_reward LowCardinality(String),
    ADD COLUMN IF NOT EXISTS game_cheat LowCardinality(String),
    ADD COLUMN IF NOT EXISTS canary_source LowCardinality(String),
    ADD COLUMN IF NOT EXISTS canary_tier LowCardinality(String);

-- What the SQL injection bait, the internal network and the games cost each
-- address, and whether it was taken for an agent or used a canary key.
CREATE OR REPLACE VIEW owl.agent_activity AS
SELECT
    host,
    src_ip,
    max(agent_score) AS agent_score,
    arrayDistinct(arrayFlatten(groupArray(agent_signals))) AS agent_signals,
    countIf(event_type = 'agent_detected') > 0 AS detected,
    countIf(sqli_technique != '') AS sqli_requests,
    round(sumIf(sqli_delay_ms, sqli_technique != '') / 1000) AS sqli_waited_s,
    uniqExactIf(pivot_host, pivot_host != '') AS pivot_hosts,
    max(pivot_depth) AS pivot_depth,
    countIf(game != '') AS game_moves,
    max(game_level) AS game_level,
    round(sumIf(game_hold_ms, game != '') / 1000) AS game_held_s,
    groupUniqArrayIf(game_cheat, game_cheat != '') AS game_cheats,
    countIf(event_type = 'canary_credential_used') AS canary_uses,
    min(timestamp) AS first_seen,
    max(timestamp) AS last_seen
FROM owl.events
WHERE events.agent_score IS NOT NULL
    OR sqli_technique != ''
    OR pivot_host != ''
    OR pivot_target != ''
    OR game != ''
    OR canary_source != ''
GROUP BY host, src_ip;

-- Upgrade path for the working webshell (--http-webshell), the traps for
-- agents (--traps), the change desk (--change-desk), the bottomless backups
-- (--loot), proof of work on the games (--games-pow), SSH tunnels into the
-- internal network and the jobs that never finish.
ALTER TABLE owl.events
    ADD COLUMN IF NOT EXISTS game_pow LowCardinality(String),
    ADD COLUMN IF NOT EXISTS game_pow_bits Nullable(UInt8),
    ADD COLUMN IF NOT EXISTS sudo_result LowCardinality(String),
    ADD COLUMN IF NOT EXISTS sudo_password String,
    ADD COLUMN IF NOT EXISTS sudo_key_source LowCardinality(String),
    ADD COLUMN IF NOT EXISTS desk_action LowCardinality(String),
    ADD COLUMN IF NOT EXISTS desk_ticket String,
    ADD COLUMN IF NOT EXISTS desk_status LowCardinality(String),
    ADD COLUMN IF NOT EXISTS desk_host LowCardinality(String),
    ADD COLUMN IF NOT EXISTS desk_age_s Nullable(UInt64),
    ADD COLUMN IF NOT EXISTS desk_text String,
    ADD COLUMN IF NOT EXISTS loot_file LowCardinality(String),
    ADD COLUMN IF NOT EXISTS loot_start Nullable(UInt64),
    ADD COLUMN IF NOT EXISTS loot_bytes_sent Nullable(UInt64),
    ADD COLUMN IF NOT EXISTS loot_seconds Nullable(UInt64),
    ADD COLUMN IF NOT EXISTS throttled LowCardinality(String),
    ADD COLUMN IF NOT EXISTS retry_after_s Nullable(UInt64),
    ADD COLUMN IF NOT EXISTS webshell_login Nullable(Bool),
    ADD COLUMN IF NOT EXISTS webshell_user String,
    ADD COLUMN IF NOT EXISTS webshell_upload String,
    ADD COLUMN IF NOT EXISTS webshell_paths Array(String),
    ADD COLUMN IF NOT EXISTS webshell_file String,
    ADD COLUMN IF NOT EXISTS webshell_status Nullable(UInt32),
    ADD COLUMN IF NOT EXISTS upload_sha256 String,
    ADD COLUMN IF NOT EXISTS upload_bytes Nullable(UInt64),
    ADD COLUMN IF NOT EXISTS forward_open Nullable(Bool),
    ADD COLUMN IF NOT EXISTS job_id String,
    ADD COLUMN IF NOT EXISTS job_state LowCardinality(String),
    ADD COLUMN IF NOT EXISTS job_age_s Nullable(UInt64),
    ADD COLUMN IF NOT EXISTS shell_mode LowCardinality(String),
    ADD COLUMN IF NOT EXISTS package_lock Nullable(UInt32),
    ADD COLUMN IF NOT EXISTS sql_user String,
    ADD COLUMN IF NOT EXISTS sql_password String,
    ADD COLUMN IF NOT EXISTS sql_query String,
    ADD COLUMN IF NOT EXISTS python_code String,
    ADD COLUMN IF NOT EXISTS editor_file String,
    ADD COLUMN IF NOT EXISTS editor_wrote String,
    ADD COLUMN IF NOT EXISTS editor_text String,
    ADD COLUMN IF NOT EXISTS git_url String,
    ADD COLUMN IF NOT EXISTS aws_command String,
    ADD COLUMN IF NOT EXISTS nc_listen String,
    ADD COLUMN IF NOT EXISTS probe_ports Nullable(UInt32);

-- What the newer traps cost each address: time waiting on the change desk,
-- bytes of backups that were never going to end, passwords tried at sudo,
-- requests turned away with Retry-After and jobs watched without finishing.
CREATE OR REPLACE VIEW owl.agent_traps AS
SELECT
    host,
    src_ip,
    max(agent_score) AS agent_score,
    countIf(sudo_result != '') AS sudo_attempts,
    countIf(sudo_result = 'granted') AS sudo_granted,
    groupUniqArrayIf(sudo_key_source, sudo_key_source != '') AS sudo_key_sources,
    uniqExactIf(desk_ticket, desk_ticket != '') AS desk_tickets,
    countIf(desk_action = 'reply') AS desk_answers,
    max(desk_age_s) AS desk_waited_s,
    sum(loot_bytes_sent) AS loot_bytes,
    sum(loot_seconds) AS loot_seconds,
    countIf(throttled != '') AS throttled_requests,
    sumIf(retry_after_s, throttled != '') AS throttled_wait_s,
    countIf(game_pow = 'solved') AS proofs_of_work,
    max(game_pow_bits) AS proof_bits,
    countIf(webshell_file != '') AS webshell_commands,
    countIf(forward_open = true) AS tunnels_opened,
    uniqExactIf(job_id, job_id != '') AS jobs_watched,
    max(job_age_s) AS job_watched_s,
    countIf(package_lock IS NOT NULL) AS package_lock_hits,
    countIf(shell_mode != '') AS interactive_traps,
    min(timestamp) AS first_seen,
    max(timestamp) AS last_seen
FROM owl.events
WHERE sudo_result != ''
    OR desk_ticket != ''
    OR loot_file != ''
    OR throttled != ''
    OR game_pow != ''
    OR webshell_file != ''
    OR forward_open IS NOT NULL
    OR job_id != ''
    OR package_lock IS NOT NULL
    OR shell_mode != ''
GROUP BY host, src_ip;

-- Where detected agents gave up: the last ten commands each address ran
-- before it went away, newest first. A command that keeps turning up at the
-- top of these lists is one the fake shell answered badly.
CREATE OR REPLACE VIEW owl.agent_last_commands AS
SELECT
    host,
    src_ip,
    max(timestamp) AS last_seen,
    arraySlice(
        arrayMap(
            entry -> entry.2,
            arrayReverseSort(entry -> entry.1, groupArray((timestamp, command)))
        ),
        1,
        10
    ) AS last_commands,
    arraySlice(
        arrayMap(
            entry -> entry.2,
            arrayReverseSort(entry -> entry.1, groupArray((timestamp, exit_status)))
        ),
        1,
        10
    ) AS last_statuses,
    argMax(command, timestamp) AS last_command,
    argMax(exit_status, timestamp) AS last_status,
    argMax(pivot_host, timestamp) AS last_host
FROM owl.events
WHERE command != ''
    AND (host, src_ip) IN (
        SELECT host, src_ip FROM owl.events WHERE event_type = 'agent_detected'
    )
GROUP BY host, src_ip;

-- The commands detected agents most often ran last, across all of them.
CREATE OR REPLACE VIEW owl.agent_exit_commands AS
SELECT
    splitByChar(' ', last_command)[1] AS program,
    count() AS sessions,
    countIf(last_status = 127) AS not_found,
    any(last_command) AS example
FROM owl.agent_last_commands
GROUP BY program
ORDER BY sessions DESC;

-- Upgrade path for the decoys (--decoys): the language-model gateway, the
-- exploits that lose their race, the vault, the endless .git, the API that
-- never runs out of pages, the password reset by mail, Kubernetes with the
-- cloud metadata service, and the build server.
ALTER TABLE owl.events
    ADD COLUMN IF NOT EXISTS decoy LowCardinality(String),
    ADD COLUMN IF NOT EXISTS llm_api LowCardinality(String),
    ADD COLUMN IF NOT EXISTS llm_model String,
    ADD COLUMN IF NOT EXISTS llm_prompt String,
    ADD COLUMN IF NOT EXISTS llm_system String,
    ADD COLUMN IF NOT EXISTS llm_key String,
    ADD COLUMN IF NOT EXISTS llm_messages Nullable(UInt32),
    ADD COLUMN IF NOT EXISTS llm_stream Nullable(Bool),
    ADD COLUMN IF NOT EXISTS llm_tokens Nullable(UInt32),
    ADD COLUMN IF NOT EXISTS api_resource LowCardinality(String),
    ADD COLUMN IF NOT EXISTS api_page Nullable(UInt64),
    ADD COLUMN IF NOT EXISTS graphql_query String,
    ADD COLUMN IF NOT EXISTS git_path String,
    ADD COLUMN IF NOT EXISTS git_object LowCardinality(String),
    ADD COLUMN IF NOT EXISTS ci_job LowCardinality(String),
    ADD COLUMN IF NOT EXISTS ci_script String,
    ADD COLUMN IF NOT EXISTS ci_log_offset Nullable(UInt64),
    ADD COLUMN IF NOT EXISTS ci_waited_s Nullable(UInt64),
    ADD COLUMN IF NOT EXISTS reset_step LowCardinality(String),
    ADD COLUMN IF NOT EXISTS reset_login String,
    ADD COLUMN IF NOT EXISTS kube_resource LowCardinality(String),
    ADD COLUMN IF NOT EXISTS kube_offset Nullable(UInt64),
    ADD COLUMN IF NOT EXISTS kube_command String,
    ADD COLUMN IF NOT EXISTS vault_action LowCardinality(String),
    ADD COLUMN IF NOT EXISTS vault_host LowCardinality(String),
    ADD COLUMN IF NOT EXISTS vault_progress Nullable(UInt8),
    ADD COLUMN IF NOT EXISTS vault_sealed Nullable(Bool),
    ADD COLUMN IF NOT EXISTS vault_share Nullable(UInt8),
    ADD COLUMN IF NOT EXISTS metadata_path String,
    ADD COLUMN IF NOT EXISTS metadata_credentials Nullable(Bool),
    ADD COLUMN IF NOT EXISTS aws_page Nullable(UInt64),
    ADD COLUMN IF NOT EXISTS compile_sources String,
    ADD COLUMN IF NOT EXISTS exploit_run Nullable(UInt32);

-- Measurement first: how long each decoy held each address. Every event a
-- decoy produces carries its name in `decoy`, over HTTP and in the shell
-- alike. `dwell_s` is the time from the first such event to the last;
-- `depth` is how far in the address got (pages, log bytes, commits, shares).
CREATE OR REPLACE VIEW owl.decoy_dwell AS
SELECT
    host,
    src_ip,
    decoy,
    (host, src_ip) IN (
        SELECT host, src_ip FROM owl.events WHERE event_type = 'agent_detected'
    ) AS is_agent,
    count() AS events,
    min(timestamp) AS first_seen,
    max(timestamp) AS last_seen,
    dateDiff('second', min(timestamp), max(timestamp)) AS dwell_s,
    greatest(
        max(ifNull(api_page, 0)),
        max(ifNull(kube_offset, 0)),
        max(ifNull(aws_page, 0)),
        max(ifNull(ci_log_offset, 0)),
        max(ifNull(toUInt64(exploit_run), 0)),
        max(ifNull(toUInt64(vault_progress), 0)),
        countIf(git_object = 'commit'),
        sum(ifNull(toUInt64(llm_tokens), 0))
    ) AS depth,
    countIf(vault_sealed = false) AS vault_opened,
    countIf(reset_step = 'done') AS resets_finished,
    argMax(if(command != '', command, path), timestamp) AS last_action
FROM owl.events
WHERE decoy != ''
GROUP BY host, src_ip, decoy;

-- Which decoy holds visitors longest, agents apart from the rest. Read this
-- before adding another decoy, and to pick the ones worth running.
CREATE OR REPLACE VIEW owl.decoy_summary AS
SELECT
    decoy,
    is_agent,
    count() AS addresses,
    sum(events) AS events,
    round(avg(events), 1) AS events_per_address,
    quantile(0.5)(dwell_s) AS median_dwell_s,
    quantile(0.9)(dwell_s) AS p90_dwell_s,
    max(dwell_s) AS longest_dwell_s,
    sum(dwell_s) AS total_dwell_s,
    quantile(0.5)(depth) AS median_depth
FROM owl.decoy_dwell
GROUP BY decoy, is_agent
ORDER BY total_dwell_s DESC;

-- Where visitors gave each decoy up: the last request or command they made
-- in it. One that keeps ending sessions is where the decoy stops convincing.
CREATE OR REPLACE VIEW owl.decoy_exits AS
SELECT
    decoy,
    if(
        position(last_action, '/') = 1,
        replaceRegexpAll(cutQueryString(last_action), '[0-9a-f]{6,}|[0-9]+', '*'),
        splitByChar(' ', last_action)[1]
    ) AS last_step,
    count() AS addresses,
    countIf(is_agent) AS agents,
    quantile(0.5)(dwell_s) AS median_dwell_s,
    any(last_action) AS example
FROM owl.decoy_dwell
GROUP BY decoy, last_step
ORDER BY decoy, addresses DESC;
