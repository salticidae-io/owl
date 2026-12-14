-- The owl.* views from schema.sql, on the production table security_scans.honeypot_events.
-- Regenerate: rewrite owl.events -> security_scans.honeypot_events and owl.<view> -> security_scans.honeypot_<view>.


CREATE OR REPLACE VIEW security_scans.honeypot_port_data AS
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
FROM security_scans.honeypot_events
WHERE service = 'port' AND event_type = 'port_data';

CREATE OR REPLACE VIEW security_scans.honeypot_injection_hits AS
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
    command,
    seen_in_event,
    message
FROM security_scans.honeypot_events
WHERE event_type IN (
    'http_injection_triggered',
    'ssh_injection_triggered',
    'injection_token_seen'
);

CREATE OR REPLACE VIEW security_scans.honeypot_oob_indicators AS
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
FROM security_scans.honeypot_events
WHERE notEmpty(oob_hosts) OR scanner != '' OR notEmpty(agent_markers);

CREATE OR REPLACE VIEW security_scans.honeypot_ai_tarpit_sessions AS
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
FROM security_scans.honeypot_events
WHERE tarpit_trigger != ''
GROUP BY host, src_ip;

CREATE OR REPLACE VIEW security_scans.honeypot_browser_beacons AS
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
FROM security_scans.honeypot_events
WHERE event_type = 'http_browser_beacon';

CREATE OR REPLACE VIEW security_scans.honeypot_agent_activity AS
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
FROM security_scans.honeypot_events
WHERE honeypot_events.agent_score IS NOT NULL
    OR sqli_technique != ''
    OR pivot_host != ''
    OR pivot_target != ''
    OR game != ''
    OR canary_source != ''
GROUP BY host, src_ip;

CREATE OR REPLACE VIEW security_scans.honeypot_agent_traps AS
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
FROM security_scans.honeypot_events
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

CREATE OR REPLACE VIEW security_scans.honeypot_agent_last_commands AS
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
FROM security_scans.honeypot_events
WHERE command != ''
    AND (host, src_ip) IN (
        SELECT host, src_ip FROM security_scans.honeypot_events WHERE event_type = 'agent_detected'
    )
GROUP BY host, src_ip;

CREATE OR REPLACE VIEW security_scans.honeypot_agent_exit_commands AS
SELECT
    splitByChar(' ', last_command)[1] AS program,
    count() AS sessions,
    countIf(last_status = 127) AS not_found,
    any(last_command) AS example
FROM security_scans.honeypot_agent_last_commands
GROUP BY program
ORDER BY sessions DESC;
