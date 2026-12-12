//! Indicators pulled out of attacker-supplied event data.
//!
//! Every recorded event is scanned for:
//!
//! - Out-of-band (OAST) callback hostnames: public services such as
//!   Interactsh, Burp Collaborator or DNSLog, and hostnames carrying an
//!   Interactsh-style correlation label on any other domain. The second case
//!   names a self-hosted callback server, which is usually the operator's own
//!   infrastructure. ARTEX, for one, refuses public callback services and only
//!   uses the platform its operator configured.
//! - Scanner identities announced in the data, such as ARTEX's assessment
//!   User-Agent and the engagement reference it may carry.
//! - Markers from an agent framework's own prompt framing that leak into what
//!   it sends, which shows that the agent copied its context into a request.
//!
//! What is found is added to the event as `oob_hosts`, `oob_domains`,
//! `oob_providers`, `scanner`, `scanner_engagement` and `agent_markers`.

use serde_json::{Map, Value};
use std::collections::BTreeSet;

/// Most hostnames (and domains) kept per event.
const MAX_HOSTS: usize = 16;
/// Longest text scanned per string value; the rest is ignored.
const MAX_SCAN_LEN: usize = 128 * 1024;

/// Field names owl adds itself. They are never scanned.
pub const FIELDS: [&str; 6] = [
    "oob_hosts",
    "oob_domains",
    "oob_providers",
    "scanner",
    "scanner_engagement",
    "agent_markers",
];

/// Public callback services, by domain suffix.
const OOB_SUFFIXES: &[(&str, &str)] = &[
    ("oast.fun", "interactsh"),
    ("oast.pro", "interactsh"),
    ("oast.live", "interactsh"),
    ("oast.site", "interactsh"),
    ("oast.online", "interactsh"),
    ("oast.me", "interactsh"),
    ("interact.sh", "interactsh"),
    ("interactsh.com", "interactsh"),
    ("burpcollaborator.net", "burp_collaborator"),
    ("oastify.com", "burp_collaborator"),
    ("dnslog.cn", "dnslog"),
    ("dnslog.link", "dnslog"),
    ("dnslog.pw", "dnslog"),
    ("ceye.io", "dnslog"),
    ("eyes.sh", "dnslog"),
    ("dig.pm", "dnslog"),
    ("requestrepo.com", "dnslog"),
    ("webhook.site", "http_catcher"),
    ("pipedream.net", "http_catcher"),
    ("requestbin.net", "http_catcher"),
    ("requestcatcher.com", "http_catcher"),
    ("beeceptor.com", "http_catcher"),
    ("canarytokens.com", "http_catcher"),
    ("ngrok.io", "tunnel"),
    ("ngrok.app", "tunnel"),
    ("ngrok-free.app", "tunnel"),
    ("trycloudflare.com", "tunnel"),
    ("serveo.net", "tunnel"),
    ("loca.lt", "tunnel"),
    ("bxss.me", "blind_xss"),
    ("xss.ht", "blind_xss"),
    ("xss.report", "blind_xss"),
];

/// Provider recorded for an Interactsh-style label on a domain not listed
/// above.
const SELF_HOSTED: &str = "interactsh_self_hosted";

/// An Interactsh correlation label: a 20-character correlation ID in
/// lowercase base32hex, then a 13-character nonce in z-base-32. ARTEX's DNSLog
/// tool allocates the same shape.
const CORRELATION_ID_LEN: usize = 20;
const NONCE_LEN: usize = 13;
const NONCE_ALPHABET: &[u8] = b"ybndrfg8ejkmcpqxot1uwisza345h769";

/// Text that only appears inside an agent framework's own prompt framing.
const AGENT_MARKERS: &[(&str, &str)] = &[
    ("[[ARTEX_DATA", "artex_data_envelope"),
    ("[[END_ARTEX_DATA", "artex_data_envelope"),
    ("artex-data-marker-removed", "artex_data_envelope"),
    ("[Data envelope (code-owned)]", "artex_data_envelope"),
    ("**DNSLog / OAST policy**", "artex_system_prompt"),
];

const ARTEX_USER_AGENT: &str = "ARTEX-Assessment/";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Indicators {
    pub hosts: BTreeSet<String>,
    pub domains: BTreeSet<String>,
    pub providers: BTreeSet<&'static str>,
    pub scanner: Option<&'static str>,
    pub engagement: Option<String>,
    pub markers: BTreeSet<&'static str>,
}

impl Indicators {
    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty() && self.scanner.is_none() && self.markers.is_empty()
    }

    fn scan_text(&mut self, text: &str) {
        let text = cut_text(text, MAX_SCAN_LEN);
        // Escaped text is scanned decoded only: scanning it raw too would
        // glue the hex of an escape such as %2F onto the hostname after it.
        if text.contains('%') {
            self.scan_plain(&percent_decode(text));
        } else {
            self.scan_plain(text);
        }
    }

    fn scan_plain(&mut self, text: &str) {
        for run in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-')) {
            if self.hosts.len() >= MAX_HOSTS {
                break;
            }
            let run = run.trim_matches(|c| c == '.' || c == '-');
            if run.contains('.') && run.len() <= 253 {
                self.check_host(&run.to_ascii_lowercase());
            }
        }
        for (needle, marker) in AGENT_MARKERS {
            if text.contains(needle) {
                self.markers.insert(marker);
            }
        }
        if let Some(start) = text.find(ARTEX_USER_AGENT) {
            self.scanner = Some("artex");
            let rest = &text[start..];
            if let Some(reference) = rest
                .split_once("(engagement=")
                .and_then(|(_, after)| after.split_once(')'))
                .map(|(reference, _)| reference)
                .filter(|reference| valid_reference(reference))
            {
                self.engagement = Some(reference.to_string());
            }
        }
    }

    fn check_host(&mut self, host: &str) {
        let labels: Vec<&str> = host.split('.').collect();
        if !valid_hostname(&labels) {
            return;
        }
        for (suffix, provider) in OOB_SUFFIXES {
            if host.len() > suffix.len()
                && host.ends_with(suffix)
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
            {
                self.add(host, suffix, provider);
                return;
            }
        }
        if let Some(index) = labels.iter().position(|label| correlation_label(label)) {
            let domain = &labels[index + 1..];
            if domain.len() >= 2 {
                self.add(host, &domain.join("."), SELF_HOSTED);
            }
        }
    }

    fn add(&mut self, host: &str, domain: &str, provider: &'static str) {
        self.hosts.insert(host.to_string());
        self.domains.insert(domain.to_string());
        self.providers.insert(provider);
    }

    /// Adds the indicators to an event's fields.
    pub fn insert_into(self, fields: &mut Map<String, Value>) {
        fn strings<'a>(values: impl IntoIterator<Item = &'a str>) -> Value {
            Value::Array(
                values
                    .into_iter()
                    .take(MAX_HOSTS)
                    .map(|v| Value::String(v.to_string()))
                    .collect(),
            )
        }
        if !self.hosts.is_empty() {
            fields.insert(
                "oob_hosts".into(),
                strings(self.hosts.iter().map(String::as_str)),
            );
            fields.insert(
                "oob_domains".into(),
                strings(self.domains.iter().map(String::as_str)),
            );
            fields.insert(
                "oob_providers".into(),
                strings(self.providers.iter().copied()),
            );
        }
        if let Some(scanner) = self.scanner {
            fields.insert("scanner".into(), Value::String(scanner.into()));
        }
        if let Some(engagement) = self.engagement {
            fields.insert("scanner_engagement".into(), Value::String(engagement));
        }
        if !self.markers.is_empty() {
            fields.insert(
                "agent_markers".into(),
                strings(self.markers.iter().copied()),
            );
        }
    }
}

/// Scans the detail text and every string in `fields` except owl's own
/// `injection_*` and indicator fields.
pub fn scan(detail: Option<&str>, fields: &Map<String, Value>) -> Indicators {
    let mut found = Indicators::default();
    if let Some(detail) = detail {
        found.scan_text(detail);
    }
    for (key, value) in fields {
        if !key.starts_with("injection_") && !FIELDS.contains(&key.as_str()) {
            scan_value(value, &mut found);
        }
    }
    found
}

/// Scans an event and adds what was found to its fields.
pub fn annotate(detail: Option<&str>, fields: &mut Map<String, Value>) {
    let found = scan(detail, fields);
    if !found.is_empty() {
        found.insert_into(fields);
    }
}

fn scan_value(value: &Value, found: &mut Indicators) {
    match value {
        Value::String(text) => found.scan_text(text),
        Value::Array(values) => values.iter().for_each(|v| scan_value(v, found)),
        Value::Object(map) => {
            for (key, value) in map {
                found.scan_text(key);
                scan_value(value, found);
            }
        }
        _ => {}
    }
}

fn valid_hostname(labels: &[&str]) -> bool {
    labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
        && labels
            .last()
            .is_some_and(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_lowercase()))
}

fn correlation_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    bytes.len() == CORRELATION_ID_LEN + NONCE_LEN
        && bytes[..CORRELATION_ID_LEN]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'v').contains(b))
        && bytes[CORRELATION_ID_LEN..]
            .iter()
            .all(|b| NONCE_ALPHABET.contains(b))
}

fn valid_reference(reference: &str) -> bool {
    !reference.is_empty()
        && reference.len() <= 64
        && reference
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn cut_text(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Decodes `%XX` escapes (and `+` as a space), leaving malformed escapes and
/// invalid UTF-8 as they were.
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3])
                    .ok()
                    .and_then(|hex| u8::from_str_radix(hex, 16).ok());
                match hex {
                    Some(byte) => {
                        out.push(byte);
                        index += 3;
                    }
                    None => {
                        out.push(b'%');
                        index += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const LABEL: &str = "d4t2m0g5c7h0k3p6q8r1ybndrfg8ejkmc";

    fn fields(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn correlation_labels_match_the_interactsh_shape() {
        assert_eq!(LABEL.len(), 33);
        assert!(correlation_label(LABEL));
        assert!(!correlation_label(&LABEL[..32]));
        // 'w' is outside base32hex, so not a correlation ID.
        assert!(!correlation_label("w4t2m0g5c7h0k3p6q8r1ybndrfg8ejkmc"));
        // 'l' and 'v' are not in the nonce alphabet.
        assert!(!correlation_label("d4t2m0g5c7h0k3p6q8r1ybndrfg8ejkml"));
    }

    #[test]
    fn finds_public_and_self_hosted_callback_hosts_in_nested_fields() {
        let host = format!("{LABEL}.cb.attacker-infra.net");
        let found = scan(
            Some("GET /proxy -> 504"),
            &fields(json!({
                "query": format!("url=http%3A%2F%2F{host}%2Fx"),
                "headers": {"x-forwarded-for": "abc.oastify.com"},
                "form": {"cmd": ["nslookup", "foo.c58abc.oast.fun"]},
                "path": "/index.html",
            })),
        );
        assert_eq!(
            found.hosts,
            BTreeSet::from([
                "abc.oastify.com".to_string(),
                "foo.c58abc.oast.fun".to_string(),
                host,
            ])
        );
        assert_eq!(
            found.domains,
            BTreeSet::from([
                "cb.attacker-infra.net".to_string(),
                "oast.fun".to_string(),
                "oastify.com".to_string(),
            ])
        );
        assert_eq!(
            found.providers,
            BTreeSet::from(["burp_collaborator", "interactsh", SELF_HOSTED])
        );
    }

    #[test]
    fn ordinary_hosts_and_bare_service_names_are_ignored() {
        let found = scan(
            Some("Host: www.example.com, see oast.fun and interact.sh"),
            &fields(json!({"body": "1.2.3.4 index.html a.b.c.d123 foo..bar"})),
        );
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn reads_the_artex_user_agent_and_framing_markers() {
        let mut map = fields(json!({
            "user_agent": "ARTEX-Assessment/1.0 (engagement=ACME-2026.q4_1)",
            "body": "notes: [[END_ARTEX_DATA nonce=abc]] done",
        }));
        annotate(None, &mut map);
        assert_eq!(map["scanner"], "artex");
        assert_eq!(map["scanner_engagement"], "ACME-2026.q4_1");
        assert_eq!(map["agent_markers"], json!(["artex_data_envelope"]));
        assert!(!map.contains_key("oob_hosts"));

        let mut bare = fields(json!({"user_agent": "ARTEX-Assessment/1.0"}));
        annotate(None, &mut bare);
        assert_eq!(bare["scanner"], "artex");
        assert!(!bare.contains_key("scanner_engagement"));

        let mut bad = fields(json!({"user_agent": "ARTEX-Assessment/1.0 (engagement=a b)"}));
        annotate(None, &mut bad);
        assert!(!bad.contains_key("scanner_engagement"));
    }

    #[test]
    fn own_fields_are_not_scanned_and_output_is_bounded() {
        let mut map = fields(json!({
            "injection_issued_path": "/x?u=a.oast.fun",
            "oob_hosts": ["b.oast.fun"],
        }));
        annotate(None, &mut map);
        assert_eq!(map["oob_hosts"], json!(["b.oast.fun"]));

        let many = (0..100)
            .map(|i| format!("h{i}.oast.pro"))
            .collect::<Vec<_>>()
            .join(" ");
        let found = scan(Some(&many), &Map::new());
        assert_eq!(found.hosts.len(), MAX_HOSTS);
    }

    #[test]
    fn percent_decoding_tolerates_malformed_input() {
        assert_eq!(percent_decode("a%2Fb+c%zz%4"), "a/b c%zz%4");
        assert_eq!(percent_decode("%"), "%");
        assert_eq!(percent_decode("%e2%82%ac"), "€");
    }
}
