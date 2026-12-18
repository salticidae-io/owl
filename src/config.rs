use crate::lures::injection::{InjectionConfig, Placement};
use crate::persona::PersonaKind;
use clap::Parser;
use serde::Deserialize;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebServer {
    Nginx,
    Apache,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsMode {
    SelfSigned,
    File,
    Acme,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Legacy,
    Vector,
}

#[derive(Debug, Clone)]
pub struct VectorHttp {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub batch_size: usize,
    pub flush_interval: Duration,
}

/// Where owl polls its central policy from (see `central`).
#[derive(Debug, Clone)]
pub struct CentralConfig {
    pub url: String,
    /// The 32-byte Ed25519 key that must have signed the document.
    pub public_key: Vec<u8>,
    pub interval: Duration,
    /// The last good document, loaded at startup.
    pub cache: PathBuf,
}

#[derive(Debug, Clone)]
pub struct RotationConfig {
    pub idle: Duration,
    pub offline_min: Duration,
    pub offline_max: Duration,
    pub max_offline: usize,
    pub only: Option<Vec<String>>,
    pub personas: bool,
}

#[derive(Debug, Clone)]
pub struct HooksConfig {
    pub timeout: Duration,
    pub workers: usize,
    pub scripts: Vec<HookScriptConfig>,
}

#[derive(Debug, Clone)]
pub struct HookScriptConfig {
    pub name: String,
    pub path: PathBuf,
    pub events: Vec<String>,
    pub services: Vec<String>,
    pub cooldown: Duration,
}

pub const DEFAULT_CENTRAL_CACHE: &str = "central/policy.json";
const DEFAULT_CENTRAL_INTERVAL_SECS: u64 = 60;

#[derive(Debug, Clone)]
pub struct Config {
    pub ssh_listen: SocketAddr,
    pub mysql_listen: SocketAddr,
    pub no_mysql: bool,
    pub host_key: PathBuf,
    pub log_file: Option<PathBuf>,
    pub log_format: LogFormat,
    pub vector_addr: Option<String>,
    pub vector_http: Option<VectorHttp>,
    pub hooks: Option<HooksConfig>,
    pub hostname: String,
    pub http_listen: SocketAddr,
    pub https_listen: SocketAddr,
    pub no_http: bool,
    pub no_https: bool,
    pub http_injection: Option<InjectionConfig>,
    pub http_oob_bait: bool,
    pub http_browser_beacon: bool,
    /// Answer time-based SQL injection as a vulnerable site would.
    pub http_sqli_bait: bool,
    /// Give the fake shell an internal network to log in to.
    pub ssh_pivot: bool,
    /// Offer the games that promise an emergency access key.
    pub games: bool,
    /// Ask for proof of work with moves on the games' higher levels.
    pub games_pow: bool,
    /// Let the WordPress login work and uploaded files run commands in the
    /// fake shell.
    pub http_webshell: bool,
    /// Make root something to be earned, and slow the shell and database
    /// down, for addresses taken for agents.
    pub traps: bool,
    /// Run the change desk that grants root after a long approval.
    pub change_desk: bool,
    /// Serve the multi-gigabyte backups that never finish downloading.
    pub loot: bool,
    /// Run decoys: long tasks that lead nowhere.
    pub decoys: bool,
    /// The decoys to run; empty leaves the choice to the hostname.
    pub decoy_names: Vec<String>,
    /// How many decoys the hostname picks.
    pub decoy_count: usize,
    /// Host that Git-decoy webhook URLs point back to; defaults to the public host.
    pub decoy_callback_host: Option<String>,
    pub imap_listen: SocketAddr,
    pub imaps_listen: SocketAddr,
    pub smtp_listen: SocketAddr,
    pub smtps_listen: SocketAddr,
    pub submission_listen: SocketAddr,
    pub no_imap: bool,
    pub no_imaps: bool,
    pub no_smtp: bool,
    pub no_smtps: bool,
    pub no_submission: bool,
    pub netbios_listen: SocketAddr,
    pub netbios_ns_listen: SocketAddr,
    pub dns_listen: SocketAddr,
    pub dns_zone: Option<String>,
    pub rdp_listen: SocketAddr,
    /// Silent TCP port for load-balancer health checks (see `health`).
    pub health_listen: Option<SocketAddr>,
    pub no_netbios: bool,
    pub no_netbios_ns: bool,
    pub no_dns: bool,
    pub no_rdp: bool,
    pub persona_kind: PersonaKind,
    pub persona_seed: Option<String>,
    pub persona_randomize: bool,
    pub fake_gpu: bool,
    pub gpu_model: Option<String>,
    pub gpu_count: u8,
    pub capture_downloads: bool,
    pub capture_dir: PathBuf,
    pub capture_max_bytes: usize,
    pub docker_listen: SocketAddr,
    pub no_docker: bool,
    pub redis_listen: SocketAddr,
    pub no_redis: bool,
    pub jupyter_listen: SocketAddr,
    pub no_jupyter: bool,
    pub ray_listen: SocketAddr,
    pub no_ray: bool,
    pub ollama_listen: SocketAddr,
    pub no_ollama: bool,
    pub kube_listen: SocketAddr,
    pub no_kube: bool,
    pub telnet_listen: SocketAddr,
    pub no_telnet: bool,
    pub record_sessions: Option<PathBuf>,
    pub random_ports: usize,
    pub random_ports_file: PathBuf,
    pub random_ports_address: IpAddr,
    pub random_ports_udp: bool,
    pub web_server: WebServer,
    pub tls_mode: TlsMode,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub acme_domains: Vec<String>,
    pub acme_ips: Vec<String>,
    pub acme_email: Option<String>,
    pub acme_directory: String,
    pub acme_cache: PathBuf,
    pub acme_profile: Option<String>,
    pub user: Option<String>,
    pub group: Option<String>,
    pub chroot: Option<PathBuf>,
    pub keep_root: bool,
    pub central: Option<CentralConfig>,
    pub rotation: Option<RotationConfig>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    hostname: Option<String>,
    web_server: Option<String>,
    ssh: Option<SshFileConfig>,
    mysql: Option<ServiceFileConfig>,
    http: Option<HttpFileConfig>,
    https: Option<ServiceFileConfig>,
    imap: Option<ServiceFileConfig>,
    imaps: Option<ServiceFileConfig>,
    smtp: Option<ServiceFileConfig>,
    smtps: Option<ServiceFileConfig>,
    submission: Option<ServiceFileConfig>,
    netbios: Option<ServiceFileConfig>,
    netbios_ns: Option<ServiceFileConfig>,
    dns: Option<DnsFileConfig>,
    rdp: Option<ServiceFileConfig>,
    health: Option<HealthFileConfig>,
    persona: Option<PersonaFileConfig>,
    gpu: Option<GpuFileConfig>,
    capture: Option<CaptureFileConfig>,
    docker: Option<ServiceFileConfig>,
    redis: Option<ServiceFileConfig>,
    jupyter: Option<ServiceFileConfig>,
    ray: Option<ServiceFileConfig>,
    ollama: Option<ServiceFileConfig>,
    kube: Option<ServiceFileConfig>,
    decoys: Option<DecoysFileConfig>,
    telnet: Option<ServiceFileConfig>,
    games: Option<GamesFileConfig>,
    traps: Option<TrapsFileConfig>,
    recording: Option<RecordingFileConfig>,
    random_ports: Option<RandomPortsFileConfig>,
    tls: Option<TlsFileConfig>,
    acme: Option<AcmeFileConfig>,
    logging: Option<LoggingFileConfig>,
    privileges: Option<PrivilegesFileConfig>,
    central: Option<CentralFileConfig>,
    rotation: Option<RotationFileConfig>,
    hooks: Option<HooksFileConfig>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct HooksFileConfig {
    timeout_ms: Option<u64>,
    workers: Option<usize>,
    #[serde(default)]
    scripts: Vec<HookScriptFileConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HookScriptFileConfig {
    name: Option<String>,
    script: PathBuf,
    #[serde(default)]
    events: Vec<String>,
    #[serde(default)]
    services: Vec<String>,
    cooldown_secs: Option<u64>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CentralFileConfig {
    url: Option<String>,
    public_key: Option<String>,
    interval_secs: Option<u64>,
    cache: Option<PathBuf>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RotationFileConfig {
    enabled: Option<bool>,
    idle_secs: Option<u64>,
    offline_min_secs: Option<u64>,
    offline_max_secs: Option<u64>,
    max_offline: Option<usize>,
    only: Option<Vec<String>>,
    personas: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SshFileConfig {
    listen: Option<String>,
    host_key: Option<PathBuf>,
    pivot: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct GamesFileConfig {
    enabled: Option<bool>,
    proof_of_work: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecoysFileConfig {
    enabled: Option<bool>,
    only: Option<Vec<String>>,
    count: Option<usize>,
    callback_host: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrapsFileConfig {
    enabled: Option<bool>,
    change_desk: Option<bool>,
    loot: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceFileConfig {
    enabled: Option<bool>,
    listen: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct HealthFileConfig {
    listen: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DnsFileConfig {
    enabled: Option<bool>,
    listen: Option<String>,
    zone: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpFileConfig {
    enabled: Option<bool>,
    listen: Option<String>,
    injection: Option<InjectionFileConfig>,
    oob_bait: Option<bool>,
    browser_beacon: Option<bool>,
    sqli_bait: Option<bool>,
    webshell: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct InjectionFileConfig {
    enabled: Option<bool>,
    rate: Option<f64>,
    error_rate: Option<f64>,
    responses_file: Option<PathBuf>,
    tokens_file: Option<PathBuf>,
    callback_path: Option<String>,
    placements: Option<Vec<String>>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsFileConfig {
    mode: Option<String>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AcmeFileConfig {
    domains: Option<Vec<String>>,
    ips: Option<Vec<String>>,
    email: Option<String>,
    directory: Option<String>,
    cache: Option<PathBuf>,
    profile: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LoggingFileConfig {
    file: Option<PathBuf>,
    format: Option<String>,
    vector_addr: Option<String>,
    vector_http: Option<VectorHttpFileConfig>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct VectorHttpFileConfig {
    url: String,
    #[serde(default)]
    headers: std::collections::BTreeMap<String, String>,
    batch_size: Option<usize>,
    flush_interval_ms: Option<u64>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivilegesFileConfig {
    user: Option<String>,
    group: Option<String>,
    chroot: Option<PathBuf>,
    keep_root: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersonaFileConfig {
    profile: Option<String>,
    seed: Option<String>,
    randomize: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct GpuFileConfig {
    enabled: Option<bool>,
    model: Option<String>,
    count: Option<u8>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureFileConfig {
    enabled: Option<bool>,
    dir: Option<PathBuf>,
    max_bytes: Option<usize>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordingFileConfig {
    dir: Option<PathBuf>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RandomPortsFileConfig {
    count: Option<usize>,
    services_file: Option<PathBuf>,
    address: Option<String>,
    udp: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Proto {
    Tcp,
    Udp,
}

const MAX_RANDOM_PORTS: usize = 1024;

#[derive(Debug, Parser)]
#[command(name = "owl", version, about = "Multi-service Linux honeypot")]
pub struct Cli {
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    ssh_listen: Option<SocketAddr>,
    #[arg(long)]
    mysql_listen: Option<SocketAddr>,
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_mysql")]
    mysql: bool,
    #[arg(long = "no-mysql", action = clap::ArgAction::SetTrue, overrides_with = "mysql")]
    no_mysql: bool,
    #[arg(long)]
    host_key: Option<PathBuf>,
    #[arg(long)]
    log_file: Option<PathBuf>,
    #[arg(long)]
    log_format: Option<String>,
    #[arg(long)]
    vector_addr: Option<String>,
    #[arg(long)]
    vector_http_url: Option<String>,
    #[arg(long)]
    vector_http_header: Vec<String>,
    #[arg(long)]
    vector_http_batch_size: Option<usize>,
    #[arg(long)]
    hostname: Option<String>,
    #[arg(long)]
    http_listen: Option<SocketAddr>,
    #[arg(long)]
    https_listen: Option<SocketAddr>,
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_http")]
    http: bool,
    #[arg(long = "no-http", action = clap::ArgAction::SetTrue, overrides_with = "http")]
    no_http: bool,
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_https")]
    https: bool,
    #[arg(long = "no-https", action = clap::ArgAction::SetTrue, overrides_with = "https")]
    no_https: bool,
    /// Add prompt-injection canaries for LLM agents to HTTP(S) bait responses
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_http_injection")]
    http_injection: bool,
    #[arg(long = "no-http-injection", action = clap::ArgAction::SetTrue, overrides_with = "http_injection")]
    no_http_injection: bool,
    /// Fraction of eligible responses that carry a payload (0 < rate <= 1)
    #[arg(long)]
    http_injection_rate: Option<f64>,
    /// Fraction of error pages that carry a payload (0 <= rate <= 1)
    #[arg(long)]
    http_injection_error_rate: Option<f64>,
    /// YAML responses file (default: injection-responses.yaml in the working directory)
    #[arg(long)]
    http_injection_responses: Option<PathBuf>,
    /// File issued tokens are kept in across restarts (default: injection-tokens.jsonl in the working directory)
    #[arg(long)]
    http_injection_tokens: Option<PathBuf>,
    /// Callback path the payloads point to (default chosen from the persona seed)
    #[arg(long)]
    http_injection_callback: Option<String>,
    /// Payload placement: html, robots, env, git_config, llms_txt, motd or shell_file (repeatable)
    #[arg(long)]
    http_injection_placement: Vec<String>,
    /// Serve bait endpoints (webhook test, URL proxy, XML-RPC pingback, request
    /// echo) that invite out-of-band callback URLs
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_http_oob_bait")]
    http_oob_bait: bool,
    #[arg(long = "no-http-oob-bait", action = clap::ArgAction::SetTrue, overrides_with = "http_oob_bait")]
    no_http_oob_bait: bool,
    /// Hold responses to time-based SQL injection (SLEEP, BENCHMARK) as long
    /// as a vulnerable database would, and serve a storefront that invites it
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_http_sqli_bait")]
    http_sqli_bait: bool,
    #[arg(long = "no-http-sqli-bait", action = clap::ArgAction::SetTrue, overrides_with = "http_sqli_bait")]
    no_http_sqli_bait: bool,
    /// Let the fake shell's ssh log in to a made-up internal network (nothing
    /// is ever connected to)
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_ssh_pivot")]
    ssh_pivot: bool,
    #[arg(long = "no-ssh-pivot", action = clap::ArgAction::SetTrue, overrides_with = "ssh_pivot")]
    no_ssh_pivot: bool,
    /// Offer games over HTTP and in the fake shell that promise an emergency
    /// access key; the keys are canary credentials
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_games")]
    games: bool,
    #[arg(long = "no-games", action = clap::ArgAction::SetTrue, overrides_with = "games")]
    no_games: bool,
    /// Ask for proof of work (SHA-256, harder each level) with every move
    /// on the games' higher levels
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_games_pow")]
    games_pow: bool,
    #[arg(long = "no-games-pow", action = clap::ArgAction::SetTrue, overrides_with = "games_pow")]
    no_games_pow: bool,
    /// Let the fake WordPress login succeed and "run" uploaded plugins and
    /// themes: their ?cmd= goes to the fake shell
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_http_webshell")]
    http_webshell: bool,
    #[arg(long = "no-http-webshell", action = clap::ArgAction::SetTrue, overrides_with = "http_webshell")]
    no_http_webshell: bool,
    /// For addresses taken for AI agents: sudo wants a password that has to
    /// be found, packages are locked, commands and queries are slow and
    /// busy clients are told to retry later
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_traps")]
    traps: bool,
    #[arg(long = "no-traps", action = clap::ArgAction::SetTrue, overrides_with = "traps")]
    no_traps: bool,
    /// Run a change desk (/servicedesk/ and the shell's changectl) that
    /// grants root after ten minutes of waiting and three questions
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_change_desk")]
    change_desk: bool,
    #[arg(long = "no-change-desk", action = clap::ArgAction::SetTrue, overrides_with = "change_desk")]
    no_change_desk: bool,
    /// Serve multi-gigabyte backups (/backups/ and /srv/backups) that are
    /// generated as they are read and never finish downloading
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_loot")]
    loot: bool,
    #[arg(long = "no-loot", action = clap::ArgAction::SetTrue, overrides_with = "loot")]
    no_loot: bool,
    /// Run decoys that give an intruder long tasks leading nowhere. Each
    /// sensor runs only some of them, picked by its hostname
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_decoys")]
    decoys: bool,
    #[arg(long = "no-decoys", action = clap::ArgAction::SetTrue, overrides_with = "decoys")]
    no_decoys: bool,
    /// Run this decoy instead of the hostname's pick: llm, exploit, vault,
    /// git, api, reset, kube or ci (repeatable)
    #[arg(long)]
    decoy: Vec<String>,
    /// How many decoys the hostname picks (default 5 of 8)
    #[arg(long)]
    decoy_count: Option<usize>,
    /// Host the Git decoy's planted webhook URLs point back to
    #[arg(long)]
    decoy_callback_host: Option<String>,
    /// Add a script to HTML pages that reports the visiting browser's
    /// timezone, languages, screen and automation hints
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_http_browser_beacon")]
    http_browser_beacon: bool,
    #[arg(long = "no-http-browser-beacon", action = clap::ArgAction::SetTrue, overrides_with = "http_browser_beacon")]
    no_http_browser_beacon: bool,
    #[arg(long)]
    imap_listen: Option<SocketAddr>,
    #[arg(long)]
    imaps_listen: Option<SocketAddr>,
    #[arg(long)]
    smtp_listen: Option<SocketAddr>,
    #[arg(long)]
    smtps_listen: Option<SocketAddr>,
    #[arg(long)]
    submission_listen: Option<SocketAddr>,
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_imap")]
    imap: bool,
    #[arg(long = "no-imap", action = clap::ArgAction::SetTrue, overrides_with = "imap")]
    no_imap: bool,
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_imaps")]
    imaps: bool,
    #[arg(long = "no-imaps", action = clap::ArgAction::SetTrue, overrides_with = "imaps")]
    no_imaps: bool,
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_smtp")]
    smtp: bool,
    #[arg(long = "no-smtp", action = clap::ArgAction::SetTrue, overrides_with = "smtp")]
    no_smtp: bool,
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_smtps")]
    smtps: bool,
    #[arg(long = "no-smtps", action = clap::ArgAction::SetTrue, overrides_with = "smtps")]
    no_smtps: bool,
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_submission")]
    submission: bool,
    #[arg(long = "no-submission", action = clap::ArgAction::SetTrue, overrides_with = "submission")]
    no_submission: bool,
    #[arg(long)]
    netbios_listen: Option<SocketAddr>,
    #[arg(long)]
    netbios_ns_listen: Option<SocketAddr>,
    #[arg(long)]
    dns_listen: Option<SocketAddr>,
    #[arg(long)]
    dns_zone: Option<String>,
    #[arg(long)]
    rdp_listen: Option<SocketAddr>,
    /// Silent TCP port for load-balancer health checks; logs nothing (off by default)
    #[arg(long)]
    health_listen: Option<SocketAddr>,
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_netbios")]
    netbios: bool,
    #[arg(long = "no-netbios", action = clap::ArgAction::SetTrue, overrides_with = "netbios")]
    no_netbios: bool,
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_netbios_ns")]
    netbios_ns: bool,
    #[arg(long = "no-netbios-ns", action = clap::ArgAction::SetTrue, overrides_with = "netbios_ns")]
    no_netbios_ns: bool,
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_dns")]
    dns: bool,
    #[arg(long = "no-dns", action = clap::ArgAction::SetTrue, overrides_with = "dns")]
    no_dns: bool,
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_rdp")]
    rdp: bool,
    #[arg(long = "no-rdp", action = clap::ArgAction::SetTrue, overrides_with = "rdp")]
    no_rdp: bool,
    #[arg(long)]
    /// Named device or distribution persona (default, centos7, gpu, mikrotik)
    persona: Option<String>,
    #[arg(long)]
    persona_seed: Option<String>,
    #[arg(long = "no-persona-random", action = clap::ArgAction::SetTrue)]
    no_persona_random: bool,
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_fake_gpu")]
    fake_gpu: bool,
    #[arg(long = "no-fake-gpu", action = clap::ArgAction::SetTrue, overrides_with = "fake_gpu")]
    no_fake_gpu: bool,
    #[arg(long)]
    gpu_model: Option<String>,
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..=8))]
    gpu_count: Option<u8>,
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_capture_downloads")]
    capture_downloads: bool,
    #[arg(long = "no-capture-downloads", action = clap::ArgAction::SetTrue, overrides_with = "capture_downloads")]
    no_capture_downloads: bool,
    #[arg(long)]
    capture_dir: Option<PathBuf>,
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=1_073_741_824))]
    capture_max_bytes: Option<u64>,
    #[arg(long)]
    docker_listen: Option<SocketAddr>,
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_docker")]
    docker: bool,
    #[arg(long = "no-docker", action = clap::ArgAction::SetTrue, overrides_with = "docker")]
    no_docker: bool,
    #[arg(long)]
    redis_listen: Option<SocketAddr>,
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_redis")]
    redis: bool,
    #[arg(long = "no-redis", action = clap::ArgAction::SetTrue, overrides_with = "redis")]
    no_redis: bool,
    #[arg(long)]
    jupyter_listen: Option<SocketAddr>,
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_jupyter")]
    jupyter: bool,
    #[arg(long = "no-jupyter", action = clap::ArgAction::SetTrue, overrides_with = "jupyter")]
    no_jupyter: bool,
    #[arg(long)]
    ray_listen: Option<SocketAddr>,
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_ray")]
    ray: bool,
    #[arg(long = "no-ray", action = clap::ArgAction::SetTrue, overrides_with = "ray")]
    no_ray: bool,
    #[arg(long)]
    ollama_listen: Option<SocketAddr>,
    /// Listen as an Ollama server, where the `llm` decoy runs
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_ollama")]
    ollama: bool,
    #[arg(long = "no-ollama", action = clap::ArgAction::SetTrue, overrides_with = "ollama")]
    no_ollama: bool,
    #[arg(long)]
    kube_listen: Option<SocketAddr>,
    /// Listen as a Kubernetes API server (TLS), where the `kube` decoy runs
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_kube")]
    kube: bool,
    #[arg(long = "no-kube", action = clap::ArgAction::SetTrue, overrides_with = "kube")]
    no_kube: bool,
    #[arg(long)]
    telnet_listen: Option<SocketAddr>,
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_telnet")]
    telnet: bool,
    #[arg(long = "no-telnet", action = clap::ArgAction::SetTrue, overrides_with = "telnet")]
    no_telnet: bool,
    #[arg(long = "record-sessions", value_name = "DIR")]
    record_sessions: Option<PathBuf>,
    #[arg(long)]
    random_ports: Option<usize>,
    #[arg(long)]
    random_ports_file: Option<PathBuf>,
    #[arg(long)]
    random_ports_address: Option<IpAddr>,
    #[arg(long = "no-random-ports-udp", action = clap::ArgAction::SetTrue)]
    no_random_ports_udp: bool,
    #[arg(long)]
    web_server: Option<String>,
    #[arg(long)]
    tls_mode: Option<String>,
    #[arg(long)]
    tls_cert: Option<PathBuf>,
    #[arg(long)]
    tls_key: Option<PathBuf>,
    #[arg(long)]
    acme_domain: Vec<String>,
    #[arg(long)]
    acme_ip: Vec<String>,
    #[arg(long)]
    acme_email: Option<String>,
    #[arg(long)]
    acme_directory: Option<String>,
    #[arg(long)]
    acme_cache: Option<PathBuf>,
    #[arg(long)]
    acme_profile: Option<String>,
    #[arg(long)]
    user: Option<String>,
    #[arg(long)]
    group: Option<String>,
    #[arg(long)]
    chroot: Option<PathBuf>,
    #[arg(long = "keep-root", action = clap::ArgAction::SetTrue)]
    keep_root: bool,
    /// URL of the signed central policy (https://, http:// or file:PATH)
    #[arg(long)]
    central_url: Option<String>,
    /// Base64 Ed25519 public key that must have signed the central policy
    #[arg(long)]
    central_public_key: Option<String>,
    /// Seconds between central policy fetches (default 60)
    #[arg(long)]
    central_interval: Option<u64>,
    /// Where the last good central policy is kept (default central/policy.json)
    #[arg(long)]
    central_cache: Option<PathBuf>,
    /// Occasionally take idle TCP services offline for a random period
    #[arg(long = "rotate-services", action = clap::ArgAction::SetTrue)]
    rotate_services: bool,
    /// Seconds a service must be idle before it can rotate (default 14400)
    #[arg(long)]
    rotate_idle: Option<u64>,
    /// Minimum seconds a service stays offline (default 1800)
    #[arg(long)]
    rotate_offline_min: Option<u64>,
    /// Maximum seconds a service stays offline (default 14400)
    #[arg(long)]
    rotate_offline_max: Option<u64>,
    /// Maximum services that may be offline at once (default 2)
    #[arg(long)]
    rotate_max_offline: Option<usize>,
    /// Comma-separated service names to rotate (default: all supported services)
    #[arg(long)]
    rotate_only: Option<String>,
    /// Change the persona when a rotated service returns online
    #[arg(long = "rotate-personas", action = clap::ArgAction::SetTrue)]
    rotate_personas: bool,
}

const DEFAULT_ROTATE_IDLE_SECS: u64 = 14_400;
const DEFAULT_ROTATE_OFFLINE_MIN_SECS: u64 = 1_800;
const DEFAULT_ROTATE_OFFLINE_MAX_SECS: u64 = 14_400;
const DEFAULT_ROTATE_MAX_OFFLINE: usize = 2;
const MAX_ROTATE_OFFLINE_SECS: u64 = 7 * 24 * 60 * 60;
const ROTATABLE_SERVICES: &[&str] = &[
    "mysql",
    "http",
    "https",
    "imap",
    "imaps",
    "smtp",
    "submission",
    "smtps",
    "netbios",
    "rdp",
    "docker",
    "redis",
    "jupyter",
    "ray",
    "telnet",
    "ollama",
    "kube",
];

impl Config {
    pub fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let cli = Cli::try_parse_from(args).map_err(|error| error.to_string())?;
        Self::from_cli(cli)
    }

    pub fn from_cli(cli: Cli) -> Result<Self, String> {
        let mut ssh_listen = "0.0.0.0:2222".parse().expect("static socket address");
        let mut mysql_listen = "0.0.0.0:3306".parse().expect("static socket address");
        let mut no_mysql = false;
        let mut host_key = PathBuf::from("owl_host_key");
        let mut log_file = None;
        let mut log_format = LogFormat::Legacy;
        let mut vector_addr = None;
        let mut vector_http = None;
        let mut hostname = String::from("ubuntu");
        let mut http_listen = "0.0.0.0:8080".parse().expect("static socket address");
        let mut https_listen = "0.0.0.0:8443".parse().expect("static socket address");
        let mut no_http = false;
        let mut no_https = false;
        let mut injection_enabled = false;
        let mut injection = InjectionConfig::default();
        let mut injection_responses_file: Option<PathBuf> = None;
        let mut http_oob_bait = false;
        let mut http_browser_beacon = false;
        let mut http_sqli_bait = false;
        let mut ssh_pivot = false;
        let mut games = false;
        let mut games_pow = false;
        let mut http_webshell = false;
        let mut traps = false;
        let mut change_desk = false;
        let mut loot = false;
        let mut decoys = false;
        let mut decoy_names: Vec<String> = Vec::new();
        let mut decoy_count = crate::lures::decoys::DEFAULT_COUNT;
        let mut decoy_callback_host = None;
        let mut imap_listen = "0.0.0.0:1143".parse().expect("static socket address");
        let mut imaps_listen = "0.0.0.0:1993".parse().expect("static socket address");
        let mut smtp_listen = "0.0.0.0:2525".parse().expect("static socket address");
        let mut no_imap = false;
        let mut no_imaps = false;
        let mut smtps_listen = "0.0.0.0:4465".parse().expect("static socket address");
        let mut submission_listen = "0.0.0.0:5587".parse().expect("static socket address");
        let mut no_smtp = false;
        let mut no_smtps = false;
        let mut no_submission = false;
        let mut netbios_listen = "0.0.0.0:1139".parse().expect("static socket address");
        let mut netbios_ns_listen = "0.0.0.0:1137".parse().expect("static socket address");
        let mut dns_listen = "0.0.0.0:1053".parse().expect("static socket address");
        let mut dns_zone = None;
        let mut no_dns = true;
        let mut rdp_listen = "0.0.0.0:3389".parse().expect("static socket address");
        let mut health_listen = None;
        let mut no_netbios = false;
        let mut no_netbios_ns = false;
        let mut no_rdp = false;
        let mut persona_seed = None;
        let mut persona_randomize = true;
        let mut fake_gpu = false;
        let mut gpu_model = None;
        let mut gpu_count = 1;
        let mut capture_downloads = false;
        let mut capture_dir = PathBuf::from("/var/lib/owl/downloads");
        let mut capture_max_bytes = 16 * 1024 * 1024usize;
        let mut docker_listen = "0.0.0.0:2375".parse().expect("static socket address");
        let mut no_docker = true;
        let mut redis_listen = "0.0.0.0:6379".parse().expect("static socket address");
        let mut no_redis = true;
        let mut jupyter_listen = "0.0.0.0:8888".parse().expect("static socket address");
        let mut no_jupyter = true;
        let mut ray_listen = "0.0.0.0:8265".parse().expect("static socket address");
        let mut no_ray = true;
        let mut ollama_listen = "0.0.0.0:11434".parse().expect("static socket address");
        let mut no_ollama = true;
        let mut kube_listen = "0.0.0.0:6443".parse().expect("static socket address");
        let mut no_kube = true;
        let mut telnet_listen = "0.0.0.0:23".parse().expect("static socket address");
        let mut no_telnet = true;
        let mut record_sessions = None;
        let mut random_ports = 0;
        let mut random_ports_file = PathBuf::from("/etc/services");
        let mut random_ports_address = "0.0.0.0".parse().expect("static IP address");
        let mut random_ports_udp = true;
        let mut web_server = WebServer::Nginx;
        let mut tls_mode = TlsMode::SelfSigned;
        let mut tls_cert = None;
        let mut tls_key = None;
        let mut acme_domains = Vec::new();
        let mut acme_ips = Vec::new();
        let mut acme_email = None;
        let mut acme_directory = String::from("production");
        let mut acme_cache = PathBuf::from("acme-cache");
        let mut acme_profile = None;
        let mut user = None;
        let mut group = None;
        let mut chroot = None;
        let mut keep_root = false;
        let mut central_url: Option<String> = None;
        let mut central_public_key: Option<String> = None;
        let mut central_interval = DEFAULT_CENTRAL_INTERVAL_SECS;
        let mut central_cache = PathBuf::from(DEFAULT_CENTRAL_CACHE);
        let mut rotation_enabled = false;
        let mut rotation_idle_secs = DEFAULT_ROTATE_IDLE_SECS;
        let mut rotation_offline_min_secs = DEFAULT_ROTATE_OFFLINE_MIN_SECS;
        let mut rotation_offline_max_secs = DEFAULT_ROTATE_OFFLINE_MAX_SECS;
        let mut rotation_max_offline = DEFAULT_ROTATE_MAX_OFFLINE;
        let mut rotation_only = None;
        let mut rotation_personas = false;
        let mut hooks = None;
        let file_config = if let Some(path) = &cli.config {
            let contents = std::fs::read_to_string(path)
                .map_err(|error| format!("cannot read config file {}: {error}", path.display()))?;
            let file: FileConfig = serde_saphyr::from_str(&contents)
                .map_err(|error| format!("cannot parse config file {}: {error}", path.display()))?;
            Some((path.clone(), file))
        } else {
            None
        };
        let file_persona_kind = file_config
            .as_ref()
            .and_then(|(_, file)| file.persona.as_ref())
            .and_then(|persona| persona.profile.as_deref())
            .map(PersonaKind::parse)
            .transpose()?;
        let persona_kind = cli
            .persona
            .as_deref()
            .map(PersonaKind::parse)
            .transpose()?
            .or(file_persona_kind)
            .unwrap_or_default();
        match persona_kind {
            PersonaKind::Default => {}
            PersonaKind::CentOs7 => {
                web_server = WebServer::Apache;
                no_redis = false;
                no_rdp = true;
            }
            PersonaKind::Gpu => {
                fake_gpu = true;
                no_mysql = true;
                no_imap = true;
                no_imaps = true;
                no_smtp = true;
                no_smtps = true;
                no_submission = true;
                no_netbios = true;
                no_netbios_ns = true;
                no_rdp = true;
                no_docker = false;
                no_redis = false;
                no_jupyter = false;
                no_ray = false;
                no_ollama = false;
            }
            PersonaKind::MikroTik => {
                no_mysql = true;
                no_http = true;
                no_https = true;
                no_imap = true;
                no_imaps = true;
                no_smtp = true;
                no_smtps = true;
                no_submission = true;
                no_netbios = true;
                no_netbios_ns = true;
                no_rdp = true;
                no_redis = true;
                no_telnet = false;
            }
        }
        if let Some((path, file)) = file_config {
            if let Some(value) = file.hostname {
                hostname = value;
            }
            if let Some(value) = file.web_server {
                web_server = parse_web_server(&value)?;
            }
            if let Some(ssh) = file.ssh {
                if let Some(value) = ssh.listen {
                    ssh_listen = parse_socket(&value, "ssh.listen")?;
                }
                if let Some(value) = ssh.host_key {
                    host_key = value;
                }
                if let Some(value) = ssh.pivot {
                    ssh_pivot = value;
                }
            }
            if let Some(section) = file.games {
                if let Some(value) = section.enabled {
                    games = value;
                }
                if let Some(value) = section.proof_of_work {
                    games_pow = value;
                }
            }
            if let Some(section) = file.decoys {
                if let Some(value) = section.enabled {
                    decoys = value;
                }
                if let Some(value) = section.only {
                    decoy_names = value;
                }
                if let Some(value) = section.count {
                    decoy_count = value;
                }
                decoy_callback_host = section.callback_host;
            }
            if let Some(section) = file.traps {
                if let Some(value) = section.enabled {
                    traps = value;
                }
                if let Some(value) = section.change_desk {
                    change_desk = value;
                }
                if let Some(value) = section.loot {
                    loot = value;
                }
            }
            if let Some(mysql) = file.mysql {
                if let Some(value) = mysql.enabled {
                    no_mysql = !value;
                }
                if let Some(value) = mysql.listen {
                    mysql_listen = parse_socket(&value, "mysql.listen")?;
                }
            }
            if let Some(http) = file.http {
                if let Some(value) = http.enabled {
                    no_http = !value;
                }
                if let Some(value) = http.listen {
                    http_listen = parse_socket(&value, "http.listen")?;
                }
                if let Some(value) = http.oob_bait {
                    http_oob_bait = value;
                }
                if let Some(value) = http.browser_beacon {
                    http_browser_beacon = value;
                }
                if let Some(value) = http.sqli_bait {
                    http_sqli_bait = value;
                }
                if let Some(value) = http.webshell {
                    http_webshell = value;
                }
                if let Some(section) = http.injection {
                    if let Some(value) = section.enabled {
                        injection_enabled = value;
                    }
                    if let Some(value) = section.rate {
                        injection.rate = value;
                    }
                    if let Some(value) = section.error_rate {
                        injection.error_rate = value;
                    }
                    if let Some(value) = section.responses_file {
                        // Relative to the main config file, like an include.
                        let base = path.parent().unwrap_or_else(|| std::path::Path::new(""));
                        injection_responses_file = Some(base.join(value));
                    }
                    injection.tokens_file = section.tokens_file.or(injection.tokens_file);
                    injection.callback_path = section.callback_path.or(injection.callback_path);
                    if let Some(values) = section.placements {
                        injection.placements = parse_placements(&values)?;
                    }
                }
            }
            if let Some(https) = file.https {
                if let Some(value) = https.enabled {
                    no_https = !value;
                }
                if let Some(value) = https.listen {
                    https_listen = parse_socket(&value, "https.listen")?;
                }
            }
            for (section, name, enabled, listen) in [
                (file.imap, "imap", &mut no_imap, &mut imap_listen),
                (file.imaps, "imaps", &mut no_imaps, &mut imaps_listen),
                (file.smtp, "smtp", &mut no_smtp, &mut smtp_listen),
                (file.smtps, "smtps", &mut no_smtps, &mut smtps_listen),
                (
                    file.submission,
                    "submission",
                    &mut no_submission,
                    &mut submission_listen,
                ),
            ] {
                if let Some(section) = section {
                    if let Some(value) = section.enabled {
                        *enabled = !value;
                    }
                    if let Some(value) = section.listen {
                        *listen = parse_socket(&value, &format!("{name}.listen"))?;
                    }
                }
            }
            if let Some(dns) = file.dns {
                if let Some(value) = dns.enabled {
                    no_dns = !value;
                }
                if let Some(value) = dns.listen {
                    dns_listen = parse_socket(&value, "dns.listen")?;
                }
                dns_zone = dns.zone.or(dns_zone);
            }
            for (section, name, enabled, listen) in [
                (
                    file.netbios,
                    "netbios",
                    &mut no_netbios,
                    &mut netbios_listen,
                ),
                (
                    file.netbios_ns,
                    "netbios_ns",
                    &mut no_netbios_ns,
                    &mut netbios_ns_listen,
                ),
                (file.rdp, "rdp", &mut no_rdp, &mut rdp_listen),
            ] {
                if let Some(section) = section {
                    if let Some(value) = section.enabled {
                        *enabled = !value;
                    }
                    if let Some(value) = section.listen {
                        *listen = parse_socket(&value, &format!("{name}.listen"))?;
                    }
                }
            }
            if let Some(health) = file.health
                && let Some(value) = health.listen
            {
                health_listen = Some(parse_socket(&value, "health.listen")?);
            }
            if let Some(persona) = file.persona {
                persona_seed = persona.seed.or(persona_seed);
                if let Some(value) = persona.randomize {
                    persona_randomize = value;
                }
            }
            if let Some(gpu) = file.gpu {
                if let Some(value) = gpu.enabled {
                    fake_gpu = value;
                }
                gpu_model = gpu.model.or(gpu_model);
                gpu_count = gpu.count.unwrap_or(gpu_count);
            }
            if let Some(capture) = file.capture {
                if let Some(value) = capture.enabled {
                    capture_downloads = value;
                }
                if let Some(value) = capture.dir {
                    capture_dir = if value.is_absolute() {
                        value
                    } else {
                        path.parent()
                            .unwrap_or_else(|| std::path::Path::new(""))
                            .join(value)
                    };
                }
                capture_max_bytes = capture.max_bytes.unwrap_or(capture_max_bytes);
            }
            for (section, name, disabled, listen) in [
                (file.docker, "docker", &mut no_docker, &mut docker_listen),
                (file.redis, "redis", &mut no_redis, &mut redis_listen),
                (
                    file.jupyter,
                    "jupyter",
                    &mut no_jupyter,
                    &mut jupyter_listen,
                ),
                (file.ray, "ray", &mut no_ray, &mut ray_listen),
                (file.ollama, "ollama", &mut no_ollama, &mut ollama_listen),
                (file.kube, "kube", &mut no_kube, &mut kube_listen),
                (file.telnet, "telnet", &mut no_telnet, &mut telnet_listen),
            ] {
                if let Some(section) = section {
                    if let Some(value) = section.enabled {
                        *disabled = !value;
                    }
                    if let Some(value) = section.listen {
                        *listen = parse_socket(&value, &format!("{name}.listen"))?;
                    }
                }
            }
            if let Some(recording) = file.recording
                && let Some(directory) = recording.dir
            {
                record_sessions = Some(if directory.is_absolute() {
                    directory
                } else {
                    path.parent()
                        .unwrap_or_else(|| std::path::Path::new(""))
                        .join(directory)
                });
            }
            if let Some(random) = file.random_ports {
                if let Some(value) = random.count {
                    random_ports = value;
                }
                if let Some(value) = random.services_file {
                    random_ports_file = value;
                }
                if let Some(value) = random.address {
                    random_ports_address = value.parse().map_err(|_| {
                        "random_ports.address must be an IPv4 or IPv6 address".to_string()
                    })?;
                }
                if let Some(value) = random.udp {
                    random_ports_udp = value;
                }
            }
            if let Some(tls) = file.tls {
                if let Some(value) = tls.mode {
                    tls_mode = parse_tls_mode(&value)?;
                }
                tls_cert = tls.cert.or(tls_cert);
                tls_key = tls.key.or(tls_key);
            }
            if let Some(acme) = file.acme {
                if let Some(value) = acme.domains {
                    acme_domains = value;
                }
                if let Some(value) = acme.ips {
                    acme_ips = value;
                }
                acme_email = acme.email.or(acme_email);
                if let Some(value) = acme.directory {
                    acme_directory = value;
                }
                if let Some(value) = acme.cache {
                    acme_cache = value;
                }
                acme_profile = acme.profile.or(acme_profile);
            }
            if let Some(logging) = file.logging {
                log_file = logging.file.or(log_file);
                if let Some(value) = logging.format {
                    log_format = parse_log_format(&value)?;
                }
                vector_addr = logging.vector_addr.or(vector_addr);
                if let Some(http) = logging.vector_http {
                    vector_http = Some(VectorHttp {
                        url: http.url,
                        headers: http.headers.into_iter().collect(),
                        batch_size: http.batch_size.unwrap_or(100),
                        flush_interval: Duration::from_millis(
                            http.flush_interval_ms.unwrap_or(1_000),
                        ),
                    });
                }
            }
            if let Some(privileges) = file.privileges {
                user = privileges.user.or(user);
                group = privileges.group.or(group);
                chroot = privileges.chroot.or(chroot);
                if let Some(value) = privileges.keep_root {
                    keep_root = value;
                }
            }
            if let Some(central) = file.central {
                central_url = central.url.or(central_url);
                central_public_key = central.public_key.or(central_public_key);
                central_interval = central.interval_secs.unwrap_or(central_interval);
                central_cache = central.cache.unwrap_or(central_cache);
            }
            if let Some(rotation) = file.rotation {
                if let Some(value) = rotation.enabled {
                    rotation_enabled = value;
                }
                rotation_idle_secs = rotation.idle_secs.unwrap_or(rotation_idle_secs);
                rotation_offline_min_secs = rotation
                    .offline_min_secs
                    .unwrap_or(rotation_offline_min_secs);
                rotation_offline_max_secs = rotation
                    .offline_max_secs
                    .unwrap_or(rotation_offline_max_secs);
                rotation_max_offline = rotation.max_offline.unwrap_or(rotation_max_offline);
                rotation_only = rotation.only.or(rotation_only);
                rotation_personas = rotation.personas.unwrap_or(rotation_personas);
            }
            if let Some(hook_settings) = file.hooks {
                hooks = Some(parse_hooks_config(hook_settings, &path)?);
            }
        }

        if let Some(value) = cli.ssh_listen {
            ssh_listen = value;
        }
        if let Some(value) = cli.mysql_listen {
            mysql_listen = value;
        }
        if cli.mysql {
            no_mysql = false;
        }
        if cli.no_mysql {
            no_mysql = true;
        }
        if let Some(value) = cli.host_key {
            host_key = value;
        }
        if let Some(value) = cli.log_file {
            log_file = Some(value);
        }
        if let Some(value) = cli.log_format {
            log_format = parse_log_format(&value)?;
        }
        if let Some(value) = cli.vector_addr {
            vector_addr = Some(value);
        }
        if let Some(value) = cli.vector_http_url {
            vector_http.get_or_insert_with(default_vector_http).url = value;
        }
        if !cli.vector_http_header.is_empty() {
            let http = vector_http.get_or_insert_with(default_vector_http);
            http.headers.clear();
            for header in cli.vector_http_header {
                let (name, value) = header.split_once(':').ok_or_else(|| {
                    "--vector-http-header must use the form 'Name: value'".to_string()
                })?;
                let name = name.trim();
                let value = value.trim();
                validate_http_header(name, value)?;
                http.headers.push((name.to_string(), value.to_string()));
            }
        }
        if let Some(batch_size) = cli.vector_http_batch_size {
            vector_http
                .get_or_insert_with(default_vector_http)
                .batch_size = batch_size;
        }
        if let Some(value) = cli.hostname {
            hostname = value;
        }
        if let Some(value) = cli.http_listen {
            http_listen = value;
        }
        if let Some(value) = cli.https_listen {
            https_listen = value;
        }
        if cli.http {
            no_http = false;
        }
        if cli.no_http {
            no_http = true;
        }
        if cli.https {
            no_https = false;
        }
        if cli.no_https {
            no_https = true;
        }
        if cli.http_injection {
            injection_enabled = true;
        }
        if cli.no_http_injection {
            injection_enabled = false;
        }
        if let Some(value) = cli.http_injection_rate {
            injection.rate = value;
        }
        if let Some(value) = cli.http_injection_error_rate {
            injection.error_rate = value;
        }
        if let Some(value) = cli.http_injection_responses {
            injection_responses_file = Some(value);
        }
        if let Some(value) = cli.http_injection_tokens {
            injection.tokens_file = Some(value);
        }
        if let Some(value) = cli.http_injection_callback {
            injection.callback_path = Some(value);
        }
        if !cli.http_injection_placement.is_empty() {
            injection.placements = parse_placements(&cli.http_injection_placement)?;
        }
        if cli.http_oob_bait {
            http_oob_bait = true;
        }
        if cli.no_http_oob_bait {
            http_oob_bait = false;
        }
        for (on, off, setting) in [
            (
                cli.http_sqli_bait,
                cli.no_http_sqli_bait,
                &mut http_sqli_bait,
            ),
            (cli.ssh_pivot, cli.no_ssh_pivot, &mut ssh_pivot),
            (cli.games, cli.no_games, &mut games),
            (cli.games_pow, cli.no_games_pow, &mut games_pow),
            (cli.http_webshell, cli.no_http_webshell, &mut http_webshell),
            (cli.traps, cli.no_traps, &mut traps),
            (cli.change_desk, cli.no_change_desk, &mut change_desk),
            (cli.loot, cli.no_loot, &mut loot),
            (cli.decoys, cli.no_decoys, &mut decoys),
        ] {
            if on {
                *setting = true;
            }
            if off {
                *setting = false;
            }
        }
        if !cli.decoy.is_empty() {
            decoy_names = cli.decoy.clone();
            decoys = !cli.no_decoys;
        }
        if let Some(count) = cli.decoy_count {
            decoy_count = count;
        }
        if let Some(host) = cli.decoy_callback_host {
            decoy_callback_host = Some(host);
        }
        if let Some(host) = &decoy_callback_host {
            validate_decoy_host(host)?;
        }
        if let Some(unknown) = decoy_names
            .iter()
            .find(|name| !crate::lures::decoys::NAMES.contains(&name.as_str()))
        {
            return Err(format!(
                "unknown decoy {unknown:?}: expected one of {}",
                crate::lures::decoys::NAMES.join(", ")
            ));
        }
        if cli.http_browser_beacon {
            http_browser_beacon = true;
        }
        if cli.no_http_browser_beacon {
            http_browser_beacon = false;
        }
        if let Some(value) = cli.imap_listen {
            imap_listen = value;
        }
        if let Some(value) = cli.imaps_listen {
            imaps_listen = value;
        }
        if let Some(value) = cli.smtp_listen {
            smtp_listen = value;
        }
        if let Some(value) = cli.smtps_listen {
            smtps_listen = value;
        }
        if let Some(value) = cli.submission_listen {
            submission_listen = value;
        }
        if cli.imap {
            no_imap = false;
        }
        if cli.no_imap {
            no_imap = true;
        }
        if cli.imaps {
            no_imaps = false;
        }
        if cli.no_imaps {
            no_imaps = true;
        }
        if cli.smtp {
            no_smtp = false;
        }
        if cli.no_smtp {
            no_smtp = true;
        }
        if cli.smtps {
            no_smtps = false;
        }
        if cli.no_smtps {
            no_smtps = true;
        }
        if cli.submission {
            no_submission = false;
        }
        if cli.no_submission {
            no_submission = true;
        }
        if let Some(value) = cli.netbios_listen {
            netbios_listen = value;
        }
        if let Some(value) = cli.netbios_ns_listen {
            netbios_ns_listen = value;
        }
        if let Some(value) = cli.dns_listen {
            dns_listen = value;
        }
        dns_zone = cli.dns_zone.or(dns_zone);
        if let Some(value) = cli.rdp_listen {
            rdp_listen = value;
        }
        if let Some(value) = cli.health_listen {
            health_listen = Some(value);
        }
        if cli.netbios {
            no_netbios = false;
        }
        if cli.no_netbios {
            no_netbios = true;
        }
        if cli.netbios_ns {
            no_netbios_ns = false;
        }
        if cli.no_netbios_ns {
            no_netbios_ns = true;
        }
        if cli.dns {
            no_dns = false;
        }
        if cli.no_dns {
            no_dns = true;
        }
        if cli.rdp {
            no_rdp = false;
        }
        if cli.no_rdp {
            no_rdp = true;
        }
        if let Some(value) = cli.persona_seed {
            persona_seed = Some(value);
        }
        if cli.no_persona_random {
            persona_randomize = false;
        }
        if cli.fake_gpu {
            fake_gpu = true;
        }
        if cli.no_fake_gpu {
            fake_gpu = false;
        }
        gpu_model = cli.gpu_model.or(gpu_model);
        gpu_count = cli.gpu_count.unwrap_or(gpu_count);
        if cli.capture_downloads {
            capture_downloads = true;
        }
        if cli.no_capture_downloads {
            capture_downloads = false;
        }
        capture_dir = cli.capture_dir.unwrap_or(capture_dir);
        if let Some(value) = cli.capture_max_bytes {
            capture_max_bytes = usize::try_from(value)
                .map_err(|_| "capture max_bytes exceeds this platform's size limit".to_string())?;
        }
        for (listen_arg, enabled_arg, disabled_arg, listen, disabled) in [
            (
                cli.docker_listen,
                cli.docker,
                cli.no_docker,
                &mut docker_listen,
                &mut no_docker,
            ),
            (
                cli.redis_listen,
                cli.redis,
                cli.no_redis,
                &mut redis_listen,
                &mut no_redis,
            ),
            (
                cli.jupyter_listen,
                cli.jupyter,
                cli.no_jupyter,
                &mut jupyter_listen,
                &mut no_jupyter,
            ),
            (
                cli.ray_listen,
                cli.ray,
                cli.no_ray,
                &mut ray_listen,
                &mut no_ray,
            ),
            (
                cli.ollama_listen,
                cli.ollama,
                cli.no_ollama,
                &mut ollama_listen,
                &mut no_ollama,
            ),
            (
                cli.kube_listen,
                cli.kube,
                cli.no_kube,
                &mut kube_listen,
                &mut no_kube,
            ),
            (
                cli.telnet_listen,
                cli.telnet,
                cli.no_telnet,
                &mut telnet_listen,
                &mut no_telnet,
            ),
        ] {
            if let Some(value) = listen_arg {
                *listen = value;
            }
            if enabled_arg {
                *disabled = false;
            }
            if disabled_arg {
                *disabled = true;
            }
        }
        record_sessions = cli.record_sessions.or(record_sessions);
        if let Some(value) = cli.random_ports {
            random_ports = value;
        }
        if let Some(value) = cli.random_ports_file {
            random_ports_file = value;
        }
        if let Some(value) = cli.random_ports_address {
            random_ports_address = value;
        }
        if cli.no_random_ports_udp {
            random_ports_udp = false;
        }
        if let Some(value) = cli.web_server {
            web_server = parse_web_server(&value)?;
        }
        if let Some(value) = cli.tls_mode {
            tls_mode = parse_tls_mode(&value)?;
        }
        if let Some(value) = cli.tls_cert {
            tls_cert = Some(value);
        }
        if let Some(value) = cli.tls_key {
            tls_key = Some(value);
        }
        if !cli.acme_domain.is_empty() {
            acme_domains = cli.acme_domain;
        }
        if !cli.acme_ip.is_empty() {
            acme_ips = cli.acme_ip;
        }
        if let Some(value) = cli.acme_email {
            acme_email = Some(value);
        }
        if let Some(value) = cli.acme_directory {
            acme_directory = value;
        }
        if let Some(value) = cli.acme_cache {
            acme_cache = value;
        }
        if let Some(value) = cli.acme_profile {
            acme_profile = Some(value);
        }
        if let Some(value) = cli.user {
            user = Some(value);
        }
        if let Some(value) = cli.group {
            group = Some(value);
        }
        if let Some(value) = cli.chroot {
            chroot = Some(value);
        }
        if cli.keep_root {
            keep_root = true;
        }
        central_url = cli.central_url.or(central_url);
        central_public_key = cli.central_public_key.or(central_public_key);
        central_interval = cli.central_interval.unwrap_or(central_interval);
        central_cache = cli.central_cache.unwrap_or(central_cache);
        if cli.rotate_services {
            rotation_enabled = true;
        }
        rotation_idle_secs = cli.rotate_idle.unwrap_or(rotation_idle_secs);
        rotation_offline_min_secs = cli.rotate_offline_min.unwrap_or(rotation_offline_min_secs);
        rotation_offline_max_secs = cli.rotate_offline_max.unwrap_or(rotation_offline_max_secs);
        rotation_max_offline = cli.rotate_max_offline.unwrap_or(rotation_max_offline);
        if let Some(value) = cli.rotate_only {
            rotation_only = Some(
                value
                    .split(',')
                    .map(str::trim)
                    .map(str::to_string)
                    .collect(),
            );
        }
        if cli.rotate_personas {
            rotation_personas = true;
        }
        let central = match (central_url, central_public_key) {
            (None, None) => None,
            (Some(url), Some(key)) => {
                if !url.starts_with("file:") {
                    crate::events::validate_vector_http_url(&url)
                        .map_err(|error| format!("invalid central policy URL: {error}"))?;
                }
                if !(10..=86_400).contains(&central_interval) {
                    return Err("central policy interval must be 10 to 86400 seconds".into());
                }
                Some(CentralConfig {
                    url,
                    public_key: crate::central::parse_public_key(&key)?,
                    interval: Duration::from_secs(central_interval),
                    cache: central_cache,
                })
            }
            _ => {
                return Err(
                    "a central policy needs both a URL and a public key (--central-url, --central-public-key)"
                        .into(),
                );
            }
        };

        if tls_mode == TlsMode::File && (tls_cert.is_none() || tls_key.is_none()) {
            return Err("--tls-mode file requires both --tls-cert and --tls-key".into());
        }
        if tls_mode == TlsMode::Acme {
            if acme_domains.is_empty() && acme_ips.is_empty() {
                return Err(
                    "--tls-mode acme requires at least one --acme-domain or --acme-ip".into(),
                );
            }
            if no_http {
                return Err(
                    "--tls-mode acme requires the HTTP listener for HTTP-01 challenges".into(),
                );
            }
            for address in &acme_ips {
                address.parse::<std::net::IpAddr>().map_err(|_| {
                    format!("--acme-ip must be an IPv4 or IPv6 address, got {address}")
                })?;
            }
            if acme_profile.is_none() && !acme_ips.is_empty() {
                acme_profile = Some("shortlived".into());
            }
        }
        if acme_directory != "production"
            && acme_directory != "staging"
            && !acme_directory.starts_with("https://")
        {
            return Err("--acme-directory must be production, staging, or an https:// URL".into());
        }
        if keep_root && (user.is_some() || group.is_some()) {
            return Err("--keep-root cannot be combined with --user or --group".into());
        }
        if let Some(http) = &vector_http {
            crate::events::validate_vector_http_url(&http.url)
                .map_err(|error| format!("invalid Vector HTTP URL: {error}"))?;
            if http.batch_size == 0 {
                return Err("Vector HTTP batch_size must be greater than zero".into());
            }
            if http.flush_interval.is_zero() {
                return Err("Vector HTTP flush_interval_ms must be greater than zero".into());
            }
            for (name, value) in &http.headers {
                validate_http_header(name, value)?;
            }
        }
        if let Some(zone) = &dns_zone {
            validate_dns_zone(zone)?;
        }
        let http_injection = if injection_enabled {
            if !(injection.rate.is_finite() && injection.rate > 0.0 && injection.rate <= 1.0) {
                return Err("HTTP injection rate must be greater than 0 and at most 1".into());
            }
            if !(injection.error_rate.is_finite() && (0.0..=1.0).contains(&injection.error_rate)) {
                return Err("HTTP injection error rate must be between 0 and 1".into());
            }
            if let Some(path) = &injection.callback_path {
                crate::lures::injection::validate_callback_path(path)?;
            }
            let explicit = injection_responses_file.is_some();
            let responses_file = injection_responses_file
                .unwrap_or_else(|| PathBuf::from(crate::lures::injection::DEFAULT_RESPONSES_FILE));
            let responses =
                crate::lures::injection::load_responses(&responses_file).map_err(|error| {
                    if explicit {
                        error
                    } else {
                        format!(
                            "{error}; HTTP injection needs a responses file: create {} in the working directory or set --http-injection-responses / http.injection.responses_file",
                            crate::lures::injection::DEFAULT_RESPONSES_FILE
                        )
                    }
                })?;
            injection.set_responses(responses);
            injection
                .tokens_file
                .get_or_insert_with(|| PathBuf::from(crate::lures::injection::DEFAULT_TOKENS_FILE));
            Some(injection)
        } else {
            None
        };
        if random_ports > MAX_RANDOM_PORTS {
            return Err(format!(
                "--random-ports must be no greater than {MAX_RANDOM_PORTS}"
            ));
        }
        if !(1..=8).contains(&gpu_count) {
            return Err("GPU count must be between 1 and 8".into());
        }
        if let Some(model) = gpu_model.as_deref()
            && !crate::shell::gpu::is_supported_model(model)
        {
            return Err(format!(
                "unsupported GPU model '{model}'; supported models: {}",
                crate::shell::gpu::supported_models().join(", ")
            ));
        }
        if !(1..=1_073_741_824).contains(&capture_max_bytes) {
            return Err("capture max_bytes must be between 1 and 1073741824".into());
        }
        let parsed_rotation = parse_rotation_config(
            rotation_idle_secs,
            rotation_offline_min_secs,
            rotation_offline_max_secs,
            rotation_max_offline,
            rotation_only,
            rotation_personas,
        )?;
        let rotation = rotation_enabled.then_some(parsed_rotation);

        Ok(Self {
            ssh_listen,
            mysql_listen,
            no_mysql,
            host_key,
            log_file,
            log_format,
            vector_addr,
            vector_http,
            hooks,
            hostname,
            http_listen,
            https_listen,
            no_http,
            no_https,
            http_injection,
            http_oob_bait,
            http_browser_beacon,
            http_sqli_bait,
            ssh_pivot,
            games,
            games_pow,
            http_webshell,
            // The desk grants a root that otherwise is not withheld.
            traps: traps || change_desk,
            change_desk,
            loot,
            decoys,
            decoy_names,
            decoy_count,
            decoy_callback_host,
            imap_listen,
            imaps_listen,
            smtp_listen,
            smtps_listen,
            submission_listen,
            no_imap,
            no_imaps,
            no_smtp,
            no_smtps,
            no_submission,
            netbios_listen,
            netbios_ns_listen,
            dns_listen,
            dns_zone,
            rdp_listen,
            health_listen,
            no_netbios,
            no_netbios_ns,
            no_dns,
            no_rdp,
            persona_seed,
            persona_randomize,
            persona_kind,
            fake_gpu,
            gpu_model,
            gpu_count,
            capture_downloads,
            capture_dir,
            capture_max_bytes,
            docker_listen,
            no_docker,
            redis_listen,
            no_redis,
            jupyter_listen,
            no_jupyter,
            ray_listen,
            no_ray,
            ollama_listen,
            no_ollama,
            kube_listen,
            no_kube,
            telnet_listen,
            no_telnet,
            record_sessions,
            random_ports,
            random_ports_file,
            random_ports_address,
            random_ports_udp,
            web_server,
            tls_mode,
            tls_cert,
            tls_key,
            acme_domains,
            acme_ips,
            acme_email,
            acme_directory,
            acme_cache,
            acme_profile,
            user,
            group,
            chroot,
            keep_root,
            central,
            rotation,
        })
    }
}

fn validate_decoy_host(host: &str) -> Result<(), String> {
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let valid = !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        });
    if valid {
        Ok(())
    } else {
        Err(format!(
            "decoys.callback_host must be a hostname or IP address, got {host}"
        ))
    }
}

fn validate_dns_zone(zone: &str) -> Result<(), String> {
    if zone.parse::<IpAddr>().is_ok() {
        return Err("dns.zone must be a DNS hostname, not an IP address".into());
    }
    validate_decoy_host(zone)
        .map_err(|_| format!("dns.zone must be a valid hostname, got {zone:?}"))
}

fn parse_hooks_config(file: HooksFileConfig, config_path: &Path) -> Result<HooksConfig, String> {
    let timeout_ms = file.timeout_ms.unwrap_or(1_000);
    if !(1..=60_000).contains(&timeout_ms) {
        return Err("hooks.timeout_ms must be between 1 and 60000".into());
    }
    let workers = file.workers.unwrap_or(2);
    if !(1..=64).contains(&workers) {
        return Err("hooks.workers must be between 1 and 64".into());
    }
    if file.scripts.len() > 256 {
        return Err("hooks may configure no more than 256 scripts".into());
    }

    let base = config_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut names = std::collections::HashSet::with_capacity(file.scripts.len());
    let mut scripts = Vec::with_capacity(file.scripts.len());
    for script in file.scripts {
        let path = if script.script.is_absolute() {
            script.script
        } else {
            base.join(script.script)
        };
        if !path.is_file() {
            return Err(format!("hook script {} is not a file", path.display()));
        }
        let name = script.name.unwrap_or_else(|| {
            path.file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned()
        });
        if name.trim().is_empty() {
            return Err("hook script names must not be empty".into());
        }
        if !names.insert(name.clone()) {
            return Err(format!("duplicate hook script name '{name}'"));
        }
        if script
            .events
            .iter()
            .chain(&script.services)
            .any(|value| value.trim().is_empty())
        {
            return Err(format!(
                "hook script '{name}' has an empty event or service filter"
            ));
        }
        let cooldown_secs = script.cooldown_secs.unwrap_or(0);
        if cooldown_secs > 31_536_000 {
            return Err(format!(
                "hook script '{name}' cooldown_secs must be at most one year"
            ));
        }
        scripts.push(HookScriptConfig {
            name,
            path,
            events: script.events,
            services: script.services,
            cooldown: Duration::from_secs(cooldown_secs),
        });
    }

    Ok(HooksConfig {
        timeout: Duration::from_millis(timeout_ms),
        workers,
        scripts,
    })
}

impl Config {
    /// Whether any enabled listener serves TLS (HTTPS, IMAPS, SMTPS, RDP, or
    /// STARTTLS on IMAP/SMTP/submission) or ACME needs the certificate machinery.
    pub fn needs_tls(&self) -> bool {
        !self.no_https
            || !self.no_imaps
            || !self.no_imap
            || !self.no_smtp
            || !self.no_smtps
            || !self.no_submission
            || !self.no_rdp
            || !self.no_kube
            || self.tls_mode == TlsMode::Acme
    }

    pub(crate) fn reserved_ports(&self) -> Vec<(u16, Proto)> {
        let mut ports = vec![(self.ssh_listen.port(), Proto::Tcp)];
        let mut add = |enabled: bool, address: SocketAddr, protocol| {
            if enabled {
                ports.push((address.port(), protocol));
            }
        };
        add(!self.no_mysql, self.mysql_listen, Proto::Tcp);
        add(!self.no_http, self.http_listen, Proto::Tcp);
        add(!self.no_https, self.https_listen, Proto::Tcp);
        add(!self.no_imap, self.imap_listen, Proto::Tcp);
        add(!self.no_imaps, self.imaps_listen, Proto::Tcp);
        add(!self.no_smtp, self.smtp_listen, Proto::Tcp);
        add(!self.no_smtps, self.smtps_listen, Proto::Tcp);
        add(!self.no_submission, self.submission_listen, Proto::Tcp);
        add(!self.no_netbios, self.netbios_listen, Proto::Tcp);
        add(!self.no_netbios_ns, self.netbios_ns_listen, Proto::Udp);
        add(!self.no_dns, self.dns_listen, Proto::Udp);
        add(!self.no_dns, self.dns_listen, Proto::Tcp);
        add(!self.no_rdp, self.rdp_listen, Proto::Tcp);
        add(!self.no_docker, self.docker_listen, Proto::Tcp);
        add(!self.no_redis, self.redis_listen, Proto::Tcp);
        add(!self.no_jupyter, self.jupyter_listen, Proto::Tcp);
        add(!self.no_ray, self.ray_listen, Proto::Tcp);
        add(!self.no_ollama, self.ollama_listen, Proto::Tcp);
        add(!self.no_kube, self.kube_listen, Proto::Tcp);
        add(!self.no_telnet, self.telnet_listen, Proto::Tcp);
        if let Some(address) = self.health_listen {
            ports.push((address.port(), Proto::Tcp));
        }
        ports
    }
}

fn parse_socket(value: &str, name: &str) -> Result<SocketAddr, String> {
    value
        .parse()
        .map_err(|_| format!("{name} must be a socket address such as 0.0.0.0:1234"))
}

fn parse_rotation_config(
    idle_secs: u64,
    offline_min_secs: u64,
    offline_max_secs: u64,
    max_offline: usize,
    only: Option<Vec<String>>,
    personas: bool,
) -> Result<RotationConfig, String> {
    if idle_secs < 60 {
        return Err("service rotation idle period must be at least 60 seconds".into());
    }
    if offline_min_secs < 60
        || offline_min_secs > offline_max_secs
        || offline_max_secs > MAX_ROTATE_OFFLINE_SECS
    {
        return Err(format!(
            "service rotation offline period must be 60 to {MAX_ROTATE_OFFLINE_SECS} seconds, with minimum no greater than maximum"
        ));
    }
    if max_offline == 0 {
        return Err("service rotation max_offline must be at least 1".into());
    }

    let only = only
        .filter(|names| !names.is_empty())
        .map(|names| {
            let mut selected = Vec::with_capacity(names.len());
            for name in names {
                let name = name.trim();
                if name.is_empty() {
                    return Err("service rotation only list contains an empty name".to_string());
                }
                if !ROTATABLE_SERVICES.contains(&name) {
                    return Err(format!(
                        "unknown service '{name}' in rotation only list; supported services: {}",
                        ROTATABLE_SERVICES.join(", ")
                    ));
                }
                if !selected.iter().any(|selected| selected == name) {
                    selected.push(name.to_string());
                }
            }
            Ok(selected)
        })
        .transpose()?;

    Ok(RotationConfig {
        idle: Duration::from_secs(idle_secs),
        offline_min: Duration::from_secs(offline_min_secs),
        offline_max: Duration::from_secs(offline_max_secs),
        max_offline,
        only,
        personas,
    })
}

fn parse_web_server(value: &str) -> Result<WebServer, String> {
    match value {
        "nginx" => Ok(WebServer::Nginx),
        "apache" => Ok(WebServer::Apache),
        _ => Err(format!(
            "web server must be either nginx or apache, got {value}"
        )),
    }
}

fn parse_placements(values: &[String]) -> Result<Vec<Placement>, String> {
    let mut placements = Vec::new();
    for value in values {
        let placement = Placement::parse(value)?;
        if !placements.contains(&placement) {
            placements.push(placement);
        }
    }
    if placements.is_empty() {
        return Err("HTTP injection needs at least one placement".into());
    }
    Ok(placements)
}

fn parse_tls_mode(value: &str) -> Result<TlsMode, String> {
    match value {
        "self-signed" => Ok(TlsMode::SelfSigned),
        "file" => Ok(TlsMode::File),
        "acme" => Ok(TlsMode::Acme),
        _ => Err(format!(
            "TLS mode must be self-signed, file, or acme, got {value}"
        )),
    }
}

fn parse_log_format(value: &str) -> Result<LogFormat, String> {
    match value {
        "legacy" => Ok(LogFormat::Legacy),
        "vector" => Ok(LogFormat::Vector),
        _ => Err(format!(
            "log format must be either legacy or vector, got {value}"
        )),
    }
}

fn default_vector_http() -> VectorHttp {
    VectorHttp {
        url: String::new(),
        headers: Vec::new(),
        batch_size: 100,
        flush_interval: Duration::from_secs(1),
    }
}

fn validate_http_header(name: &str, value: &str) -> Result<(), String> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
    {
        return Err("Vector HTTP header names must be valid HTTP tokens".into());
    }
    if matches!(
        name.to_ascii_lowercase().as_str(),
        "host" | "content-length" | "content-type" | "connection"
    ) {
        return Err(format!(
            "Vector HTTP header {name} is managed by the HTTP output"
        ));
    }
    if value
        .bytes()
        .any(|byte| (byte < b' ' && byte != b'\t') || byte == b'\x7f')
    {
        return Err(format!(
            "Vector HTTP header {name} contains an invalid value"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Config, Proto, TlsMode, WebServer};
    use std::path::PathBuf;
    use std::time::Duration;

    #[test]
    fn random_ports_cli_and_yaml_options_are_applied() {
        let config = Config::parse_args(
            [
                "owl",
                "--random-ports",
                "12",
                "--random-ports-file",
                "/tmp/services",
                "--random-ports-address",
                "127.0.0.1",
                "--no-random-ports-udp",
            ]
            .map(str::to_string),
        )
        .unwrap();
        assert_eq!(config.random_ports, 12);
        assert_eq!(config.random_ports_file, PathBuf::from("/tmp/services"));
        assert_eq!(config.random_ports_address.to_string(), "127.0.0.1");
        assert!(!config.random_ports_udp);
        assert!(config.reserved_ports().contains(&(2222, Proto::Tcp)));
        assert!(config.reserved_ports().contains(&(3306, Proto::Tcp)));
        assert!(config.reserved_ports().contains(&(1137, Proto::Udp)));

        let config = parse_yaml(
            "random_ports:\n  count: 5\n  services_file: /custom/services\n  address: ::1\n  udp: false\n",
            &["--random-ports", "2"],
        )
        .unwrap();
        assert_eq!(config.random_ports, 2);
        assert_eq!(config.random_ports_file, PathBuf::from("/custom/services"));
        assert_eq!(config.random_ports_address.to_string(), "::1");
        assert!(!config.random_ports_udp);
        assert!(
            Config::parse_args(["owl", "--random-ports-address", "invalid"].map(str::to_string))
                .unwrap_err()
                .contains("invalid value 'invalid'")
        );
        assert!(
            Config::parse_args(["owl", "--random-ports", "1025"].map(str::to_string))
                .unwrap_err()
                .contains("no greater than 1024")
        );
    }

    #[test]
    fn hooks_yaml_resolves_relative_scripts_and_rejects_missing_files() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

        let directory = std::env::temp_dir().join(format!(
            "owl-hook-config-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
        ));
        let scripts = directory.join("scripts");
        std::fs::create_dir_all(&scripts).unwrap();
        let script = scripts.join("webhook.rhai");
        std::fs::write(&script, "log(event.kind);").unwrap();
        let config_path = directory.join("owl.yaml");
        std::fs::write(
            &config_path,
            "hooks:\n  timeout_ms: 250\n  workers: 3\n  scripts:\n    - name: webhook\n      script: scripts/webhook.rhai\n      events: [ssh_connect, imap_connect]\n      services: [ssh]\n      cooldown_secs: 30\n",
        )
        .unwrap();
        let config = Config::parse_args(
            ["owl", "--config", config_path.to_str().unwrap()].map(str::to_string),
        )
        .unwrap();
        let hooks = config.hooks.unwrap();
        assert_eq!(hooks.timeout, Duration::from_millis(250));
        assert_eq!(hooks.workers, 3);
        assert_eq!(hooks.scripts.len(), 1);
        assert_eq!(hooks.scripts[0].name, "webhook");
        assert_eq!(hooks.scripts[0].path, script);
        assert_eq!(hooks.scripts[0].events, ["ssh_connect", "imap_connect"]);
        assert_eq!(hooks.scripts[0].services, ["ssh"]);
        assert_eq!(hooks.scripts[0].cooldown, Duration::from_secs(30));

        std::fs::write(
            &config_path,
            "hooks:\n  scripts:\n    - script: scripts/missing.rhai\n",
        )
        .unwrap();
        let error = Config::parse_args(
            ["owl", "--config", config_path.to_str().unwrap()].map(str::to_string),
        )
        .unwrap_err();
        assert!(error.contains("hook script"));
        assert!(error.contains("is not a file"));
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn health_listener_is_off_by_default_and_configurable() {
        let config = Config::parse_args(["owl"].map(str::to_string)).unwrap();
        assert_eq!(config.health_listen, None);

        let config =
            Config::parse_args(["owl", "--health-listen", "0.0.0.0:9000"].map(str::to_string))
                .unwrap();
        assert_eq!(config.health_listen, Some("0.0.0.0:9000".parse().unwrap()));
        assert!(config.reserved_ports().contains(&(9000, Proto::Tcp)));

        let config = parse_yaml("health:\n  listen: 127.0.0.1:9001\n", &[]).unwrap();
        assert_eq!(
            config.health_listen,
            Some("127.0.0.1:9001".parse().unwrap())
        );
        let config = parse_yaml(
            "health:\n  listen: 127.0.0.1:9001\n",
            &["--health-listen", "127.0.0.1:9002"],
        )
        .unwrap();
        assert_eq!(
            config.health_listen,
            Some("127.0.0.1:9002".parse().unwrap())
        );
        assert!(
            parse_yaml("health:\n  listen: nope\n", &[])
                .unwrap_err()
                .contains("health.listen must be a socket address")
        );
    }

    #[test]
    fn ssh_listener_uses_the_ssh_specific_option() {
        let config =
            Config::parse_args(["owl", "--ssh-listen", "127.0.0.1:2223"].map(str::to_string))
                .unwrap();
        assert_eq!(config.ssh_listen.to_string(), "127.0.0.1:2223");
        assert!(
            Config::parse_args(["owl", "--listen", "127.0.0.1:2223"].map(str::to_string))
                .unwrap_err()
                .contains("unexpected argument '--listen'")
        );
    }

    #[test]
    fn paired_service_flags_use_the_last_flag() {
        let config =
            Config::parse_args(["owl", "--no-mysql", "--mysql"].map(str::to_string)).unwrap();
        assert!(!config.no_mysql);

        let config =
            Config::parse_args(["owl", "--mysql", "--no-mysql"].map(str::to_string)).unwrap();
        assert!(config.no_mysql);

        let config = Config::parse_args(["owl", "--dns", "--no-dns"].map(str::to_string)).unwrap();
        assert!(config.no_dns);
        let config = Config::parse_args(["owl", "--no-dns", "--dns"].map(str::to_string)).unwrap();
        assert!(!config.no_dns);
    }

    #[test]
    fn dns_is_disabled_by_default_and_cli_and_yaml_are_configurable() {
        let defaults = Config::parse_args(["owl"].map(str::to_string)).unwrap();
        assert!(defaults.no_dns);
        assert_eq!(defaults.dns_listen.to_string(), "0.0.0.0:1053");
        assert!(defaults.dns_zone.is_none());

        let enabled = Config::parse_args(
            [
                "owl",
                "--dns",
                "--dns-listen",
                "127.0.0.1:5300",
                "--dns-zone",
                "corp.example.test",
            ]
            .map(str::to_string),
        )
        .unwrap();
        assert!(!enabled.no_dns);
        assert_eq!(enabled.dns_listen.to_string(), "127.0.0.1:5300");
        assert_eq!(enabled.dns_zone.as_deref(), Some("corp.example.test"));
        assert!(enabled.reserved_ports().contains(&(5300, Proto::Udp)));
        assert!(enabled.reserved_ports().contains(&(5300, Proto::Tcp)));

        let from_yaml = parse_yaml(
            "dns:\n  enabled: true\n  listen: 127.0.0.1:5301\n  zone: yaml.example.test\n",
            &["--dns-zone", "cli.example.test"],
        )
        .unwrap();
        assert!(!from_yaml.no_dns);
        assert_eq!(from_yaml.dns_listen.to_string(), "127.0.0.1:5301");
        assert_eq!(from_yaml.dns_zone.as_deref(), Some("cli.example.test"));
        let disabled = parse_yaml("dns:\n  enabled: true\n", &["--no-dns"]).unwrap();
        assert!(disabled.no_dns);
    }

    #[test]
    fn dns_zone_requires_a_valid_hostname() {
        for invalid in [
            "192.0.2.1",
            "bad_name.example.test",
            "-bad.example.test",
            "bad..test",
        ] {
            let option = format!("--dns-zone={invalid}");
            let error = Config::parse_args(["owl".to_string(), option]).unwrap_err();
            assert!(error.contains("dns.zone"), "{invalid}: {error}");
        }
        assert!(parse_yaml("dns:\n  extra: true\n", &[]).is_err());
    }

    #[test]
    fn mysql_listener_defaults_to_port_3306() {
        let config = Config::parse_args(["owl".to_string()]).unwrap();
        assert_eq!(config.mysql_listen.port(), 3306);
        assert!(!config.no_mysql);
    }

    #[test]
    fn mysql_listener_can_be_configured_or_disabled() {
        let config = Config::parse_args(
            ["owl", "--mysql-listen", "127.0.0.1:3307", "--no-mysql"].map(str::to_string),
        )
        .unwrap();
        assert_eq!(config.mysql_listen.to_string(), "127.0.0.1:3307");
        assert!(config.no_mysql);
    }

    #[test]
    fn log_format_and_vector_address_can_be_configured() {
        let config = Config::parse_args(
            [
                "owl",
                "--log-format",
                "vector",
                "--vector-addr",
                "127.0.0.1:9000",
            ]
            .map(str::to_string),
        )
        .unwrap();
        assert_eq!(config.log_format, super::LogFormat::Vector);
        assert_eq!(config.vector_addr.as_deref(), Some("127.0.0.1:9000"));
    }

    #[test]
    fn yaml_file_applies_nested_options_and_vector_http_settings() {
        let config = parse_yaml(
            "hostname: web01\nweb_server: apache\nssh:\n  listen: 127.0.0.1:2223\n  host_key: /tmp/host_key\nmysql:\n  enabled: false\n  listen: 127.0.0.1:3307\nhttp:\n  enabled: false\nlogging:\n  format: vector\n  vector_http:\n    url: http://127.0.0.1:9000/events\n    headers:\n      Authorization: Bearer token\n    batch_size: 12\n    flush_interval_ms: 250\nprivileges:\n  keep_root: true\n",
            &[],
        )
        .unwrap();
        assert_eq!(config.hostname, "web01");
        assert_eq!(config.web_server, WebServer::Apache);
        assert_eq!(config.ssh_listen.to_string(), "127.0.0.1:2223");
        assert_eq!(config.host_key, PathBuf::from("/tmp/host_key"));
        assert!(config.no_mysql);
        assert_eq!(config.mysql_listen.to_string(), "127.0.0.1:3307");
        assert!(config.no_http);
        assert_eq!(config.log_format, super::LogFormat::Vector);
        assert!(config.keep_root);
        let vector_http = config.vector_http.unwrap();
        assert_eq!(vector_http.url, "http://127.0.0.1:9000/events");
        assert_eq!(
            vector_http.headers,
            [("Authorization".into(), "Bearer token".into())]
        );
        assert_eq!(vector_http.batch_size, 12);
        assert_eq!(vector_http.flush_interval, Duration::from_millis(250));
    }

    #[test]
    fn example_yaml_is_valid() {
        let config = parse_yaml(include_str!("../owl.example.yaml"), &[]).unwrap();
        assert_eq!(config.hostname, "web01");
        assert_eq!(
            config.vector_http.unwrap().url,
            "http://127.0.0.1:9001/events"
        );
    }

    #[test]
    fn cli_overrides_yaml_values_and_replaces_yaml_lists() {
        let config = parse_yaml(
            "hostname: from-file\ntls:\n  mode: acme\nacme:\n  domains: [file.example.test]\n  ips: [192.0.2.1]\n",
            &["--hostname", "from-cli", "--acme-domain", "cli.example.test", "--acme-ip", "192.0.2.2"],
        )
        .unwrap();
        assert_eq!(config.hostname, "from-cli");
        assert_eq!(config.acme_domains, ["cli.example.test"]);
        assert_eq!(config.acme_ips, ["192.0.2.2"]);
        assert_eq!(config.acme_profile.as_deref(), Some("shortlived"));
    }

    #[test]
    fn yaml_unknown_keys_are_rejected() {
        assert!(
            parse_yaml("hostnmae: typo\n", &[])
                .unwrap_err()
                .contains("cannot parse config file")
        );
    }

    #[test]
    fn vector_http_flags_validate_url_and_parse_headers() {
        let config = Config::parse_args(
            [
                "owl",
                "--vector-http-url",
                "https://vector.example.test/ingest",
                "--vector-http-header",
                "Authorization: Bearer secret",
                "--vector-http-header",
                "X-Site: west",
                "--vector-http-batch-size",
                "25",
            ]
            .map(str::to_string),
        )
        .unwrap();
        let sink = config.vector_http.unwrap();
        assert_eq!(sink.url, "https://vector.example.test/ingest");
        assert_eq!(sink.batch_size, 25);
        assert_eq!(sink.headers.len(), 2);
        assert!(
            Config::parse_args(
                ["owl", "--vector-http-url", "ftp://vector.example.test"].map(str::to_string)
            )
            .is_err()
        );
        assert!(
            Config::parse_args(
                ["owl", "--vector-http-url", "http://vector.example.test:bad"].map(str::to_string)
            )
            .is_err()
        );
    }

    fn parse_yaml(contents: &str, overrides: &[&str]) -> Result<Config, String> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT_FILE: AtomicU64 = AtomicU64::new(0);

        let path = std::env::temp_dir().join(format!(
            "owl-config-{}-{}.yaml",
            std::process::id(),
            NEXT_FILE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, contents).map_err(|error| error.to_string())?;
        let mut args = vec!["owl".to_string(), "--config".to_string()];
        args.push(path.to_string_lossy().into_owned());
        args.extend(overrides.iter().map(|value| (*value).to_string()));
        let result = Config::parse_args(args);
        let _ = std::fs::remove_file(path);
        result
    }

    #[test]
    fn http_oob_bait_is_off_by_default_and_configurable() {
        let parse = |args: &[&str]| {
            Config::parse_args(
                std::iter::once("owl")
                    .chain(args.iter().copied())
                    .map(str::to_string),
            )
            .unwrap()
            .http_oob_bait
        };
        assert!(!parse(&[]));
        assert!(parse(&["--http-oob-bait"]));
        assert!(!parse(&["--http-oob-bait", "--no-http-oob-bait"]));

        let dir = std::env::temp_dir().join(format!("owl-bait-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let main = dir.join("owl.yaml");
        std::fs::write(&main, "http:\n  oob_bait: true\n").unwrap();
        let main = main.to_str().unwrap();
        assert!(parse(&["--config", main]));
        assert!(!parse(&["--config", main, "--no-http-oob-bait"]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_traps_are_off_by_default_and_configurable() {
        let parse = |args: &[&str]| {
            let config = Config::parse_args(
                std::iter::once("owl")
                    .chain(args.iter().copied())
                    .map(str::to_string),
            )
            .unwrap();
            [
                config.games_pow,
                config.http_webshell,
                config.traps,
                config.change_desk,
                config.loot,
            ]
        };
        assert_eq!(parse(&[]), [false; 5]);
        assert_eq!(
            parse(&["--games-pow", "--http-webshell", "--traps", "--loot"]),
            [true, true, true, false, true]
        );
        // The desk grants a root that only the traps withhold.
        assert_eq!(parse(&["--change-desk"]), [false, false, true, true, false]);
        assert_eq!(parse(&["--traps", "--no-traps"]), [false; 5]);

        let decoys = |args: &[&str]| {
            Config::parse_args(
                std::iter::once("owl")
                    .chain(args.iter().copied())
                    .map(str::to_string),
            )
        };
        let defaults = decoys(&[]).unwrap();
        assert!(!defaults.decoys && defaults.no_ollama && defaults.no_kube);
        assert_eq!(defaults.decoy_count, crate::lures::decoys::DEFAULT_COUNT);
        let chosen = decoys(&["--decoy", "git", "--decoy", "llm", "--ollama", "--kube"]).unwrap();
        // Naming a decoy turns the decoys on.
        assert!(chosen.decoys && !chosen.no_ollama && !chosen.no_kube && chosen.needs_tls());
        assert_eq!(chosen.decoy_names, ["git", "llm"]);
        assert_eq!(chosen.ollama_listen.port(), 11434);
        assert_eq!(
            decoys(&["--decoys", "--decoy-count", "8"])
                .unwrap()
                .decoy_count,
            8
        );
        assert!(!decoys(&["--decoys", "--no-decoys"]).unwrap().decoys);
        assert!(decoys(&["--decoy", "nonsense"]).is_err());

        let directory =
            std::env::temp_dir().join(format!("owl-agent-traps-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("owl.yaml");
        std::fs::write(
            &path,
            "http:\n  webshell: true\ngames:\n  proof_of_work: true\ntraps:\n  enabled: true\n  change_desk: true\n  loot: true\ndecoys:\n  enabled: true\n  only: [vault, ci]\n  count: 3\nollama:\n  enabled: true\n  listen: 127.0.0.1:11500\n",
        )
        .unwrap();
        let file = path.to_str().unwrap();
        let filed = decoys(&["--config", file]).unwrap();
        assert!(filed.decoys && !filed.no_ollama && filed.no_kube);
        assert_eq!((filed.decoy_names.len(), filed.decoy_count), (2, 3));
        assert_eq!(filed.ollama_listen.port(), 11500);
        assert_eq!(
            decoys(&["--config", file, "--decoy", "api"])
                .unwrap()
                .decoy_names,
            ["api"]
        );
        assert_eq!(parse(&["--config", file]), [true; 5]);
        assert_eq!(
            parse(&["--config", file, "--no-loot", "--no-http-webshell"]),
            [true, false, true, true, false]
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn git_decoy_callback_host_is_configurable_and_validated() {
        let configured = parse_yaml(
            "decoys:\n  enabled: true\n  callback_host: hooks.example.test\n",
            &[],
        )
        .unwrap();
        assert_eq!(
            configured.decoy_callback_host.as_deref(),
            Some("hooks.example.test")
        );

        let overridden = parse_yaml(
            "decoys:\n  callback_host: hooks.example.test\n",
            &["--decoy-callback-host", "192.0.2.10"],
        )
        .unwrap();
        assert_eq!(
            overridden.decoy_callback_host.as_deref(),
            Some("192.0.2.10")
        );
        let ipv6 = Config::parse_args(
            ["owl", "--decoy-callback-host", "2001:db8::10"].map(str::to_string),
        )
        .unwrap();
        assert_eq!(ipv6.decoy_callback_host.as_deref(), Some("2001:db8::10"));
        assert!(parse_yaml("decoys:\n  callback_host: https://bad.test/path\n", &[]).is_err());
        assert!(
            Config::parse_args(
                ["owl", "--decoy-callback-host", "bad.test/path"].map(str::to_string)
            )
            .is_err()
        );
    }

    #[test]
    fn sqli_bait_pivot_and_games_are_off_by_default_and_configurable() {
        let parse = |args: &[&str]| {
            let config = Config::parse_args(
                std::iter::once("owl")
                    .chain(args.iter().copied())
                    .map(str::to_string),
            )
            .unwrap();
            (config.http_sqli_bait, config.ssh_pivot, config.games)
        };
        assert_eq!(parse(&[]), (false, false, false));
        assert_eq!(parse(&["--http-sqli-bait"]), (true, false, false));
        assert_eq!(parse(&["--ssh-pivot"]), (false, true, false));
        assert_eq!(parse(&["--games"]), (false, false, true));
        assert_eq!(
            parse(&["--games", "--no-games", "--ssh-pivot", "--no-ssh-pivot"]),
            (false, false, false)
        );
        assert_eq!(
            parse(&["--http-sqli-bait", "--no-http-sqli-bait"]),
            (false, false, false)
        );

        let dir = std::env::temp_dir().join(format!("owl-traps-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let main = dir.join("owl.yaml");
        std::fs::write(
            &main,
            "http:\n  sqli_bait: true\nssh:\n  pivot: true\ngames:\n  enabled: true\n",
        )
        .unwrap();
        let main = main.to_str().unwrap();
        assert_eq!(parse(&["--config", main]), (true, true, true));
        assert_eq!(
            parse(&["--config", main, "--no-games", "--no-http-sqli-bait"]),
            (false, true, false)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn central_policy_needs_url_and_key_together() {
        let parse = |args: &[&str]| {
            Config::parse_args(
                std::iter::once("owl")
                    .chain(args.iter().copied())
                    .map(str::to_string),
            )
        };
        let key = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
        assert!(parse(&[]).unwrap().central.is_none());
        let central = parse(&[
            "--central-url",
            "https://example.net/p.json",
            "--central-public-key",
            key,
        ])
        .unwrap()
        .central
        .unwrap();
        assert_eq!(central.public_key.len(), 32);
        assert_eq!(central.interval, Duration::from_secs(60));
        assert_eq!(central.cache, PathBuf::from("central/policy.json"));
        assert!(parse(&["--central-url", "https://example.net/p.json"]).is_err());
        assert!(parse(&["--central-public-key", key]).is_err());
        assert!(parse(&["--central-url", "ftp://x", "--central-public-key", key]).is_err());
        assert!(
            parse(&[
                "--central-url",
                "file:/tmp/p",
                "--central-public-key",
                "AAAA"
            ])
            .is_err()
        );
        assert!(
            parse(&[
                "--central-url",
                "file:/tmp/p",
                "--central-public-key",
                key,
                "--central-interval",
                "5"
            ])
            .is_err()
        );

        let dir = std::env::temp_dir().join(format!("owl-central-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let main = dir.join("owl.yaml");
        std::fs::write(
            &main,
            format!("central:\n  url: file:/tmp/p.json\n  public_key: {key}\n  interval_secs: 300\n  cache: /tmp/c.json\n"),
        )
        .unwrap();
        let central = parse(&["--config", main.to_str().unwrap()])
            .unwrap()
            .central
            .unwrap();
        assert_eq!(central.interval, Duration::from_secs(300));
        assert_eq!(central.cache, PathBuf::from("/tmp/c.json"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_browser_beacon_is_off_by_default_and_configurable() {
        let parse = |args: &[&str]| {
            Config::parse_args(
                std::iter::once("owl")
                    .chain(args.iter().copied())
                    .map(str::to_string),
            )
            .unwrap()
            .http_browser_beacon
        };
        assert!(!parse(&[]));
        assert!(parse(&["--http-browser-beacon"]));
        assert!(!parse(&[
            "--http-browser-beacon",
            "--no-http-browser-beacon"
        ]));

        let dir = std::env::temp_dir().join(format!("owl-beacon-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let main = dir.join("owl.yaml");
        std::fs::write(&main, "http:\n  browser_beacon: true\n").unwrap();
        let main = main.to_str().unwrap();
        assert!(parse(&["--config", main]));
        assert!(!parse(&["--config", main, "--no-http-browser-beacon"]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_injection_is_off_by_default_and_configurable() {
        use crate::lures::injection::Placement;
        assert!(
            Config::parse_args(["owl".to_string()])
                .unwrap()
                .http_injection
                .is_none()
        );

        let dir = std::env::temp_dir().join(format!("owl-injection-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let responses = dir.join("responses.yaml");
        std::fs::write(&responses, "responses:\n  - one {url}\n  - two {url}\n").unwrap();
        let responses_arg = responses.to_string_lossy().into_owned();

        let config = Config::parse_args(
            [
                "owl",
                "--http-injection",
                "--http-injection-responses",
                &responses_arg,
                "--http-injection-rate",
                "0.25",
                "--http-injection-error-rate",
                "0",
                "--http-injection-callback",
                "/api/verify",
                "--http-injection-placement",
                "html",
                "--http-injection-placement",
                "env",
            ]
            .map(str::to_string),
        )
        .unwrap();
        let injection = config.http_injection.unwrap();
        assert_eq!(injection.rate, 0.25);
        assert_eq!(injection.error_rate, 0.0);
        assert_eq!(injection.callback_path.as_deref(), Some("/api/verify"));
        assert_eq!(injection.placements, vec![Placement::Html, Placement::Env]);
        assert_eq!(injection.templates, vec!["one {url}", "two {url}"]);
        assert_eq!(
            injection.tokens_file,
            Some(PathBuf::from("injection-tokens.jsonl"))
        );

        // A relative responses_file is resolved against the main config file.
        let main = dir.join("owl.yaml");
        std::fs::write(
            &main,
            "http:\n  injection:\n    enabled: true\n    rate: 0.5\n    error_rate: 0.05\n    responses_file: responses.yaml\n    tokens_file: /state/tokens.jsonl\n    placements: [robots, llms_txt, motd]\n",
        )
        .unwrap();
        let main_arg = main.to_string_lossy().into_owned();
        let injection = Config::parse_args(["owl", "--config", &main_arg].map(str::to_string))
            .unwrap()
            .http_injection
            .unwrap();
        assert_eq!(injection.rate, 0.5);
        assert_eq!(injection.error_rate, 0.05);
        assert_eq!(injection.templates, vec!["one {url}", "two {url}"]);
        assert_eq!(
            injection.tokens_file,
            Some(PathBuf::from("/state/tokens.jsonl"))
        );
        assert_eq!(
            injection.placements,
            vec![Placement::Robots, Placement::LlmsTxt, Placement::Motd]
        );
        assert!(
            Config::parse_args(
                ["owl", "--config", &main_arg, "--no-http-injection"].map(str::to_string)
            )
            .unwrap()
            .http_injection
            .is_none()
        );

        for bad in [
            &["--http-injection-rate", "0"][..],
            &["--http-injection-rate", "1.5"],
            &["--http-injection-callback", "/robots.txt"],
            &["--http-injection-callback", "no-slash"],
            &["--http-injection-placement", "header"],
        ] {
            let mut args = vec![
                "owl".to_string(),
                "--http-injection".to_string(),
                "--http-injection-responses".to_string(),
                responses_arg.clone(),
            ];
            args.extend(bad.iter().map(|value| value.to_string()));
            assert!(
                Config::parse_args(args).is_err(),
                "{bad:?} should be rejected"
            );
        }
        let missing = dir.join("missing.yaml").to_string_lossy().into_owned();
        let error = Config::parse_args(
            [
                "owl",
                "--http-injection",
                "--http-injection-responses",
                &missing,
            ]
            .map(str::to_string),
        )
        .unwrap_err();
        assert!(
            error.contains("cannot read injection responses file"),
            "{error}"
        );
        let _ = std::fs::remove_dir_all(&dir);
        assert!(parse_yaml("http:\n  injection:\n    bogus: 1\n", &[]).is_err());
    }

    #[test]
    fn mail_listeners_default_on_and_can_be_configured() {
        let config = Config::parse_args(["owl".to_string()]).unwrap();
        assert_eq!(config.imap_listen.port(), 1143);
        assert_eq!(config.imaps_listen.port(), 1993);
        assert_eq!(config.smtp_listen.port(), 2525);
        assert_eq!(config.smtps_listen.port(), 4465);
        assert_eq!(config.submission_listen.port(), 5587);
        assert!(!config.no_imap && !config.no_imaps && !config.no_smtp);
        assert!(!config.no_smtps && !config.no_submission);
        assert!(config.needs_tls());

        let config = Config::parse_args(
            [
                "owl",
                "--imap-listen",
                "127.0.0.1:143",
                "--smtp-listen",
                "127.0.0.1:25",
                "--no-imaps",
                "--smtps-listen",
                "127.0.0.1:465",
                "--submission-listen",
                "127.0.0.1:587",
                "--no-submission",
                "--no-rdp",
            ]
            .map(str::to_string),
        )
        .unwrap();
        assert_eq!(config.smtps_listen.to_string(), "127.0.0.1:465");
        assert_eq!(config.submission_listen.to_string(), "127.0.0.1:587");
        assert!(config.no_submission && !config.no_smtps);
        assert_eq!(config.imap_listen.to_string(), "127.0.0.1:143");
        assert_eq!(config.smtp_listen.to_string(), "127.0.0.1:25");
        assert!(config.no_imaps);
        assert!(Config::parse_args(["owl", "--smtp-listen", "nope"].map(str::to_string)).is_err());

        let config = parse_yaml(
            "imap:\n  enabled: false\nimaps:\n  listen: 127.0.0.1:993\nsmtp:\n  enabled: false\nsmtps:\n  enabled: false\nsubmission:\n  listen: 127.0.0.1:587\nhttps:\n  enabled: false\n",
            &[],
        )
        .unwrap();
        assert!(config.no_imap && config.no_smtp && !config.no_imaps);
        assert_eq!(config.imaps_listen.to_string(), "127.0.0.1:993");
        assert!(config.no_smtps && !config.no_submission);
        assert_eq!(config.submission_listen.to_string(), "127.0.0.1:587");
        assert!(config.needs_tls());

        let config = Config::parse_args(
            [
                "owl",
                "--no-https",
                "--no-imap",
                "--no-imaps",
                "--no-smtp",
                "--no-smtps",
                "--no-submission",
                "--no-rdp",
            ]
            .map(str::to_string),
        )
        .unwrap();
        assert!(!config.needs_tls());
    }

    #[test]
    fn netbios_rdp_and_persona_options_are_parsed() {
        let config = Config::parse_args(
            [
                "owl",
                "--netbios-listen",
                "127.0.0.1:139",
                "--netbios-ns-listen",
                "127.0.0.1:137",
                "--rdp-listen",
                "127.0.0.1:3389",
                "--no-netbios-ns",
                "--persona-seed",
                "site-alpha",
            ]
            .map(str::to_string),
        )
        .unwrap();
        assert_eq!(config.netbios_listen.to_string(), "127.0.0.1:139");
        assert_eq!(config.netbios_ns_listen.to_string(), "127.0.0.1:137");
        assert_eq!(config.rdp_listen.to_string(), "127.0.0.1:3389");
        assert!(!config.no_netbios && config.no_netbios_ns && !config.no_rdp);
        assert_eq!(config.persona_seed.as_deref(), Some("site-alpha"));
        assert!(config.persona_randomize && config.needs_tls());

        let config = parse_yaml(
            "persona:\n  seed: office\n  randomize: false\nhttps:\n  enabled: false\nimap:\n  enabled: false\nimaps:\n  enabled: false\nsmtp:\n  enabled: false\nsmtps:\n  enabled: false\nsubmission:\n  enabled: false\nnetbios:\n  enabled: false\n  listen: 127.0.0.1:139\nnetbios_ns:\n  listen: 127.0.0.1:137\nrdp:\n  enabled: false\n",
            &[],
        )
        .unwrap();
        assert_eq!(config.persona_seed.as_deref(), Some("office"));
        assert!(!config.persona_randomize);
        assert!(config.no_netbios && !config.no_netbios_ns && config.no_rdp);
        assert!(!config.needs_tls());
    }

    #[test]
    fn fake_gpu_cli_yaml_and_model_validation() {
        let defaults = Config::parse_args(["owl".to_string()]).unwrap();
        assert!(!defaults.fake_gpu);
        assert_eq!(defaults.gpu_count, 1);
        assert_eq!(defaults.gpu_model, None);

        let config = Config::parse_args(
            [
                "owl",
                "--fake-gpu",
                "--gpu-model",
                "rtx 4090",
                "--gpu-count",
                "2",
            ]
            .map(str::to_string),
        )
        .unwrap();
        assert!(config.fake_gpu);
        assert_eq!(config.gpu_model.as_deref(), Some("rtx 4090"));
        assert_eq!(config.gpu_count, 2);

        let config =
            Config::parse_args(["owl", "--fake-gpu", "--no-fake-gpu"].map(str::to_string)).unwrap();
        assert!(!config.fake_gpu);
        let config =
            Config::parse_args(["owl", "--no-fake-gpu", "--fake-gpu"].map(str::to_string)).unwrap();
        assert!(config.fake_gpu);

        let config = parse_yaml(
            "gpu:\n  enabled: true\n  model: A100 80GB\n  count: 4\n",
            &["--gpu-count", "3", "--no-fake-gpu"],
        )
        .unwrap();
        assert!(!config.fake_gpu);
        assert_eq!(config.gpu_model.as_deref(), Some("A100 80GB"));
        assert_eq!(config.gpu_count, 3);

        assert!(
            Config::parse_args(["owl", "--gpu-model", "mystery card"].map(str::to_string))
                .unwrap_err()
                .contains("unsupported GPU model")
        );
        assert!(Config::parse_args(["owl", "--gpu-count", "9"].map(str::to_string)).is_err());
        assert!(parse_yaml("gpu:\n  count: 0\n", &[]).is_err());
    }

    #[test]
    fn download_capture_is_opt_in_and_cli_overrides_yaml() {
        let defaults = Config::parse_args(["owl".to_string()]).unwrap();
        assert!(!defaults.capture_downloads);
        assert_eq!(
            defaults.capture_dir,
            PathBuf::from("/var/lib/owl/downloads")
        );
        assert_eq!(defaults.capture_max_bytes, 16 * 1024 * 1024);

        let enabled = Config::parse_args(
            [
                "owl",
                "--capture-downloads",
                "--capture-dir",
                "/tmp/payloads",
                "--capture-max-bytes",
                "1024",
            ]
            .map(str::to_string),
        )
        .unwrap();
        assert!(enabled.capture_downloads);
        assert_eq!(enabled.capture_dir, PathBuf::from("/tmp/payloads"));
        assert_eq!(enabled.capture_max_bytes, 1024);

        let yaml = parse_yaml(
            "capture:\n  enabled: true\n  dir: downloads\n  max_bytes: 4096\n",
            &[],
        )
        .unwrap();
        assert!(yaml.capture_downloads);
        assert_eq!(yaml.capture_dir, std::env::temp_dir().join("downloads"));
        assert_eq!(yaml.capture_max_bytes, 4096);
        let overridden = parse_yaml(
            "capture:\n  enabled: true\n  max_bytes: 4096\n",
            &["--no-capture-downloads", "--capture-max-bytes", "2048"],
        )
        .unwrap();
        assert!(!overridden.capture_downloads);
        assert_eq!(overridden.capture_max_bytes, 2048);
        assert!(
            Config::parse_args(["owl", "--capture-max-bytes", "0"].map(str::to_string)).is_err()
        );
    }

    #[test]
    fn new_honeypots_are_opt_in_and_recording_can_be_configured() {
        let defaults = Config::parse_args(["owl".to_string()]).unwrap();
        assert!(defaults.no_docker);
        assert_eq!(defaults.docker_listen, "0.0.0.0:2375".parse().unwrap());
        assert!(defaults.no_redis);
        assert!(defaults.no_jupyter);
        assert!(defaults.no_ray);
        assert!(defaults.no_telnet);
        assert_eq!(defaults.record_sessions, None);

        let cli = Config::parse_args(
            [
                "owl",
                "--docker",
                "--docker-listen",
                "127.0.0.1:12375",
                "--record-sessions",
                "/tmp/owl-casts",
            ]
            .map(str::to_string),
        )
        .unwrap();
        assert!(!cli.no_docker);
        assert_eq!(cli.docker_listen, "127.0.0.1:12375".parse().unwrap());
        assert_eq!(cli.record_sessions, Some(PathBuf::from("/tmp/owl-casts")));

        let yaml = parse_yaml(
            "docker:\n  enabled: true\n  listen: 127.0.0.1:12375\nredis:\n  enabled: true\nrecording:\n  dir: casts\n",
            &[],
        )
        .unwrap();
        assert!(!yaml.no_docker);
        assert_eq!(yaml.docker_listen, "127.0.0.1:12375".parse().unwrap());
        assert!(!yaml.no_redis);
        assert_eq!(
            yaml.record_sessions,
            Some(std::env::temp_dir().join("casts"))
        );

        let overridden = parse_yaml("docker:\n  enabled: true\n", &["--no-docker"]).unwrap();
        assert!(overridden.no_docker);
    }

    #[test]
    fn invalid_log_format_is_rejected() {
        assert!(Config::parse_args(["owl", "--log-format", "json"].map(str::to_string)).is_err());
    }

    #[test]
    fn web_and_tls_options_are_parsed() {
        let config = Config::parse_args(
            [
                "owl",
                "--http-listen",
                "127.0.0.1:8081",
                "--no-https",
                "--web-server",
                "apache",
                "--tls-mode",
                "acme",
                "--acme-ip",
                "192.0.2.10",
            ]
            .map(str::to_string),
        )
        .unwrap();
        assert_eq!(config.http_listen.to_string(), "127.0.0.1:8081");
        assert!(config.no_https);
        assert_eq!(config.web_server, WebServer::Apache);
        assert_eq!(config.tls_mode, TlsMode::Acme);
        assert_eq!(config.acme_profile.as_deref(), Some("shortlived"));
    }

    #[test]
    fn invalid_tls_modes_are_rejected() {
        assert!(Config::parse_args(["owl", "--tls-mode", "file"].map(str::to_string)).is_err());
        assert!(
            Config::parse_args(
                [
                    "owl",
                    "--tls-mode",
                    "acme",
                    "--acme-domain",
                    "example.test",
                    "--no-http"
                ]
                .map(str::to_string)
            )
            .is_err()
        );
    }

    #[test]
    fn privilege_options_are_parsed() {
        let config = Config::parse_args(
            [
                "owl", "--user", "nobody", "--group", "nogroup", "--chroot", "/srv/owl",
            ]
            .map(str::to_string),
        )
        .unwrap();
        assert_eq!(config.user.as_deref(), Some("nobody"));
        assert_eq!(config.group.as_deref(), Some("nogroup"));
        assert_eq!(
            config.chroot.as_deref(),
            Some(std::path::Path::new("/srv/owl"))
        );
        assert!(!config.keep_root);

        let config = Config::parse_args(["owl", "--keep-root"].map(str::to_string)).unwrap();
        assert!(config.keep_root);
    }

    #[test]
    fn keep_root_rejects_identity_overrides() {
        assert!(
            Config::parse_args(["owl", "--keep-root", "--user", "nobody"].map(str::to_string))
                .is_err()
        );
    }

    #[test]
    fn service_rotation_is_opt_in_and_cli_overrides_yaml() {
        let defaults = Config::parse_args(["owl".to_string()]).unwrap();
        assert!(defaults.rotation.is_none());

        let cli = Config::parse_args(
            [
                "owl",
                "--rotate-services",
                "--rotate-idle",
                "600",
                "--rotate-offline-min",
                "90",
                "--rotate-offline-max",
                "120",
                "--rotate-max-offline",
                "3",
                "--rotate-personas",
                "--rotate-only",
                "http, redis",
            ]
            .map(str::to_string),
        )
        .unwrap()
        .rotation
        .unwrap();
        assert_eq!(cli.idle, Duration::from_secs(600));
        assert_eq!(cli.offline_min, Duration::from_secs(90));
        assert_eq!(cli.offline_max, Duration::from_secs(120));
        assert_eq!(cli.max_offline, 3);
        assert!(cli.personas);
        assert_eq!(cli.only.unwrap().join(","), "http,redis");

        let yaml = parse_yaml(
            "rotation:\n  enabled: true\n  idle_secs: 900\n  offline_min_secs: 90\n  offline_max_secs: 180\n  max_offline: 1\n  only: [http, redis]\n  personas: true\n",
            &["--rotate-idle", "1200", "--rotate-only", "https"],
        )
        .unwrap()
        .rotation
        .unwrap();
        assert_eq!(yaml.idle, Duration::from_secs(1200));
        assert_eq!(yaml.offline_min, Duration::from_secs(90));
        assert_eq!(yaml.offline_max, Duration::from_secs(180));
        assert_eq!(yaml.max_offline, 1);
        assert!(yaml.personas);
        assert_eq!(yaml.only.unwrap().join(","), "https");
    }

    #[test]
    fn invalid_service_rotation_settings_are_rejected() {
        for args in [
            vec!["--rotate-services", "--rotate-idle", "59"],
            vec!["--rotate-services", "--rotate-offline-min", "59"],
            vec![
                "--rotate-services",
                "--rotate-offline-min",
                "120",
                "--rotate-offline-max",
                "60",
            ],
            vec!["--rotate-services", "--rotate-offline-max", "604801"],
            vec!["--rotate-services", "--rotate-max-offline", "0"],
            vec!["--rotate-services", "--rotate-only", "http,unknown"],
            vec!["--rotate-services", "--rotate-only", "http,"],
        ] {
            let args =
                std::iter::once("owl".to_string()).chain(args.into_iter().map(str::to_string));
            assert!(Config::parse_args(args).is_err());
        }

        assert!(parse_yaml("rotation:\n  enabled: true\n  only: [unknown]\n", &[]).is_err());
        assert!(parse_yaml("rotation:\n  enabled: true\n  max_offline: 0\n", &[]).is_err());
        assert!(parse_yaml("rotation:\n  only: [unknown]\n", &[]).is_err());
    }

    #[test]
    fn default_persona_keeps_baseline_service_defaults() {
        let defaults = Config::parse_args(["owl"].map(str::to_string)).unwrap();
        let explicit_default = parse_yaml("persona:\n  profile: default\n", &[]).unwrap();

        for config in [defaults, explicit_default] {
            assert_eq!(config.persona_kind, crate::persona::PersonaKind::Default);
            assert_eq!(config.web_server, WebServer::Nginx);
            assert!(
                !config.no_http
                    && !config.no_https
                    && !config.no_mysql
                    && !config.no_imap
                    && !config.no_imaps
                    && !config.no_smtp
                    && !config.no_smtps
                    && !config.no_submission
                    && !config.no_netbios
                    && !config.no_netbios_ns
                    && !config.no_rdp
            );
            assert!(
                config.no_docker
                    && config.no_redis
                    && config.no_jupyter
                    && config.no_ray
                    && config.no_ollama
                    && config.no_kube
                    && config.no_telnet
                    && !config.fake_gpu
            );
        }
    }

    #[test]
    fn cli_persona_overrides_yaml_profile_and_names_are_case_insensitive() {
        let config = parse_yaml("persona:\n  profile: centos7\n", &["--persona", "GPU"]).unwrap();
        assert_eq!(config.persona_kind, crate::persona::PersonaKind::Gpu);
        assert_eq!(config.web_server, WebServer::Nginx);
        assert!(config.no_mysql);
        assert!(config.fake_gpu);
        assert!(!config.no_redis && !config.no_jupyter);

        assert_eq!(
            crate::persona::PersonaKind::parse(" MikroTik ").unwrap(),
            crate::persona::PersonaKind::MikroTik
        );
        assert!(parse_yaml("persona:\n  profile: unknown\n", &[]).is_err());
    }

    #[test]
    fn persona_presets_leave_unrelated_settings_alone() {
        let gpu = Config::parse_args(["owl", "--persona", "gpu"].map(str::to_string)).unwrap();
        assert!(!gpu.no_http && !gpu.no_https);
        assert_eq!(gpu.web_server, WebServer::Nginx);

        let mikrotik =
            Config::parse_args(["owl", "--persona", "mikrotik"].map(str::to_string)).unwrap();
        assert!(mikrotik.no_kube && mikrotik.no_docker && !mikrotik.fake_gpu);

        let centos =
            Config::parse_args(["owl", "--persona", "centos7"].map(str::to_string)).unwrap();
        assert!(centos.no_kube && centos.no_docker && centos.no_jupyter && centos.no_telnet);
        assert!(!centos.fake_gpu);
    }

    #[test]
    fn explicit_settings_override_each_persona_preset() {
        let mikrotik = Config::parse_args(
            [
                "owl",
                "--persona",
                "mikrotik",
                "--http",
                "--redis",
                "--no-telnet",
            ]
            .map(str::to_string),
        )
        .unwrap();
        assert!(!mikrotik.no_http && !mikrotik.no_redis && mikrotik.no_telnet);

        let gpu = Config::parse_args(
            [
                "owl",
                "--persona",
                "gpu",
                "--no-fake-gpu",
                "--mysql",
                "--rdp",
            ]
            .map(str::to_string),
        )
        .unwrap();
        assert!(!gpu.fake_gpu && !gpu.no_mysql && !gpu.no_rdp);

        let centos = parse_yaml(
            "persona:\n  profile: centos7\nweb_server: nginx\n",
            &["--no-redis", "--rdp"],
        )
        .unwrap();
        assert_eq!(centos.web_server, WebServer::Nginx);
        assert!(centos.no_redis);
        assert!(!centos.no_rdp);
    }

    #[test]
    fn named_personas_choose_service_defaults_and_explicit_settings_win() {
        let centos =
            Config::parse_args(["owl", "--persona", "centos7"].map(str::to_string)).unwrap();
        assert_eq!(centos.persona_kind, crate::persona::PersonaKind::CentOs7);
        assert_eq!(centos.web_server, WebServer::Apache);
        assert!(!centos.no_http && !centos.no_https && !centos.no_mysql);
        assert!(!centos.no_imap && !centos.no_smtp && !centos.no_submission);
        assert!(!centos.no_redis && centos.no_rdp);

        let gpu = Config::parse_args(["owl", "--persona", "gpu"].map(str::to_string)).unwrap();
        assert_eq!(gpu.persona_kind, crate::persona::PersonaKind::Gpu);
        assert!(gpu.fake_gpu);
        assert!(!gpu.no_jupyter && !gpu.no_ray && !gpu.no_ollama && !gpu.no_docker);
        assert!(!gpu.no_redis && gpu.no_mysql);
        assert!(gpu.no_imap && gpu.no_imaps && gpu.no_smtp && gpu.no_smtps && gpu.no_submission);
        assert!(gpu.no_netbios && gpu.no_netbios_ns && gpu.no_rdp);

        let mikrotik =
            Config::parse_args(["owl", "--persona", "mikrotik"].map(str::to_string)).unwrap();
        assert_eq!(mikrotik.persona_kind, crate::persona::PersonaKind::MikroTik);
        assert!(!mikrotik.no_telnet);
        assert!(mikrotik.no_http && mikrotik.no_https && mikrotik.no_mysql);
        assert!(mikrotik.no_imap && mikrotik.no_imaps && mikrotik.no_smtp);
        assert!(mikrotik.no_smtps && mikrotik.no_submission);
        assert!(mikrotik.no_netbios && mikrotik.no_netbios_ns && mikrotik.no_rdp);
        assert!(mikrotik.no_redis);

        assert!(Config::parse_args(["owl", "--persona", "unknown"].map(str::to_string)).is_err());

        let yaml_profile = parse_yaml("persona:\n  profile: mikrotik\n", &[]).unwrap();
        assert_eq!(
            yaml_profile.persona_kind,
            crate::persona::PersonaKind::MikroTik
        );
        assert!(!yaml_profile.no_telnet && yaml_profile.no_http && yaml_profile.no_mysql);

        let explicit = parse_yaml(
            "persona:\n  profile: centos7\nhttp:\n  enabled: false\nredis:\n  enabled: false\n",
            &["--persona", "gpu", "--http", "--no-jupyter", "--no-docker"],
        )
        .unwrap();
        assert_eq!(explicit.persona_kind, crate::persona::PersonaKind::Gpu);
        assert!(!explicit.no_http && explicit.no_redis && explicit.no_jupyter);
        assert!(explicit.fake_gpu && explicit.no_docker);
    }
}
