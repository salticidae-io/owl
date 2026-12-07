use serde::Deserialize;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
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
    pub hostname: String,
    pub http_listen: SocketAddr,
    pub https_listen: SocketAddr,
    pub no_http: bool,
    pub no_https: bool,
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
    pub rdp_listen: SocketAddr,
    pub no_netbios: bool,
    pub no_netbios_ns: bool,
    pub no_rdp: bool,
    pub persona_seed: Option<String>,
    pub persona_randomize: bool,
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
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    hostname: Option<String>,
    web_server: Option<String>,
    ssh: Option<SshFileConfig>,
    mysql: Option<ServiceFileConfig>,
    http: Option<ServiceFileConfig>,
    https: Option<ServiceFileConfig>,
    imap: Option<ServiceFileConfig>,
    imaps: Option<ServiceFileConfig>,
    smtp: Option<ServiceFileConfig>,
    smtps: Option<ServiceFileConfig>,
    submission: Option<ServiceFileConfig>,
    netbios: Option<ServiceFileConfig>,
    netbios_ns: Option<ServiceFileConfig>,
    rdp: Option<ServiceFileConfig>,
    persona: Option<PersonaFileConfig>,
    random_ports: Option<RandomPortsFileConfig>,
    tls: Option<TlsFileConfig>,
    acme: Option<AcmeFileConfig>,
    logging: Option<LoggingFileConfig>,
    privileges: Option<PrivilegesFileConfig>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SshFileConfig {
    listen: Option<String>,
    host_key: Option<PathBuf>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceFileConfig {
    enabled: Option<bool>,
    listen: Option<String>,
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
    seed: Option<String>,
    randomize: Option<bool>,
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

impl Config {
    pub fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut raw_args = args.into_iter();
        let _program = raw_args.next();
        let mut config_path = None;
        let mut cli_args = Vec::new();
        while let Some(arg) = raw_args.next() {
            if arg == "--config" {
                if config_path.is_some() {
                    return Err("--config may only be specified once".into());
                }
                config_path = Some(PathBuf::from(next_value(&mut raw_args, &arg)?));
            } else {
                cli_args.push(arg);
            }
        }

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
        let mut rdp_listen = "0.0.0.0:3389".parse().expect("static socket address");
        let mut no_netbios = false;
        let mut no_netbios_ns = false;
        let mut no_rdp = false;
        let mut persona_seed = None;
        let mut persona_randomize = true;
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
        let mut args = cli_args.into_iter();
        let mut acme_domains_cli = false;
        let mut acme_ips_cli = false;
        let mut vector_http_headers_cli = false;

        if let Some(path) = config_path {
            let contents = std::fs::read_to_string(&path)
                .map_err(|error| format!("cannot read config file {}: {error}", path.display()))?;
            let file: FileConfig = serde_saphyr::from_str(&contents)
                .map_err(|error| format!("cannot parse config file {}: {error}", path.display()))?;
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
            if let Some(persona) = file.persona {
                persona_seed = persona.seed.or(persona_seed);
                if let Some(value) = persona.randomize {
                    persona_randomize = value;
                }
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
        }

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--ssh-listen" => {
                    ssh_listen = next_value(&mut args, &arg)?.parse().map_err(|_| {
                        "--ssh-listen must be a socket address such as 0.0.0.0:2222".to_string()
                    })?;
                }
                "--mysql-listen" => {
                    mysql_listen = next_value(&mut args, &arg)?.parse().map_err(|_| {
                        "--mysql-listen must be a socket address such as 0.0.0.0:3306".to_string()
                    })?;
                }
                "--no-mysql" => no_mysql = true,
                "--mysql" => no_mysql = false,
                "--host-key" => host_key = PathBuf::from(next_value(&mut args, &arg)?),
                "--log-file" => log_file = Some(PathBuf::from(next_value(&mut args, &arg)?)),
                "--log-format" => {
                    log_format = parse_log_format(&next_value(&mut args, &arg)?)?;
                }
                "--vector-addr" => vector_addr = Some(next_value(&mut args, &arg)?),
                "--vector-http-url" => {
                    vector_http.get_or_insert_with(default_vector_http).url =
                        next_value(&mut args, &arg)?;
                }
                "--vector-http-header" => {
                    let value = next_value(&mut args, &arg)?;
                    let (name, value) = value.split_once(':').ok_or_else(|| {
                        "--vector-http-header must use the form 'Name: value'".to_string()
                    })?;
                    let name = name.trim();
                    let value = value.trim();
                    validate_http_header(name, value)?;
                    let http = vector_http.get_or_insert_with(default_vector_http);
                    if !vector_http_headers_cli {
                        http.headers.clear();
                        vector_http_headers_cli = true;
                    }
                    http.headers.push((name.to_string(), value.to_string()));
                }
                "--vector-http-batch-size" => {
                    let value = next_value(&mut args, &arg)?;
                    let batch_size = value.parse::<usize>().map_err(|_| {
                        "--vector-http-batch-size must be a positive integer".to_string()
                    })?;
                    vector_http
                        .get_or_insert_with(default_vector_http)
                        .batch_size = batch_size;
                }
                "--hostname" => hostname = next_value(&mut args, &arg)?,
                "--http-listen" => {
                    http_listen = next_value(&mut args, &arg)?.parse().map_err(|_| {
                        "--http-listen must be a socket address such as 0.0.0.0:8080".to_string()
                    })?;
                }
                "--https-listen" => {
                    https_listen = next_value(&mut args, &arg)?.parse().map_err(|_| {
                        "--https-listen must be a socket address such as 0.0.0.0:8443".to_string()
                    })?;
                }
                "--no-http" => no_http = true,
                "--http" => no_http = false,
                "--no-https" => no_https = true,
                "--https" => no_https = false,
                "--imap-listen" => imap_listen = parse_socket(&next_value(&mut args, &arg)?, &arg)?,
                "--imaps-listen" => {
                    imaps_listen = parse_socket(&next_value(&mut args, &arg)?, &arg)?;
                }
                "--smtp-listen" => smtp_listen = parse_socket(&next_value(&mut args, &arg)?, &arg)?,
                "--no-imap" => no_imap = true,
                "--imap" => no_imap = false,
                "--no-imaps" => no_imaps = true,
                "--imaps" => no_imaps = false,
                "--no-smtp" => no_smtp = true,
                "--smtp" => no_smtp = false,
                "--smtps-listen" => {
                    smtps_listen = parse_socket(&next_value(&mut args, &arg)?, &arg)?;
                }
                "--submission-listen" => {
                    submission_listen = parse_socket(&next_value(&mut args, &arg)?, &arg)?;
                }
                "--no-smtps" => no_smtps = true,
                "--smtps" => no_smtps = false,
                "--no-submission" => no_submission = true,
                "--submission" => no_submission = false,
                "--netbios-listen" => {
                    netbios_listen = parse_socket(&next_value(&mut args, &arg)?, &arg)?;
                }
                "--netbios-ns-listen" => {
                    netbios_ns_listen = parse_socket(&next_value(&mut args, &arg)?, &arg)?;
                }
                "--rdp-listen" => rdp_listen = parse_socket(&next_value(&mut args, &arg)?, &arg)?,
                "--netbios" => no_netbios = false,
                "--no-netbios" => no_netbios = true,
                "--netbios-ns" => no_netbios_ns = false,
                "--no-netbios-ns" => no_netbios_ns = true,
                "--rdp" => no_rdp = false,
                "--no-rdp" => no_rdp = true,
                "--persona-seed" => persona_seed = Some(next_value(&mut args, &arg)?),
                "--no-persona-random" => persona_randomize = false,
                "--random-ports" => {
                    random_ports = next_value(&mut args, &arg)?
                        .parse()
                        .map_err(|_| "--random-ports must be a non-negative integer".to_string())?;
                }
                "--random-ports-file" => {
                    random_ports_file = PathBuf::from(next_value(&mut args, &arg)?);
                }
                "--random-ports-address" => {
                    let value = next_value(&mut args, &arg)?;
                    random_ports_address = value.parse().map_err(|_| {
                        format!(
                            "--random-ports-address must be an IPv4 or IPv6 address, got {value}"
                        )
                    })?;
                }
                "--no-random-ports-udp" => random_ports_udp = false,
                "--web-server" => {
                    web_server = parse_web_server(&next_value(&mut args, &arg)?)?;
                }
                "--tls-mode" => {
                    tls_mode = parse_tls_mode(&next_value(&mut args, &arg)?)?;
                }
                "--tls-cert" => tls_cert = Some(PathBuf::from(next_value(&mut args, &arg)?)),
                "--tls-key" => tls_key = Some(PathBuf::from(next_value(&mut args, &arg)?)),
                "--acme-domain" => {
                    if !acme_domains_cli {
                        acme_domains.clear();
                        acme_domains_cli = true;
                    }
                    acme_domains.push(next_value(&mut args, &arg)?);
                }
                "--acme-ip" => {
                    if !acme_ips_cli {
                        acme_ips.clear();
                        acme_ips_cli = true;
                    }
                    acme_ips.push(next_value(&mut args, &arg)?);
                }
                "--acme-email" => acme_email = Some(next_value(&mut args, &arg)?),
                "--acme-directory" => acme_directory = next_value(&mut args, &arg)?,
                "--acme-cache" => acme_cache = PathBuf::from(next_value(&mut args, &arg)?),
                "--acme-profile" => acme_profile = Some(next_value(&mut args, &arg)?),
                "--user" => user = Some(next_value(&mut args, &arg)?),
                "--group" => group = Some(next_value(&mut args, &arg)?),
                "--chroot" => chroot = Some(PathBuf::from(next_value(&mut args, &arg)?)),
                "--keep-root" => keep_root = true,
                "--help" | "-h" => {
                    return Err("usage: owl [--config PATH] [--ssh-listen ADDRESS:PORT] [--mysql-listen ADDRESS:PORT] [--mysql|--no-mysql] [--host-key PATH] [--log-file PATH] [--log-format legacy|vector] [--vector-addr HOST:PORT] [--vector-http-url URL] [--vector-http-header 'Name: value'] [--vector-http-batch-size N] [--hostname NAME] [--http-listen ADDRESS:PORT] [--https-listen ADDRESS:PORT] [--http|--no-http] [--https|--no-https] [--imap-listen ADDRESS:PORT] [--imaps-listen ADDRESS:PORT] [--smtp-listen ADDRESS:PORT] [--smtps-listen ADDRESS:PORT] [--submission-listen ADDRESS:PORT] [--imap|--no-imap] [--imaps|--no-imaps] [--smtp|--no-smtp] [--smtps|--no-smtps] [--submission|--no-submission] [--netbios-listen ADDRESS:PORT] [--netbios|--no-netbios] [--netbios-ns-listen ADDRESS:PORT] [--netbios-ns|--no-netbios-ns] [--rdp-listen ADDRESS:PORT] [--rdp|--no-rdp] [--persona-seed STRING] [--no-persona-random] [--random-ports N] [--random-ports-file PATH] [--random-ports-address IP] [--no-random-ports-udp] [--web-server nginx|apache] [--tls-mode self-signed|file|acme] [--tls-cert PATH] [--tls-key PATH] [--acme-domain DOMAIN] [--acme-ip IP] [--acme-email EMAIL] [--acme-directory production|staging|URL] [--acme-cache DIR] [--acme-profile PROFILE] [--user NAME|UID] [--group NAME|GID] [--chroot DIR] [--keep-root]".into());
                }
                _ => return Err(format!("unknown argument: {arg}")),
            }
        }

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
        if random_ports > MAX_RANDOM_PORTS {
            return Err(format!(
                "--random-ports must be no greater than {MAX_RANDOM_PORTS}"
            ));
        }

        Ok(Self {
            ssh_listen,
            mysql_listen,
            no_mysql,
            host_key,
            log_file,
            log_format,
            vector_addr,
            vector_http,
            hostname,
            http_listen,
            https_listen,
            no_http,
            no_https,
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
            rdp_listen,
            no_netbios,
            no_netbios_ns,
            no_rdp,
            persona_seed,
            persona_randomize,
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
        })
    }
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
        add(!self.no_rdp, self.rdp_listen, Proto::Tcp);
        ports
    }
}

fn next_value(args: &mut impl Iterator<Item = String>, option: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value after {option}"))
}

fn parse_socket(value: &str, name: &str) -> Result<SocketAddr, String> {
    value
        .parse()
        .map_err(|_| format!("{name} must be a socket address such as 0.0.0.0:1234"))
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
        assert_eq!(
            Config::parse_args(["owl", "--random-ports-address", "invalid"].map(str::to_string))
                .unwrap_err(),
            "--random-ports-address must be an IPv4 or IPv6 address, got invalid"
        );
        assert!(
            Config::parse_args(["owl", "--random-ports", "1025"].map(str::to_string))
                .unwrap_err()
                .contains("no greater than 1024")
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
                .contains("unknown argument: --listen")
        );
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
}
