use std::net::SocketAddr;
use std::path::PathBuf;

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
pub struct Config {
    pub ssh_listen: SocketAddr,
    pub mysql_listen: SocketAddr,
    pub no_mysql: bool,
    pub host_key: PathBuf,
    pub log_file: Option<PathBuf>,
    pub log_format: LogFormat,
    pub vector_addr: Option<String>,
    pub hostname: String,
    pub http_listen: SocketAddr,
    pub https_listen: SocketAddr,
    pub no_http: bool,
    pub no_https: bool,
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

impl Config {
    pub fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut ssh_listen = "0.0.0.0:2222".parse().expect("static socket address");
        let mut mysql_listen = "0.0.0.0:3306".parse().expect("static socket address");
        let mut no_mysql = false;
        let mut host_key = PathBuf::from("owl_host_key");
        let mut log_file = None;
        let mut log_format = LogFormat::Legacy;
        let mut vector_addr = None;
        let mut hostname = String::from("ubuntu");
        let mut http_listen = "0.0.0.0:8080".parse().expect("static socket address");
        let mut https_listen = "0.0.0.0:8443".parse().expect("static socket address");
        let mut no_http = false;
        let mut no_https = false;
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
        let mut args = args.into_iter();
        let _program = args.next();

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
                "--host-key" => host_key = PathBuf::from(next_value(&mut args, &arg)?),
                "--log-file" => log_file = Some(PathBuf::from(next_value(&mut args, &arg)?)),
                "--log-format" => {
                    log_format = match next_value(&mut args, &arg)?.as_str() {
                        "legacy" => LogFormat::Legacy,
                        "vector" => LogFormat::Vector,
                        value => {
                            return Err(format!(
                                "--log-format must be either legacy or vector, got {value}"
                            ));
                        }
                    };
                }
                "--vector-addr" => vector_addr = Some(next_value(&mut args, &arg)?),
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
                "--no-https" => no_https = true,
                "--web-server" => {
                    web_server = match next_value(&mut args, &arg)?.as_str() {
                        "nginx" => WebServer::Nginx,
                        "apache" => WebServer::Apache,
                        value => {
                            return Err(format!(
                                "--web-server must be either nginx or apache, got {value}"
                            ));
                        }
                    };
                }
                "--tls-mode" => {
                    tls_mode = match next_value(&mut args, &arg)?.as_str() {
                        "self-signed" => TlsMode::SelfSigned,
                        "file" => TlsMode::File,
                        "acme" => TlsMode::Acme,
                        value => {
                            return Err(format!(
                                "--tls-mode must be self-signed, file, or acme, got {value}"
                            ));
                        }
                    };
                }
                "--tls-cert" => tls_cert = Some(PathBuf::from(next_value(&mut args, &arg)?)),
                "--tls-key" => tls_key = Some(PathBuf::from(next_value(&mut args, &arg)?)),
                "--acme-domain" => acme_domains.push(next_value(&mut args, &arg)?),
                "--acme-ip" => acme_ips.push(next_value(&mut args, &arg)?),
                "--acme-email" => acme_email = Some(next_value(&mut args, &arg)?),
                "--acme-directory" => acme_directory = next_value(&mut args, &arg)?,
                "--acme-cache" => acme_cache = PathBuf::from(next_value(&mut args, &arg)?),
                "--acme-profile" => acme_profile = Some(next_value(&mut args, &arg)?),
                "--user" => user = Some(next_value(&mut args, &arg)?),
                "--group" => group = Some(next_value(&mut args, &arg)?),
                "--chroot" => chroot = Some(PathBuf::from(next_value(&mut args, &arg)?)),
                "--keep-root" => keep_root = true,
                "--help" | "-h" => {
                    return Err("usage: owl [--ssh-listen ADDRESS:PORT] [--mysql-listen ADDRESS:PORT] [--no-mysql] [--host-key PATH] [--log-file PATH] [--log-format legacy|vector] [--vector-addr HOST:PORT] [--hostname NAME] [--http-listen ADDRESS:PORT] [--https-listen ADDRESS:PORT] [--no-http] [--no-https] [--web-server nginx|apache] [--tls-mode self-signed|file|acme] [--tls-cert PATH] [--tls-key PATH] [--acme-domain DOMAIN] [--acme-ip IP] [--acme-email EMAIL] [--acme-directory production|staging|URL] [--acme-cache DIR] [--acme-profile PROFILE] [--user NAME|UID] [--group NAME|GID] [--chroot DIR] [--keep-root]".into());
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

        Ok(Self {
            ssh_listen,
            mysql_listen,
            no_mysql,
            host_key,
            log_file,
            log_format,
            vector_addr,
            hostname,
            http_listen,
            https_listen,
            no_http,
            no_https,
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

fn next_value(args: &mut impl Iterator<Item = String>, option: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value after {option}"))
}

#[cfg(test)]
mod tests {
    use super::{Config, TlsMode, WebServer};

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
