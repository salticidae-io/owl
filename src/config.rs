use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Legacy,
    Vector,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub mysql_listen: SocketAddr,
    pub no_mysql: bool,
    pub host_key: PathBuf,
    pub log_file: Option<PathBuf>,
    pub log_format: LogFormat,
    pub vector_addr: Option<String>,
    pub hostname: String,
}

impl Config {
    pub fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut listen = "0.0.0.0:2222".parse().expect("static socket address");
        let mut mysql_listen = "0.0.0.0:3306".parse().expect("static socket address");
        let mut no_mysql = false;
        let mut host_key = PathBuf::from("owl_host_key");
        let mut log_file = None;
        let mut log_format = LogFormat::Legacy;
        let mut vector_addr = None;
        let mut hostname = String::from("ubuntu");
        let mut args = args.into_iter();
        let _program = args.next();

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--listen" => {
                    listen = next_value(&mut args, &arg)?.parse().map_err(|_| {
                        "--listen must be a socket address such as 0.0.0.0:2222".to_string()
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
                "--help" | "-h" => {
                    return Err("usage: owl [--listen ADDRESS:PORT] [--mysql-listen ADDRESS:PORT] [--no-mysql] [--host-key PATH] [--log-file PATH] [--log-format legacy|vector] [--vector-addr HOST:PORT] [--hostname NAME]".into());
                }
                _ => return Err(format!("unknown argument: {arg}")),
            }
        }

        Ok(Self {
            listen,
            mysql_listen,
            no_mysql,
            host_key,
            log_file,
            log_format,
            vector_addr,
            hostname,
        })
    }
}

fn next_value(args: &mut impl Iterator<Item = String>, option: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value after {option}"))
}

#[cfg(test)]
mod tests {
    use super::Config;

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
}
