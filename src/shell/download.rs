use crate::shell::fs::FakeFs;
use ring::digest::{SHA256, digest};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Download {
    pub url: String,
    pub tool: String,
    pub output_path: Option<String>,
    pub user_agent: String,
    pub url_host: Option<String>,
}

pub(crate) struct DownloadResult {
    pub output: String,
    pub status: u32,
    pub downloads: Vec<Download>,
    pub pipe_data: String,
}

#[derive(Default)]
struct Options {
    quiet: bool,
    show_error: bool,
    output: Option<OutputMode>,
    directory_prefix: Option<String>,
    user_agent: Option<String>,
    urls: Vec<String>,
}

enum OutputMode {
    File(String),
    RemoteName,
    Stdout,
}

struct ParsedUrl {
    url: String,
    host: String,
    port: u16,
    resolved_ip: String,
    size: u64,
}

pub(crate) fn run(
    tool: &str,
    args: &[String],
    cwd: &str,
    home: &str,
    fs: &mut FakeFs,
) -> DownloadResult {
    let mut output = String::new();
    let (mut options, parse_error) = if tool == "wget" {
        parse_wget(args)
    } else {
        parse_curl(args)
    };
    let default_user_agent = if tool == "wget" {
        "Wget/1.21.4"
    } else {
        "curl/8.5.0"
    };
    let user_agent = options
        .user_agent
        .take()
        .unwrap_or_else(|| default_user_agent.to_string());

    if let Some(error) = parse_error {
        output.push_str(&error);
        return DownloadResult {
            output,
            status: 2,
            downloads: Vec::new(),
            pipe_data: String::new(),
        };
    }
    if options.urls.is_empty() {
        if tool == "wget" {
            output.push_str("wget: missing URL\nUsage: wget [OPTION]... [URL]...\n");
        } else if !options.quiet || options.show_error {
            output
                .push_str("curl: no URL specified\ncurl: try 'curl --help' for more information\n");
        }
        return DownloadResult {
            output,
            status: 2,
            downloads: Vec::new(),
            pipe_data: String::new(),
        };
    }

    let mut status = 0;
    let mut downloads = Vec::new();
    let mut pipe_data = String::new();
    for raw_url in options.urls {
        let parsed = parse_url(&raw_url);
        let url = parsed
            .as_ref()
            .map_or_else(|_| normalized_url(&raw_url), |parsed| parsed.url.clone());
        let output_path = output_path(
            tool,
            options.output.as_ref(),
            options.directory_prefix.as_deref(),
            &url,
            cwd,
            home,
            fs,
        );
        let url_host = parsed.as_ref().ok().map(|parsed| parsed.host.clone());
        downloads.push(Download {
            url: url.clone(),
            tool: tool.to_string(),
            output_path: output_path.clone(),
            user_agent: user_agent.clone(),
            url_host,
        });

        let parsed = match parsed {
            Ok(parsed) => parsed,
            Err(error) => {
                status = if tool == "wget" { 4 } else { 3 };
                if tool == "wget" {
                    if !options.quiet {
                        output.push_str(&format!("wget: {error}: {url}\n"));
                    }
                } else if !options.quiet || options.show_error {
                    output.push_str(&format!("curl: (3) {error}\n"));
                }
                continue;
            }
        };

        let contents = fake_contents(output_path.as_deref().unwrap_or(&parsed.url));
        if let Some(path) = output_path.as_deref()
            && let Err(error) = fs.write(path, contents.clone())
        {
            status = if tool == "wget" { 3 } else { 23 };
            if tool == "wget" {
                if !options.quiet {
                    output.push_str(&format!("{url}: Cannot write to ‘{path}’ ({error}).\n"));
                }
            } else if !options.quiet || options.show_error {
                output.push_str("curl: (23) Failed writing received data to disk/application\n");
            }
            continue;
        }
        if output_path.is_none() {
            pipe_data.push_str(&contents);
        }

        if tool == "wget" {
            if !options.quiet {
                output.push_str(&wget_output(&parsed, output_path.as_deref()));
            }
        } else if !options.quiet {
            output.push_str(&curl_progress(&parsed));
        }
    }

    DownloadResult {
        output,
        status,
        downloads,
        pipe_data,
    }
}

fn parse_wget(args: &[String]) -> (Options, Option<String>) {
    let mut options = Options::default();
    let mut index = 0;
    let mut positional_only = false;
    while index < args.len() {
        let arg = &args[index];
        if positional_only {
            options.urls.push(arg.clone());
            index += 1;
            continue;
        }
        if arg == "--" {
            positional_only = true;
            index += 1;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--output-document=") {
            options.output = Some(wget_output_mode(value));
        } else if arg == "--output-document" {
            match next_value(args, &mut index, arg, "wget") {
                Ok(value) => options.output = Some(wget_output_mode(&value)),
                Err(error) => return (options, Some(error)),
            }
        } else if let Some(value) = arg.strip_prefix("--directory-prefix=") {
            options.directory_prefix = Some(value.to_string());
        } else if arg == "--directory-prefix" {
            match next_value(args, &mut index, arg, "wget") {
                Ok(value) => options.directory_prefix = Some(value),
                Err(error) => return (options, Some(error)),
            }
        } else if let Some(value) = arg.strip_prefix("--user-agent=") {
            options.user_agent = Some(value.to_string());
        } else if arg == "--user-agent" {
            match next_value(args, &mut index, arg, "wget") {
                Ok(value) => options.user_agent = Some(value),
                Err(error) => return (options, Some(error)),
            }
        } else if arg == "--quiet" || arg == "-q" {
            options.quiet = true;
        } else if arg.starts_with('-') && arg != "-" {
            if let Some(flags) = arg.strip_prefix('-') {
                for (offset, flag) in flags.char_indices() {
                    if let Some(option_name) = wget_value_option(flag) {
                        let inline = &flags[offset + flag.len_utf8()..];
                        let value = if inline.is_empty() {
                            match next_value(args, &mut index, option_name, "wget") {
                                Ok(value) => value,
                                Err(error) => return (options, Some(error)),
                            }
                        } else {
                            inline.to_string()
                        };
                        match flag {
                            'O' => options.output = Some(wget_output_mode(&value)),
                            'P' => options.directory_prefix = Some(value),
                            'U' => options.user_agent = Some(value),
                            _ => {}
                        }
                        break;
                    }
                    if flag == 'q' {
                        options.quiet = true;
                    }
                }
            }
        } else {
            options.urls.push(arg.clone());
        }
        index += 1;
    }
    (options, None)
}

fn wget_value_option(flag: char) -> Option<&'static str> {
    match flag {
        'O' => Some("-O"),
        'P' => Some("-P"),
        'U' => Some("-U"),
        'e' | 't' | 'T' | 'R' | 'A' => Some("wget option"),
        _ => None,
    }
}

fn wget_output_mode(value: &str) -> OutputMode {
    if value == "-" {
        OutputMode::Stdout
    } else {
        OutputMode::File(value.to_string())
    }
}

fn parse_curl(args: &[String]) -> (Options, Option<String>) {
    let mut options = Options::default();
    let mut index = 0;
    let mut positional_only = false;
    while index < args.len() {
        let arg = &args[index];
        if positional_only {
            options.urls.push(arg.clone());
            index += 1;
            continue;
        }
        if arg == "--" {
            positional_only = true;
            index += 1;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--output=") {
            options.output = Some(curl_output_mode(value));
        } else if arg == "--output" {
            match next_value(args, &mut index, arg, "curl") {
                Ok(value) => options.output = Some(curl_output_mode(&value)),
                Err(error) => return (options, Some(error)),
            }
        } else if arg == "--remote-name" {
            options.output = Some(OutputMode::RemoteName);
        } else if let Some(value) = arg.strip_prefix("--user-agent=") {
            options.user_agent = Some(value.to_string());
        } else if arg == "--user-agent" {
            match next_value(args, &mut index, arg, "curl") {
                Ok(value) => options.user_agent = Some(value),
                Err(error) => return (options, Some(error)),
            }
        } else if arg == "--silent" {
            options.quiet = true;
        } else if arg == "--show-error" {
            options.show_error = true;
        } else if arg.starts_with("--") {
            if curl_long_option_takes_value(arg)
                && arg.split_once('=').is_none()
                && let Err(error) = next_value(args, &mut index, arg, "curl")
            {
                return (options, Some(error));
            }
        } else if let Some(flags) = arg.strip_prefix('-') {
            if flags.is_empty() {
                options.urls.push(arg.clone());
                index += 1;
                continue;
            }
            for (offset, flag) in flags.char_indices() {
                if let Some(option_name) = curl_value_option(flag) {
                    let inline = &flags[offset + flag.len_utf8()..];
                    let value = if inline.is_empty() {
                        match next_value(args, &mut index, option_name, "curl") {
                            Ok(value) => value,
                            Err(error) => return (options, Some(error)),
                        }
                    } else {
                        inline.to_string()
                    };
                    match flag {
                        'o' => options.output = Some(curl_output_mode(&value)),
                        'O' => options.output = Some(OutputMode::RemoteName),
                        'A' => options.user_agent = Some(value),
                        _ => {}
                    }
                    break;
                }
                match flag {
                    's' => options.quiet = true,
                    'S' => options.show_error = true,
                    'O' => options.output = Some(OutputMode::RemoteName),
                    _ => {}
                }
            }
        } else {
            options.urls.push(arg.clone());
        }
        index += 1;
    }
    (options, None)
}

fn curl_long_option_takes_value(arg: &str) -> bool {
    let name = arg.split('=').next().unwrap_or(arg);
    matches!(
        name,
        "--alt-svc"
            | "--connect-timeout"
            | "--cookie"
            | "--data"
            | "--data-raw"
            | "--data-binary"
            | "--data-urlencode"
            | "--form"
            | "--header"
            | "--max-time"
            | "--output-dir"
            | "--proxy"
            | "--referer"
            | "--request"
            | "--retry"
            | "--user"
            | "--write-out"
    )
}

fn curl_value_option(flag: char) -> Option<&'static str> {
    match flag {
        'o' | 'A' | 'H' | 'X' | 'd' | 'F' | 'e' | 'u' | 'b' | 'm' | 'w' | 'T' => Some(match flag {
            'o' => "-o",
            'A' => "-A",
            'H' => "-H",
            'X' => "-X",
            'd' => "-d",
            'F' => "-F",
            'e' => "-e",
            'u' => "-u",
            'b' => "-b",
            'm' => "-m",
            'w' => "-w",
            'T' => "-T",
            _ => "curl option",
        }),
        _ => None,
    }
}

fn curl_output_mode(value: &str) -> OutputMode {
    if value == "-" {
        OutputMode::Stdout
    } else {
        OutputMode::File(value.to_string())
    }
}

fn next_value(
    args: &[String],
    index: &mut usize,
    option: &str,
    tool: &str,
) -> Result<String, String> {
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| format!("{tool}: option '{option}' requires an argument\n"))
}

fn output_path(
    tool: &str,
    output: Option<&OutputMode>,
    directory_prefix: Option<&str>,
    url: &str,
    cwd: &str,
    home: &str,
    fs: &FakeFs,
) -> Option<String> {
    let mode = match output {
        Some(mode) => mode,
        None if tool == "wget" => &OutputMode::RemoteName,
        None => return None,
    };
    match mode {
        OutputMode::Stdout => None,
        OutputMode::File(path) => Some(fs.resolve(cwd, path, home)),
        OutputMode::RemoteName => {
            let filename = remote_filename(url);
            let path = directory_prefix.map_or(filename.clone(), |directory| {
                format!("{}/{}", directory.trim_end_matches('/'), filename)
            });
            Some(fs.resolve(cwd, &path, home))
        }
    }
}

fn normalized_url(url: &str) -> String {
    if url.contains("://") {
        url.to_string()
    } else {
        format!("http://{url}")
    }
}

fn parse_url(input: &str) -> Result<ParsedUrl, String> {
    if input.is_empty() || input.chars().any(char::is_whitespace) {
        return Err("URL rejected: Invalid hostname".to_string());
    }
    let url = normalized_url(input);
    let (scheme, remainder) = url
        .split_once("://")
        .ok_or_else(|| "URL rejected: Invalid URL".to_string())?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return Err("Protocol not supported".to_string()),
    };
    let full_authority = remainder.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = full_authority.rsplit('@').next().unwrap_or_default();
    let (host, port) = parse_authority(authority, default_port)?;
    let identity = digest(&SHA256, url.as_bytes());
    let hash = identity.as_ref();
    let size = 1_024 + u64::from(u16::from_be_bytes([hash[0], hash[1]])) % 130_000;
    let host_octet = 1 + u16::from(hash[2]) % 253;
    Ok(ParsedUrl {
        url,
        host,
        port,
        resolved_ip: format!("203.0.113.{host_octet}"),
        size,
    })
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    if authority.is_empty() {
        return Err("URL rejected: No host part in the URL".to_string());
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, suffix) = bracketed
            .split_once(']')
            .ok_or_else(|| "URL rejected: Invalid IPv6 URL".to_string())?;
        let address = host
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| "URL rejected: Invalid IPv6 URL".to_string())?;
        let port = if suffix.is_empty() {
            default_port
        } else {
            let value = suffix
                .strip_prefix(':')
                .ok_or_else(|| "URL rejected: Invalid port number".to_string())?;
            parse_port(value)?
        };
        (address.to_string(), port)
    } else {
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (host, parse_port(port)?),
            Some(_) => return Err("URL rejected: IPv6 addresses must be bracketed".to_string()),
            None => (authority, default_port),
        };
        if host.is_empty()
            || !host
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
        {
            return Err("URL rejected: Invalid hostname".to_string());
        }
        (host.to_string(), port)
    };
    Ok((host, port))
}

fn parse_port(port: &str) -> Result<u16, String> {
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("URL rejected: Invalid port number".to_string());
    }
    port.parse::<u16>()
        .map_err(|_| "URL rejected: Invalid port number".to_string())
}

fn remote_filename(url: &str) -> String {
    let without_fragment = url.split('#').next().unwrap_or(url);
    let without_query = without_fragment
        .split('?')
        .next()
        .unwrap_or(without_fragment);
    let path = without_query
        .split_once("://")
        .map_or(without_query, |(_, rest)| {
            rest.find('/').map_or("/", |index| &rest[index..])
        });
    if path.ends_with('/') {
        return "index.html".to_string();
    }
    let Some(last) = path
        .trim_end_matches('/')
        .rsplit('/')
        .find(|part| !part.is_empty() && *part != "." && *part != "..")
    else {
        return "index.html".to_string();
    };
    last.to_string()
}

fn fake_contents(path: &str) -> String {
    let script = path
        .rsplit_once('.')
        .map(|(_, extension)| {
            matches!(
                extension.to_ascii_lowercase().as_str(),
                "sh" | "bash" | "py" | "pl"
            )
        })
        .unwrap_or(false);
    if script {
        "#!/bin/sh\nprintf 'Installation complete\\n'\n".to_string()
    } else {
        "\u{7f}ELF\u{02}\u{01}\u{01}\0\u{02}\0\u{3e}\0\0\0\0\0".to_string()
    }
}

fn wget_output(url: &ParsedUrl, output_path: Option<&str>) -> String {
    let size = human_size(url.size);
    let filename = output_path
        .and_then(|path| path.rsplit('/').next())
        .unwrap_or("STDOUT");
    format!(
        "--  {}\nResolving {} ({})... {}\nConnecting to {}|{}|:{}... connected.\nHTTP request sent, awaiting response... 200 OK\nLength: {} ({}) [application/octet-stream]\nSaving to: ‘{}’\n\n{} 100%[======================================>] {}  --.-KB/s    in 0s\n\n{} saved [{}/{}]\n",
        url.url,
        url.host,
        url.host,
        url.resolved_ip,
        url.host,
        url.resolved_ip,
        url.port,
        url.size,
        size,
        filename,
        filename,
        size,
        filename,
        url.size,
        url.size,
    )
}

fn curl_progress(url: &ParsedUrl) -> String {
    format!(
        "  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n                                 Dload  Upload   Total   Spent    Left  Speed\n\r100 {:>7}  100 {:>7}    0     0  1200k      0 --:--:-- --:--:-- --:--:-- 1200k\n",
        url.size, url.size
    )
}

fn human_size(size: u64) -> String {
    format!("{:.1}K", size as f64 / 1_024.0)
}

#[cfg(test)]
mod tests {
    use super::{parse_url, remote_filename};

    #[test]
    fn parses_urls_without_connecting_and_rejects_missing_hosts() {
        let parsed = parse_url("example.test/tools/agent.sh").unwrap();
        assert_eq!(parsed.url, "http://example.test/tools/agent.sh");
        assert_eq!(parsed.host, "example.test");
        assert_eq!(parsed.port, 80);
        assert!(parse_url("http:///tools/agent.sh").is_err());
    }

    #[test]
    fn chooses_a_safe_remote_basename() {
        assert_eq!(
            remote_filename("https://example.test/path/agent.sh?x=1"),
            "agent.sh"
        );
        assert_eq!(remote_filename("https://example.test/path/"), "index.html");
        assert_eq!(remote_filename("https://example.test/"), "index.html");
    }
}
