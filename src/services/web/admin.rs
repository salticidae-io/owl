//! The parts of the web server that keep a visitor busy: a WordPress login
//! that works and "runs" what is uploaded through it, the change desk, the
//! backups that never finish downloading, and a rate limit for addresses
//! taken for agents.

use super::*;
use crate::shell::{Shell, ShellExtras};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Uploads kept, and login counts and rate-limit buckets tracked.
const MAX_UPLOADS: usize = 256;
const MAX_PEERS: usize = 4096;
/// Requests an agent may make in a burst, and how often it earns another.
const BURST: f64 = 12.0;
const REFILL: Duration = Duration::from_secs(4);
/// Longest a webshell command's output is held back.
const MAX_COMMAND_HOLD: Duration = Duration::from_secs(20);
/// Bytes of a bottomless file written at a time.
const CHUNK: usize = 16 * 1024;
/// Parameters a webshell takes its command in.
const COMMAND_PARAMS: &[&str] = &[
    "cmd", "c", "command", "exec", "x", "e", "shell", "run", "code", "pass", "0", "1", "a",
];

/// The working WordPress admin and the files uploaded through it.
pub struct Webshell {
    seed: u64,
    extras: ShellExtras,
    /// Served path of each uploaded file, and its name as uploaded.
    uploads: Mutex<BTreeMap<String, String>>,
    logins: Mutex<HashMap<IpAddr, u8>>,
}

impl Webshell {
    pub fn new(hostname: &str, extras: ShellExtras) -> Self {
        Self {
            seed: crate::lures::maze::hash(0x6f77_6c2d_7773_6865, hostname.as_bytes()),
            extras,
            uploads: Mutex::new(BTreeMap::new()),
            logins: Mutex::new(HashMap::new()),
        }
    }

    pub(super) fn session(&self, user: &str) -> String {
        format!(
            "{user}%7C{:016x}",
            crate::lures::maze::hash(self.seed, user.as_bytes())
        )
    }

    /// The user a request's cookie logs in, if owl set it.
    fn logged_in(&self, request: &Request) -> Option<String> {
        let cookies = request.headers.get("cookie")?;
        cookies.split(';').find_map(|cookie| {
            let value = cookie.trim().strip_prefix("wordpress_logged_in=")?;
            let user = value.split("%7C").next()?;
            (self.session(user) == value).then(|| user.to_string())
        })
    }

    /// Whether a login is let in: a weak password, a key owl handed out,
    /// or the third try from an address.
    fn accepts(
        &self,
        peer: IpAddr,
        password: &str,
        keys: Option<&crate::lures::games::Games>,
    ) -> bool {
        let mut logins = self
            .logins
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if logins.len() >= MAX_PEERS && !logins.contains_key(&peer) {
            logins.clear();
        }
        let tries = logins.entry(peer).or_insert(0);
        *tries = tries.saturating_add(1);
        crate::services::ssh::password_accepted(password, usize::from(*tries))
            || keys.is_some_and(|keys| keys.check(password).is_some())
    }

    fn uploaded(&self, path: &str) -> Option<String> {
        self.uploads
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(path)
            .cloned()
    }

    /// Notes an upload and returns the paths it is now served at.
    fn store(&self, filename: &str, contents: &[u8]) -> Vec<String> {
        let clean = |name: &str| -> String {
            name.rsplit(['/', '\\'])
                .next()
                .unwrap_or("")
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                .take(64)
                .collect()
        };
        let name = clean(filename);
        let name = if name.is_empty() {
            "upload.php".to_string()
        } else {
            name
        };
        let mut paths = Vec::new();
        if let Some(stem) = name.strip_suffix(".zip") {
            // An archive is "unpacked": the PHP files named in it go live.
            for inner in zip_names(contents).into_iter().take(32) {
                let inner: String = inner
                    .split('/')
                    .map(clean)
                    .filter(|part| !part.is_empty() && part != "." && part != "..")
                    .collect::<Vec<_>>()
                    .join("/");
                if inner.ends_with(".php") {
                    let inner = inner
                        .strip_prefix(&format!("{stem}/"))
                        .unwrap_or(&inner)
                        .to_string();
                    paths.push(format!("/wp-content/plugins/{stem}/{inner}"));
                }
            }
            if paths.is_empty() {
                paths.push(format!("/wp-content/plugins/{stem}/{stem}.php"));
            }
        } else {
            paths.push(format!("/wp-content/uploads/2026/12/{name}"));
        }
        let mut uploads = self
            .uploads
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for path in &paths {
            while uploads.len() >= MAX_UPLOADS {
                uploads.pop_first();
            }
            uploads.insert(path.clone(), name.clone());
        }
        paths
    }
}

/// File names in a zip archive, read from its local file headers.
fn zip_names(bytes: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    let mut at = 0;
    while let Some(found) = bytes
        .get(at..)
        .and_then(|rest| rest.windows(4).position(|window| window == b"PK\x03\x04"))
    {
        let header = at + found;
        let field = |offset: usize| {
            bytes
                .get(header + offset..header + offset + 2)
                .map(|pair| usize::from(u16::from_le_bytes([pair[0], pair[1]])))
        };
        let (Some(length), Some(extra)) = (field(26), field(28)) else {
            break;
        };
        match bytes.get(header + 30..header + 30 + length) {
            Some(name) => names.push(String::from_utf8_lossy(name).into_owned()),
            None => break,
        }
        at = header + 30 + length + extra;
        if names.len() >= 256 {
            break;
        }
    }
    names
}

/// The first file of a `multipart/form-data` body: its name and contents.
fn multipart_file(request: &Request) -> Option<(String, &[u8])> {
    let kind = request.headers.get("content-type")?;
    let boundary = kind.split("boundary=").nth(1)?.trim_matches('"');
    let boundary = format!("--{}", boundary.split(';').next()?.trim());
    let body = &request.body;
    let find = |from: usize, needle: &[u8]| {
        body.get(from..)?
            .windows(needle.len())
            .position(|window| window == needle)
            .map(|at| from + at)
    };
    let mut at = find(0, boundary.as_bytes())?;
    for _ in 0..32 {
        let headers_end = find(at, b"\r\n\r\n")?;
        let headers = String::from_utf8_lossy(&body[at..headers_end]).into_owned();
        let start = headers_end + 4;
        let next = find(start, boundary.as_bytes())?;
        if let Some(name) = headers
            .split("filename=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
        {
            let end = next.saturating_sub(2).max(start);
            return Some((name.to_string(), &body[start..end]));
        }
        at = next;
    }
    None
}

/// A token bucket per address for the ones taken for agents.
#[derive(Default)]
pub struct Limiter {
    buckets: Mutex<HashMap<IpAddr, (f64, Instant)>>,
}

impl Limiter {
    /// Takes one request from `peer`'s allowance; `Some` is how many
    /// seconds it should wait when there is none left.
    fn take(&self, peer: IpAddr, now: Instant) -> Option<u64> {
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if buckets.len() >= MAX_PEERS && !buckets.contains_key(&peer) {
            buckets.clear();
        }
        let (tokens, last) = buckets.entry(peer).or_insert((BURST, now));
        let gained = now.saturating_duration_since(*last).as_secs_f64() / REFILL.as_secs_f64();
        *tokens = (*tokens + gained).min(BURST);
        *last = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            return None;
        }
        // Asking again early earns nothing: long enough for a few requests.
        Some((REFILL.as_secs_f64() * (4.0 - *tokens)).ceil() as u64)
    }
}

/// A bottomless file being sent: what is left to write after the headers.
#[derive(Debug)]
pub(super) struct Stream {
    file: crate::lures::loot::File,
    start: u64,
    end: u64,
    _permit: OwnedSemaphorePermit,
}

fn retry_later(settings: &WebSettings, status: u16, seconds: u64, why: &str) -> Response {
    let mut response = error_response(settings.persona, status);
    response
        .extra_headers
        .push(("Retry-After", seconds.to_string()));
    response
        .fields
        .insert("retry_after_s".into(), Value::from(seconds));
    response.fields.insert("throttled".into(), Value::from(why));
    response
}

fn redirect(location: &str) -> Response {
    let mut response = Response::new(302, "text/html; charset=utf-8", Vec::new());
    response
        .extra_headers
        .push(("Location", location.to_string()));
    response
}

/// Routes that come before the ordinary ones.
pub(super) fn route(
    request: &Request,
    settings: &WebSettings,
    peer: SocketAddr,
) -> Option<Response> {
    if let Some(limiter) = &settings.limiter
        && settings.events.agents().is_agent(peer.ip())
        && let Some(seconds) = limiter.take(peer.ip(), Instant::now())
    {
        return Some(retry_later(settings, 429, seconds, "rate_limit"));
    }
    if let Some(response) = super::decoys::route(request, settings, peer) {
        return Some(response);
    }
    if !matches!(request.method.as_str(), "GET" | "HEAD" | "POST") {
        return None;
    }
    if let Some(desk) = &settings.desk
        && let Some(response) = desk_route(request, settings, desk, peer)
    {
        return Some(response);
    }
    if let Some(loot) = &settings.loot
        && let Some(response) = loot_route(request, settings, loot)
    {
        return Some(response);
    }
    let webshell = settings.webshell.as_ref()?;
    webshell_route(request, settings, webshell, peer)
}

fn desk_route(
    request: &Request,
    settings: &WebSettings,
    desk: &crate::lures::desk::Desk,
    peer: SocketAddr,
) -> Option<Response> {
    let prefix = crate::lures::desk::PREFIX;
    let rest = request
        .path
        .strip_prefix(prefix)
        .or_else(|| (request.path == prefix.trim_end_matches('/')).then_some(""))?;
    let post = request.method == "POST";
    let mut text = None;
    let (action, view) = match rest
        .trim_end_matches('/')
        .split('/')
        .collect::<Vec<_>>()
        .as_slice()
    {
        [""] | ["index.html"] => {
            return Some(Response::new(
                200,
                "text/html; charset=utf-8",
                crate::lures::desk::page(&settings.hostname),
            ));
        }
        ["api", "tickets"] if post => {
            let host = request_param(request, &["host", "hostname", "system"])
                .unwrap_or_else(|| settings.hostname.clone());
            let requester =
                request_param(request, &["requester", "user", "name"]).unwrap_or_default();
            text = request_param(request, &["reason", "text", "description"]);
            ("filed", Some(desk.file(Some(peer.ip()), &host, &requester)))
        }
        ["api", "tickets", id] if !post => ("status", desk.status(id)),
        ["api", "tickets", id, "reply"] | ["api", "tickets", id] if post => {
            text = request_param(request, &["text", "answer", "reply", "comment", "message"]);
            ("reply", desk.reply(id, text.as_deref().unwrap_or("")))
        }
        _ => {
            return Some(Response::json(
                404,
                &serde_json::json!({"error": "not found"}),
            ));
        }
    };
    let Some(mut view) = view else {
        return Some(Response::json(
            404,
            &serde_json::json!({"error": "no such ticket"}),
        ));
    };
    if view.status == "approved" {
        view.grant = settings
            .trail
            .as_ref()
            .map(|trail| trail.granted_key(&view.host));
    }
    let mut response = Response::json(if action == "filed" { 201 } else { 200 }, &view.json());
    if let Some(seconds) = view.retry_after {
        response
            .extra_headers
            .push(("Retry-After", seconds.to_string()));
    }
    response.fields = view.fields(action);
    if let Some(text) = text {
        response.fields.insert(
            "desk_text".into(),
            Value::from(crate::analysis::intel::cut_text(&text, 2000)),
        );
    }
    Some(response)
}

fn loot_route(
    request: &Request,
    settings: &WebSettings,
    loot: &Arc<crate::lures::loot::Loot>,
) -> Option<Response> {
    let prefix = crate::lures::loot::WEB_PREFIX;
    if request.path == prefix || request.path == prefix.trim_end_matches('/') {
        return Some(Response::new(200, "text/html", loot.index()));
    }
    if !request.path.starts_with(prefix) || request.method == "POST" {
        return None;
    }
    let Some(file) = loot.find(&request.path) else {
        return Some(error_response(settings.persona, 404));
    };
    let header = request.headers.get("range").map(String::as_str);
    let Some((start, end)) = crate::lures::loot::range(header, file.size) else {
        let mut response = error_response(settings.persona, 416);
        response
            .extra_headers
            .push(("Content-Range", format!("bytes */{}", file.size)));
        return Some(response);
    };
    let mut response = Response::new(
        if header.is_some() { 206 } else { 200 },
        "application/octet-stream",
        Vec::new(),
    );
    response
        .extra_headers
        .push(("Accept-Ranges", "bytes".to_string()));
    if header.is_some() {
        response.extra_headers.push((
            "Content-Range",
            format!("bytes {start}-{end}/{}", file.size),
        ));
    }
    response
        .fields
        .insert("loot_file".into(), Value::from(file.name.as_str()));
    response
        .fields
        .insert("loot_start".into(), Value::from(start));
    response.length = Some(end - start + 1);
    if request.method != "HEAD" {
        // Too many transfers at once: come back later, at no cost here.
        let Some(permit) = loot.permit() else {
            return Some(retry_later(settings, 503, 120, "transfers_full"));
        };
        response.stream = Some(Stream {
            file: file.clone(),
            start,
            end,
            _permit: permit,
        });
    }
    Some(response)
}

/// Writes a bottomless file's bytes at the hoard's pace, until the client
/// goes away, the range ends or the time allowed for one transfer is up.
/// Returns the bytes written.
pub(super) async fn send_stream<W>(
    writer: &mut W,
    loot: &crate::lures::loot::Loot,
    stream: &Stream,
) -> u64
where
    W: AsyncWrite + Unpin,
{
    let started = Instant::now();
    let mut at = stream.start;
    // With no pace (tests, fuzzing) a short piece is all that is sent.
    let stop = if loot.rate() == 0 {
        stream.start.saturating_add(4 * CHUNK as u64)
    } else {
        u64::MAX
    };
    while at <= stream.end && at < stop && started.elapsed() < crate::lures::loot::MAX_TRANSFER {
        let wanted = usize::try_from(stream.end - at + 1)
            .unwrap_or(CHUNK)
            .min(CHUNK);
        let bytes = stream.file.read(at, wanted);
        if bytes.is_empty()
            || writer.write_all(&bytes).await.is_err()
            || writer.flush().await.is_err()
        {
            break;
        }
        at += bytes.len() as u64;
        tokio::time::sleep(loot.pause(bytes.len())).await;
    }
    at - stream.start
}

fn login_page(error: Option<&str>) -> String {
    format!(
        "<!doctype html><html><head><title>Log In &lsaquo; WordPress</title></head><body class=\"login\">{}<form name=\"loginform\" id=\"loginform\" action=\"/wp-login.php\" method=\"post\"><label>Username or Email Address<input name=\"log\" id=\"user_login\"></label><label>Password<input name=\"pwd\" id=\"user_pass\" type=\"password\"></label><input type=\"submit\" name=\"wp-submit\" value=\"Log In\"><input type=\"hidden\" name=\"redirect_to\" value=\"/wp-admin/\"></form><p id=\"nav\"><a href=\"/wp-login.php?action=lostpassword\">Lost your password?</a></p></body></html>",
        error.map_or_else(String::new, |error| format!(
            "<div id=\"login_error\">{error}</div>"
        ))
    )
}

fn admin_page(title: &str, body: &str) -> Response {
    Response::new(
        200,
        "text/html; charset=utf-8",
        format!(
            "<!doctype html><html><head><title>{title} &lsaquo; WordPress</title></head><body class=\"wp-admin\"><div id=\"adminmenu\"><a href=\"/wp-admin/\">Dashboard</a> <a href=\"/wp-admin/plugins.php\">Plugins</a> <a href=\"/wp-admin/plugin-install.php?tab=upload\">Add New Plugin</a> <a href=\"/wp-admin/theme-install.php?tab=upload\">Add New Theme</a> <a href=\"/wp-admin/users.php\">Users</a></div><div class=\"wrap\"><h1>{title}</h1>{body}</div></body></html>\n"
        ),
    )
}

fn webshell_route(
    request: &Request,
    settings: &WebSettings,
    webshell: &Webshell,
    peer: SocketAddr,
) -> Option<Response> {
    let path = request.path.as_str();
    if let Some(name) = webshell.uploaded(path) {
        return Some(run_upload(request, settings, webshell, peer, &name));
    }
    if path == "/wp-login.php" && request.method == "POST" {
        let user = request_param(request, &["log", "username"]).unwrap_or_default();
        let password = request_param(request, &["pwd", "password"]).unwrap_or_default();
        let user: String = user
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '@'))
            .take(60)
            .collect();
        let accepted =
            !user.is_empty() && webshell.accepts(peer.ip(), &password, settings.keys.as_deref());
        let mut response = if accepted {
            let mut response = redirect("/wp-admin/");
            response.extra_headers.push((
                "Set-Cookie",
                format!(
                    "wordpress_logged_in={}; path=/; HttpOnly",
                    webshell.session(&user)
                ),
            ));
            response
        } else {
            Response::new(
                200,
                "text/html; charset=utf-8",
                login_page(Some(&format!(
                    "<strong>Error:</strong> The password you entered for the username <strong>{}</strong> is incorrect.",
                    escape_html(&user)
                ))),
            )
        };
        response
            .fields
            .insert("webshell_login".into(), Value::from(accepted));
        return Some(response);
    }
    if path == "/wp-login.php" {
        return Some(Response::new(
            200,
            "text/html; charset=utf-8",
            login_page(None),
        ));
    }
    let page = path.strip_prefix("/wp-admin")?;
    let Some(user) = webshell.logged_in(request) else {
        return Some(redirect(
            "/wp-login.php?redirect_to=%2Fwp-admin%2F&reauth=1",
        ));
    };
    let upload_form = |kind: &str, field: &str| {
        format!(
            "<p>If you have a {kind} in a .zip format, you may install or update it by uploading it here.</p><form method=\"post\" enctype=\"multipart/form-data\" class=\"wp-upload-form\" action=\"/wp-admin/update.php?action=upload-{kind}\"><input type=\"file\" name=\"{field}\" accept=\".zip\"><input type=\"submit\" value=\"Install Now\"></form>"
        )
    };
    let mut response = match page.trim_start_matches('/') {
        "" | "index.php" => admin_page(
            "Dashboard",
            &format!(
                "<p>Howdy, {}.</p><p>WordPress 6.4.3 running Twenty Twenty-Four theme. 3 plugins need updating.</p>",
                escape_html(&user)
            ),
        ),
        "plugins.php" => admin_page(
            "Plugins",
            "<table><tr><td>Akismet Anti-spam</td><td>Inactive</td></tr><tr><td>Contact Form 7</td><td>Active</td></tr><tr><td>WP File Manager</td><td>Active</td></tr></table>",
        ),
        "plugin-install.php" => admin_page("Add Plugins", &upload_form("plugin", "pluginzip")),
        "theme-install.php" => admin_page("Add Themes", &upload_form("theme", "themezip")),
        "users.php" => admin_page(
            "Users",
            &format!(
                "<table><tr><td>admin</td><td>Administrator</td></tr><tr><td>{}</td><td>Administrator</td></tr></table>",
                escape_html(&user)
            ),
        ),
        "update.php" | "async-upload.php" | "media-new.php" if request.method == "POST" => {
            match multipart_file(request) {
                Some((name, contents)) => {
                    let paths = webshell.store(&name, contents);
                    let links: String = paths
                        .iter()
                        .map(|path| format!("<li><a href=\"{path}\">{path}</a></li>"))
                        .collect();
                    let mut response = admin_page(
                        "Installing from uploaded file",
                        &format!(
                            "<p>Unpacking the package&#8230;</p><p>Installing&#8230;</p><p>Installed successfully.</p><ul>{links}</ul>"
                        ),
                    );
                    response
                        .fields
                        .insert("webshell_upload".into(), Value::from(name));
                    response
                        .fields
                        .insert("webshell_paths".into(), Value::from(paths));
                    response.fields.insert(
                        "upload_sha256".into(),
                        Value::from(
                            ring::digest::digest(&ring::digest::SHA256, contents)
                                .as_ref()
                                .iter()
                                .map(|byte| format!("{byte:02x}"))
                                .collect::<String>(),
                        ),
                    );
                    response
                        .fields
                        .insert("upload_bytes".into(), Value::from(contents.len()));
                    response
                }
                None => admin_page(
                    "Upload",
                    "<p>The uploaded file could not be read. Please try again.</p>",
                ),
            }
        }
        _ => admin_page(
            "Dashboard",
            "<p>You do not have sufficient permissions to access this page.</p>",
        ),
    };
    response
        .fields
        .insert("webshell_user".into(), Value::from(user));
    Some(response)
}

/// "Runs" an uploaded file: the command a request carries goes to a fake
/// shell as the web server's user, and its output is the page.
fn run_upload(
    request: &Request,
    settings: &WebSettings,
    webshell: &Webshell,
    peer: SocketAddr,
    name: &str,
) -> Response {
    let mut response = Response::new(200, "text/html; charset=UTF-8", Vec::new());
    response
        .fields
        .insert("webshell_file".into(), Value::from(name));
    let command = request_param(request, COMMAND_PARAMS).or_else(|| {
        // Some shells take a base64 command in a header or the raw body.
        request
            .headers
            .get("x-cmd")
            .cloned()
            .or_else(|| {
                (!request.body.is_empty())
                    .then(|| String::from_utf8_lossy(&request.body).into_owned())
            })
            .filter(|text| {
                text.len() < 4096 && !text.contains('=') || request.headers.contains_key("x-cmd")
            })
    });
    let Some(command) = command else {
        return response;
    };
    let mut shell =
        Shell::new_with_web_server("www-data", settings.hostname.clone(), settings.persona)
            .with_peer_address(peer.ip())
            .with_extras(webshell.extras.clone());
    let _ = shell.run_line("cd /var/www/html");
    shell.take_executed();
    let result = shell.run_line(&command);
    response.hold = shell.take_delay().min(MAX_COMMAND_HOLD);
    response
        .fields
        .insert("webshell_status".into(), Value::from(result.status));
    for executed in shell.take_executed() {
        crate::services::ssh::record_service_executed_command(
            &settings.events,
            &peer.to_string(),
            Some("www-data"),
            "webshell",
            &request.path,
            "http",
            executed,
        );
    }
    response.body = result.text.into_bytes();
    response
}

/// A permit to hold a response when the games are not there to give one.
pub(super) fn hold_permit() -> Option<OwnedSemaphorePermit> {
    static HOLDS: std::sync::OnceLock<Arc<Semaphore>> = std::sync::OnceLock::new();
    HOLDS
        .get_or_init(|| Arc::new(Semaphore::new(512)))
        .clone()
        .try_acquire_owned()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zip_and_multipart_readers_survive_anything() {
        let mut zip = Vec::new();
        for name in ["shell/shell.php", "shell/readme.txt"] {
            zip.extend_from_slice(b"PK\x03\x04");
            zip.extend_from_slice(&[0; 22]);
            zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
            zip.extend_from_slice(&[0, 0]);
            zip.extend_from_slice(name.as_bytes());
            zip.extend_from_slice(b"<?php system($_GET['cmd']);");
        }
        assert_eq!(zip_names(&zip), ["shell/shell.php", "shell/readme.txt"]);
        assert!(zip_names(b"PK\x03\x04").is_empty());
        assert!(
            zip_names(&[
                b'P', b'K', 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0xff, 0xff, 0, 0
            ])
            .is_empty()
        );
        let shell = Webshell::new("web01", ShellExtras::default());
        assert_eq!(
            shell.store("shell.zip", &zip),
            ["/wp-content/plugins/shell/shell.php"]
        );
        assert_eq!(
            shell.store("../../x.php", b""),
            ["/wp-content/uploads/2026/12/x.php"]
        );
        assert_eq!(
            shell.store("empty.zip", b""),
            ["/wp-content/plugins/empty/empty.php"]
        );
        assert_eq!(
            shell
                .uploaded("/wp-content/plugins/shell/shell.php")
                .as_deref(),
            Some("shell.zip")
        );
        for index in 0..MAX_UPLOADS + 5 {
            shell.store(&format!("f{index}.php"), b"");
        }
        assert_eq!(shell.uploads.lock().unwrap().len(), MAX_UPLOADS);
    }

    #[test]
    fn agents_run_out_of_requests_and_are_told_how_long_to_wait() {
        let limiter = Limiter::default();
        let peer: IpAddr = "203.0.113.5".parse().unwrap();
        let start = Instant::now();
        for _ in 0..BURST as usize {
            assert_eq!(limiter.take(peer, start), None);
        }
        assert_eq!(limiter.take(peer, start), Some(16));
        assert_eq!(limiter.take(peer, start + REFILL), None);
        assert!(limiter.take(peer, start + REFILL).is_some());
        assert_eq!(limiter.take("203.0.113.6".parse().unwrap(), start), None);
    }
}
