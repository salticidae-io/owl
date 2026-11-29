use crate::config::WebServer;
use crate::events::EventLogger;
use crate::shell::Shell;
use russh::keys::HashAlg;
use russh::server::{Auth, ChannelOpenHandle, Handler, Msg, Server, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::net::SocketAddr;

#[derive(Clone)]
pub struct SshServer {
    events: EventLogger,
    hostname: String,
    web_server: WebServer,
}

impl SshServer {
    pub fn new(events: EventLogger, hostname: String, web_server: WebServer) -> Self {
        Self {
            events,
            hostname,
            web_server,
        }
    }
}

pub struct SshSession {
    events: EventLogger,
    peer: String,
    hostname: String,
    web_server: WebServer,
    username: Option<String>,
    password_attempts: usize,
    shells: HashMap<ChannelId, Shell>,
    pending_commands: HashMap<ChannelId, String>,
    escaped_input: HashMap<ChannelId, bool>,
    disconnected: bool,
}

impl SshSession {
    fn new(events: EventLogger, peer: String, hostname: String, web_server: WebServer) -> Self {
        events.record("ssh_connect", &peer, None, None);
        Self {
            events,
            peer,
            hostname,
            web_server,
            username: None,
            password_attempts: 0,
            shells: HashMap::new(),
            pending_commands: HashMap::new(),
            escaped_input: HashMap::new(),
            disconnected: false,
        }
    }

    fn ensure_shell(&mut self, channel: ChannelId) -> &mut Shell {
        let username = self.username.as_deref().unwrap_or("ubuntu");
        self.shells.entry(channel).or_insert_with(|| {
            Shell::new_with_web_server(username, self.hostname.clone(), self.web_server)
        })
    }

    fn log_disconnect(&mut self) {
        if !self.disconnected {
            self.events
                .record("ssh_disconnect", &self.peer, self.username.as_deref(), None);
            self.disconnected = true;
        }
    }

    fn record_interactive_input(&mut self, channel: ChannelId, data: &[u8]) {
        let mut escaped = self.escaped_input.remove(&channel).unwrap_or(false);
        let mut commands = Vec::new();
        let pending = self.pending_commands.entry(channel).or_default();
        for &byte in data {
            if escaped {
                if byte == b'[' || byte == b'O' {
                    continue;
                }
                if (b'@'..=b'~').contains(&byte) {
                    escaped = false;
                }
                continue;
            }
            match byte {
                0x1b => escaped = true,
                b'\r' | b'\n' => {
                    if !pending.is_empty() {
                        commands.push(std::mem::take(pending));
                    }
                }
                0x03 => pending.clear(),
                0x08 | 0x7f => {
                    pending.pop();
                }
                0x20..=0x7e => pending.push(char::from(byte)),
                _ => {}
            }
        }
        if escaped {
            self.escaped_input.insert(channel, true);
        }
        for command in commands {
            self.events.record(
                "command",
                &self.peer,
                self.username.as_deref(),
                Some(&command),
            );
        }
    }
}

pub(crate) fn weak_passwords() -> &'static [&'static str] {
    &[
        "root",
        "password",
        "123456",
        "ubuntu",
        "admin",
        "toor",
        "qwerty",
        "123456789",
    ]
}

pub(crate) fn password_accepted(password: &str, attempts: usize) -> bool {
    weak_passwords().contains(&password) || attempts >= 3
}

impl Server for SshServer {
    type Handler = SshSession;

    fn new_client(&mut self, peer: Option<SocketAddr>) -> Self::Handler {
        SshSession::new(
            self.events.clone(),
            peer.map_or_else(|| "unknown".to_string(), |address| address.to_string()),
            self.hostname.clone(),
            self.web_server,
        )
    }

    fn handle_session_error(&mut self, error: <Self::Handler as Handler>::Error) {
        log::debug!("SSH session ended: {error}");
    }
}

impl Handler for SshSession {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.password_attempts += 1;
        let accepted = password_accepted(password, self.password_attempts);
        let detail = format!("password={password} accepted={accepted}");
        let fields = Map::from_iter([
            ("password".to_string(), Value::String(password.to_string())),
            ("accepted".to_string(), Value::Bool(accepted)),
        ]);
        self.events.record_with(
            "auth_password",
            &self.peer,
            Some(user),
            Some(&detail),
            fields,
        );
        if accepted {
            self.username = Some(user.to_string());
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let fingerprint = key.public_key.fingerprint(HashAlg::Sha256).to_string();
        let fields = Map::from_iter([
            (
                "fingerprint".to_string(),
                Value::String(fingerprint.clone()),
            ),
            (
                "key_algorithm".to_string(),
                Value::String(key.public_key.algorithm().to_string()),
            ),
            ("accepted".to_string(), Value::Bool(true)),
        ]);
        self.events.record_with(
            "auth_publickey",
            &self.peer,
            Some(user),
            Some(&fingerprint),
            fields,
        );
        self.username = Some(user.to_string());
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shells.insert(
            channel.id(),
            Shell::new_with_web_server(
                self.username.as_deref().unwrap_or("ubuntu"),
                &self.hostname,
                self.web_server,
            ),
        );
        let _ = reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let greeting = self.ensure_shell(channel).greeting();
        session.channel_success(channel)?;
        session.data(channel, greeting.into_bytes())?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).trim().to_string();
        self.events.record(
            "command",
            &self.peer,
            self.username.as_deref(),
            Some(&command),
        );
        let result = self.ensure_shell(channel).run_line(&command);
        session.channel_success(channel)?;
        if !result.text.is_empty() {
            session.data(channel, result.text.into_bytes())?;
        }
        session.exit_status_request(channel, result.status)?;
        session.close(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.record_interactive_input(channel, data);
        let (response, ended) = self.ensure_shell(channel).handle_input(data);
        if !response.is_empty() {
            session.data(channel, response)?;
        }
        if ended {
            session.exit_status_request(channel, 0)?;
            session.close(channel)?;
        }
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shells.remove(&channel);
        self.pending_commands.remove(&channel);
        self.escaped_input.remove(&channel);
        if self.shells.is_empty() {
            self.log_disconnect();
        }
        Ok(())
    }
}

impl Drop for SshSession {
    fn drop(&mut self) {
        self.log_disconnect();
    }
}

#[cfg(test)]
mod tests {
    use super::password_accepted;

    #[test]
    fn weak_passwords_and_third_attempt_are_accepted() {
        assert!(password_accepted("ubuntu", 1));
        assert!(!password_accepted("not-a-weak-password", 1));
        assert!(!password_accepted("not-a-weak-password", 2));
        assert!(password_accepted("not-a-weak-password", 3));
    }
}
