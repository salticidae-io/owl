use crate::config::WebServer;
use crate::events::EventLogger;
use crate::shell::{Shell, ShellExtras};
use serde_json::{Map, Value};
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const MAX_LINE: usize = 8192;
/// Longest the output of one line is held back.
const MAX_SHELL_DELAY: Duration = Duration::from_secs(25);

pub async fn serve(
    listener: TcpListener,
    events: EventLogger,
    hostname: String,
    web_server: WebServer,
    extras: ShellExtras,
) -> io::Result<()> {
    let address = listener.local_addr()?;
    log::info!("Telnet honeypot listening on {address}");
    loop {
        let (stream, peer) = listener.accept().await?;
        crate::rotation::note_accept(&stream);
        let Some(stream) = crate::central::admit(&events, "telnet", stream, peer) else {
            continue;
        };
        let events = events.clone();
        let hostname = hostname.clone();
        let extras = extras.clone();
        tokio::spawn(crate::persona::inherit(async move {
            if let Err(error) =
                handle_client(stream, peer, events, hostname, web_server, extras).await
            {
                log::debug!("Telnet client {peer} disconnected: {error}");
            }
        }));
    }
}

async fn handle_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    events: EventLogger,
    hostname: String,
    web_server: WebServer,
    extras: ShellExtras,
) -> io::Result<()> {
    let peer_text = peer.ip().to_string();
    events.record("telnet_connect", &peer_text, None, None);
    stream.write_all(b"\xff\xfb\x01\xff\xfb\x03").await?;
    stream
        .write_all(
            format!(
                "{}\r\n{hostname} login: ",
                crate::persona::get().os_pretty_name
            )
            .as_bytes(),
        )
        .await?;
    let Some(username) = read_line(&mut stream).await? else {
        return Ok(());
    };
    stream.write_all(b"Password: ").await?;
    let Some(password) = read_line(&mut stream).await? else {
        return Ok(());
    };
    let username = username.trim().to_string();
    let password = password.trim().to_string();
    events.record_with(
        "telnet_auth",
        &peer_text,
        Some(&username),
        Some(&format!("password={password} accepted=true")),
        Map::from_iter([
            ("password".into(), Value::String(password)),
            ("accepted".into(), Value::Bool(true)),
        ]),
    );
    let mut shell = Shell::new_with_web_server(username.clone(), hostname, web_server)
        .with_peer_address(peer.ip())
        .with_extras(extras);
    shell.set_interactive(true);
    let greeting = shell.greeting();
    stream.write_all(greeting.as_bytes()).await?;
    loop {
        let Some(line) = read_line(&mut stream).await? else {
            break;
        };
        let line = line.trim_end().to_string();
        let result = shell.run_line(&line);
        let delay = shell.take_delay();
        if !delay.is_zero() && !cfg!(any(test, feature = "fuzzing")) {
            tokio::time::sleep(delay.min(MAX_SHELL_DELAY)).await;
        }
        for command in shell.take_executed() {
            crate::services::ssh::record_service_executed_command(
                &events,
                &peer_text,
                Some(&username),
                "telnet",
                "interactive",
                "telnet",
                command,
            );
        }
        if !result.text.is_empty() {
            stream.write_all(result.text.as_bytes()).await?;
        }
        if result.exit {
            break;
        }
        stream.write_all(shell.prompt().as_bytes()).await?;
    }
    events.record("telnet_disconnect", &peer_text, Some(&username), None);
    Ok(())
}

async fn read_line(stream: &mut TcpStream) -> io::Result<Option<String>> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let count = timeout(Duration::from_secs(60), stream.read(&mut byte))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Telnet idle timeout"))??;
        if count == 0 {
            return Ok((!line.is_empty()).then(|| String::from_utf8_lossy(&line).into_owned()));
        }
        match byte[0] {
            0xff => {
                let mut negotiation = [0u8; 2];
                timeout(Duration::from_secs(5), stream.read_exact(&mut negotiation))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "Telnet negotiation timeout")
                    })??;
                if matches!(negotiation[0], 0xfb..=0xfe) {
                    stream
                        .write_all(&[
                            0xff,
                            if negotiation[0] == 0xfb { 0xfe } else { 0xfc },
                            negotiation[1],
                        ])
                        .await?;
                }
            }
            b'\n' => {
                return Ok(Some(
                    String::from_utf8_lossy(&line)
                        .trim_end_matches('\r')
                        .to_string(),
                ));
            }
            byte if line.len() < MAX_LINE => line.push(byte),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Telnet line too long",
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{handle_client, read_line};
    use crate::config::{LogFormat, WebServer};
    use crate::events::EventLogger;
    use serde_json::Value;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn read_until(stream: &mut tokio::net::TcpStream, marker: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        let mut byte = [0u8; 1];
        while !output.ends_with(marker) {
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                stream.read_exact(&mut byte),
            )
            .await
            .unwrap()
            .unwrap();
            output.push(byte[0]);
        }
        output
    }

    #[tokio::test]
    async fn telnet_line_reader_ignores_iac_negotiation() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_line(&mut stream).await.unwrap()
        });
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        client.write_all(b"user\r\n").await.unwrap();
        assert_eq!(server.await.unwrap().as_deref(), Some("user"));
    }

    #[tokio::test]
    async fn login_then_fake_shell_command_is_logged() {
        let log_path =
            std::env::temp_dir().join(format!("owl-telnet-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&log_path);
        let events = EventLogger::new(
            Some(&log_path),
            LogFormat::Vector,
            "sensor".into(),
            None,
            None,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            handle_client(
                stream,
                peer,
                events,
                "sensor".into(),
                WebServer::Nginx,
                crate::shell::ShellExtras::default(),
            )
            .await
            .unwrap();
        });
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        let banner = read_until(&mut client, b"login: ").await;
        assert!(
            banner
                .windows(18)
                .any(|window| window == b"Ubuntu 24.04.1 LTS")
        );
        client.write_all(b"ubuntu\r\n").await.unwrap();
        let _ = read_until(&mut client, b"Password: ").await;
        client.write_all(b"password\r\n").await.unwrap();
        let _ = read_until(&mut client, b"$ ").await;
        client.write_all(b"whoami\r\n").await.unwrap();
        let output = read_until(&mut client, b"$ ").await;
        assert!(String::from_utf8_lossy(&output).contains("ubuntu"));
        drop(client);
        server.await.unwrap();
        let records = std::fs::read_to_string(&log_path).unwrap();
        let values: Vec<Value> = records
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(
            values
                .iter()
                .any(|event| event["event_type"] == "telnet_auth")
        );
        assert!(
            values
                .iter()
                .any(|event| event["event_type"] == "telnet_command")
        );
        let _ = std::fs::remove_file(log_path);
    }
}
