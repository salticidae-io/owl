use crate::shell::Shell;
use crate::shell::fs::Entry;
use ring::digest::{SHA256, digest};
use std::io;
use std::path::Path;

const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 8192;

#[derive(Default)]
pub(crate) struct ScpSession {
    root: String,
    directories: Vec<String>,
    buffer: Vec<u8>,
    current: Option<(String, usize)>,
    uploads: Vec<crate::services::ssh::sftp::Upload>,
}

impl ScpSession {
    pub fn new(root: String) -> Self {
        Self {
            root,
            ..Self::default()
        }
    }

    pub fn feed(&mut self, data: &[u8], shell: &mut Shell) -> io::Result<Vec<u8>> {
        self.buffer.extend_from_slice(data);
        let mut response = Vec::new();
        loop {
            if let Some((path, size)) = self.current.clone() {
                if self.buffer.len() < size.saturating_add(1) {
                    break;
                }
                let bytes = self.buffer.drain(..size).collect::<Vec<_>>();
                if self.buffer.first() != Some(&0) {
                    response.extend_from_slice(b"\x01missing scp file terminator\n");
                    return Ok(response);
                }
                self.buffer.drain(..1);
                shell.transfer_write(&path, &bytes).map_err(invalid)?;
                let hash = digest(&SHA256, &bytes);
                self.uploads.push(crate::services::ssh::sftp::Upload {
                    path,
                    size_bytes: bytes.len(),
                    sha256: hash
                        .as_ref()
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect(),
                    method: "scp",
                });
                self.current = None;
                response.push(0);
                continue;
            }
            let Some(newline) = self.buffer.iter().position(|byte| *byte == b'\n') else {
                if self.buffer.len() > MAX_HEADER_BYTES {
                    return Err(invalid("scp control line too long"));
                }
                break;
            };
            let header = self.buffer.drain(..=newline).collect::<Vec<_>>();
            let header =
                String::from_utf8_lossy(&header[..header.len().saturating_sub(1)]).to_string();
            if header.is_empty() {
                response.push(0);
                continue;
            }
            match header.as_bytes()[0] {
                b'T' => response.push(0),
                b'D' => {
                    let Some((_, name)) = header.split_once(' ') else {
                        response.extend_from_slice(b"\x01invalid directory record\n");
                        return Ok(response);
                    };
                    let Some((_, name)) = name.split_once(' ') else {
                        response.extend_from_slice(b"\x01invalid directory record\n");
                        return Ok(response);
                    };
                    let parent = self.directories.last().unwrap_or(&self.root);
                    let path = join_path(parent, name);
                    if shell.transfer_entry(&path).is_none() {
                        let _ = shell.transfer_mkdir(&path);
                    }
                    self.directories.push(path);
                    response.push(0);
                }
                b'E' => {
                    self.directories.pop();
                    response.push(0);
                }
                b'C' => {
                    let mut fields = header[1..].splitn(3, ' ');
                    let _mode = fields.next();
                    let size = fields
                        .next()
                        .and_then(|value| value.parse::<usize>().ok())
                        .filter(|value| *value <= MAX_FILE_BYTES);
                    let name = fields.next();
                    let (Some(size), Some(name)) = (size, name) else {
                        response.extend_from_slice(b"\x01invalid or oversized file record\n");
                        return Ok(response);
                    };
                    let parent = self.directories.last().unwrap_or(&self.root);
                    let path = self.destination_path(parent, name, shell);
                    self.current = Some((path, size));
                    response.push(0);
                }
                _ => {
                    response.extend_from_slice(b"\x01unsupported scp record\n");
                    return Ok(response);
                }
            }
        }
        Ok(response)
    }

    pub fn take_uploads(&mut self) -> Vec<crate::services::ssh::sftp::Upload> {
        std::mem::take(&mut self.uploads)
    }

    fn destination_path(&self, parent: &str, name: &str, shell: &Shell) -> String {
        let root_is_directory = matches!(shell.transfer_entry(parent), Some(Entry::Directory));
        if root_is_directory || !self.directories.is_empty() {
            join_path(parent, name)
        } else if Path::new(parent)
            .file_name()
            .is_some_and(|file| file == name)
        {
            parent.to_string()
        } else {
            let directory = Path::new(parent)
                .parent()
                .and_then(Path::to_str)
                .unwrap_or("/");
            join_path(directory, name)
        }
    }
}

fn join_path(parent: &str, name: &str) -> String {
    let child = name.trim_start_matches('/');
    if parent == "/" {
        format!("/{child}")
    } else {
        format!("{}/{child}", parent.trim_end_matches('/'))
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::ScpSession;
    use crate::config::WebServer;
    use crate::shell::Shell;

    #[test]
    fn scp_sink_receives_and_records_a_file() {
        let mut shell = Shell::new_with_web_server("ubuntu", "host", WebServer::Nginx);
        let mut scp = ScpSession::new("/home/ubuntu".into());
        let payload = b"#!/bin/sh\necho safe\n";
        let mut input = format!("C0644 {} miner.sh\n", payload.len()).into_bytes();
        input.extend_from_slice(payload);
        input.push(0);
        let response = scp.feed(&input, &mut shell).unwrap();
        assert_eq!(response, [0, 0]);
        assert_eq!(
            shell.transfer_read("/home/ubuntu/miner.sh").as_deref(),
            Some("#!/bin/sh\necho safe\n")
        );
        assert_eq!(scp.take_uploads()[0].method, "scp");
    }
}
