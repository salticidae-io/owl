use crate::shell::Shell;
use crate::shell::fs::Entry;
use ring::digest::{SHA256, digest};
use std::collections::HashMap;
use std::io;

const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_PACKET_BYTES: usize = MAX_FILE_BYTES + 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Upload {
    pub path: String,
    pub size_bytes: usize,
    pub sha256: String,
    pub method: &'static str,
}

#[derive(Default)]
pub(crate) struct SftpSession {
    buffer: Vec<u8>,
    handles: HashMap<String, Handle>,
    uploads: Vec<Upload>,
    /// How long the reads since the last call should seem to have taken.
    delay: std::time::Duration,
    /// Bottomless files opened since the last call.
    loot_opened: Vec<String>,
}

enum Handle {
    File {
        path: String,
        data: Vec<u8>,
        writable: bool,
        upload: bool,
    },
    Directory {
        entries: Vec<(String, Entry)>,
        /// What each entry says it weighs.
        sizes: Vec<u64>,
        cursor: usize,
    },
    /// A file whose bytes are made up as they are read.
    Loot {
        file: crate::lures::loot::File,
        pause_per_byte: std::time::Duration,
    },
}

impl SftpSession {
    pub fn feed(&mut self, data: &[u8], shell: &mut Shell) -> io::Result<Vec<u8>> {
        self.buffer.extend_from_slice(data);
        if self.buffer.len() > MAX_PACKET_BYTES + 4 {
            return Err(invalid("SFTP input buffer exceeds limit"));
        }
        let mut output = Vec::new();
        loop {
            if self.buffer.len() < 4 {
                break;
            }
            let length = usize::try_from(u32::from_be_bytes(
                self.buffer[..4]
                    .try_into()
                    .map_err(|_| invalid("invalid SFTP packet length"))?,
            ))
            .map_err(|_| invalid("SFTP packet length exceeds platform limit"))?;
            if length == 0 || length > MAX_PACKET_BYTES {
                return Err(invalid("invalid SFTP packet length"));
            }
            if self.buffer.len() < length + 4 {
                break;
            }
            let packet = self.buffer[4..4 + length].to_vec();
            self.buffer.drain(..4 + length);
            output.extend_from_slice(&self.handle_packet(&packet, shell)?);
        }
        Ok(output)
    }

    /// How long to hold the last response back: bottomless files come at
    /// the hoard's pace.
    pub fn take_delay(&mut self) -> std::time::Duration {
        std::mem::take(&mut self.delay)
    }

    pub fn take_loot_opened(&mut self) -> Vec<String> {
        std::mem::take(&mut self.loot_opened)
    }

    pub fn take_uploads(&mut self) -> Vec<Upload> {
        std::mem::take(&mut self.uploads)
    }

    fn handle_packet(&mut self, packet: &[u8], shell: &mut Shell) -> io::Result<Vec<u8>> {
        let Some((&kind, rest)) = packet.split_first() else {
            return Err(invalid("empty SFTP packet"));
        };
        if kind == 1 {
            let mut response = vec![2];
            put_u32(&mut response, 3);
            return frame(response);
        }
        if kind == 200 {
            let (request, _) = request_id(rest)?;
            return status(request, 8, "unsupported extension");
        }
        let (request, mut cursor) = request_id(rest)?;
        let response = match kind {
            3 => self.open(request, rest, &mut cursor, shell)?,
            4 => self.close(request, rest, &mut cursor, shell)?,
            5 => self.read(request, rest, &mut cursor)?,
            6 => self.write(request, rest, &mut cursor)?,
            7 | 17 => self.stat(request, rest, &mut cursor, shell)?,
            8 => self.fstat(request, rest, &mut cursor)?,
            9 | 10 => status(request, 0, "")?,
            11 => self.opendir(request, rest, &mut cursor, shell)?,
            12 => self.readdir(request, rest, &mut cursor)?,
            13 | 15 => self.remove(request, rest, &mut cursor, shell)?,
            14 => self.mkdir(request, rest, &mut cursor, shell)?,
            16 => self.realpath(request, rest, &mut cursor, shell)?,
            18 => self.rename(request, rest, &mut cursor, shell)?,
            _ => status(request, 8, "unsupported operation")?,
        };
        Ok(response)
    }

    fn open(
        &mut self,
        request: u32,
        packet: &[u8],
        cursor: &mut usize,
        shell: &mut Shell,
    ) -> io::Result<Vec<u8>> {
        let name = get_text(packet, cursor)?;
        let flags = get_u32(packet, cursor)?;
        skip_attrs(packet, cursor)?;
        let path = shell.transfer_resolve(&name);
        let existing = shell.transfer_entry(&path);
        let create = flags & 0x08 != 0;
        let writable = flags & 0x02 != 0;
        if !writable && let Some((file, pause)) = shell.loot_file(&path) {
            let Some(handle) = self.new_handle() else {
                return status(request, 4, "too many open handles");
            };
            self.loot_opened.push(path);
            self.handles.insert(
                handle.clone(),
                Handle::Loot {
                    file,
                    pause_per_byte: pause,
                },
            );
            return handle_response(request, &handle);
        }
        if existing.is_none() && !create {
            return status(request, 2, "no such file");
        }
        if matches!(existing, Some(Entry::Directory)) {
            return status(request, 4, "is a directory");
        }
        let mut contents = shell.transfer_read(&path).unwrap_or_default().into_bytes();
        if flags & 0x10 != 0 {
            contents.clear();
        }
        let upload = writable && (create || flags & 0x10 != 0 || existing.is_none());
        let Some(handle) = self.new_handle() else {
            return status(request, 4, "too many open handles");
        };
        self.handles.insert(
            handle.clone(),
            Handle::File {
                path,
                data: contents,
                writable,
                upload,
            },
        );
        handle_response(request, &handle)
    }

    fn close(
        &mut self,
        request: u32,
        packet: &[u8],
        cursor: &mut usize,
        shell: &mut Shell,
    ) -> io::Result<Vec<u8>> {
        let handle = get_text(packet, cursor)?;
        let Some(opened) = self.handles.remove(&handle) else {
            return status(request, 9, "invalid handle");
        };
        if let Handle::File {
            path,
            data,
            writable: true,
            upload: true,
        } = opened
        {
            if data.len() > MAX_FILE_BYTES {
                return status(request, 4, "file too large");
            }
            shell.transfer_write(&path, &data).map_err(invalid)?;
            let hash = digest(&SHA256, &data);
            self.uploads.push(Upload {
                path,
                size_bytes: data.len(),
                sha256: hash
                    .as_ref()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
                method: "sftp",
            });
        }
        status(request, 0, "")
    }

    fn read(&mut self, request: u32, packet: &[u8], cursor: &mut usize) -> io::Result<Vec<u8>> {
        let handle = get_text(packet, cursor)?;
        let offset = usize::try_from(get_u64(packet, cursor)?)
            .map_err(|_| invalid("file offset too large"))?;
        let length = usize::try_from(get_u32(packet, cursor)?)
            .map_err(|_| invalid("read length too large"))?
            .min(64 * 1024);
        if let Some(Handle::Loot {
            file,
            pause_per_byte,
        }) = self.handles.get(&handle)
        {
            let bytes = file.read(offset as u64, length);
            if bytes.is_empty() {
                return status(request, 1, "end of file");
            }
            self.delay += *pause_per_byte * u32::try_from(bytes.len()).unwrap_or(u32::MAX);
            let mut response = vec![103];
            put_u32(&mut response, request);
            put_string(&mut response, &bytes);
            return frame(response);
        }
        let Some(Handle::File { data, .. }) = self.handles.get(&handle) else {
            return status(request, 9, "invalid file handle");
        };
        if offset >= data.len() {
            return status(request, 1, "end of file");
        }
        let end = offset.saturating_add(length).min(data.len());
        let mut response = vec![103];
        put_u32(&mut response, request);
        put_string(&mut response, &data[offset..end]);
        frame(response)
    }

    fn write(&mut self, request: u32, packet: &[u8], cursor: &mut usize) -> io::Result<Vec<u8>> {
        let handle = get_text(packet, cursor)?;
        let offset = usize::try_from(get_u64(packet, cursor)?)
            .map_err(|_| invalid("file offset too large"))?;
        let data = get_bytes(packet, cursor)?;
        let end = offset
            .checked_add(data.len())
            .filter(|end| *end <= MAX_FILE_BYTES)
            .ok_or_else(|| invalid("SFTP upload exceeds size limit"))?;
        let Some(Handle::File {
            data: file,
            writable: true,
            ..
        }) = self.handles.get_mut(&handle)
        else {
            return status(request, 9, "invalid writable file handle");
        };
        if file.len() < end {
            file.resize(end, 0);
        }
        file[offset..end].copy_from_slice(&data);
        status(request, 0, "")
    }

    fn stat(
        &self,
        request: u32,
        packet: &[u8],
        cursor: &mut usize,
        shell: &Shell,
    ) -> io::Result<Vec<u8>> {
        let path = shell.transfer_resolve(&get_text(packet, cursor)?);
        let Some(entry) = shell.transfer_entry(&path) else {
            return status(request, 2, "no such file");
        };
        let mut response = vec![105];
        put_u32(&mut response, request);
        put_attrs(&mut response, &entry, entry_size(shell, &path, &entry));
        frame(response)
    }

    fn fstat(&self, request: u32, packet: &[u8], cursor: &mut usize) -> io::Result<Vec<u8>> {
        let handle = get_text(packet, cursor)?;
        match self.handles.get(&handle) {
            None => status(request, 9, "invalid handle"),
            Some(Handle::Loot { file, .. }) => size_response(request, file.size),
            Some(_) => attrs_response(request),
        }
    }

    fn opendir(
        &mut self,
        request: u32,
        packet: &[u8],
        cursor: &mut usize,
        shell: &Shell,
    ) -> io::Result<Vec<u8>> {
        let path = shell.transfer_resolve(&get_text(packet, cursor)?);
        let Some(entries) = shell.transfer_list(&path) else {
            return status(request, 2, "no such directory");
        };
        let sizes = entries
            .iter()
            .map(|(name, entry)| {
                let child = format!("{}/{name}", path.trim_end_matches('/'));
                entry_size(shell, &child, entry)
            })
            .collect();
        let Some(handle) = self.new_handle() else {
            return status(request, 4, "too many open handles");
        };
        self.handles.insert(
            handle.clone(),
            Handle::Directory {
                entries,
                sizes,
                cursor: 0,
            },
        );
        handle_response(request, &handle)
    }

    fn readdir(&mut self, request: u32, packet: &[u8], cursor: &mut usize) -> io::Result<Vec<u8>> {
        let handle = get_text(packet, cursor)?;
        let Some(Handle::Directory {
            entries,
            sizes,
            cursor,
        }) = self.handles.get_mut(&handle)
        else {
            return status(request, 9, "invalid directory handle");
        };
        if *cursor >= entries.len() {
            return status(request, 1, "end of directory");
        }
        let batch_end = cursor.saturating_add(64).min(entries.len());
        let batch = &entries[*cursor..batch_end];
        let mut response = vec![104];
        put_u32(&mut response, request);
        put_u32(
            &mut response,
            u32::try_from(batch.len()).map_err(|_| invalid("too many entries"))?,
        );
        for ((name, entry), size) in batch.iter().zip(&sizes[*cursor..batch_end]) {
            let (kind, mode) = if matches!(entry, Entry::Directory) {
                ('d', "rwxr-xr-x")
            } else {
                ('-', "rw-r--r--")
            };
            put_string(&mut response, name.as_bytes());
            put_string(
                &mut response,
                format!("{kind}{mode}    1 root     root     {size:>12} Dec  6 03:14 {name}")
                    .as_bytes(),
            );
            put_attrs(&mut response, entry, *size);
        }
        *cursor = batch_end;
        frame(response)
    }

    fn remove(
        &mut self,
        request: u32,
        packet: &[u8],
        cursor: &mut usize,
        shell: &mut Shell,
    ) -> io::Result<Vec<u8>> {
        let path = shell.transfer_resolve(&get_text(packet, cursor)?);
        match shell.transfer_remove(&path) {
            Ok(()) => status(request, 0, ""),
            Err(error) => status(request, 2, error),
        }
    }

    fn mkdir(
        &mut self,
        request: u32,
        packet: &[u8],
        cursor: &mut usize,
        shell: &mut Shell,
    ) -> io::Result<Vec<u8>> {
        let path = shell.transfer_resolve(&get_text(packet, cursor)?);
        skip_attrs(packet, cursor)?;
        match shell.transfer_mkdir(&path) {
            Ok(()) => status(request, 0, ""),
            Err(error) => status(request, 4, error),
        }
    }

    fn realpath(
        &self,
        request: u32,
        packet: &[u8],
        cursor: &mut usize,
        shell: &Shell,
    ) -> io::Result<Vec<u8>> {
        let path = shell.transfer_resolve(&get_text(packet, cursor)?);
        let mut response = vec![104];
        put_u32(&mut response, request);
        put_u32(&mut response, 1);
        put_string(&mut response, path.as_bytes());
        put_string(&mut response, path.as_bytes());
        response.extend_from_slice(&[0, 0, 0, 0]);
        frame(response)
    }

    fn rename(
        &mut self,
        request: u32,
        packet: &[u8],
        cursor: &mut usize,
        shell: &mut Shell,
    ) -> io::Result<Vec<u8>> {
        let source = shell.transfer_resolve(&get_text(packet, cursor)?);
        let destination = shell.transfer_resolve(&get_text(packet, cursor)?);
        match shell.transfer_rename(&source, &destination) {
            Ok(()) => status(request, 0, ""),
            Err(error) => status(request, 4, error),
        }
    }

    /// Names a new handle the way OpenSSH's sftp-server does: the lowest free
    /// index as four big-endian bytes. `None` once 128 handles are open, which
    /// also bounds what one session can hold in memory.
    fn new_handle(&mut self) -> Option<String> {
        (0..128u8)
            .map(|index| String::from_utf8_lossy(&[0, 0, 0, index]).into_owned())
            .find(|handle| !self.handles.contains_key(handle))
    }
}

fn request_id(bytes: &[u8]) -> io::Result<(u32, usize)> {
    if bytes.len() < 4 {
        return Err(invalid("missing SFTP request ID"));
    }
    Ok((
        u32::from_be_bytes(
            bytes[..4]
                .try_into()
                .map_err(|_| invalid("invalid SFTP request ID"))?,
        ),
        4,
    ))
}

fn get_u32(bytes: &[u8], cursor: &mut usize) -> io::Result<u32> {
    let slice = bytes
        .get(*cursor..cursor.saturating_add(4))
        .ok_or_else(|| invalid("truncated SFTP integer"))?;
    *cursor += 4;
    Ok(u32::from_be_bytes(
        slice
            .try_into()
            .map_err(|_| invalid("invalid SFTP integer"))?,
    ))
}

fn get_u64(bytes: &[u8], cursor: &mut usize) -> io::Result<u64> {
    let slice = bytes
        .get(*cursor..cursor.saturating_add(8))
        .ok_or_else(|| invalid("truncated SFTP integer"))?;
    *cursor += 8;
    Ok(u64::from_be_bytes(
        slice
            .try_into()
            .map_err(|_| invalid("invalid SFTP integer"))?,
    ))
}

fn get_bytes(bytes: &[u8], cursor: &mut usize) -> io::Result<Vec<u8>> {
    let length =
        usize::try_from(get_u32(bytes, cursor)?).map_err(|_| invalid("SFTP string too large"))?;
    let end = cursor
        .checked_add(length)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| invalid("truncated SFTP string"))?;
    let value = bytes[*cursor..end].to_vec();
    *cursor = end;
    Ok(value)
}

fn get_text(bytes: &[u8], cursor: &mut usize) -> io::Result<String> {
    get_bytes(bytes, cursor).map(|value| String::from_utf8_lossy(&value).into_owned())
}

fn skip_attrs(bytes: &[u8], cursor: &mut usize) -> io::Result<()> {
    let flags = get_u32(bytes, cursor)?;
    if flags & 0x01 != 0 {
        let _ = get_u64(bytes, cursor)?;
    }
    if flags & 0x02 != 0 {
        let _ = get_u32(bytes, cursor)?;
        let _ = get_u32(bytes, cursor)?;
    }
    if flags & 0x04 != 0 {
        let _ = get_u32(bytes, cursor)?;
    }
    if flags & 0x08 != 0 {
        let _ = get_u32(bytes, cursor)?;
        let _ = get_u32(bytes, cursor)?;
    }
    if flags & 0x8000_0000 != 0 {
        let count = get_u32(bytes, cursor)?.min(64);
        for _ in 0..count {
            let _ = get_bytes(bytes, cursor)?;
            let _ = get_bytes(bytes, cursor)?;
        }
    }
    Ok(())
}

fn status(request: u32, code: u32, message: &str) -> io::Result<Vec<u8>> {
    let mut response = vec![101];
    put_u32(&mut response, request);
    put_u32(&mut response, code);
    put_string(&mut response, message.as_bytes());
    put_string(&mut response, b"en");
    frame(response)
}

fn handle_response(request: u32, handle: &str) -> io::Result<Vec<u8>> {
    let mut response = vec![102];
    put_u32(&mut response, request);
    put_string(&mut response, handle.as_bytes());
    frame(response)
}

fn attrs_response(request: u32) -> io::Result<Vec<u8>> {
    let mut response = vec![105];
    put_u32(&mut response, request);
    put_u32(&mut response, 0);
    frame(response)
}

/// Attributes that give a size, for the files that have one worth telling.
fn size_response(request: u32, size: u64) -> io::Result<Vec<u8>> {
    let mut response = vec![105];
    put_u32(&mut response, request);
    put_u32(&mut response, 0x01 | 0x04);
    response.extend_from_slice(&size.to_be_bytes());
    put_u32(&mut response, 0o100640);
    frame(response)
}

/// What the entry at `path` says it weighs.
fn entry_size(shell: &Shell, path: &str, entry: &Entry) -> u64 {
    match entry {
        Entry::Directory => 4096,
        Entry::Symlink(target) => target.len() as u64,
        Entry::File(contents) => shell
            .loot_file(path)
            .map_or(contents.len() as u64, |(file, _)| file.size),
    }
}

fn put_attrs(response: &mut Vec<u8>, entry: &Entry, size: u64) {
    put_u32(response, 0x01 | 0x04);
    response.extend_from_slice(&size.to_be_bytes());
    put_u32(
        response,
        if matches!(entry, Entry::Directory) {
            0o040755
        } else {
            0o100644
        },
    );
}

fn put_u32(response: &mut Vec<u8>, value: u32) {
    response.extend_from_slice(&value.to_be_bytes());
}

fn put_string(response: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    put_u32(response, len);
    response.extend_from_slice(bytes);
}

fn frame(mut payload: Vec<u8>) -> io::Result<Vec<u8>> {
    let length = u32::try_from(payload.len()).map_err(|_| invalid("SFTP response too large"))?;
    let mut output = length.to_be_bytes().to_vec();
    output.append(&mut payload);
    Ok(output)
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::{SftpSession, get_text, put_string};
    use crate::config::WebServer;
    use crate::shell::Shell;

    fn packet(kind: u8, id: u32, payload: &[u8]) -> Vec<u8> {
        let mut body = vec![kind];
        body.extend_from_slice(&id.to_be_bytes());
        body.extend_from_slice(payload);
        let mut result = (body.len() as u32).to_be_bytes().to_vec();
        result.extend_from_slice(&body);
        result
    }

    #[test]
    fn init_open_write_close_stores_file_and_hashes_upload() {
        let mut shell = Shell::new_with_web_server("ubuntu", "host", WebServer::Nginx);
        let mut sftp = SftpSession::default();
        assert_eq!(
            sftp.feed(&packet(1, 0, &3u32.to_be_bytes()), &mut shell)
                .unwrap()[4],
            2
        );

        let mut open = Vec::new();
        put_string(&mut open, b"/home/ubuntu/payload");
        open.extend_from_slice(&0x0au32.to_be_bytes());
        open.extend_from_slice(&0u32.to_be_bytes());
        let response = sftp.feed(&packet(3, 1, &open), &mut shell).unwrap();
        let mut cursor = 5;
        let handle = get_text(&response[4..], &mut cursor).unwrap();
        // Handles look like OpenSSH's: a four-byte index, not a name.
        assert_eq!(handle.as_bytes(), [0, 0, 0, 0]);

        let mut write = Vec::new();
        put_string(&mut write, handle.as_bytes());
        write.extend_from_slice(&0u64.to_be_bytes());
        put_string(&mut write, b"#!/bin/sh\necho safe\n");
        sftp.feed(&packet(6, 2, &write), &mut shell).unwrap();
        let mut close = Vec::new();
        put_string(&mut close, handle.as_bytes());
        sftp.feed(&packet(4, 3, &close), &mut shell).unwrap();

        assert_eq!(
            shell.transfer_read("/home/ubuntu/payload").as_deref(),
            Some("#!/bin/sh\necho safe\n")
        );
        let uploads = sftp.take_uploads();
        assert_eq!(uploads.len(), 1);
        assert_eq!(uploads[0].method, "sftp");
        assert_eq!(uploads[0].size_bytes, 20);
        assert_eq!(uploads[0].sha256.len(), 64);
    }
}
