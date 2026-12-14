use serde_json::json;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::fs::{self, File, OpenOptions};
use tokio::io::AsyncWriteExt;

const MAX_RECORDING_BYTES: u64 = 32 * 1024 * 1024;
static NEXT_RECORDING: AtomicU64 = AtomicU64::new(0);

pub(crate) struct Recorder {
    file: File,
    start: Instant,
    bytes_written: u64,
    path: PathBuf,
}

impl Recorder {
    pub async fn new(directory: &Path) -> io::Result<Self> {
        fs::create_dir_all(directory).await?;
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let id = NEXT_RECORDING.fetch_add(1, Ordering::Relaxed);
        let path = directory.join(format!("{timestamp}-{unique}-{id}.cast"));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .await?;
        let header = json!({
            "version": 2,
            "width": 80,
            "height": 24,
            "timestamp": timestamp,
            "env": {"SHELL": "/bin/bash", "TERM": "xterm-256color"}
        });
        let header = format!("{header}\n");
        file.write_all(header.as_bytes()).await?;
        Ok(Self {
            file,
            start: Instant::now(),
            bytes_written: header.len() as u64,
            path,
        })
    }

    pub async fn input(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.event("i", bytes).await
    }

    pub async fn output(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.event("o", bytes).await
    }

    async fn event(&mut self, kind: &str, bytes: &[u8]) -> io::Result<()> {
        if self.bytes_written >= MAX_RECORDING_BYTES {
            return Ok(());
        }
        let elapsed = self.start.elapsed().as_secs_f64();
        let text = String::from_utf8_lossy(bytes);
        let mut line = serde_json::to_vec(&(elapsed, kind, text.as_ref()))?;
        line.push(b'\n');
        let remaining =
            usize::try_from(MAX_RECORDING_BYTES - self.bytes_written).unwrap_or(usize::MAX);
        if line.len() > remaining {
            return Ok(());
        }
        self.file.write_all(&line).await?;
        self.bytes_written = self
            .bytes_written
            .saturating_add(u64::try_from(line.len()).unwrap_or(u64::MAX));
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::Recorder;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[tokio::test]
    async fn writes_asciinema_header_and_output_event() {
        let dir = std::env::temp_dir().join(format!(
            "owl-recording-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut recorder = Recorder::new(&dir).await.unwrap();
        let path = recorder.path().to_path_buf();
        recorder.output(b"hello\r\n").await.unwrap();
        drop(recorder);
        let content = tokio::fs::read_to_string(path).await.unwrap();
        assert!(content.starts_with("{\"env\":"));
        assert!(content.contains("\"version\":2"));
        assert!(content.contains("["));
        assert!(content.contains("hello\\r\\n"));
        let _ = tokio::fs::remove_dir_all(dir).await;
    }
}
