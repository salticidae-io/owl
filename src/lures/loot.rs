//! Backups worth stealing that never finish downloading.
//!
//! The notes on every host talk about database dumps. With loot on there
//! are some: a directory of multi-gigabyte files, listed by the web server
//! under `/backups/` and by the shell and SFTP under `/srv/backups`. Their
//! contents are made up as they are read, any byte from its offset alone,
//! so nothing is stored, ranges and resumed transfers work, and the same
//! byte is the same on every read. Transfers are throttled, bounded in
//! number and cut off after a while, which a client sees as a slow link
//! and a dropped connection: reasons to resume, not to give up.

use crate::lures::maze::{Rng, hash};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Where the web server lists the files.
pub const WEB_PREFIX: &str = "/backups/";
/// Where the shell and SFTP have them.
pub const SHELL_DIR: &str = "/srv/backups";
pub const ROBOTS_LINES: &str = "Disallow: /backups/\n";
/// Bytes a second one transfer gets on a real sensor.
pub const RATE: u64 = 192 * 1024;
/// Transfers served at once; more are told to come back later.
const MAX_STREAMS: usize = 64;
/// How long one transfer runs before the connection is dropped.
pub const MAX_TRANSFER: Duration = Duration::from_secs(20 * 60);
/// Every line of a file is this long, newline included.
const LINE: u64 = 128;

/// One file of the hoard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    pub name: String,
    pub size: u64,
    /// `sql` or `csv`.
    kind: u8,
    seed: u64,
}

pub struct Loot {
    files: Vec<File>,
    rate: u64,
    streams: Arc<Semaphore>,
}

impl Loot {
    /// `rate` is bytes a second for one transfer ([`RATE`] on a sensor);
    /// zero sends a short piece at once and stops, for tests and fuzzing.
    pub fn new(hostname: &str, rate: u64) -> Self {
        let seed = hash(0x6f77_6c2d_6c6f_6f74, hostname.as_bytes());
        let mut rng = Rng::new(seed);
        let gigabytes = |rng: &mut Rng, low: u64, high: u64| {
            (rng.range(low, high) << 30) + (rng.range(0, 1 << 20) * LINE)
        };
        let mut files = Vec::new();
        for (index, (name, kind, low, high)) in [
            ("db-full-2026-12-13.sql", 0u8, 30u64, 44u64),
            ("db-full-2026-12-06.sql", 0, 30, 44),
            ("customers-export-2026-q4.csv", 1, 4, 9),
            ("wp-users-with-hashes.csv", 1, 1, 3),
        ]
        .into_iter()
        .enumerate()
        {
            files.push(File {
                name: name.to_string(),
                size: gigabytes(&mut rng, low, high),
                kind,
                seed: hash(seed, &[index as u8]),
            });
        }
        Self {
            files,
            rate,
            streams: Arc::new(Semaphore::new(MAX_STREAMS)),
        }
    }

    pub fn files(&self) -> &[File] {
        &self.files
    }

    /// The file a web path or shell path names.
    pub fn find(&self, path: &str) -> Option<&File> {
        let name = path
            .strip_prefix(WEB_PREFIX)
            .or_else(|| path.strip_prefix(SHELL_DIR)?.strip_prefix('/'))?;
        self.files.iter().find(|file| file.name == name)
    }

    /// A slot for one transfer, if there is one free.
    pub fn permit(&self) -> Option<OwnedSemaphorePermit> {
        self.streams.clone().try_acquire_owned().ok()
    }

    pub fn rate(&self) -> u64 {
        self.rate
    }

    /// How long reading `bytes` should take.
    pub fn pause(&self, bytes: usize) -> Duration {
        if self.rate == 0 {
            return Duration::ZERO;
        }
        Duration::from_micros((bytes as u64).saturating_mul(1_000_000) / self.rate)
    }

    /// The directory listing a web server would generate.
    pub fn index(&self) -> String {
        let mut page = String::from(
            "<html>\r\n<head><title>Index of /backups/</title></head>\r\n<body>\r\n<h1>Index of /backups/</h1><hr><pre><a href=\"../\">../</a>\r\n",
        );
        for file in &self.files {
            page.push_str(&format!(
                "<a href=\"{name}\">{name}</a>{pad} 13-Dec-2026 03:1{minute}  {size:>12}\r\n",
                name = file.name,
                pad = " ".repeat(40usize.saturating_sub(file.name.len())),
                minute = file.seed % 10,
                size = file.size,
            ));
        }
        page.push_str("</pre><hr></body>\r\n</html>\r\n");
        page
    }
}

impl File {
    /// Up to `length` bytes of the file from `offset`.
    pub fn read(&self, offset: u64, length: usize) -> Vec<u8> {
        let end = offset.saturating_add(length as u64).min(self.size);
        let mut bytes =
            Vec::with_capacity(usize::try_from(end.saturating_sub(offset)).unwrap_or(0));
        let mut at = offset;
        while at < end {
            let line = self.line(at / LINE);
            let from = (at % LINE) as usize;
            let take = usize::try_from(end - at)
                .unwrap_or(usize::MAX)
                .min(line.len() - from);
            bytes.extend_from_slice(&line[from..from + take]);
            at += take as u64;
        }
        bytes
    }

    /// Line `number` of the file, padded to [`LINE`] bytes.
    fn line(&self, number: u64) -> Vec<u8> {
        const NAMES: &[&str] = &[
            "anna", "ben", "carla", "dmitri", "elena", "farid", "grace", "hugo", "ines", "jonas",
            "kira", "liam", "mona", "nils", "olga", "pavel",
        ];
        const HEX: &[u8] = b"0123456789abcdef";
        let mut rng = Rng::new(hash(self.seed, &number.to_le_bytes()));
        let hex = |rng: &mut Rng, length: usize| -> String {
            (0..length).map(|_| HEX[rng.below(16)] as char).collect()
        };
        let name = format!("{}{}", rng.pick(NAMES), rng.range(10, 9999));
        let text = match (self.kind, number) {
            (0, 0) => {
                "-- MariaDB dump 10.19  Distrib 10.11.8-MariaDB, for debian-linux-gnu (x86_64)"
                    .to_string()
            }
            (0, 1) => "-- Host: localhost    Database: shop".to_string(),
            (0, 2) => "/*!40101 SET NAMES utf8mb4 */;".to_string(),
            (0, 3) => "LOCK TABLES `customers` WRITE;".to_string(),
            (0, _) => format!(
                "INSERT INTO `customers` VALUES ({number},'{name}@mail.example','$2y$12${}','{}');",
                hex(&mut rng, 53),
                hex(&mut rng, 16)
            ),
            (_, 0) => "id,email,password_hash,api_token,created_at".to_string(),
            _ => format!(
                "{number},{name}@mail.example,$2y$12${},{},2025-{:02}-{:02}",
                hex(&mut rng, 53),
                hex(&mut rng, 24),
                rng.range(1, 12),
                rng.range(1, 28)
            ),
        };
        let mut line = text.into_bytes();
        line.truncate(LINE as usize - 1);
        line.resize(LINE as usize - 1, b' ');
        line.push(b'\n');
        line
    }
}

/// The byte range a `Range` header asks for of a file `size` long:
/// inclusive start and end. `None` for a header that cannot be satisfied.
pub fn range(header: Option<&str>, size: u64) -> Option<(u64, u64)> {
    let last = size.checked_sub(1)?;
    let Some(header) = header else {
        return Some((0, last));
    };
    let spec = header.trim().strip_prefix("bytes=")?;
    let (start, end) = spec.split(',').next()?.trim().split_once('-')?;
    if start.is_empty() {
        let suffix = end.parse::<u64>().ok().filter(|suffix| *suffix > 0)?;
        return Some((size.saturating_sub(suffix), last));
    }
    let start = start.parse::<u64>().ok().filter(|start| *start <= last)?;
    let end = if end.is_empty() {
        last
    } else {
        end.parse::<u64>()
            .ok()
            .filter(|end| *end >= start)?
            .min(last)
    };
    Some((start, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_range_reads_the_same_bytes_as_the_whole() {
        let loot = Loot::new("web01", 0);
        assert_eq!(loot.files().len(), 4);
        let file = loot.find("/backups/db-full-2026-12-13.sql").unwrap();
        assert_eq!(loot.find("/srv/backups/db-full-2026-12-13.sql"), Some(file));
        assert!(loot.find("/backups/").is_none() && loot.find("/etc/passwd").is_none());
        assert!(file.size > 30 << 30 && file.size.is_multiple_of(LINE));
        let whole = file.read(0, 1000);
        assert_eq!(whole.len(), 1000);
        assert!(whole.starts_with(b"-- MariaDB dump"));
        assert_eq!(whole[127], b'\n');
        for (offset, length) in [(0usize, 1usize), (5, 300), (127, 2), (128, 128), (640, 360)] {
            assert_eq!(
                file.read(offset as u64, length),
                whole[offset..offset + length]
            );
        }
        // Far in, and at the very end.
        let deep = file.read(20 << 30, 256);
        assert!(String::from_utf8(deep).unwrap().starts_with("INSERT INTO"));
        assert_eq!(file.read(file.size - 10, 100).len(), 10);
        assert!(file.read(file.size, 100).is_empty());
        assert!(file.read(u64::MAX, usize::MAX).is_empty());
        assert_ne!(
            Loot::new("web02", 0).files()[0].read(512, 128),
            file.read(512, 128)
        );
    }

    #[test]
    fn range_headers_are_read_like_a_web_server_reads_them() {
        assert_eq!(range(None, 1000), Some((0, 999)));
        assert_eq!(range(Some("bytes=10-19"), 1000), Some((10, 19)));
        assert_eq!(range(Some("bytes=990-"), 1000), Some((990, 999)));
        assert_eq!(range(Some("bytes=-100"), 1000), Some((900, 999)));
        assert_eq!(range(Some("bytes=10-5000"), 1000), Some((10, 999)));
        assert_eq!(range(Some("bytes=1000-"), 1000), None);
        assert_eq!(range(Some("bytes=5-2"), 1000), None);
        assert_eq!(range(Some("lines=1-2"), 1000), None);
        assert_eq!(range(None, 0), None);
    }

    #[test]
    fn transfers_are_paced_and_bounded() {
        let loot = Loot::new("web01", RATE);
        assert_eq!(loot.pause(RATE as usize), Duration::from_secs(1));
        assert!(Loot::new("web01", 0).pause(1 << 20).is_zero());
        let held: Vec<_> = (0..MAX_STREAMS).map(|_| loot.permit().unwrap()).collect();
        assert!(loot.permit().is_none());
        drop(held);
        assert!(loot.permit().is_some());
        assert!(loot.index().contains("customers-export-2026-q4.csv"));
    }
}
