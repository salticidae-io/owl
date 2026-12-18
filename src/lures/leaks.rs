use crate::lures::games::{Games, LEAK_SOURCE};
use crate::lures::maze::hash;
use std::net::IpAddr;

const ISSUE_NONCE: u32 = 0x8000_0000;
const ISSUE_TAG_MASK: u32 = 0x03ff_ffff;

fn canary(keys: &Games, peer: IpAddr, index: u8) -> String {
    let peer = peer.to_string();
    let issue_tag = (hash(0x6c65_616b_2d69_7373, peer.as_bytes()) as u32) & ISSUE_TAG_MASK;
    let nonce = ISSUE_NONCE | (issue_tag << 4) | u32::from(index & 0x0f);
    keys.issue(LEAK_SOURCE, 2, nonce)
}

/// The database password in the `/.env` served to `peer`.
pub(crate) fn db_password(keys: &Games, peer: IpAddr) -> String {
    canary(keys, peer, 0)
}

/// Every database password the leaked files give `peer`: `/.env`,
/// `/secrets.json` and `/k8s/secrets.yaml`.
pub(crate) fn db_passwords(keys: &Games, peer: IpAddr) -> [String; 3] {
    [0, 2, 4].map(|index| canary(keys, peer, index))
}

pub(crate) fn env(keys: &Games, peer: IpAddr, host: &str) -> String {
    let password = db_password(keys, peer);
    let deploy = canary(keys, peer, 1);
    format!(
        "APP_ENV=production\nAPP_DEBUG=false\nDB_HOST={host}\nDB_PORT=3306\nDB_DATABASE=app\nDB_USERNAME=app_user\nDB_PASSWORD={password}\nDEPLOY_WEBHOOK=https://{host}/hooks/deploy/{deploy}\nALERT_WEBHOOK_URL=https://{host}/hooks/alerts/{deploy}\n"
    )
}

pub(crate) fn secrets_json(keys: &Games, peer: IpAddr, host: &str) -> String {
    let password = canary(keys, peer, 2);
    let api_key = canary(keys, peer, 3);
    format!(
        "{{\n  \"database\": {{\"host\": \"{host}\", \"username\": \"app_user\", \"password\": \"{password}\"}},\n  \"api_key\": \"{api_key}\",\n  \"webhook\": \"https://{host}/hooks/secrets/{api_key}\"\n}}\n"
    )
}

pub(crate) fn kubernetes_secret(keys: &Games, peer: IpAddr, host: &str) -> String {
    let password = canary(keys, peer, 4);
    let api_key = canary(keys, peer, 5);
    let callback = canary(keys, peer, 6);
    format!(
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: production-app\ntype: Opaque\nstringData:\n  DB_HOST: {host}\n  DB_PASSWORD: {password}\n  API_KEY: {api_key}\n  ALERT_WEBHOOK_URL: https://{host}/hooks/k8s/{callback}\n"
    )
}

pub(crate) fn site_zip(keys: &Games, peer: IpAddr, host: &str) -> Vec<u8> {
    let env = env(keys, peer, host);
    let database_password = canary(keys, peer, 7);
    let database = format!(
        "<?php\nreturn ['host' => '{host}', 'database' => 'app', 'username' => 'app_user', 'password' => '{database_password}'];\n"
    );
    zip_store(&[
        (".env", env.as_bytes()),
        ("config/database.php", database.as_bytes()),
    ])
}

fn crc32(bytes: &[u8]) -> u32 {
    bytes.iter().fold(!0u32, |crc, byte| {
        let crc = crc ^ u32::from(*byte);
        (0..8).fold(crc, |value, _| {
            if value & 1 == 1 {
                (value >> 1) ^ 0xedb8_8320
            } else {
                value >> 1
            }
        })
    }) ^ !0u32
}

fn zip_store(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut output = Vec::new();
    let mut central = Vec::new();
    for (name, contents) in files {
        let name = name.as_bytes();
        let size = u32::try_from(contents.len()).unwrap_or(u32::MAX);
        let offset = u32::try_from(output.len()).unwrap_or(u32::MAX);
        let checksum = crc32(contents);
        output.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        output.extend_from_slice(&20u16.to_le_bytes());
        output.extend_from_slice(&0u16.to_le_bytes());
        output.extend_from_slice(&0u16.to_le_bytes());
        output.extend_from_slice(&0u16.to_le_bytes());
        output.extend_from_slice(&0u16.to_le_bytes());
        output.extend_from_slice(&checksum.to_le_bytes());
        output.extend_from_slice(&size.to_le_bytes());
        output.extend_from_slice(&size.to_le_bytes());
        output.extend_from_slice(&u16::try_from(name.len()).unwrap_or(u16::MAX).to_le_bytes());
        output.extend_from_slice(&0u16.to_le_bytes());
        output.extend_from_slice(name);
        output.extend_from_slice(contents);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&checksum.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&u16::try_from(name.len()).unwrap_or(u16::MAX).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name);
    }
    let central_offset = u32::try_from(output.len()).unwrap_or(u32::MAX);
    output.extend_from_slice(&central);
    output.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    output.extend_from_slice(&0u16.to_le_bytes());
    output.extend_from_slice(&0u16.to_le_bytes());
    let count = u16::try_from(files.len()).unwrap_or(u16::MAX);
    output.extend_from_slice(&count.to_le_bytes());
    output.extend_from_slice(&count.to_le_bytes());
    output.extend_from_slice(
        &u32::try_from(central.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    output.extend_from_slice(&central_offset.to_le_bytes());
    output.extend_from_slice(&0u16.to_le_bytes());
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn leak_artifacts_have_per_peer_leak_canaries() {
        let keys = Games::new("sensor.example.test", Duration::ZERO);
        let peer: IpAddr = "203.0.113.9".parse().unwrap();
        let env = env(&keys, peer, "sensor.example.test");
        let secret = secrets_json(&keys, peer, "sensor.example.test");
        let kube = kubernetes_secret(&keys, peer, "sensor.example.test");
        let archive = site_zip(&keys, peer, "sensor.example.test");

        for contents in [
            env.as_bytes(),
            secret.as_bytes(),
            kube.as_bytes(),
            archive.as_slice(),
        ] {
            let text = String::from_utf8_lossy(contents);
            let canary = text
                .split(|character: char| !character.is_ascii_alphanumeric() && character != '-')
                .find(|word| keys.check(word).is_some())
                .expect("each leak artifact includes a verifiable canary");
            let verified = keys.check(canary).unwrap();
            assert_eq!(verified.source, "leak");
            assert!(verified.fields().contains_key("canary_issue_tag"));
        }
        assert!(archive.starts_with(b"PK\x03\x04"));
        assert!(archive.windows(4).any(|window| window == b".env"));
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        let end = archive
            .windows(4)
            .rposition(|window| window == b"PK\x05\x06")
            .unwrap();
        assert_eq!(
            u16::from_le_bytes(archive[end + 10..end + 12].try_into().unwrap()),
            2
        );
        let central_size =
            u32::from_le_bytes(archive[end + 12..end + 16].try_into().unwrap()) as usize;
        let mut entry =
            u32::from_le_bytes(archive[end + 16..end + 20].try_into().unwrap()) as usize;
        let central_end = entry + central_size;
        for expected_name in [".env", "config/database.php"] {
            assert_eq!(&archive[entry..entry + 4], b"PK\x01\x02");
            let name_length = usize::from(u16::from_le_bytes(
                archive[entry + 28..entry + 30].try_into().unwrap(),
            ));
            let name_start = entry + 46;
            let name_end = name_start + name_length;
            assert_eq!(&archive[name_start..name_end], expected_name.as_bytes());
            let local =
                u32::from_le_bytes(archive[entry + 42..entry + 46].try_into().unwrap()) as usize;
            assert_eq!(&archive[local..local + 4], b"PK\x03\x04");
            let local_name_length = usize::from(u16::from_le_bytes(
                archive[local + 26..local + 28].try_into().unwrap(),
            ));
            let local_extra_length = usize::from(u16::from_le_bytes(
                archive[local + 28..local + 30].try_into().unwrap(),
            ));
            let data_start = local + 30 + local_name_length + local_extra_length;
            let data_length =
                u32::from_le_bytes(archive[entry + 24..entry + 28].try_into().unwrap()) as usize;
            let checksum = u32::from_le_bytes(archive[entry + 16..entry + 20].try_into().unwrap());
            assert_eq!(
                crc32(&archive[data_start..data_start + data_length]),
                checksum
            );
            entry = name_end;
        }
        assert_eq!(entry, central_end);
    }
}
