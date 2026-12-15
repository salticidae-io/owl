use rand::RngExt;
use ring::digest::{SHA256, digest};
use std::sync::OnceLock;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Persona {
    pub os_name: String,
    pub os_id: String,
    pub os_pretty_name: String,
    pub os_version_id: String,
    pub kernel: String,
    pub ssh_banner: String,
    pub mariadb_version: String,
    pub nginx_server: String,
    pub apache_server: String,
    pub mail_distro_tag: String,
    pub netbios_name: String,
    pub workgroup: String,
    pub mac: [u8; 6],
    pub rdp_product: String,
    pub rdp_version: String,
    pub rdp_nla: bool,
    pub mysql_connection_id_base: u32,
    pub jitter_max_ms: u64,
}

impl Default for Persona {
    fn default() -> Self {
        Self {
            os_name: "Ubuntu".into(),
            os_id: "ubuntu".into(),
            os_pretty_name: "Ubuntu 24.04.1 LTS".into(),
            os_version_id: "24.04".into(),
            kernel: "6.8.0-41-generic".into(),
            ssh_banner: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5".into(),
            mariadb_version: "5.5.5-10.11.8-MariaDB-0ubuntu0.24.04.1".into(),
            nginx_server: "nginx/1.24.0 (Ubuntu)".into(),
            apache_server: "Apache/2.4.58 (Ubuntu)".into(),
            mail_distro_tag: "Ubuntu".into(),
            netbios_name: "UBUNTU-SRV".into(),
            workgroup: "WORKGROUP".into(),
            mac: [0xfa, 0x16, 0x3e, 0x24, 0x04, 0x01],
            rdp_product: "xrdp".into(),
            rdp_version: "0.9.24".into(),
            rdp_nla: true,
            mysql_connection_id_base: 1402,
            jitter_max_ms: 0,
        }
    }
}

impl Persona {
    pub(crate) fn host_seed(&self) -> u64 {
        let mut bytes = Vec::with_capacity(6 + self.kernel.len() + self.netbios_name.len());
        bytes.extend_from_slice(&self.mac);
        bytes.extend_from_slice(self.kernel.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(self.netbios_name.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(self.os_version_id.as_bytes());
        let digest = digest(&SHA256, &bytes);
        let bytes = digest.as_ref();
        u64::from_be_bytes(bytes[..8].try_into().unwrap_or([0; 8]))
    }

    pub(crate) fn redis_version(&self) -> &'static str {
        match self.os_version_id.as_str() {
            "22.04" => "6.0.16",
            _ => "7.0.15",
        }
    }

    pub(crate) fn busybox_banner(&self) -> &'static str {
        match self.os_version_id.as_str() {
            "22.04" => "BusyBox v1.30.1 (Ubuntu 1:1.30.1-7ubuntu3.1) multi-call binary.",
            "12" => "BusyBox v1.35.0 (Debian 1:1.35.0-4+b3) multi-call binary.",
            _ => "BusyBox v1.36.1 (Ubuntu 1:1.36.1-6ubuntu3) multi-call binary.",
        }
    }

    pub fn from_seed(seed: &[u8]) -> Self {
        let digest = digest(&SHA256, seed);
        let mut rng = SeedRng::new(digest.as_ref());
        let profile = rng.next() % 3;
        let patch = rng.next() % 5;

        let (
            os_name,
            os_id,
            pretty_names,
            version_id,
            kernels,
            ssh_versions,
            mysql_versions,
            web_versions,
            mail_tag,
        ) = match profile {
            0 => (
                "Ubuntu",
                "ubuntu",
                [
                    "Ubuntu 24.04.1 LTS",
                    "Ubuntu 24.04.2 LTS",
                    "Ubuntu 24.04.3 LTS",
                    "Ubuntu 24.04.4 LTS",
                    "Ubuntu 24.04.4 LTS",
                ],
                "24.04",
                [
                    "6.8.0-41-generic",
                    "6.8.0-45-generic",
                    "6.8.0-48-generic",
                    "6.8.0-59-generic",
                    "6.8.0-63-generic",
                ],
                [
                    "9.6p1 Ubuntu-3ubuntu13.5",
                    "9.6p1 Ubuntu-3ubuntu13.8",
                    "9.6p1 Ubuntu-3ubuntu13.9",
                    "9.6p1 Ubuntu-3ubuntu13.13",
                    "9.6p1 Ubuntu-3ubuntu13.14",
                ],
                [
                    "5.5.5-10.11.8-MariaDB-0ubuntu0.24.04.1",
                    "5.5.5-10.11.10-MariaDB-0ubuntu0.24.04.1",
                    "5.5.5-10.11.11-MariaDB-0ubuntu0.24.04.1",
                    "5.5.5-10.11.13-MariaDB-0ubuntu0.24.04.1",
                    "5.5.5-10.11.14-MariaDB-0ubuntu0.24.04.1",
                ],
                [
                    "nginx/1.24.0 (Ubuntu)",
                    "nginx/1.24.0 (Ubuntu)",
                    "nginx/1.24.0 (Ubuntu)",
                    "nginx/1.24.0 (Ubuntu)",
                    "nginx/1.24.0 (Ubuntu)",
                ],
                "Ubuntu",
            ),
            1 => (
                "Ubuntu",
                "ubuntu",
                [
                    "Ubuntu 22.04.4 LTS",
                    "Ubuntu 22.04.5 LTS",
                    "Ubuntu 22.04.5 LTS",
                    "Ubuntu 22.04.5 LTS",
                    "Ubuntu 22.04.5 LTS",
                ],
                "22.04",
                [
                    "5.15.0-105-generic",
                    "5.15.0-119-generic",
                    "5.15.0-124-generic",
                    "5.15.0-139-generic",
                    "5.15.0-140-generic",
                ],
                [
                    "8.9p1 Ubuntu-3ubuntu0.10",
                    "8.9p1 Ubuntu-3ubuntu0.11",
                    "8.9p1 Ubuntu-3ubuntu0.13",
                    "8.9p1 Ubuntu-3ubuntu0.17",
                    "8.9p1 Ubuntu-3ubuntu0.18",
                ],
                [
                    "5.5.5-10.6.18-MariaDB-0ubuntu0.22.04.1",
                    "5.5.5-10.6.19-MariaDB-0ubuntu0.22.04.1",
                    "5.5.5-10.6.20-MariaDB-0ubuntu0.22.04.1",
                    "5.5.5-10.6.28-MariaDB-0ubuntu0.22.04.1",
                    "5.5.5-10.6.30-MariaDB-0ubuntu0.22.04.1",
                ],
                [
                    "nginx/1.18.0 (Ubuntu)",
                    "nginx/1.18.0 (Ubuntu)",
                    "nginx/1.18.0 (Ubuntu)",
                    "nginx/1.18.0 (Ubuntu)",
                    "nginx/1.18.0 (Ubuntu)",
                ],
                "Ubuntu",
            ),
            _ => (
                "Debian GNU/Linux",
                "debian",
                [
                    "Debian GNU/Linux 12 (bookworm)",
                    "Debian GNU/Linux 12 (bookworm)",
                    "Debian GNU/Linux 12 (bookworm)",
                    "Debian GNU/Linux 12 (bookworm)",
                    "Debian GNU/Linux 12 (bookworm)",
                ],
                "12",
                [
                    "6.1.0-18-amd64",
                    "6.1.0-21-amd64",
                    "6.1.0-25-amd64",
                    "6.1.0-32-amd64",
                    "6.1.0-35-amd64",
                ],
                [
                    "9.2p1 Debian-2+deb12u2",
                    "9.2p1 Debian-2+deb12u3",
                    "9.2p1 Debian-2+deb12u5",
                    "9.2p1 Debian-2+deb12u9",
                    "9.2p1 Debian-2+deb12u10",
                ],
                [
                    "5.5.5-10.11.6-MariaDB-0+deb12u1",
                    "5.5.5-10.11.8-MariaDB-0+deb12u1",
                    "5.5.5-10.11.11-MariaDB-0+deb12u1",
                    "5.5.5-10.11.13-MariaDB-0+deb12u1",
                    "5.5.5-10.11.14-MariaDB-0+deb12u1",
                ],
                [
                    "nginx/1.22.1",
                    "nginx/1.22.1",
                    "nginx/1.22.1",
                    "nginx/1.22.1",
                    "nginx/1.22.1",
                ],
                "Debian",
            ),
        };

        let mut mac = [0; 6];
        for byte in &mut mac {
            *byte = rng.next() as u8;
        }
        mac[..3].copy_from_slice(&[0xfa, 0x16, 0x3e]);
        let hostnames = ["WEB01", "FILE-SRV", "APP-SERVER", "SRV01", "MAIL01"];
        let workgroups = ["WORKGROUP", "OFFICE", "HOME", "CORP"];
        let rdp_version = match profile {
            0 => "0.9.24",
            1 => "0.9.17",
            _ => "0.9.21.1",
        };
        Self {
            os_name: os_name.into(),
            os_id: os_id.into(),
            os_pretty_name: pretty_names[patch as usize].into(),
            os_version_id: version_id.into(),
            kernel: kernels[patch as usize].into(),
            ssh_banner: format!("SSH-2.0-OpenSSH_{}", ssh_versions[patch as usize]),
            mariadb_version: mysql_versions[patch as usize].into(),
            nginx_server: web_versions[patch as usize].into(),
            apache_server: match (profile, patch) {
                (0, _) => "Apache/2.4.58 (Ubuntu)".into(),
                (1, _) => "Apache/2.4.52 (Ubuntu)".into(),
                _ => "Apache/2.4.62 (Debian)".into(),
            },
            mail_distro_tag: mail_tag.into(),
            netbios_name: hostnames[(rng.next() % hostnames.len() as u64) as usize].into(),
            workgroup: workgroups[(rng.next() % workgroups.len() as u64) as usize].into(),
            mac,
            rdp_product: "xrdp".into(),
            rdp_version: rdp_version.into(),
            rdp_nla: rng.next() & 1 == 0,
            mysql_connection_id_base: 1000 + (rng.next() % 49_000) as u32,
            jitter_max_ms: 80 + rng.next() % 121,
        }
    }
}

pub(crate) struct SeedRng(u64);

impl SeedRng {
    pub(crate) fn new(seed: &[u8]) -> Self {
        let mut bytes = [0; 8];
        bytes.copy_from_slice(&seed[..8]);
        Self(u64::from_be_bytes(bytes))
    }

    pub(crate) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }
}

static PERSONA: OnceLock<Persona> = OnceLock::new();

/// Installs the process-wide persona; returns `false` if one was already set.
pub fn install(persona: Persona) -> bool {
    PERSONA.set(persona).is_ok()
}

pub fn get() -> &'static Persona {
    PERSONA.get_or_init(Persona::default)
}

pub async fn jitter() {
    let maximum = get().jitter_max_ms;
    if maximum > 0 {
        let delay = {
            let mut rng = rand::rng();
            rng.random_range(0..=maximum)
        };
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::Persona;

    #[test]
    fn default_preserves_the_original_service_fingerprints() {
        let persona = Persona::default();
        assert_eq!(
            persona.ssh_banner,
            "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
        );
        assert_eq!(
            persona.mariadb_version,
            "5.5.5-10.11.8-MariaDB-0ubuntu0.24.04.1"
        );
        assert_eq!(persona.os_pretty_name, "Ubuntu 24.04.1 LTS");
    }

    #[test]
    fn persona_is_stable_for_a_seed_and_varies_across_seeds() {
        let first = Persona::from_seed(b"deployment-a");
        assert_eq!(first, Persona::from_seed(b"deployment-a"));
        assert_ne!(first, Persona::from_seed(b"deployment-b"));
        assert_eq!(
            first.host_seed(),
            Persona::from_seed(b"deployment-a").host_seed()
        );
        assert_ne!(
            first.host_seed(),
            Persona::from_seed(b"deployment-b").host_seed()
        );
    }

    #[test]
    fn persona_macs_use_the_neutron_prefix_and_remain_seeded() {
        let first = Persona::from_seed(b"deployment-a");
        let repeated = Persona::from_seed(b"deployment-a");
        let different = Persona::from_seed(b"deployment-b");

        assert_eq!(&first.mac[..3], &[0xfa, 0x16, 0x3e]);
        assert_eq!(first.mac, repeated.mac);
        assert_ne!(first.mac, different.mac);
    }
}
