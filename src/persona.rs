use rand::RngExt;
use ring::digest::{SHA256, digest};
use std::future::Future;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Persona {
    pub(crate) kind: PersonaKind,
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
            kind: PersonaKind::Default,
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

#[derive(Clone, Copy)]
enum IssueStyle {
    Default,
    Debian,
    RedHat,
    Arch,
    CentOs,
    RouterOs,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum PersonaKind {
    #[default]
    Default,
    CentOs7,
    Gpu,
    MikroTik,
}

impl PersonaKind {
    pub fn parse(name: &str) -> Result<Self, String> {
        match name.trim().to_ascii_lowercase().as_str() {
            "default" => Ok(Self::Default),
            "centos7" => Ok(Self::CentOs7),
            "gpu" => Ok(Self::Gpu),
            "mikrotik" => Ok(Self::MikroTik),
            _ => Err(format!(
                "unknown persona profile {name:?}; expected default, centos7, gpu or mikrotik"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::CentOs7 => "centos7",
            Self::Gpu => "gpu",
            Self::MikroTik => "mikrotik",
        }
    }
}

#[derive(Clone, Copy)]
enum NamedProfile {
    CentOs7,
    Gpu,
    MikroTik,
}

const NAMED_PROFILES: [(PersonaKind, NamedProfile); 3] = [
    (PersonaKind::CentOs7, NamedProfile::CentOs7),
    (PersonaKind::Gpu, NamedProfile::Gpu),
    (PersonaKind::MikroTik, NamedProfile::MikroTik),
];

#[derive(Clone, Copy)]
struct Profile {
    os_name: &'static str,
    os_id: &'static str,
    pretty: [&'static str; 5],
    version_id: [&'static str; 5],
    kernels: [&'static str; 5],
    ssh: [&'static str; 5],
    mariadb: [&'static str; 5],
    nginx: [&'static str; 5],
    apache: &'static str,
    mail_tag: &'static str,
    rdp_version: &'static str,
    redis_version: &'static str,
    gcc_version: &'static str,
    busybox: Option<&'static str>,
    issue_style: IssueStyle,
}

const PROFILES: [Profile; 8] = [
    Profile {
        os_name: "Ubuntu",
        os_id: "ubuntu",
        pretty: [
            "Ubuntu 24.04.1 LTS",
            "Ubuntu 24.04.2 LTS",
            "Ubuntu 24.04.3 LTS",
            "Ubuntu 24.04.4 LTS",
            "Ubuntu 24.04.4 LTS",
        ],
        version_id: ["24.04"; 5],
        kernels: [
            "6.8.0-41-generic",
            "6.8.0-45-generic",
            "6.8.0-48-generic",
            "6.8.0-59-generic",
            "6.8.0-63-generic",
        ],
        ssh: [
            "9.6p1 Ubuntu-3ubuntu13.5",
            "9.6p1 Ubuntu-3ubuntu13.8",
            "9.6p1 Ubuntu-3ubuntu13.9",
            "9.6p1 Ubuntu-3ubuntu13.13",
            "9.6p1 Ubuntu-3ubuntu13.14",
        ],
        mariadb: [
            "5.5.5-10.11.8-MariaDB-0ubuntu0.24.04.1",
            "5.5.5-10.11.10-MariaDB-0ubuntu0.24.04.1",
            "5.5.5-10.11.11-MariaDB-0ubuntu0.24.04.1",
            "5.5.5-10.11.13-MariaDB-0ubuntu0.24.04.1",
            "5.5.5-10.11.14-MariaDB-0ubuntu0.24.04.1",
        ],
        nginx: ["nginx/1.24.0 (Ubuntu)"; 5],
        apache: "Apache/2.4.58 (Ubuntu)",
        mail_tag: "Ubuntu",
        rdp_version: "0.9.24",
        redis_version: "7.0.15",
        gcc_version: "13.2.0",
        busybox: Some("BusyBox v1.36.1 (Ubuntu 1:1.36.1-6ubuntu3) multi-call binary."),
        issue_style: IssueStyle::Default,
    },
    Profile {
        os_name: "Ubuntu",
        os_id: "ubuntu",
        pretty: [
            "Ubuntu 22.04.4 LTS",
            "Ubuntu 22.04.5 LTS",
            "Ubuntu 22.04.5 LTS",
            "Ubuntu 22.04.5 LTS",
            "Ubuntu 22.04.5 LTS",
        ],
        version_id: ["22.04"; 5],
        kernels: [
            "5.15.0-105-generic",
            "5.15.0-119-generic",
            "5.15.0-124-generic",
            "5.15.0-139-generic",
            "5.15.0-140-generic",
        ],
        ssh: [
            "8.9p1 Ubuntu-3ubuntu0.10",
            "8.9p1 Ubuntu-3ubuntu0.11",
            "8.9p1 Ubuntu-3ubuntu0.13",
            "8.9p1 Ubuntu-3ubuntu0.17",
            "8.9p1 Ubuntu-3ubuntu0.18",
        ],
        mariadb: [
            "5.5.5-10.6.18-MariaDB-0ubuntu0.22.04.1",
            "5.5.5-10.6.19-MariaDB-0ubuntu0.22.04.1",
            "5.5.5-10.6.20-MariaDB-0ubuntu0.22.04.1",
            "5.5.5-10.6.28-MariaDB-0ubuntu0.22.04.1",
            "5.5.5-10.6.30-MariaDB-0ubuntu0.22.04.1",
        ],
        nginx: ["nginx/1.18.0 (Ubuntu)"; 5],
        apache: "Apache/2.4.52 (Ubuntu)",
        mail_tag: "Ubuntu",
        rdp_version: "0.9.17",
        redis_version: "6.0.16",
        gcc_version: "11.4.0",
        busybox: Some("BusyBox v1.30.1 (Ubuntu 1:1.30.1-7ubuntu3.1) multi-call binary."),
        issue_style: IssueStyle::Default,
    },
    Profile {
        os_name: "Debian GNU/Linux",
        os_id: "debian",
        pretty: ["Debian GNU/Linux 12 (bookworm)"; 5],
        version_id: ["12"; 5],
        kernels: [
            "6.1.0-18-amd64",
            "6.1.0-21-amd64",
            "6.1.0-25-amd64",
            "6.1.0-32-amd64",
            "6.1.0-35-amd64",
        ],
        ssh: [
            "9.2p1 Debian-2+deb12u2",
            "9.2p1 Debian-2+deb12u3",
            "9.2p1 Debian-2+deb12u5",
            "9.2p1 Debian-2+deb12u9",
            "9.2p1 Debian-2+deb12u10",
        ],
        mariadb: [
            "5.5.5-10.11.6-MariaDB-0+deb12u1",
            "5.5.5-10.11.8-MariaDB-0+deb12u1",
            "5.5.5-10.11.11-MariaDB-0+deb12u1",
            "5.5.5-10.11.13-MariaDB-0+deb12u1",
            "5.5.5-10.11.14-MariaDB-0+deb12u1",
        ],
        nginx: ["nginx/1.22.1"; 5],
        apache: "Apache/2.4.62 (Debian)",
        mail_tag: "Debian",
        rdp_version: "0.9.21.1",
        redis_version: "7.0.15",
        gcc_version: "12.2.0",
        busybox: Some("BusyBox v1.35.0 (Debian 1:1.35.0-4+b3) multi-call binary."),
        issue_style: IssueStyle::Debian,
    },
    Profile {
        os_name: "Debian GNU/Linux",
        os_id: "debian",
        pretty: ["Debian GNU/Linux 11 (bullseye)"; 5],
        version_id: ["11"; 5],
        kernels: [
            "5.10.0-18-amd64",
            "5.10.0-21-amd64",
            "5.10.0-25-amd64",
            "5.10.0-28-amd64",
            "5.10.0-30-amd64",
        ],
        ssh: [
            "8.4p1 Debian-5+deb11u1",
            "8.4p1 Debian-5+deb11u2",
            "8.4p1 Debian-5+deb11u3",
            "8.4p1 Debian-5+deb11u4",
            "8.4p1 Debian-5+deb11u5",
        ],
        mariadb: [
            "5.5.5-10.5.23-MariaDB-0+deb11u1",
            "5.5.5-10.5.24-MariaDB-0+deb11u1",
            "5.5.5-10.5.25-MariaDB-0+deb11u1",
            "5.5.5-10.5.26-MariaDB-0+deb11u1",
            "5.5.5-10.5.27-MariaDB-0+deb11u1",
        ],
        nginx: ["nginx/1.18.0"; 5],
        apache: "Apache/2.4.54 (Debian)",
        mail_tag: "Debian",
        rdp_version: "0.9.17",
        redis_version: "6.0.16",
        gcc_version: "10.2.1",
        busybox: Some("BusyBox v1.30.1 (Debian 1:1.30.1-6+b3) multi-call binary."),
        issue_style: IssueStyle::Debian,
    },
    Profile {
        os_name: "Debian GNU/Linux",
        os_id: "debian",
        pretty: ["Debian GNU/Linux 10 (buster)"; 5],
        version_id: ["10"; 5],
        kernels: [
            "4.19.0-18-amd64",
            "4.19.0-20-amd64",
            "4.19.0-21-amd64",
            "4.19.0-22-amd64",
            "4.19.0-25-amd64",
        ],
        ssh: [
            "7.9p1 Debian-10+deb10u2",
            "7.9p1 Debian-10+deb10u3",
            "7.9p1 Debian-10+deb10u4",
            "7.9p1 Debian-10+deb10u5",
            "7.9p1 Debian-10+deb10u6",
        ],
        mariadb: [
            "5.5.5-10.3.38-MariaDB-0+deb10u1",
            "5.5.5-10.3.39-MariaDB-0+deb10u1",
            "5.5.5-10.3.40-MariaDB-0+deb10u1",
            "5.5.5-10.3.41-MariaDB-0+deb10u1",
            "5.5.5-10.3.42-MariaDB-0+deb10u1",
        ],
        nginx: ["nginx/1.14.2"; 5],
        apache: "Apache/2.4.38 (Debian)",
        mail_tag: "Debian",
        rdp_version: "0.9.17",
        redis_version: "5.0.14",
        gcc_version: "8.3.0",
        busybox: Some("BusyBox v1.30.1 (Debian 1:1.30.1-6+b3) multi-call binary."),
        issue_style: IssueStyle::Debian,
    },
    Profile {
        os_name: "Red Hat Enterprise Linux",
        os_id: "rhel",
        pretty: [
            "Red Hat Enterprise Linux 9.2 (Plow)",
            "Red Hat Enterprise Linux 9.3 (Plow)",
            "Red Hat Enterprise Linux 9.4 (Plow)",
            "Red Hat Enterprise Linux 9.5 (Plow)",
            "Red Hat Enterprise Linux 9.6 (Plow)",
        ],
        version_id: ["9.2", "9.3", "9.4", "9.5", "9.6"],
        kernels: [
            "5.14.0-284.11.1.el9_2.x86_64",
            "5.14.0-362.8.1.el9_3.x86_64",
            "5.14.0-427.13.1.el9_4.x86_64",
            "5.14.0-503.11.1.el9_5.x86_64",
            "5.14.0-570.12.1.el9_6.x86_64",
        ],
        ssh: ["8.7p1"; 5],
        mariadb: [
            "5.5.5-10.5.22-MariaDB",
            "5.5.5-10.5.23-MariaDB",
            "5.5.5-10.5.24-MariaDB",
            "5.5.5-10.5.25-MariaDB",
            "5.5.5-10.5.26-MariaDB",
        ],
        nginx: ["nginx/1.20.1"; 5],
        apache: "Apache/2.4.57 (Red Hat Enterprise Linux)",
        mail_tag: "",
        rdp_version: "0.9.21.1",
        redis_version: "6.2.7",
        gcc_version: "11.5.0",
        busybox: None,
        issue_style: IssueStyle::RedHat,
    },
    Profile {
        os_name: "Red Hat Enterprise Linux",
        os_id: "rhel",
        pretty: [
            "Red Hat Enterprise Linux 8.8 (Ootpa)",
            "Red Hat Enterprise Linux 8.9 (Ootpa)",
            "Red Hat Enterprise Linux 8.10 (Ootpa)",
            "Red Hat Enterprise Linux 8.10 (Ootpa)",
            "Red Hat Enterprise Linux 8.10 (Ootpa)",
        ],
        version_id: ["8.8", "8.9", "8.10", "8.10", "8.10"],
        kernels: [
            "4.18.0-477.27.1.el8_8.x86_64",
            "4.18.0-513.11.1.el8_9.x86_64",
            "4.18.0-553.8.1.el8_10.x86_64",
            "4.18.0-553.16.1.el8_10.x86_64",
            "4.18.0-553.22.1.el8_10.x86_64",
        ],
        ssh: ["8.0p1"; 5],
        mariadb: [
            "5.5.5-10.3.39-MariaDB",
            "5.5.5-10.3.40-MariaDB",
            "5.5.5-10.3.41-MariaDB",
            "5.5.5-10.3.42-MariaDB",
            "5.5.5-10.3.43-MariaDB",
        ],
        nginx: ["nginx/1.20.1"; 5],
        apache: "Apache/2.4.37 (Red Hat Enterprise Linux)",
        mail_tag: "",
        rdp_version: "0.9.21.1",
        redis_version: "5.0.3",
        gcc_version: "8.5.0",
        busybox: None,
        issue_style: IssueStyle::RedHat,
    },
    Profile {
        os_name: "Arch Linux",
        os_id: "arch",
        pretty: ["Arch Linux"; 5],
        version_id: [""; 5],
        kernels: [
            "6.6.0-arch1-1-lts",
            "6.6.1-arch1-1-lts",
            "6.12.0-arch1-1-lts",
            "6.12.1-arch1-1-lts",
            "6.12.2-arch1-1-lts",
        ],
        ssh: ["10.0p1"; 5],
        mariadb: [
            "5.5.5-11.4.5-MariaDB",
            "5.5.5-11.4.6-MariaDB",
            "5.5.5-11.4.7-MariaDB",
            "5.5.5-11.4.8-MariaDB",
            "5.5.5-11.4.9-MariaDB",
        ],
        nginx: ["nginx/1.26.3"; 5],
        apache: "Apache/2.4.63",
        mail_tag: "",
        rdp_version: "0.10.2",
        redis_version: "7.4.2",
        gcc_version: "14.2.1",
        busybox: None,
        issue_style: IssueStyle::Arch,
    },
];

const CENTOS7_PROFILE: Profile = Profile {
    os_name: "CentOS Linux",
    os_id: "centos",
    pretty: ["CentOS Linux 7 (Core)"; 5],
    version_id: ["7"; 5],
    kernels: [
        "3.10.0-1160.119.1.el7.x86_64",
        "3.10.0-1160.118.1.el7.x86_64",
        "3.10.0-1160.117.1.el7.x86_64",
        "3.10.0-1160.116.1.el7.x86_64",
        "3.10.0-1160.115.1.el7.x86_64",
    ],
    ssh: ["7.4"; 5],
    mariadb: ["5.5.68-MariaDB"; 5],
    nginx: ["nginx/1.20.1"; 5],
    apache: "Apache/2.4.6 (CentOS)",
    mail_tag: "CentOS",
    rdp_version: "0.9.21.1",
    redis_version: "3.2.12",
    gcc_version: "4.8.5",
    busybox: None,
    issue_style: IssueStyle::CentOs,
};

const ROUTEROS_PROFILE: Profile = Profile {
    os_name: "MikroTik RouterOS",
    os_id: "routeros",
    pretty: ["MikroTik RouterOS 7.16.2"; 5],
    version_id: ["7.16.2"; 5],
    kernels: ["7.16.2 (stable)"; 5],
    ssh: ["ROSSSH"; 5],
    mariadb: ["RouterOS"; 5],
    nginx: ["RouterOS"; 5],
    apache: "RouterOS",
    mail_tag: "",
    rdp_version: "7.16.2",
    redis_version: "",
    gcc_version: "",
    busybox: None,
    issue_style: IssueStyle::RouterOs,
};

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

    fn profile(&self) -> &'static Profile {
        match self.kind {
            PersonaKind::CentOs7 => return &CENTOS7_PROFILE,
            PersonaKind::MikroTik => return &ROUTEROS_PROFILE,
            PersonaKind::Default | PersonaKind::Gpu => {}
        }
        PROFILES
            .iter()
            .find(|profile| {
                profile.os_id == self.os_id
                    && (profile.os_id == "arch"
                        || profile.version_id[0].split('.').next()
                            == self.os_version_id.split('.').next())
            })
            .unwrap_or(&PROFILES[0])
    }

    pub(crate) fn redis_version(&self) -> &'static str {
        self.profile().redis_version
    }

    pub(crate) fn gcc_version(&self) -> &'static str {
        self.profile().gcc_version
    }

    pub(crate) fn busybox_banner(&self) -> Option<&'static str> {
        self.profile().busybox
    }

    pub(crate) fn mail_tag_suffix(&self) -> String {
        if self.mail_distro_tag.is_empty() {
            String::new()
        } else {
            format!(" ({})", self.mail_distro_tag)
        }
    }

    pub(crate) fn issue(&self) -> String {
        let pretty = &self.os_pretty_name;
        match self.profile().issue_style {
            IssueStyle::Default => format!("{pretty} \\n \\l\n"),
            IssueStyle::Debian => {
                format!("Debian GNU/Linux {} \\n \\l\n", self.os_version_id)
            }
            IssueStyle::RedHat => {
                let release = pretty
                    .strip_prefix("Red Hat Enterprise Linux ")
                    .unwrap_or(pretty);
                format!("Red Hat Enterprise Linux release {release} \\n \\l\n")
            }
            IssueStyle::Arch => "Arch Linux \\n \\l\n".into(),
            IssueStyle::CentOs => "CentOS Linux 7 (Core) \\n \\l\n".into(),
            IssueStyle::RouterOs => format!("{} \\n \\l\n", self.os_pretty_name),
        }
    }

    pub(crate) fn release_files(&self) -> Vec<(&'static str, String)> {
        match self.profile().issue_style {
            IssueStyle::Default => Vec::new(),
            IssueStyle::Debian => {
                let version = match self.os_version_id.as_str() {
                    "10" => "10.13",
                    "11" => "11.11",
                    _ => "12.9",
                };
                vec![("/etc/debian_version", format!("{version}\n"))]
            }
            IssueStyle::RedHat => {
                let release = self
                    .os_pretty_name
                    .strip_prefix("Red Hat Enterprise Linux ")
                    .unwrap_or(&self.os_pretty_name);
                vec![(
                    "/etc/redhat-release",
                    format!("Red Hat Enterprise Linux release {release}\n"),
                )]
            }
            IssueStyle::Arch => vec![("/etc/arch-release", "Arch Linux\n".into())],
            IssueStyle::CentOs => vec![
                (
                    "/etc/centos-release",
                    "CentOS Linux release 7.9.2009 (Core)\n".into(),
                ),
                (
                    "/etc/redhat-release",
                    "CentOS Linux release 7.9.2009 (Core)\n".into(),
                ),
            ],
            IssueStyle::RouterOs => Vec::new(),
        }
    }

    pub fn from_seed(seed: &[u8]) -> Self {
        let digest = digest(&SHA256, seed);
        let mut rng = SeedRng::new(digest.as_ref());
        let profile = PROFILES[rng.next() as usize % PROFILES.len()];
        Self::from_profile(&profile, rng, PersonaKind::Default)
    }

    pub fn for_kind(kind: PersonaKind, seed: &[u8]) -> Self {
        if kind == PersonaKind::Default {
            return Self::from_seed(seed);
        }
        let (_, named) = NAMED_PROFILES
            .iter()
            .find(|(candidate, _)| *candidate == kind)
            .expect("named persona kind has a profile");
        let digest = digest(&SHA256, seed);
        let rng = SeedRng::new(digest.as_ref());
        let mut persona = match named {
            NamedProfile::CentOs7 => Self::from_profile(&CENTOS7_PROFILE, rng, kind),
            NamedProfile::Gpu => Self::from_profile(&PROFILES[1], rng, kind),
            NamedProfile::MikroTik => Self::from_profile(&ROUTEROS_PROFILE, rng, kind),
        };
        if kind == PersonaKind::MikroTik {
            persona.ssh_banner = "SSH-2.0-ROSSSH".into();
        }
        persona
    }

    fn from_profile(profile: &Profile, mut rng: SeedRng, kind: PersonaKind) -> Self {
        let patch = rng.next() % 5;

        let mut mac = [0; 6];
        for byte in &mut mac {
            *byte = rng.next() as u8;
        }
        mac[..3].copy_from_slice(&[0xfa, 0x16, 0x3e]);
        let hostnames = ["WEB01", "FILE-SRV", "APP-SERVER", "SRV01", "MAIL01"];
        let workgroups = ["WORKGROUP", "OFFICE", "HOME", "CORP"];
        Self {
            kind,
            os_name: profile.os_name.into(),
            os_id: profile.os_id.into(),
            os_pretty_name: profile.pretty[patch as usize].into(),
            os_version_id: profile.version_id[patch as usize].into(),
            kernel: profile.kernels[patch as usize].into(),
            ssh_banner: format!("SSH-2.0-OpenSSH_{}", profile.ssh[patch as usize]),
            mariadb_version: profile.mariadb[patch as usize].into(),
            nginx_server: profile.nginx[patch as usize].into(),
            apache_server: profile.apache.into(),
            mail_distro_tag: profile.mail_tag.into(),
            netbios_name: match kind {
                PersonaKind::Gpu => format!("GPU-NODE{:02}", rng.next() % 5 + 1),
                PersonaKind::MikroTik => "MikroTik".into(),
                PersonaKind::Default | PersonaKind::CentOs7 => {
                    hostnames[(rng.next() % hostnames.len() as u64) as usize].into()
                }
            },
            workgroup: workgroups[(rng.next() % workgroups.len() as u64) as usize].into(),
            mac,
            rdp_product: "xrdp".into(),
            rdp_version: profile.rdp_version.into(),
            rdp_nla: rng.next() & 1 == 0,
            mysql_connection_id_base: 1000 + (rng.next() % 49_000) as u32,
            jitter_max_ms: 80 + rng.next() % 121,
        }
    }

    pub(crate) fn random_for_kind(kind: PersonaKind) -> Self {
        Self::for_kind(kind, &rand::random::<[u8; 32]>())
    }

    pub(crate) fn is_routeros(&self) -> bool {
        self.kind == PersonaKind::MikroTik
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

static PERSONA: OnceLock<Arc<Persona>> = OnceLock::new();

tokio::task_local! {
    static OVERRIDE: Arc<Persona>;
}

/// Installs the process-wide persona; returns `false` if one was already set.
pub fn install(persona: Persona) -> bool {
    PERSONA.set(Arc::new(persona)).is_ok()
}

pub fn get() -> Arc<Persona> {
    OVERRIDE
        .try_with(Arc::clone)
        .unwrap_or_else(|_| Arc::clone(PERSONA.get_or_init(|| Arc::new(Persona::default()))))
}

pub(crate) async fn scope<F: Future>(persona: Option<Arc<Persona>>, future: F) -> F::Output {
    match persona {
        Some(persona) => OVERRIDE.scope(persona, future).await,
        None => future.await,
    }
}

pub(crate) fn inherit<F: Future>(future: F) -> impl Future<Output = F::Output> {
    scope(OVERRIDE.try_with(Arc::clone).ok(), future)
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
    use super::{Persona, PersonaKind, get, inherit, scope};
    use std::sync::Arc;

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
    fn named_personas_have_consistent_profiles_and_rotation_families() {
        use super::PersonaKind;

        let centos = Persona::for_kind(PersonaKind::CentOs7, b"centos-test");
        assert_eq!(centos.os_id, "centos");
        assert_eq!(centos.os_version_id, "7");
        assert!(centos.os_pretty_name.contains("CentOS Linux 7"));
        assert!(centos.kernel.contains("el7"));
        assert_eq!(centos.ssh_banner, "SSH-2.0-OpenSSH_7.4");
        assert_eq!(centos.mariadb_version, "5.5.68-MariaDB");
        assert_eq!(centos.apache_server, "Apache/2.4.6 (CentOS)");
        assert_eq!(centos.nginx_server, "nginx/1.20.1");
        assert_eq!(centos.redis_version(), "3.2.12");
        assert_eq!(centos.gcc_version(), "4.8.5");
        assert!(
            centos
                .release_files()
                .iter()
                .any(|(path, _)| *path == "/etc/centos-release")
        );

        let gpu = Persona::for_kind(PersonaKind::Gpu, b"gpu-test");
        assert_eq!(gpu.os_id, "ubuntu");
        assert_eq!(gpu.os_version_id, "22.04");
        assert!(gpu.netbios_name.starts_with("GPU-NODE"));
        assert_eq!(Persona::random_for_kind(gpu.kind).os_id, "ubuntu");

        let mikrotik = Persona::for_kind(PersonaKind::MikroTik, b"router-test");
        assert!(mikrotik.is_routeros());
        assert_eq!(mikrotik.os_id, "routeros");
        assert!(mikrotik.ssh_banner.contains("ROSSSH"));
        assert_eq!(Persona::random_for_kind(mikrotik.kind).os_id, "routeros");
    }

    #[test]
    fn persona_kind_parse_round_trips_and_rejects_unknown() {
        for kind in [
            PersonaKind::Default,
            PersonaKind::CentOs7,
            PersonaKind::Gpu,
            PersonaKind::MikroTik,
        ] {
            assert_eq!(PersonaKind::parse(kind.as_str()), Ok(kind));
        }
        assert!(PersonaKind::parse("not-a-persona").is_err());
    }

    #[test]
    fn for_kind_is_deterministic_and_default_kind_matches_seeded_selection() {
        let seed = b"persona-test-seed";
        assert_eq!(
            Persona::for_kind(PersonaKind::Default, seed),
            Persona::from_seed(seed)
        );

        for (kind, os_id) in [
            (PersonaKind::CentOs7, "centos"),
            (PersonaKind::Gpu, "ubuntu"),
            (PersonaKind::MikroTik, "routeros"),
        ] {
            let first = Persona::for_kind(kind, seed);
            assert_eq!(first, Persona::for_kind(kind, seed));
            assert_eq!(first.os_id, os_id);
            assert_eq!(Persona::for_kind(kind, b"another-seed").os_id, os_id);
        }
    }

    #[test]
    fn seeded_profiles_cover_supported_distributions_consistently() {
        let expected = [
            ("ubuntu", "24.04"),
            ("ubuntu", "22.04"),
            ("debian", "12"),
            ("debian", "11"),
            ("debian", "10"),
            ("rhel", "9"),
            ("rhel", "8"),
            ("arch", ""),
        ];
        let mut personas = Vec::new();
        for seed in 0u32..10_000 {
            let persona = Persona::from_seed(&seed.to_be_bytes());
            if !personas.iter().any(|known: &Persona| {
                let known_version = if known.os_id == "rhel" {
                    known.os_version_id.split('.').next().unwrap_or_default()
                } else {
                    known.os_version_id.as_str()
                };
                let current_version = if persona.os_id == "rhel" {
                    persona.os_version_id.split('.').next().unwrap_or_default()
                } else {
                    persona.os_version_id.as_str()
                };
                known.os_id == persona.os_id && known_version == current_version
            }) {
                personas.push(persona);
            }
            if personas.len() == expected.len() {
                break;
            }
        }

        let actual: std::collections::BTreeSet<_> = personas
            .iter()
            .map(|persona| {
                let version = if persona.os_id == "rhel" {
                    persona.os_version_id.split('.').next().unwrap_or_default()
                } else {
                    persona.os_version_id.as_str()
                };
                (persona.os_id.as_str(), version)
            })
            .collect();
        assert_eq!(actual, expected.into_iter().collect());
        for persona in &personas {
            match persona.os_id.as_str() {
                "ubuntu" => assert!(persona.ssh_banner.contains(" Ubuntu-")),
                "debian" => assert!(persona.ssh_banner.contains(" Debian-")),
                "rhel" => {
                    assert!(!persona.ssh_banner.contains(" RHEL"));
                    let major = persona.os_version_id.split('.').next().unwrap();
                    assert!(persona.kernel.contains(&format!("el{major}")));
                }
                "arch" => {
                    assert!(persona.os_version_id.is_empty());
                    assert!(persona.kernel.contains("arch"));
                    assert!(persona.kernel.contains("lts"));
                    assert!(!persona.ssh_banner.contains(" Arch"));
                }
                id => panic!("unexpected profile ID {id}"),
            }
        }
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

    #[test]
    fn untagged_mail_profiles_have_no_distro_suffix() {
        for os_id in ["rhel", "arch"] {
            let persona = (0u32..10_000)
                .map(|seed| Persona::from_seed(&seed.to_be_bytes()))
                .find(|persona| persona.os_id == os_id)
                .expect("profile should be reachable");
            assert!(persona.mail_tag_suffix().is_empty());
        }
    }

    #[tokio::test]
    async fn persona_override_is_scoped_and_inherited_by_spawned_tasks() {
        let base = get();
        let mut override_persona = (*base).clone();
        override_persona.kernel = "rotation-test-kernel".into();
        let override_persona = Arc::new(override_persona);

        scope(Some(Arc::clone(&override_persona)), async {
            assert_eq!(get().as_ref(), override_persona.as_ref());

            let inherited = tokio::spawn(inherit(async { get() }))
                .await
                .expect("inherited task should finish");
            assert_eq!(inherited.as_ref(), override_persona.as_ref());
        })
        .await;

        assert_eq!(get().as_ref(), base.as_ref());
    }
}
