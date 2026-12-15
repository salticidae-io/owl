use crate::config::WebServer;
use crate::persona::{self, Persona};
use crate::shell::gpu::FakeGpu;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    Directory,
    File(String),
    Symlink(String),
}

#[derive(Debug, Clone)]
pub struct FakeFs {
    entries: BTreeMap<String, Entry>,
}

impl Default for FakeFs {
    fn default() -> Self {
        Self::for_web_server(WebServer::Nginx)
    }
}

impl FakeFs {
    pub fn for_web_server(web_server: WebServer) -> Self {
        Self::for_web_server_with_persona(web_server, &persona::get())
    }

    pub fn for_web_server_with_persona(web_server: WebServer, persona: &Persona) -> Self {
        let mut fs = Self {
            entries: BTreeMap::new(),
        };
        for path in [
            "/",
            "/bin",
            "/boot",
            "/dev",
            "/etc",
            "/etc/apache2",
            "/etc/apache2/sites-available",
            "/etc/apache2/sites-enabled",
            "/etc/mysql",
            "/etc/samba",
            "/etc/nginx",
            "/etc/nginx/sites-available",
            "/etc/nginx/sites-enabled",
            "/etc/ssh",
            "/etc/xrdp",
            "/home",
            "/home/ubuntu",
            "/lib",
            "/lib64",
            "/media",
            "/mnt",
            "/opt",
            "/proc",
            "/proc/1",
            "/proc/self",
            "/proc/642",
            "/proc/812",
            "/proc/813",
            "/proc/817",
            "/proc/824",
            "/proc/901",
            "/proc/910",
            "/proc/916",
            "/proc/905",
            "/root",
            "/run",
            "/sbin",
            "/srv",
            "/sys",
            "/tmp",
            "/usr",
            "/usr/bin",
            "/usr/lib",
            "/usr/local",
            "/usr/local/bin",
            "/usr/sbin",
            "/var",
            "/var/log",
            "/var/tmp",
            "/var/www",
            "/var/www/html",
        ] {
            fs.entries.insert(path.to_string(), Entry::Directory);
        }
        for (path, contents) in [
            (
                "/etc/passwd",
                "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n",
            ),
            ("/etc/hostname", "ubuntu\n"),
            (
                "/etc/mysql/my.cnf",
                "[mysqld]\nuser=mysql\nbind-address=0.0.0.0\nport=3306\ndatadir=/var/lib/mysql\n",
            ),
            (
                "/etc/ssh/sshd_config",
                "Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\n",
            ),
            (
                "/proc/cpuinfo",
                "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Xeon(R) CPU\ncpu cores\t: 2\n",
            ),
            (
                "/proc/meminfo",
                "MemTotal:        2048000 kB\nMemFree:          712000 kB\nMemAvailable:    1430000 kB\n",
            ),
            ("/proc/1/cmdline", "/sbin/init\0"),
            ("/proc/642/cmdline", "/usr/sbin/sshd -D\0"),
            ("/proc/812/cmdline", "sshd: sshd [priv]\0"),
            ("/proc/813/cmdline", "sshd: ubuntu@pts/0\0"),
            ("/proc/817/cmdline", "-bash\0"),
            ("/proc/824/cmdline", "/usr/sbin/cron -f\0"),
            ("/proc/901/cmdline", "/usr/sbin/mariadbd\0"),
            (
                "/proc/910/cmdline",
                "/usr/sbin/smbd --foreground --no-process-group\0",
            ),
            ("/proc/916/cmdline", "/usr/sbin/xrdp\0"),
            (
                "/var/log/auth.log",
                "Jun 14 08:31:02 ubuntu sshd[812]: Server listening on 0.0.0.0 port 22.\n",
            ),
            (
                "/home/ubuntu/.bashrc",
                "# ~/.bashrc\nexport PATH=\"$HOME/.local/bin:$PATH\"\n",
            ),
            ("/root/.bashrc", "# ~/.bashrc\n"),
        ] {
            fs.entries
                .insert(path.to_string(), Entry::File(contents.to_string()));
        }
        let mut os_release = format!(
            "PRETTY_NAME=\"{}\"\nNAME=\"{}\"\n",
            persona.os_pretty_name, persona.os_name
        );
        if !persona.os_version_id.is_empty() {
            os_release.push_str(&format!("VERSION_ID=\"{}\"\n", persona.os_version_id));
        }
        os_release.push_str(&format!("ID={}\n", persona.os_id));
        if persona.os_id == "arch" {
            os_release.push_str("BUILD_ID=rolling\n");
        }
        fs.entries
            .insert("/etc/os-release".into(), Entry::File(os_release));
        fs.entries
            .insert("/etc/issue".into(), Entry::File(persona.issue()));
        for (path, contents) in persona.release_files() {
            fs.entries.insert(path.into(), Entry::File(contents));
        }
        fs.entries.insert(
            "/proc/version".into(),
            Entry::File(format!(
                "Linux version {} (buildd@host) #1 SMP PREEMPT_DYNAMIC\n",
                persona.kernel
            )),
        );
        fs.entries.insert(
            "/etc/samba/smb.conf".into(),
            Entry::File(format!(
                "[global]\n   workgroup = {}\n   server string = {} file server\n   server role = standalone server\n",
                persona.workgroup, persona.netbios_name
            )),
        );
        fs.entries.insert(
            "/etc/xrdp/xrdp.ini".into(),
            Entry::File(format!(
                "; {} {}\n[Globals]\nport=3389\nsecurity_layer=negotiate\n",
                persona.rdp_product, persona.rdp_version
            )),
        );
        match web_server {
            WebServer::Nginx => {
                fs.entries.insert(
                    "/etc/nginx/nginx.conf".into(),
                    Entry::File(
                        "user www-data;\nworker_processes auto;\nhttp { include /etc/nginx/sites-enabled/*; }\n"
                            .into(),
                    ),
                );
                fs.entries.insert(
                    "/etc/nginx/sites-enabled/default".into(),
                    Entry::File(
                        "server { listen 80 default_server; root /var/www/html; index index.html; }\n"
                            .into(),
                    ),
                );
                fs.entries.insert(
                    "/proc/905/cmdline".into(),
                    Entry::File("nginx: master process /usr/sbin/nginx -g daemon off;\0".into()),
                );
            }
            WebServer::Apache => {
                fs.entries.insert(
                    "/etc/apache2/apache2.conf".into(),
                    Entry::File(
                        "ServerRoot /etc/apache2\nPidFile /var/run/apache2/apache2.pid\nIncludeOptional sites-enabled/*.conf\n"
                            .into(),
                    ),
                );
                fs.entries.insert(
                    "/etc/apache2/sites-enabled/000-default.conf".into(),
                    Entry::File(
                        "<VirtualHost *:80>\n DocumentRoot /var/www/html\n</VirtualHost>\n".into(),
                    ),
                );
                fs.entries.insert(
                    "/proc/905/cmdline".into(),
                    Entry::File("/usr/sbin/apache2 -k start\0".into()),
                );
            }
        }
        fs.entries.insert(
            "/var/www/html/index.html".into(),
            Entry::File(match web_server {
                WebServer::Nginx => "<h1>Welcome to nginx!</h1>\n".into(),
                WebServer::Apache => "<h1>Apache2 Ubuntu Default Page</h1>\n".into(),
            }),
        );
        let binary = elf64_stub();
        for name in [
            "arch",
            "base64",
            "bash",
            "busybox",
            "cat",
            "chmod",
            "cp",
            "curl",
            "date",
            "df",
            "echo",
            "env",
            "false",
            "find",
            "free",
            "grep",
            "head",
            "hostname",
            "ip",
            "kill",
            "killall",
            "ls",
            "lscpu",
            "mkdir",
            "mv",
            "nproc",
            "perl",
            "pgrep",
            "pkill",
            "printf",
            "ps",
            "python3",
            "rm",
            "sed",
            "sleep",
            "su",
            "sudo",
            "systemctl",
            "tail",
            "tar",
            "touch",
            "top",
            "true",
            "uname",
            "wc",
            "wget",
            "which",
        ] {
            for directory in ["/bin", "/usr/bin"] {
                fs.entries
                    .insert(format!("{directory}/{name}"), Entry::File(binary.clone()));
            }
        }
        fs.entries
            .insert("/bin/sh".into(), Entry::Symlink("/bin/bash".into()));
        fs.entries
            .insert("/usr/bin/sh".into(), Entry::Symlink("/usr/bin/bash".into()));
        fs.entries
            .insert("/proc/self/exe".into(), Entry::Symlink("/bin/bash".into()));
        fs
    }

    pub fn add_gpu(&mut self, gpu: &FakeGpu) {
        for path in [
            "/proc/driver",
            "/proc/driver/nvidia",
            "/proc/driver/nvidia/gpus",
            "/dev/nvidia-caps",
            "/usr/local",
            "/usr/local/cuda",
            "/usr/local/cuda/bin",
        ] {
            self.entries.insert(path.to_string(), Entry::Directory);
        }
        self.entries.insert(
            "/proc/driver/nvidia/version".into(),
            Entry::File(gpu.proc_version()),
        );
        for (index, bus_id) in gpu.bus_ids.iter().enumerate() {
            let directory = format!("/proc/driver/nvidia/gpus/{bus_id}");
            self.entries.insert(directory.clone(), Entry::Directory);
            self.entries.insert(
                format!("{directory}/information"),
                Entry::File(gpu.information(index)),
            );
        }
        for index in 0..gpu.count {
            self.entries.insert(
                format!("/dev/nvidia{index}"),
                Entry::File("NVIDIA GPU device\n".into()),
            );
        }
        for path in ["/dev/nvidiactl", "/dev/nvidia-uvm", "/dev/nvidia-uvm-tools"] {
            self.entries.insert(
                path.to_string(),
                Entry::File("NVIDIA control device\n".into()),
            );
        }
        self.entries.insert(
            "/usr/bin/nvidia-smi".into(),
            Entry::File("NVIDIA System Management Interface\n".into()),
        );
        self.entries.insert(
            "/usr/local/cuda/bin/nvcc".into(),
            Entry::File("NVIDIA CUDA compiler\n".into()),
        );
        self.entries.insert("/proc/921".into(), Entry::Directory);
        self.entries.insert(
            "/proc/921/cmdline".into(),
            Entry::File("/usr/bin/nvidia-persistenced --user root --no-persistence-mode\0".into()),
        );

        let mut cpuinfo = String::new();
        for processor in 0..64 {
            cpuinfo.push_str(&format!(
                "processor\t: {processor}\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Xeon(R) Platinum 8488C\ncpu cores\t: 64\n\n"
            ));
        }
        self.entries
            .insert("/proc/cpuinfo".into(), Entry::File(cpuinfo));
        self.entries.insert(
            "/proc/meminfo".into(),
            Entry::File(
                "MemTotal:       536870912 kB\nMemFree:        395000000 kB\nMemAvailable:   470000000 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n".into(),
            ),
        );
    }
}

fn elf64_stub() -> String {
    let mut bytes = vec![0; 128];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[24..32].copy_from_slice(&0x401000u64.to_le_bytes());
    bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
    bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
    bytes[64..68].copy_from_slice(&1u32.to_le_bytes());
    bytes[68..72].copy_from_slice(&5u32.to_le_bytes());
    bytes[80..88].copy_from_slice(&0x400000u64.to_le_bytes());
    bytes[88..96].copy_from_slice(&0x400000u64.to_le_bytes());
    bytes[96..104].copy_from_slice(&128u64.to_le_bytes());
    bytes[104..112].copy_from_slice(&128u64.to_le_bytes());
    bytes[112..120].copy_from_slice(&0x1000u64.to_le_bytes());
    bytes.into_iter().map(char::from).collect()
}

impl FakeFs {
    pub fn resolve(&self, cwd: &str, path: &str, home: &str) -> String {
        let path = if path == "~" {
            home.to_string()
        } else if let Some(rest) = path.strip_prefix("~/") {
            format!("{home}/{rest}")
        } else {
            path.to_string()
        };
        let combined = if path.starts_with('/') {
            path
        } else if cwd == "/" {
            format!("/{path}")
        } else {
            format!("{cwd}/{path}")
        };
        let mut parts = Vec::new();
        for part in combined.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                part => parts.push(part),
            }
        }
        format!("/{}", parts.join("/"))
    }

    pub fn entry(&self, path: &str) -> Option<&Entry> {
        self.entries.get(path)
    }

    /// Every path there is, in order.
    pub fn paths(&self) -> impl Iterator<Item = &String> {
        self.entries.keys()
    }

    pub fn read(&self, path: &str) -> Option<&str> {
        match self.entries.get(path) {
            Some(Entry::File(contents)) => Some(contents),
            Some(Entry::Symlink(target)) => self.read(target),
            _ => None,
        }
    }

    pub fn list(&self, path: &str) -> Option<Vec<(String, Entry)>> {
        if !matches!(self.entries.get(path), Some(Entry::Directory)) {
            return None;
        }
        let prefix = if path == "/" {
            "/".to_string()
        } else {
            format!("{path}/")
        };
        let mut children = BTreeMap::new();
        for (candidate, entry) in &self.entries {
            if candidate == path || !candidate.starts_with(&prefix) {
                continue;
            }
            let rest = &candidate[prefix.len()..];
            if let Some(first) = rest.split('/').next() {
                children
                    .entry(first.to_string())
                    .or_insert_with(|| entry.clone());
            }
        }
        Some(children.into_iter().collect())
    }

    pub fn mkdir(&mut self, path: &str) -> Result<(), &'static str> {
        if self.entries.contains_key(path) {
            return Err("File exists");
        }
        if !matches!(self.entries.get(parent(path)), Some(Entry::Directory)) {
            return Err("No such file or directory");
        }
        self.entries.insert(path.to_string(), Entry::Directory);
        Ok(())
    }

    pub fn touch(&mut self, path: &str) -> Result<(), &'static str> {
        if self.entries.contains_key(path) {
            return Ok(());
        }
        if !matches!(self.entries.get(parent(path)), Some(Entry::Directory)) {
            return Err("No such file or directory");
        }
        self.entries
            .insert(path.to_string(), Entry::File(String::new()));
        Ok(())
    }

    pub fn write(&mut self, path: &str, contents: String) -> Result<(), &'static str> {
        if self.entries.contains_key(path) {
            if matches!(self.entries.get(path), Some(Entry::Directory)) {
                return Err("Is a directory");
            }
            self.entries.insert(path.to_string(), Entry::File(contents));
            return Ok(());
        }
        self.touch(path)?;
        self.entries.insert(path.to_string(), Entry::File(contents));
        Ok(())
    }

    pub fn remove(&mut self, path: &str, recursive: bool) -> Result<(), &'static str> {
        if path == "/" {
            return Err("Operation not permitted");
        }
        let entry = self.entries.get(path).ok_or("No such file or directory")?;
        if matches!(entry, Entry::Directory) {
            let prefix = format!("{path}/");
            let has_children = self
                .entries
                .keys()
                .any(|candidate| candidate.starts_with(&prefix));
            if has_children && !recursive {
                return Err("Directory not empty");
            }
            if recursive {
                self.entries
                    .retain(|candidate, _| candidate != path && !candidate.starts_with(&prefix));
                return Ok(());
            }
        }
        self.entries.remove(path);
        Ok(())
    }

    pub fn rename(&mut self, source: &str, destination: &str) -> Result<(), &'static str> {
        if source == "/" || destination == "/" {
            return Err("Operation not permitted");
        }
        if !self.entries.contains_key(source) {
            return Err("No such file or directory");
        }
        if self.entries.contains_key(destination) {
            return Err("File exists");
        }
        if !matches!(
            self.entries.get(parent(destination)),
            Some(Entry::Directory)
        ) {
            return Err("No such file or directory");
        }
        let prefix = format!("{source}/");
        let moved: Vec<_> = self
            .entries
            .iter()
            .filter(|(path, _)| **path == source || path.starts_with(&prefix))
            .map(|(path, entry)| (path.clone(), entry.clone()))
            .collect();
        for (old_path, entry) in moved {
            self.entries.remove(&old_path);
            let suffix = old_path.strip_prefix(source).unwrap_or_default();
            self.entries.insert(format!("{destination}{suffix}"), entry);
        }
        Ok(())
    }
}

fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or(
        "/",
        |(parent, _)| {
            if parent.is_empty() { "/" } else { parent }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::{Entry, FakeFs};
    use crate::config::WebServer;
    use crate::persona::{Persona, PersonaKind};
    use crate::shell::gpu::FakeGpu;

    #[test]
    fn resolves_relative_home_and_parent_paths() {
        let fs = FakeFs::default();
        assert_eq!(
            fs.resolve("/home/ubuntu", "../root", "/home/ubuntu"),
            "/home/root"
        );
        assert_eq!(
            fs.resolve("/", "~/notes", "/home/ubuntu"),
            "/home/ubuntu/notes"
        );
        assert_eq!(fs.resolve("/tmp", "/etc/./passwd", "/root"), "/etc/passwd");
    }

    #[test]
    fn creates_and_removes_entries() {
        let mut fs = FakeFs::default();
        fs.mkdir("/tmp/demo").unwrap();
        fs.touch("/tmp/demo/file").unwrap();
        assert!(matches!(fs.entry("/tmp/demo"), Some(Entry::Directory)));
        assert_eq!(fs.remove("/tmp/demo", false), Err("Directory not empty"));
        fs.remove("/tmp/demo", true).unwrap();
        assert!(fs.entry("/tmp/demo/file").is_none());
    }

    #[test]
    fn web_persona_seeds_its_matching_server_configuration() {
        let nginx = FakeFs::for_web_server(WebServer::Nginx);
        let apache = FakeFs::for_web_server(WebServer::Apache);
        assert!(nginx.read("/etc/nginx/nginx.conf").is_some());
        assert!(nginx.read("/etc/apache2/apache2.conf").is_none());
        assert!(apache.read("/etc/apache2/apache2.conf").is_some());
        assert!(apache.read("/etc/nginx/nginx.conf").is_none());
    }

    #[test]
    fn distro_release_files_follow_arch_and_rhel_personas() {
        let arch_persona = (0u32..10_000)
            .map(|seed| Persona::from_seed(&seed.to_be_bytes()))
            .find(|persona| persona.os_id == "arch")
            .expect("Arch profile should be reachable");
        let arch = FakeFs::for_web_server_with_persona(WebServer::Nginx, &arch_persona);
        let os_release = arch.read("/etc/os-release").unwrap();
        assert!(os_release.contains("BUILD_ID=rolling\n"));
        assert!(!os_release.contains("VERSION_ID="));
        assert_eq!(arch.read("/etc/arch-release"), Some("Arch Linux\n"));

        let rhel_persona = (0u32..10_000)
            .map(|seed| Persona::from_seed(&seed.to_be_bytes()))
            .find(|persona| persona.os_id == "rhel")
            .expect("RHEL profile should be reachable");
        let rhel = FakeFs::for_web_server_with_persona(WebServer::Nginx, &rhel_persona);
        assert!(
            rhel.read("/etc/redhat-release")
                .unwrap()
                .starts_with("Red Hat Enterprise Linux release 9.")
                || rhel
                    .read("/etc/redhat-release")
                    .unwrap()
                    .starts_with("Red Hat Enterprise Linux release 8.")
        );

        let centos_persona = Persona::for_kind(PersonaKind::CentOs7, b"centos-test");
        let centos = FakeFs::for_web_server_with_persona(WebServer::Apache, &centos_persona);
        let os_release = centos.read("/etc/os-release").unwrap();
        assert!(os_release.contains("NAME=\"CentOS Linux\"\n"));
        assert!(os_release.contains("VERSION_ID=\"7\"\n"));
        assert_eq!(
            centos.read("/etc/centos-release"),
            Some("CentOS Linux release 7.9.2009 (Core)\n")
        );
        assert_eq!(
            centos.read("/etc/redhat-release"),
            Some("CentOS Linux release 7.9.2009 (Core)\n")
        );
    }

    #[test]
    fn gpu_devices_and_proc_details_are_seeded_into_the_fake_filesystem() {
        let gpu = FakeGpu::from_seed(Some("RTX 4090"), 2, b"test seed").unwrap();
        let mut fs = FakeFs::default();
        fs.add_gpu(&gpu);
        assert!(
            fs.read("/proc/driver/nvidia/version")
                .unwrap()
                .contains("550.90.07")
        );
        assert!(
            fs.read(&format!(
                "/proc/driver/nvidia/gpus/{}/information",
                gpu.bus_ids[0]
            ))
            .unwrap()
            .contains(&gpu.uuids[0])
        );
        assert!(matches!(fs.entry("/dev/nvidia1"), Some(Entry::File(_))));
        assert!(
            fs.read("/proc/cpuinfo")
                .unwrap()
                .contains("processor\t: 63")
        );
        assert!(fs.read("/proc/meminfo").unwrap().contains("536870912 kB"));
    }
}
