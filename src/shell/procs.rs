use crate::config::WebServer;

#[derive(Debug, Clone)]
pub struct Process {
    pub pid: u32,
    pub user: &'static str,
    pub cpu: &'static str,
    pub mem: &'static str,
    pub command: &'static str,
}

pub fn processes_for(web_server: WebServer) -> Vec<Process> {
    processes_for_gpu(web_server, crate::shell::gpu::get().is_some())
}

fn processes_for_gpu(web_server: WebServer, gpu_enabled: bool) -> Vec<Process> {
    let mut processes = vec![
        Process {
            pid: 1,
            user: "root",
            cpu: "0.0",
            mem: "0.1",
            command: "/sbin/init",
        },
        Process {
            pid: 642,
            user: "root",
            cpu: "0.0",
            mem: "0.4",
            command: "/usr/sbin/sshd -D",
        },
        Process {
            pid: 812,
            user: "root",
            cpu: "0.0",
            mem: "0.1",
            command: "sshd: sshd [priv]",
        },
        Process {
            pid: 813,
            user: "ubuntu",
            cpu: "0.0",
            mem: "0.1",
            command: "sshd: ubuntu@pts/0",
        },
        Process {
            pid: 817,
            user: "ubuntu",
            cpu: "0.0",
            mem: "0.0",
            command: "-bash",
        },
        Process {
            pid: 824,
            user: "root",
            cpu: "0.0",
            mem: "0.1",
            command: "/usr/sbin/cron -f",
        },
        Process {
            pid: 901,
            user: "mysql",
            cpu: "0.2",
            mem: "2.1",
            command: "/usr/sbin/mariadbd",
        },
        Process {
            pid: 910,
            user: "root",
            cpu: "0.0",
            mem: "0.5",
            command: "/usr/sbin/smbd --foreground --no-process-group",
        },
        Process {
            pid: 916,
            user: "xrdp",
            cpu: "0.0",
            mem: "0.3",
            command: "/usr/sbin/xrdp",
        },
    ];
    processes.push(Process {
        pid: 905,
        user: "root",
        cpu: "0.1",
        mem: "0.8",
        command: match web_server {
            WebServer::Nginx => "nginx: master process /usr/sbin/nginx -g daemon off;",
            WebServer::Apache => "/usr/sbin/apache2 -k start",
        },
    });
    if gpu_enabled {
        processes.push(Process {
            pid: 921,
            user: "root",
            cpu: "0.0",
            mem: "0.1",
            command: "/usr/bin/nvidia-persistenced --user root --no-persistence-mode",
        });
    }
    processes
}

pub fn ps_aux_for(web_server: WebServer) -> String {
    let mut output = String::from(
        "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n",
    );
    for process in processes_for(web_server) {
        output.push_str(&format!(
            "{:<10} {:>5} {:>4} {:>4} {:>6} {:>5} {:<8} S    08:30   0:00 {}\n",
            process.user,
            process.pid,
            process.cpu,
            process.mem,
            12000,
            2048,
            if process.pid == 1 || process.pid == 642 {
                "?"
            } else {
                "pts/0"
            },
            process.command
        ));
    }
    output
}

pub fn ps_ef_for(web_server: WebServer) -> String {
    let mut output = String::from("UID          PID    PPID  C STIME TTY          TIME CMD\n");
    for process in processes_for(web_server) {
        let parent = match process.pid {
            1 => 0,
            642 => 1,
            812 => 642,
            813 => 812,
            817 => 813,
            _ => 1,
        };
        output.push_str(&format!(
            "{:<10} {:>5} {:>7}  0 08:30 ?        00:00:00 {}\n",
            process.user, process.pid, parent, process.command
        ));
    }
    output
}

pub fn ps_aux_for_session(web_server: WebServer, extras: &[(u32, String)]) -> String {
    let mut output = ps_aux_for(web_server);
    for (pid, command) in extras {
        output.push_str(&format!(
            "{:<10} {:>5} {:>4} {:>4} {:>6} {:>5} {:<8} S    09:00   0:00 {}\n",
            "ubuntu", pid, "0.0", "0.1", 12000, 2048, "pts/0", command
        ));
    }
    output
}

pub fn ps_ef_for_session(web_server: WebServer, extras: &[(u32, String)]) -> String {
    let mut output = ps_ef_for(web_server);
    for (pid, command) in extras {
        output.push_str(&format!(
            "{:<10} {:>5} {:>7}  0 09:00 ?        00:00:00 {}\n",
            "ubuntu", pid, 813, command
        ));
    }
    output
}

pub fn top_for_session(
    web_server: WebServer,
    extras: &[(u32, String)],
    uptime: u64,
    memory_mib: u64,
) -> String {
    let minutes = uptime / 60;
    let hours = minutes / 60;
    let days = hours / 24;
    let time = crate::shell::clock_time();
    format!(
        "top - {time} up {days} days, {:>2}:{:02},  1 user,  load average: 0.02, 0.04, 0.01\nTasks:  {} total,   1 running,  {} sleeping,   0 stopped,   0 zombie\n%Cpu(s):  1.2 us,  0.5 sy,  0.0 ni, 98.1 id,  0.1 wa,  0.0 hi,  0.1 si,  0.0 st\nMiB Mem :  {:>8}.0 total,   {:>6}.0 free,   {:>6}.0 used,   {:>6}.0 buff/cache\nMiB Swap:     0.0 total,     0.0 free,     0.0 used.  {:>6}.0 avail Mem\n{}",
        hours % 24,
        minutes % 60,
        processes_for(web_server).len() + extras.len(),
        processes_for(web_server).len().saturating_sub(1) + extras.len(),
        memory_mib,
        memory_mib / 3,
        memory_mib / 3,
        memory_mib / 3,
        memory_mib.saturating_mul(2) / 3,
        ps_aux_for_session(web_server, extras)
    )
}

#[cfg(test)]
mod tests {
    use super::{processes_for, processes_for_gpu, ps_aux_for, ps_ef_for};
    use crate::config::WebServer;

    #[test]
    fn process_views_have_expected_headers_and_services() {
        assert!(ps_aux_for(WebServer::Nginx).contains("USER         PID"));
        assert!(ps_ef_for(WebServer::Nginx).contains("sshd -D"));
        assert!(
            processes_for(WebServer::Nginx)
                .iter()
                .any(|process| process.command == "-bash")
        );
        assert!(
            processes_for(WebServer::Nginx)
                .iter()
                .any(|process| process.command == "/usr/sbin/mariadbd")
        );
        assert!(
            processes_for(WebServer::Nginx)
                .iter()
                .any(|process| process.command.starts_with("/usr/sbin/smbd"))
        );
        assert!(
            processes_for(WebServer::Nginx)
                .iter()
                .any(|process| process.command == "/usr/sbin/xrdp")
        );
        assert!(
            processes_for(WebServer::Nginx)
                .iter()
                .any(|process| process.command.starts_with("nginx:"))
        );
        assert!(
            processes_for(WebServer::Apache)
                .iter()
                .any(|process| process.command == "/usr/sbin/apache2 -k start")
        );
    }

    #[test]
    fn nvidia_persistence_process_only_appears_with_fake_gpu() {
        let without_gpu = processes_for_gpu(WebServer::Nginx, false);
        assert!(
            !without_gpu
                .iter()
                .any(|process| process.command.contains("nvidia-persistenced"))
        );

        let with_gpu = processes_for_gpu(WebServer::Nginx, true);
        assert!(with_gpu.iter().any(|process| process.command
            == "/usr/bin/nvidia-persistenced --user root --no-persistence-mode"));
    }
}
