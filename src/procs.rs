#[derive(Debug, Clone)]
pub struct Process {
    pub pid: u32,
    pub user: &'static str,
    pub cpu: &'static str,
    pub mem: &'static str,
    pub command: &'static str,
}

pub fn processes() -> Vec<Process> {
    vec![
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
    ]
}

pub fn ps_aux() -> String {
    let mut output = String::from(
        "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n",
    );
    for process in processes() {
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

pub fn ps_ef() -> String {
    let mut output = String::from("UID          PID    PPID  C STIME TTY          TIME CMD\n");
    for process in processes() {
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

#[cfg(test)]
mod tests {
    use super::{processes, ps_aux, ps_ef};

    #[test]
    fn process_views_have_expected_headers_and_services() {
        assert!(ps_aux().contains("USER         PID"));
        assert!(ps_ef().contains("sshd -D"));
        assert!(processes().iter().any(|process| process.command == "-bash"));
        assert!(
            processes()
                .iter()
                .any(|process| process.command == "/usr/sbin/mariadbd")
        );
    }
}
