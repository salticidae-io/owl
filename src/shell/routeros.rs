use super::ShellOutput;

pub(super) const BANNER: &str = "MikroTik RouterOS 7.16.2 (stable)";

pub(super) fn run(line: &str, identity: &str) -> ShellOutput {
    let command = line.split_whitespace().collect::<Vec<_>>().join(" ");
    let text = match command.as_str() {
        "" => String::new(),
        "quit" => {
            return ShellOutput {
                text: String::new(),
                exit: true,
                status: 0,
            };
        }
        "/system resource print" => concat!(
            "uptime: 2d 03:17:12\n",
            "version: 7.16.2 (stable)\n",
            "build-time: Dec/10/2024 12:00:00\n",
            "factory-software: 6.49.17\n",
            "free-memory: 1832.4MiB\n",
            "total-memory: 2048.0MiB\n",
            "cpu: ARM64\n",
            "cpu-count: 4\n",
            "cpu-frequency: 1700MHz\n",
            "cpu-load: 3%\n",
            "free-hdd-space: 96.2MiB\n",
            "total-hdd-space: 128.0MiB\n",
            "architecture-name: arm64\n",
            "board-name: CCR2004-16G-2S+\n",
            "platform: MikroTik\n",
        )
        .into(),
        "/system identity print" => format!("name: {identity}\n"),
        "/system routerboard print" => concat!(
            "routerboard: yes\n",
            "model: CCR2004-16G-2S+\n",
            "serial-number: HGG09A1B2C3\n",
            "firmware-type: al64\n",
            "factory-firmware: 6.49.17\n",
            "current-firmware: 7.16.2\n",
            "upgrade-firmware: 7.16.2\n",
        )
        .into(),
        "/system package print" => concat!(
            "Columns: NAME, VERSION, BUILD-TIME, SIZE\n",
            "# NAME        VERSION  BUILD-TIME           SIZE\n",
            "0 routeros    7.16.2   2024-12-10 12:00:00  12.4MiB\n",
            "1 wireless    7.16.2   2024-12-10 12:00:00  2.1MiB\n",
        )
        .into(),
        "/ip address print" => concat!(
            "Flags: D - DYNAMIC\n",
            "Columns: ADDRESS, NETWORK, INTERFACE\n",
            "#   ADDRESS         NETWORK      INTERFACE\n",
            "0   192.0.2.1/24    192.0.2.0    ether1\n",
            "1 D 198.51.100.27/32 198.51.100.27 pppoe-out1\n",
        )
        .into(),
        "/ip cloud print" => concat!(
            "ddns-enabled: no\n",
            "ddns-update-interval: none\n",
            "update-time: no\n",
            "public-address: 198.51.100.27\n",
        )
        .into(),
        "/ip service print" => concat!(
            "Flags: X - DISABLED, I - INVALID\n",
            "#   NAME      PORT ADDRESS\n",
            "0   telnet      23\n",
            "1   ftp         21\n",
            "2   www         80\n",
            "3   ssh         22\n",
            "4 X www-ssl    443\n",
            "5   api       8728\n",
            "6   winbox    8291\n",
        )
        .into(),
        "/interface print" => concat!(
            "Flags: R - RUNNING\n",
            "Columns: NAME, TYPE, ACTUAL-MTU, L2MTU, MAX-L2MTU, MAC-ADDRESS\n",
            "#   NAME          TYPE      ACTUAL-MTU  L2MTU  MAX-L2MTU  MAC-ADDRESS\n",
            "0 R ether1        ether           1500   1584       9578  2C:C8:1B:40:00:01\n",
            "1   ether2        ether           1500   1584       9578  2C:C8:1B:40:00:02\n",
            "2 R bridge        bridge          1500   1584             2C:C8:1B:40:00:01\n",
            "3 R pppoe-out1    pppoe-out       1492                  00:00:00:00:00:00\n",
        )
        .into(),
        "/user print" => concat!(
            "Columns: NAME, GROUP, ADDRESS\n",
            "# NAME   GROUP  ADDRESS\n",
            "0 admin  full   0.0.0.0/0\n",
            "1 user   read   192.0.2.0/24\n",
        )
        .into(),
        "/export" => concat!(
            "# 2024-12-10 12:00:00 by RouterOS 7.16.2\n",
            "# software id = 4F9A-2C71\n",
            "/interface bridge\n",
            "add name=bridge\n",
            "/ip address\n",
            "add address=192.0.2.1/24 interface=bridge\n",
            "/ip dhcp-client\n",
            "add interface=ether1\n",
            "/ip firewall nat\n",
            "add action=masquerade chain=srcnat out-interface=ether1\n",
        )
        .into(),
        "/ip firewall filter print" => "Flags: X - DISABLED, I - INVALID\n".into(),
        _ => {
            let name = command.split_whitespace().next().unwrap_or_default();
            return ShellOutput {
                text: format!("bad command name {name} (line 1 column 1)\n"),
                exit: false,
                status: 1,
            };
        }
    };
    ShellOutput {
        text,
        exit: false,
        status: 0,
    }
}
