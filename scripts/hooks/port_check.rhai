// Connects back to the host that just connected to owl and checks whether a
// TCP port is open, e.g. to spot exposed SSH, RDP, proxies, or C2 listeners on
// scanning hosts. Only a TCP handshake is made; nothing is sent.
//
// Pair it with a cooldown so each source is probed at most once in a while:
//
//   hooks:
//     timeout_ms: 2000
//     scripts:
//       - name: port-check
//         script: scripts/hooks/port_check.rhai
//         events: [ssh_connect]
//         cooldown_secs: 3600
//
// Probing remote hosts can reveal the sensor and may be unwelcome or regulated
// where you operate; make sure you are permitted to do it.

const PORT = 22;
const TIMEOUT_MS = 1000;
// Set to a URL to forward results, or leave empty to log only.
const WEBHOOK = "";

// src_ip comes from the socket peer address, so it is an IP literal; skip
// events without one rather than probing something unexpected.
if event.src_ip == () || event.src_ip == "" {
    return;
}

let open = tcp_probe(event.src_ip, PORT, TIMEOUT_MS);
let state = if open { "open" } else { "closed or filtered" };
log(`port_check: ${event.src_ip} port ${PORT} is ${state} (${event.kind})`);

if WEBHOOK != "" {
    post_json(WEBHOOK, #{
        check: "tcp_port",
        src_ip: event.src_ip,
        port: PORT,
        open: open,
        event: event.kind,
        service: event.service,
        host: event.host,
        timestamp: event.timestamp
    });
}
