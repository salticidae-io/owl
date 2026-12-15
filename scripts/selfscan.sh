#!/usr/bin/env bash
set -u

usage() {
    printf 'Usage: %s HOST\n' "${0##*/}" >&2
    printf 'Optional ports: SSH_PORT (22), HTTP_PORT (80), HTTPS_PORT (443).\n' >&2
}

if [[ $# -ne 1 ]]; then
    usage
    exit 2
fi

target=$1
if [[ ! $target =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]]; then
    printf 'error: HOST must be an IPv4 address or DNS hostname, not an option or URL\n' >&2
    exit 2
fi

SSH_PORT=${SSH_PORT:-22}
HTTP_PORT=${HTTP_PORT:-80}
HTTPS_PORT=${HTTPS_PORT:-443}
SCAN_PORTS=${SCAN_PORTS:-22,80,443,2222,2375,6379,8080,8443}
for port in "$SSH_PORT" "$HTTP_PORT" "$HTTPS_PORT"; do
    if [[ ! $port =~ ^[0-9]{1,5}$ ]] || ((10#$port < 1 || 10#$port > 65535)); then
        printf 'error: ports must be integers from 1 to 65535\n' >&2
        exit 2
    fi
done
if [[ ! $SCAN_PORTS =~ ^[0-9,-]+$ ]]; then
    printf 'error: SCAN_PORTS must be a comma-separated list of port numbers\n' >&2
    exit 2
fi
IFS=',' read -r -a scan_ports <<< "$SCAN_PORTS"
if ((${#scan_ports[@]} == 0 || ${#scan_ports[@]} > 32)); then
    printf 'error: SCAN_PORTS must contain between 1 and 32 ports\n' >&2
    exit 2
fi
for port in "${scan_ports[@]}"; do
    if [[ ! $port =~ ^[0-9]{1,5}$ ]] || ((10#$port < 1 || 10#$port > 65535)); then
        printf 'error: SCAN_PORTS entries must be integers from 1 to 65535\n' >&2
        exit 2
    fi
done

run_bounded() {
    local seconds=$1
    shift
    python3 -c '
import subprocess, sys
try:
    result = subprocess.run(sys.argv[2:], stdin=subprocess.DEVNULL, check=False,
                            timeout=float(sys.argv[1]))
except subprocess.TimeoutExpired:
    print("timed out after {} seconds".format(sys.argv[1]), file=sys.stderr)
    raise SystemExit(124)
raise SystemExit(result.returncode)
' "$seconds" "$@"
}

run_optional() {
    local tool=$1
    shift
    printf '\n== %s ==\n' "$tool"
    if command -v "$tool" >/dev/null 2>&1; then
        run_bounded 60 "$@" || printf '%s exited with status %s\n' "$tool" "$?"
    else
        printf '%s is not installed; skipped\n' "$tool"
    fi
}

printf 'owl self-scan report for %s (ports: SSH %s, HTTP %s, HTTPS %s)\n' \
    "$target" "$SSH_PORT" "$HTTP_PORT" "$HTTPS_PORT"
run_optional ssh-audit ssh-audit -p "$SSH_PORT" "$target"
run_optional nmap nmap -Pn -sV -T3 --max-retries 1 --host-timeout 2m -p "$SCAN_PORTS" "$target"
run_optional jarm jarm "$target"

printf '\n== HTTPS / ALPN ==\n'
if command -v curl >/dev/null 2>&1; then
    run_bounded 15 curl -k -sS --max-time 10 -D - -o /dev/null \
        "https://$target:$HTTPS_PORT/" || printf 'curl exited with status %s\n' "$?"
    printf '\n-- HTTPS missing Host --\n'
    run_bounded 15 curl --http1.1 -k -sS --max-time 10 -D - -o /dev/null \
        -H 'Host:' "https://$target:$HTTPS_PORT/" ||
        printf 'curl missing-Host probe exited with status %s\n' "$?"
    printf '\n-- HTTPS unsupported transfer encoding --\n'
    run_bounded 15 curl --http1.1 -k -sS --max-time 10 -D - -o /dev/null \
        -H 'Transfer-Encoding: gzip' --data-binary probe \
        "https://$target:$HTTPS_PORT/" ||
        printf 'curl transfer-encoding probe exited with status %s\n' "$?"
else
    printf 'curl is not installed; skipped\n'
fi
if command -v openssl >/dev/null 2>&1; then
    printf '\n-- OpenSSL TLS plus missing-Host request --\n'
    python3 - "$target" "$HTTPS_PORT" <<'PY'
import subprocess
import sys

host, port = sys.argv[1], sys.argv[2]
try:
    result = subprocess.run(
        ["openssl", "s_client", "-quiet", "-connect", f"{host}:{port}",
         "-servername", host, "-alpn", "http/1.1"],
        input=b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n",
        timeout=15,
        check=False,
    )
except subprocess.TimeoutExpired:
    print("OpenSSL probe timed out", file=sys.stderr)
    raise SystemExit(124)
raise SystemExit(result.returncode)
PY
    result=$?
    if ((result != 0)); then
        printf 'openssl probe exited with status %s\n' "$result"
    fi
else
    printf 'openssl is not installed; skipped\n'
fi

printf '\n== HTTP malformed-request probes ==\n'
python3 - "$target" "$HTTP_PORT" <<'PY'
import socket
import sys

host, port = sys.argv[1], int(sys.argv[2])
probes = {
    "missing Host": b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n",
    "HTTP/0.9": b"GET /robots.txt\r\n",
    "long URI": b"GET /" + b"a" * 9000 + b" HTTP/1.1\r\nHost: " + host.encode() + b"\r\nConnection: close\r\n\r\n",
    "HTTP/2.0 text": b"GET / HTTP/2.0\r\nHost: " + host.encode() + b"\r\nConnection: close\r\n\r\n",
    "absolute URI": b"GET http://" + host.encode() + b"/ HTTP/1.1\r\nHost: " + host.encode() + b"\r\nConnection: close\r\n\r\n",
    "chunked body": b"POST / HTTP/1.1\r\nHost: " + host.encode() + b"\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\ntest\r\n0\r\n\r\n",
}

for name, request in probes.items():
    print(f"\n-- {name} --")
    try:
        with socket.create_connection((host, port), timeout=5) as connection:
            connection.settimeout(5)
            connection.sendall(request)
            response = bytearray()
            while len(response) < 1024:
                try:
                    part = connection.recv(1024 - len(response))
                except socket.timeout:
                    break
                if not part:
                    break
                response.extend(part)
        print(bytes(response).decode("latin-1", errors="replace").replace("\r", "")[:1024])
    except OSError as error:
        print(f"connection failed: {error}")
PY