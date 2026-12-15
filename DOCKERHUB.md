# Owl Honeypot

Owl emulates several common server protocols and records visitor activity as JSON events.

> **Security warning:** Owl accepts login attempts and records activity. Logs may contain passwords, HTTP request bodies and email contents. Run it on an isolated host or network, away from production services, credentials and data.

## Quick start

Install [Docker Engine](https://docs.docker.com/engine/install/) and run:

```sh
docker pull salticidaeio/owl-honeypot:latest
docker volume create owl-data
docker run -d --name owl --restart unless-stopped \
  -p 22:2222 \
  -p 3306:3306 \
  -p 80:8080 \
  -p 443:8443 \
  -p 143:1143 \
  -p 993:1993 \
  -p 25:2525 \
  -p 465:4465 \
  -p 587:5587 \
  -v owl-data:/data \
  salticidaeio/owl-honeypot:latest
```

Publish only the ports you want to expose. These mappings use standard host ports and Owl's unprivileged ports inside the container:

| Service | Host port | Container port |
| --- | ---: | ---: |
| SSH | 22 | 2222 |
| MariaDB | 3306 | 3306 |
| HTTP | 80 | 8080 |
| HTTPS | 443 | 8443 |
| IMAP (STARTTLS) | 143 | 1143 |
| IMAPS | 993 | 1993 |
| SMTP (STARTTLS) | 25 | 2525 |
| SMTPS | 465 | 4465 |
| Submission (STARTTLS) | 587 | 5587 |

Use `docker logs -f owl` to follow container output. Events are also written to `/data/events.jsonl`; view them with `docker exec owl tail -f /data/events.jsonl`.

## Image tags

- `latest` tracks the most recently published release image.
- Version tags include the `v` prefix, for example `salticidaeio/owl-honeypot:v1.1.2`.

Pin a version tag to keep deployments reproducible. Manually building an older release also moves `latest` to that version.

## Persistent data

Mount a named volume at `/data` to keep the SSH host key, ACME cache and event log when containers are replaced. The image runs as unprivileged UID `10001`. Docker-managed volumes work out of the box; for a host bind mount, make the directory writable by UID `10001` (for example, `sudo chown 10001:10001 ./owl-data`).

## Configuration and TLS

By default, the image enables all listeners, uses the nginx persona and creates a self-signed TLS certificate. To customize it, edit the [example YAML configuration](https://github.com/salticidae-io/owl/blob/main/owl.example.yaml) and mount it read-only:

```sh
docker run -d --name owl \
  -p 22:2222 -p 80:8080 -p 443:8443 \
  -v owl-data:/data \
  -v "$PWD/owl.example.yaml:/config/owl.yaml:ro" \
  salticidaeio/owl-honeypot:latest \
  --config /config/owl.yaml
```

The YAML config controls listeners, logging and TLS. For `file` TLS, mount the certificate and key and set their container paths in the config. For ACME, set a domain or IP identifier and persist the ACME cache under `/data`. HTTP-01 validation needs public traffic on host port 80, mapped to container port 8080. Arguments after the image name replace the default command, so provide a complete config or every required command-line option.

## Event shipping

Owl writes JSON lines to `/data/events.jsonl` by default. To also send Vector-format events to a Vector TCP receiver, add this to the YAML config:

```yaml
logging:
  format: vector
  vector_addr: vector:9000
```

Put Owl and Vector on the same Docker network so `vector` resolves to the receiver. See the [example Vector config](https://github.com/salticidae-io/owl/blob/main/vector.toml) and the [event logging guide](https://github.com/salticidae-io/owl#event-logging). Protect the receiver and stored logs: authentication events may contain passwords, and HTTP and mail events may contain submitted content.

## Learn more

- [Source repository and full documentation](https://github.com/salticidae-io/owl)
- [Releases](https://github.com/salticidae-io/owl/releases)
- [Docker Hub tags](https://hub.docker.com/r/salticidaeio/owl-honeypot/tags)