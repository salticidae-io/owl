# Owl Honeypot

Owl is a multi-service honeypot that emulates common server protocols and records activity as structured JSON events.

> **Security warning:** Owl is designed to accept authentication attempts and record attacker activity. Event logs can contain passwords, HTTP request bodies, and email contents. Run it on a dedicated, isolated host or network; do not expose production services, credentials, or data to the container.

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

Only publish the ports you intend to expose. These mappings use conventional host ports and Owl's unprivileged ports inside the container:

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

Follow container output with `docker logs -f owl`. Owl's event log is stored at `/data/events.jsonl`; for example, view it with `docker exec owl tail -f /data/events.jsonl`.

## Image tags

- `latest` tracks the most recently published release image.
- Version tags include the `v` prefix, for example `salticidaeio/owl-honeypot:v1.1.2`.

Pin a version tag for reproducible deployments. A manual image build for an older release also updates `latest` to that release.

## Persistent data

The named volume mounted at `/data` keeps the SSH host key, ACME certificate cache, and event log across container replacements. The image runs as the unprivileged UID `10001`. Docker-managed named volumes are suitable defaults; if you use a host bind mount, make its directory writable by UID `10001` (for example, `sudo chown 10001:10001 ./owl-data`).

## Configuration and TLS

The image starts with all listeners enabled, nginx as the web-server persona, and a self-signed TLS certificate. For custom settings, start from the [example YAML configuration](https://github.com/salticidae-io/owl/blob/main/owl.example.yaml), edit it, and mount it read-only:

```sh
docker run -d --name owl \
  -p 22:2222 -p 80:8080 -p 443:8443 \
  -v owl-data:/data \
  -v "$PWD/owl.example.yaml:/config/owl.yaml:ro" \
  salticidaeio/owl-honeypot:latest \
  --config /config/owl.yaml
```

The YAML file can also configure which listeners are enabled, event logging, and TLS. With `file` TLS, mount the certificate and key and set their container paths in the YAML. With ACME TLS, configure a domain or IP identifier and persist the ACME cache under `/data`; HTTP-01 validation requires public HTTP traffic to reach host port 80, mapped to container port 8080. The image's default command is replaced when you pass arguments after the image name, so use a complete configuration file or provide every required command-line option.

## Event shipping

By default, events are written as JSON lines to `/data/events.jsonl`. To also stream Vector-format events to a Vector TCP receiver, configure this in the YAML file:

```yaml
logging:
  format: vector
  vector_addr: vector:9000
```

Put Owl and Vector on the same Docker network so the `vector` hostname resolves to the receiver. See the project's [example Vector configuration](https://github.com/salticidae-io/owl/blob/main/vector.toml) and [event logging documentation](https://github.com/salticidae-io/owl#event-logging). Protect the destination and stored logs as sensitive data: authentication events may include passwords, and HTTP and mail events may include submitted content.

## Learn more

- [Source repository and full documentation](https://github.com/salticidae-io/owl)
- [Releases](https://github.com/salticidae-io/owl/releases)
- [Docker Hub tags](https://hub.docker.com/r/salticidaeio/owl-honeypot/tags)