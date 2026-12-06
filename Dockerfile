# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder
WORKDIR /build

# Cache dependency builds separately from application sources.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src

COPY src ./src
RUN touch src/main.rs && cargo build --release --locked

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin owl \
    && mkdir -p /data \
    && chown owl:owl /data
# The image runs as owl; root-based deployments drop to nobody by default.
# Use --user and --group to select a different target account when running as root.
COPY --from=builder /build/target/release/owl /usr/local/bin/owl

USER owl
WORKDIR /data
VOLUME ["/data"]
ENV RUST_LOG=info
EXPOSE 2222 3306 8080 8443 1143 1993 2525 4465 5587 1139 1137/udp 3389

ENTRYPOINT ["/usr/local/bin/owl"]
CMD ["--ssh-listen", "0.0.0.0:2222", "--mysql-listen", "0.0.0.0:3306", "--http-listen", "0.0.0.0:8080", "--https-listen", "0.0.0.0:8443", "--imap-listen", "0.0.0.0:1143", "--imaps-listen", "0.0.0.0:1993", "--smtp-listen", "0.0.0.0:2525", "--smtps-listen", "0.0.0.0:4465", "--submission-listen", "0.0.0.0:5587", "--netbios-listen", "0.0.0.0:1139", "--netbios-ns-listen", "0.0.0.0:1137", "--rdp-listen", "0.0.0.0:3389", "--web-server", "nginx", "--tls-mode", "self-signed", "--acme-cache", "/data/acme", "--host-key", "/data/owl_host_key", "--log-file", "/data/events.jsonl"]
