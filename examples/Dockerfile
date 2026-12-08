# Multi-stage non-root image for Vaelway 0.0.0-alpha.0.
# Build from the repo root:
#   docker build -f examples/Dockerfile -t vaelway:0.0.0-alpha.0 .
#
# Privileged ports are bound by file capability cap_net_bind_service on the
# binary. Do not set no-new-privileges if you rely on that file capability.

FROM rust:1.100 AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --locked --release --bin vaelway

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl libcap2-bin \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 65532 vaelway \
    && useradd --system --uid 65532 --gid 65532 --home-dir /var/lib/vaelway --shell /usr/sbin/nologin vaelway \
    && mkdir -p /var/lib/vaelway /etc/vaelway \
    && chown -R vaelway:vaelway /var/lib/vaelway

COPY --from=builder /src/target/release/vaelway /usr/local/bin/vaelway
RUN setcap 'cap_net_bind_service=+ep' /usr/local/bin/vaelway

USER 65532:65532
WORKDIR /var/lib/vaelway
EXPOSE 80 443 5432 3306 6379 9090

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:9090/healthz || exit 1

ENTRYPOINT ["vaelway"]
CMD ["serve", "--config", "/etc/vaelway/vaelway.ucl"]
