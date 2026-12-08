# Deployment

Validated config: [`examples/vaelway.ucl`](../examples/vaelway.ucl) (TOML twin: [`examples/vaelway.toml`](../examples/vaelway.toml)).

Replace `replace-me-admin-token` and `replace-with-a-scoped-cloudflare-token` before exposing the process. Admin listens on `0.0.0.0:9090` so container and Kubernetes probes can reach `/healthz`, `/readyz`, and `/metrics`. Firewall that port. Prefer `127.0.0.1:9090` when only the local CLI needs it.

`state_dir` is `/var/lib/vaelway`. Private keys in `certs/` are mode `0600`. The ledger is `/var/lib/vaelway/ledger/`. The audit log is `/var/lib/vaelway/audit.jsonl`.

Listener binds, admin bind, Docker endpoint, and the certificate store backend do not hot-reload. Change them and restart. `vaelway config reload` reloads routes, upstreams, ACME, and static PEM contents. It is an Admin API call, not SIGHUP.

ACME errors are logged and retried on `check_interval`. They do not abort startup. With the example token, DNS-01 will fail until you supply a real Cloudflare token or switch `acme.dns.provider`. Other providers and their exact fields are in the README. `fallback_self_signed` covers HTTPS only while the store is empty.

OTLP export to `http://127.0.0.1:4318/v1/traces` logs errors if no collector is listening. Point `observability.otel.endpoint` at your collector or set `enabled = false`.

String interpolation is on by default: `"${CLOUDFLARE_API_TOKEN:-replace-with-a-scoped-cloudflare-token}"`. Unset variables use the default, so `validate` still succeeds.

## systemd

Unit: [`examples/vaelway.service`](../examples/vaelway.service).

```sh
install -d -m 0755 /etc/vaelway /usr/local/bin
install -m 0755 target/release/vaelway /usr/local/bin/vaelway
sudo setcap 'cap_net_bind_service=+ep' /usr/local/bin/vaelway
install -m 0644 examples/vaelway.ucl /etc/vaelway/vaelway.ucl
install -m 0644 examples/vaelway.service /etc/systemd/system/vaelway.service
install -m 0640 /dev/null /etc/vaelway/environment
```

`/etc/vaelway/environment` (mode `0640`, readable by the dynamic user or root-only plus a credential) should contain:

```sh
VAELWAY_ADMIN_TOKEN=replace-me-admin-token
```

`ExecReload=/usr/local/bin/vaelway config reload` needs that token and `VAELWAY_ADMIN_URL=http://127.0.0.1:9090` (set in the unit). `DynamicUser=yes` plus `StateDirectory=vaelway` owns `/var/lib/vaelway`. `AmbientCapabilities=CAP_NET_BIND_SERVICE` is what lets the dynamic user bind ports below 1024. `ProtectSystem=strict` leaves the rest of the tree read-only.

```sh
systemctl daemon-reload
systemctl enable --now vaelway
systemctl reload vaelway
```

`TimeoutStopSec=30` matches Kubernetes `terminationGracePeriodSeconds`. The runtime drains on SIGTERM.

## Docker Compose

[`examples/docker-compose.yml`](../examples/docker-compose.yml) builds [`examples/Dockerfile`](../examples/Dockerfile) (`rust:1.100` builder, Debian bookworm-slim runtime, uid `65532`, `HEALTHCHECK` against `http://127.0.0.1:9090/healthz`).

```sh
docker compose -f examples/docker-compose.yml up --build
```

What it runs:

- `vaelway` with the example config, state volume, and `/var/run/docker.sock`
- `api-blue` / `api-green` (`nginx:1.27-alpine`) labeled as service `api` slots `blue` (weight 100) and `green` (weight 0)
- `postgres:16-alpine` and `redis:7-alpine` with `vaelway.tcp.mode` `postgres` and `redis`

`state-init` chowns the named volume to `65532` before Vaelway starts. The image sets `cap_net_bind_service` on the binary; Compose also adds that capability. Do not set `no-new-privileges` if you depend on the file capability.

Label discovery replaces the file's `api`, `postgres`, and `redis` definitions. Nginx is probed at `/` via `vaelway.healthcheck.path`, not the file's `/healthz`. Database containers are plaintext upstreams; clients still speak TLS to Vaelway. A MySQL container is not included; the file's `mysql` TCP service stays until a label replaces it.

Published ports: 80, 443, 5432, 3306, 6379, 9090.

## Kubernetes

[`examples/k8s-deployment.yaml`](../examples/k8s-deployment.yaml) is a ConfigMap of `examples/vaelway.ucl`, a Deployment, and a Service.

```sh
kubectl apply -f examples/k8s-deployment.yaml
```

The pod image is `vaelway:0.0.0-alpha.0`. Build and load it before apply:

```sh
docker build -f examples/Dockerfile -t vaelway:0.0.0-alpha.0 .
```

Probes hit the admin port, not port 80:

- liveness `GET /healthz` port 9090
- readiness `GET /readyz` port 9090

Prometheus annotations: `prometheus.io/scrape=true`, `prometheus.io/port=9090`, `prometheus.io/path=/metrics`.

`terminationGracePeriodSeconds: 30`. The container runs as uid 65532. `NET_BIND_SERVICE` is added and `allowPrivilegeEscalation` stays true so the image file capability is honored. Dropping all capabilities and setting `allowPrivilegeEscalation: false` will fail binds below 1024.

An emptyDir at `/var/lib/vaelway` is wiped when the pod is rescheduled. Use a persistent volume before relying on ACME account state or the revision ledger.

## What does not reload

Restart after changing listener addresses, `admin.bind`, dashboard path, Docker socket settings, `state_dir`, log paths, or `tls.store`. Certificate issuance and route edits do not need a restart.
