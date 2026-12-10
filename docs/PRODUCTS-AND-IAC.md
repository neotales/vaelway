# Product routing and IaC resources

Routes select exactly one action: `service`, `respond`, or `redirect`.
Static actions run after CIDR filters, rate limits, JWT, and HTTP forward-auth;
they receive the same security headers, access logging, and metrics as proxied responses.
`respond` defaults to status 200 and limits its UTF-8 body to 65,536 bytes.
`redirect` requires `to` and defaults to 308.

Example TOML route sections:

```toml
[routes.health]
paths = ["/health"]
respond = { content_type = "application/json", body = '{"ok":true}' }

[routes.legacy]
paths = ["/old"]
redirect = { to = "/health" }

[routes.registry]
hosts = ["registry.example.com"]
service = "registry"
max_body_bytes = 0
timeouts = { request = "10m", idle = "5m" }
forward_auth = { url = "http://vaelspire:8080/forward-auth", copy_headers = ["X-Vaelspire-User-Id", "X-Vaelspire-Roles"] }
```

These sections require the referenced service/listener definitions in the enclosing config.
`max_body_bytes = 0` explicitly streams without a size cap; omission inherits
`security.default_max_body_bytes` (10 MB). Response bodies, including SSE, stream
without waiting for completion; the request deadline ends at response headers.
Large uploads need a sufficiently long request deadline. WebSocket tunnel idle
timeouts use `route.timeouts.idle`, falling back to the listener idle timeout.

HTTP forward-auth sends GET with a five-second default timeout. It passes Cookie,
Authorization, and X-API-Key by default, plus proxy-generated original URI/method
and forwarding metadata. Configured identity headers are stripped before the
subrequest and copied only after a 2xx authentication response. Non-2xx status,
body, and safe login/challenge/cookie headers pass through. Transport failure
returns 503 unless `on_error = "allow"` explicitly opts into fail-open.
Do not inject bearer credentials into cookie-authenticated product routes:
products may reject mixed cookie/bearer authentication.

Services preserve the original Host by default; `upstream_host` overrides it,
and `preserve_host = false` uses the backend address. HTTP/1.1 and HTTPS
connections use bounded keep-alive pools. Active health checks accept `host`,
`method` (default GET), and `headers`; probe Host falls back to `upstream_host`,
then the backend address. Vaelguard normally needs its allowlisted hostname.
Timeouts return 504, unavailable capacity/healthy endpoints return 503, and
connection/transport failures return 502.

Docker labels support `vaelway.healthcheck.host`, `vaelway.preserve_host`, and
`vaelway.upstream_host`. `docker.api_version` accepts an explicit version such
as `"1.47"`; absent or `"auto"` negotiates. If a restricted socket proxy denies
`/version`, discovery retains Bollard's default API version; pin a compatible
version explicitly when that default is too new for the daemon.
Changing Docker connection configuration requires a restart.

## Conditional Admin API

Authenticated, audited per-resource endpoints:

| Resource | Methods |
| --- | --- |
| `/api/v1/routes/{name}` | GET, PUT, DELETE |
| `/api/v1/services/{name}` | GET, PUT, DELETE |
| `/api/v1/tcp-services/{name}` | GET, PUT, DELETE |

GET returns the resource and a strong `ETag`; `If-None-Match` can return 304.
PUT accepts the resource configuration directly, validates the complete merged
configuration, and returns `{resource, revision_id}` with the new ETag.
Optional `If-Match` on PUT/DELETE returns 412 for a stale validator.
DELETE returns `{deleted: true, revision_id}`; absence is 404.
A service referenced by a route cannot be deleted (409).
`GET /api/v1/config` and `PUT /api/v1/config` support the same conditional
headers. Unconditional writes remain supported.

`POST /api/v1/certs/import` accepts
`{id?, cert_chain_pem, private_key_pem}`, validates the matching key before
persistence, synchronizes the live resolver, and returns public certificate
metadata with status 201 and source `imported`. Without an ID, the first SAN
(or serial number) identifies the certificate. Private keys never appear in
responses or audit metadata. `DELETE /api/v1/certs/{id}` synchronizes the
resolver and returns `{deleted: true}`, or 404 when absent.
Vaelguard's remote certificate-store adapter remains a stub; this import API
does not implement remote vault synchronization.

Full schemas and headers are published at `/api/v1/openapi.json`.
`vaelway explain` reports static actions, forward-auth, host policy, and
effective body caps (`unlimited` for zero), in human and JSON output.
