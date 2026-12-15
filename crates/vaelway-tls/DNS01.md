# ACME DNS-01

Set `acme.challenge` to `dns-01` and configure one tagged `acme.dns` provider.
The runtime passes this configuration to `AcmeClient` on startup and reload.
DNS-issued certificates use `acme_dns01` metadata and the existing renewal,
store, and hot-swap paths.

```toml
[acme]
enabled = true
agree_tos = true
email = "ops@example.com"
challenge = "dns-01"
domains = ["*.example.com", "example.com"]

[acme.dns]
provider = "cloudflare"
api_token = "${CF_API_TOKEN}"
# zone_id = "optional-explicit-zone-id"
propagation_delay = "5s"
ttl = 60
```

Use the generated configuration schema for every provider field:

All credentials accept `${VAR}`, `${VAR:-default}` (or `${VAR:default}`), and
`${VAR:?message}` in files and `PUT /api/v1/config` JSON. File loading uses
`.env` plus the environment snapshot; PUT uses the server process environment
and expands only secrets, never ordinary fields. GET masks them as `[REDACTED]`.
Missing/empty references report the variable name and field for enabled features.
With ACME disabled, unset `${CF_API_TOKEN}` resolves to empty without error;
`:?` still fails. Raw `p$ssw0rd` and `$foo` remain literal: only `${...}` expands.
When a string contains `${`, `$$` produces a literal dollar; substituted values
are never recursively expanded.

Use these references in the corresponding provider fields:

```toml
# Porkbun
api_key = "${PORKBUN_API_KEY}"
secret_api_key = "${PORKBUN_SECRET_API_KEY}"
# Route53 (omit session_token unless used)
access_key_id = "${AWS_ACCESS_KEY_ID}"
secret_access_key = "${AWS_SECRET_ACCESS_KEY}"
session_token = "${AWS_SESSION_TOKEN}"
# Azure: client credentials or direct token
client_secret = "${AZURE_CLIENT_SECRET}"
access_token = "${AZURE_ACCESS_TOKEN}"
# GCP: inline service account or direct token
service_account_json = "${GCP_SERVICE_ACCOUNT_JSON}"
access_token = "${GCP_ACCESS_TOKEN}"
# In [acme], when eab_kid is configured
eab_hmac_key = "${ACME_EAB_HMAC_KEY:?export the EAB key}"
# In [admin]
bearer_tokens = ["${VAELWAY_ADMIN_TOKEN:-replace-me-admin-token}"]
```

These are alternatives, not one combined provider configuration. Remove the
development admin fallback for production.

| Provider | Credentials | Zone selection |
| --- | --- | --- |
| `cloudflare` | `api_token` | Optional `zone_id`; otherwise parent-zone discovery |
| `porkbun` | `api_key`, `secret_api_key` | Optional `zone`; otherwise last two domain labels |
| `route53` | `access_key_id`, `secret_access_key`, optional `session_token` | Optional `hosted_zone_id`; otherwise exact-name parent discovery |
| `azure_dns` | `access_token`, or `tenant_id` + `client_id` + `client_secret` | `subscription_id`, `resource_group`, `zone_name` |
| `google_cloud_dns` | `access_token`, or `service_account_json` / `service_account_file` | `project`, `managed_zone` |
| `httpreq` (alias `webhook`) | optional `auth_token`/`auth_header`, `username`/`password`, secret `headers` | `endpoint`, or explicit `present_url` + `cleanup_url` |
| `exec` | secret `env` entries; parent vars only via `env_allowlist` | `program` (+ static `args`) |

#### `httpreq` webhook

```toml
[acme.dns]
provider = "httpreq"
endpoint = "https://hooks.example.com/dns01"   # or set present_url + cleanup_url
auth_header = "Authorization"                  # default when auth_token is set
auth_token = "Bearer ${WEBHOOK_TOKEN}"
# headers = { "X-API-Key" = "${WEBHOOK_KEY}" }  # per-field syntax varies by format
allow_insecure_http = false                    # default: https:// only
allow_private_ips = true                       # default; metadata link-local stays blocked
timeout = "15s"
```

`present` POSTs JSON `{"fqdn":"_acme-challenge.example.com.","domain":"example.com","value":"<txt>","ttl":60}`
to `present_url` or `<endpoint>/present`; `cleanup` POSTs
`{"fqdn":...,"domain":...,"value":...,"record_id":...}` to `cleanup_url` or
`<endpoint>/cleanup`. A `2xx` JSON reply may carry a string `record_id`, which is
passed back on cleanup. Requests use the SSRF-hardened outbound client: no
redirects, no ambient proxy, response body capped at 64 KiB, link-local metadata
(`169.254.0.0/16`, `fe80::/10`) always blocked, and errors never contain secret
headers or response bodies. Basic auth is sent when `username` and `password`
are both set (an explicit `auth_token` in the `Authorization` header wins).

#### `exec` hook (no shell)

```toml
[acme.dns]
provider = "exec"
program = "/usr/local/lib/vaelway/dns-hook"
args = ["--zone", "example.com"]   # static prefix args
timeout = "30s"
env_allowlist = ["CLOUDFLARE_ZONE_ID"]  # only these parent vars are copied
# env = { "HOOK_TOKEN" = "${HOOK_TOKEN}" }
```

The program is executed directly (never `sh -c` / `cmd /C`) with
`env_clear()`: only `env_allowlist` parent variables, configured `env` secrets,
and `VAELWAY_DNS_ACTION` (`present`|`cleanup`), `VAELWAY_DNS_FQDN`,
`VAELWAY_DNS_DOMAIN`, `VAELWAY_DNS_VALUE`, `VAELWAY_DNS_TTL` are set (plus
`VAELWAY_DNS_HANDLE_ID` on cleanup). Prefer the `VAELWAY_DNS_*` env vars
over positional argv: the positional `value` (`$3` after any configured static
`args`) may legitimately start with `-` and be misparsed as a flag by hooks
using option parsers. Positional argv is
`[...args, action, fqdn, value]` — shell metacharacters are passed literally.
On `present`, the trimmed first stdout line (capped at 256 bytes) becomes the
handle ID returned on cleanup. Stdout/stderr are capped at 16 KiB and never
echoed into errors. A timeout kills and reaps the child. `vaelway doctor`
checks the program exists, is a regular file, and (Unix) has an execute bit,
without running it.

> **Environment-variable casing:** `VAELWAY_` overrides lowercase their nested
> map keys (`Case::Lower`), so a case-sensitive subprocess variable cannot be
> injected reliably via `VAELWAY_ACME__DNS__ENV__HOOK_TOKEN`. For `acme.dns.env`
> in `exec`, declare the exact-cased key in the config file instead, e.g.
> `env = { HOOK_TOKEN = "${HOOK_TOKEN}" }` in TOML (or the UCL/JSON equivalent),
> where `${HOOK_TOKEN}` is expanded from the process environment or `.env`.

Porkbun clamps TTL to 600 seconds. Set an explicit Porkbun zone for public suffixes
such as `co.uk`. Route53 defaults to `us-east-1`. Azure and Google OAuth tokens
are cached with an expiry margin; supplied bearer tokens are not refreshed.
`vaelway doctor` checks configuration readiness and service-account file readability
without making DNS changes. It does not test provider permissions or credentials.

All secret fields redact in public configuration and are restored from live
configuration on config PUT/rollback only when the provider type matches.
Never use `[REDACTED]` as an operational credential. Restrict service-account
file permissions and provider credentials to the necessary DNS zones.

Providers reuse the ACME client's explicit ring-backed TLS configuration, including
`acme.custom_ca_pem`. Optional API/token endpoint overrides support private endpoints
and loopback tests; the ACME client does not follow redirects with credential bodies.

Azure and Google preserve unrelated TXT values with record-set read/modify/write;
Azure uses ETag preconditions when returned. Operations are serialized within each
provider instance. Google rejects conflicting changes through its exact old-rrset
deletions. Route53 uses UPSERT and exact DELETE, so reserve the challenge record
for this issuer. Avoid multiple independent issuers changing the same record.

Issuance awaits cleanup after both successful and failed validation. Cancellation
also schedules cleanup, including cancellation while presentation is in flight.
Cleanup failures are reported, not silently hidden. As with any remote side effect,
process termination or network failure can require operator cleanup; inspect
`_acme-challenge` records after an interrupted deployment.

Tests use local HTTP mocks for all five APIs, independently calculated SigV4
vectors, real RSA-2048 JWT verification, and a local HTTPS RFC 8555 server that
checks TXT digests before signing wildcard/apex CSRs. The issued certificate is
persisted, hot-swapped, and verified through real TLS handshakes.
