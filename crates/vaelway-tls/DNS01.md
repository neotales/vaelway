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
