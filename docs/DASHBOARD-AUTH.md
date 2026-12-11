# Dashboard authentication

The embedded `/ui` dashboard supports local password accounts, existing bearer/JWT
credentials, and identity headers from an explicitly trusted proxy such as Vaelspire.
These admin settings are startup-only: restart after changing accounts, passwords,
proxy trust, session lifetime, or signing secret. Roles are carried in sessions;
they do not restrict Admin API permissions.

## Local accounts

Use `vaelway auth set-user alice --config vaelway.ucl` for a confirmed hidden
Unix TTY prompt, or supply `--password-file`, `--password-env VAR`,
`--password-stdin`, or `--generate`. `add-user` is an alias. `--roles` accepts
comma-delimited/repeated values; omission preserves an existing user's roles
or defaults a new user to `admin`. `list-users` never exposes hashes;
`remove-user` fails on missing users unless `--if-exists` is given.
`hash-password` accepts the same inputs and emits a PHC hash for dotenv/secret
managers. `--generate` displays the random password once; protect its output.
All commands support `--json`. Restart Vaelway after editing credentials.

Configure `admin.users` with `username`, `password_hash`, and optional `roles`.
Usernames are case-insensitively unique, 1–128 printable ASCII characters with no
whitespace or colon. Only Argon2id PHC hashes are accepted, never plaintext.
The reusable `vaelway_admin::password::hash_password` helper generates Argon2id v19
hashes with 19,456 KiB memory, two iterations, one lane and a random 16-byte salt.
`verify_password`, `is_valid_argon2id_phc`, and `generate_random_password` are also
available to embedding applications and CLI callers.

`admin.session_ttl` defaults to `8h` and accepts `60s` through `30d`.
An optional `admin.session_secret` must contain at least 16 bytes; use a long random
secret. Without it, a fresh signing key is generated on each startup, invalidating
old cookies. With it, unexpired cookies survive restarts.

Sessions use HMAC-SHA256 signatures and `HttpOnly; SameSite=Strict; Path=/` cookies.
`Secure` is set for HTTPS requests, or HTTPS forwarding from loopback or an enabled
trusted proxy CIDR. Serve the dashboard over HTTPS in production.
Logout revocations are process-local, bounded to 4,096 active entries, and do not
survive restart or propagate across instances. If the revocation table is full,
logout returns 503 rather than silently accepting an unrevoked token.

## Trusted identity proxy

Set `admin.trusted_proxy.enabled = true` and configure:

- `trusted_cidrs`: explicit direct peer networks; neither IPv4 nor IPv6 `/0`
  is allowed. Forwarded client IP headers are never used to establish trust.
- `user_header`: defaults to `X-Forwarded-User`.
- `groups_header` and `required_groups`: optional; at least one required group
  must match, splitting the header on commas or ASCII whitespace.
- `shared_secret_header` and `shared_secret`: optional, but must be paired.
  Secret comparisons are constant-time after SHA-256 hashing.

The proxy must strip incoming identity headers and replace them with its own.
Restrict network access to the Admin API and use a shared secret where possible.
Untrusted peers' identity headers are ignored entirely.

## API and browser behavior

- `GET /api/v1/auth/me` is public and reports the current actor and enabled methods.
- `POST /api/v1/auth/login` accepts JSON `{ "username": "...", "password": "..." }`,
  returns the actor and RFC3339 expiry, and sets `vaelway_session`.
  Invalid credentials return 401; absent local accounts return 404.
  Login allows ten attempts per direct peer IP in a 60-second window, including
  successful attempts. Excess attempts return 429 with `Retry-After: 60`.
  The limiter holds at most 4,096 peers and fails closed at capacity.
- `POST /api/v1/auth/logout` revokes a valid session and clears the cookie.

Cookie- and trusted-proxy-authenticated POST/PUT/PATCH/DELETE requests, including logout, require a
non-empty `X-Vaelway-Requested-With` header. If supplied, `Sec-Fetch-Site` must be
`same-origin` or `none`. The dashboard sends these requests with same-origin
credentials and `X-Vaelway-Requested-With: dashboard`.

Credential precedence is bearer/API key, session cookie, trusted proxy, then
permitted no-auth mode. A supplied invalid higher-priority credential fails rather
than falling back to a weaker method. Configured accounts or enabled proxy auth
disable anonymous API and metrics access even on loopback.

Passwords and signing/proxy secrets are redacted in config responses. A redacted
config PUT or rollback preserves live values; account hashes are matched by
case-insensitive username. Login successes/failures and logout are audited without
passwords or session tokens.
