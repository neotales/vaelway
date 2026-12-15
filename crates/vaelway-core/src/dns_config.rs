//! DNS-01 configuration and credential lifecycle.

use crate::error::ValidationIssue;
use crate::types::{ConfigDuration, REDACTED_SENTINEL, SecretString};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// DNS-01 propagation policy and tagged provider configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeDnsConfig {
    /// Delay before asking the ACME CA to validate DNS.
    #[serde(default = "default_delay")]
    pub propagation_delay: ConfigDuration,
    /// Requested TXT TTL (Porkbun clamps this to at least 600).
    #[serde(default = "default_ttl")]
    pub ttl: u32,
    /// Provider-specific configuration.
    #[serde(flatten)]
    pub provider: DnsProviderConfig,
}

fn default_delay() -> ConfigDuration {
    ConfigDuration::from_secs(5)
}
fn default_ttl() -> u32 {
    60
}
fn default_region() -> String {
    "us-east-1".into()
}
fn default_true() -> bool {
    true
}
fn default_webhook_timeout() -> ConfigDuration {
    ConfigDuration::from_secs(15)
}
fn default_exec_timeout() -> ConfigDuration {
    ConfigDuration::from_secs(30)
}

fn require_dns_field(issues: &mut Vec<ValidationIssue>, name: &str, value: &str) {
    if value.trim().is_empty() {
        issues.push(ValidationIssue::new(
            format!("acme.dns.{name}"),
            "field is required",
        ));
    }
}

fn opt_url(value: Option<&String>) -> Option<String> {
    value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

fn derived_url(endpoint: &str, leaf: &str) -> Option<String> {
    let base = endpoint.trim().trim_end_matches('/');
    (!base.is_empty()).then(|| format!("{base}/{leaf}"))
}

/// Minimal absolute-URL check without a URL parser dependency: scheme plus a
/// non-empty host, with whitespace/control characters rejected everywhere.
fn is_valid_webhook_url(value: &str, allow_insecure_http: bool) -> bool {
    let value = value.trim();
    if value.is_empty() || value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let rest = if let Some(rest) = value.strip_prefix("https://") {
        rest
    } else if allow_insecure_http {
        let Some(rest) = value.strip_prefix("http://") else {
            return false;
        };
        rest
    } else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    !host.is_empty() && !host.contains('@')
}

/// RFC 9110 token characters for HTTP header names.
fn is_valid_header_name(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn is_valid_env_name(value: &str) -> bool {
    !value.is_empty()
        && !value.contains('\0')
        && !value.contains('=')
        && value.chars().all(|c| !c.is_whitespace() && !c.is_control())
}

/// Built-in DNS providers. All credentials redact on serialization and debug.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum DnsProviderConfig {
    /// Cloudflare DNS API v4.
    Cloudflare {
        api_token: SecretString,
        zone_id: Option<String>,
        api_base_url: Option<String>,
    },
    /// Porkbun JSON API v3.
    Porkbun {
        api_key: SecretString,
        secret_api_key: SecretString,
        zone: Option<String>,
        api_base_url: Option<String>,
    },
    /// AWS Route53 with `SigV4` authentication.
    #[serde(alias = "aws_route53", alias = "aws")]
    Route53 {
        access_key_id: SecretString,
        secret_access_key: SecretString,
        session_token: Option<SecretString>,
        hosted_zone_id: Option<String>,
        #[serde(default = "default_region")]
        region: String,
        api_base_url: Option<String>,
    },
    /// Azure DNS with a direct bearer token or client credentials.
    #[serde(alias = "azure")]
    AzureDns {
        subscription_id: String,
        resource_group: String,
        zone_name: String,
        tenant_id: Option<String>,
        client_id: Option<String>,
        client_secret: Option<SecretString>,
        access_token: Option<SecretString>,
        api_base_url: Option<String>,
        token_base_url: Option<String>,
    },
    /// Google Cloud DNS with a direct token or service account.
    #[serde(alias = "gcp", alias = "google_dns", alias = "gcp_dns")]
    GoogleCloudDns {
        project: String,
        managed_zone: String,
        service_account_json: Option<SecretString>,
        service_account_file: Option<PathBuf>,
        access_token: Option<SecretString>,
        api_base_url: Option<String>,
        token_url: Option<String>,
    },
    /// Generic HTTPS webhook: JSON `POST` to `present`/`cleanup` endpoints.
    #[serde(alias = "webhook")]
    Httpreq {
        /// Base webhook URL. May be empty only when both `present_url` and
        /// `cleanup_url` are set; otherwise `<endpoint>/present` and
        /// `<endpoint>/cleanup` are derived from it.
        #[serde(default)]
        endpoint: String,
        /// Explicit present endpoint overriding the derived URL.
        #[serde(default)]
        present_url: Option<String>,
        /// Explicit cleanup endpoint overriding the derived URL.
        #[serde(default)]
        cleanup_url: Option<String>,
        /// Header carrying `auth_token` (defaults to `Authorization` when a
        /// token is set without an explicit header name).
        #[serde(default)]
        auth_header: Option<String>,
        /// Token sent in `auth_header`, e.g. `Bearer ${WEBHOOK_TOKEN}`.
        #[serde(default)]
        auth_token: Option<SecretString>,
        /// Username for HTTP Basic auth; requires `password`.
        #[serde(default)]
        username: Option<String>,
        /// Password for HTTP Basic auth; requires `username`.
        #[serde(default)]
        password: Option<SecretString>,
        /// Extra secret headers sent with every webhook request.
        #[serde(default)]
        headers: BTreeMap<String, SecretString>,
        /// Permit cleartext `http://` webhook URLs (default `false`).
        #[serde(default)]
        allow_insecure_http: bool,
        /// Permit private/loopback webhook destinations (default `true`).
        /// Link-local metadata ranges (`169.254.0.0/16`, `fe80::/10`) remain
        /// blocked regardless.
        #[serde(default = "default_true")]
        allow_private_ips: bool,
        /// Per-request timeout (default `15s`).
        #[serde(default = "default_webhook_timeout")]
        timeout: ConfigDuration,
    },
    /// Explicit subprocess hook invoked directly (never through a shell).
    Exec {
        /// Program executed directly with `execve`-style argv; never `sh -c`.
        program: PathBuf,
        /// Static prefix arguments placed before `action`, `fqdn`, and `value`.
        #[serde(default)]
        args: Vec<String>,
        /// Per-invocation timeout (default `30s`); a hung child is killed.
        #[serde(default = "default_exec_timeout")]
        timeout: ConfigDuration,
        /// Parent environment variable names copied to the child; all other
        /// parent variables are stripped (default empty).
        #[serde(default)]
        env_allowlist: Vec<String>,
        /// Static/interpolated secret environment entries passed to the child.
        #[serde(default)]
        env: BTreeMap<String, SecretString>,
    },
}

impl DnsProviderConfig {
    /// Visits every configured credential with its provider-local field name.
    /// Map entries are named `headers.<name>` / `env.<name>` so their paths
    /// read `acme.dns.headers.<name>` / `acme.dns.env.<name>`.
    pub fn secrets_mut(&mut self) -> Vec<(String, &mut SecretString)> {
        match self {
            Self::Cloudflare { api_token, .. } => vec![("api_token".to_owned(), api_token)],
            Self::Porkbun {
                api_key,
                secret_api_key,
                ..
            } => vec![
                ("api_key".to_owned(), api_key),
                ("secret_api_key".to_owned(), secret_api_key),
            ],
            Self::Route53 {
                access_key_id,
                secret_access_key,
                session_token,
                ..
            } => {
                let mut out = vec![
                    ("access_key_id".to_owned(), access_key_id),
                    ("secret_access_key".to_owned(), secret_access_key),
                ];
                if let Some(token) = session_token {
                    out.push(("session_token".to_owned(), token));
                }
                out
            }
            Self::AzureDns {
                client_secret,
                access_token,
                ..
            } => {
                let mut out = Vec::new();
                if let Some(secret) = client_secret {
                    out.push(("client_secret".to_owned(), secret));
                }
                if let Some(token) = access_token {
                    out.push(("access_token".to_owned(), token));
                }
                out
            }
            Self::GoogleCloudDns {
                service_account_json,
                access_token,
                ..
            } => {
                let mut out = Vec::new();
                if let Some(secret) = service_account_json {
                    out.push(("service_account_json".to_owned(), secret));
                }
                if let Some(token) = access_token {
                    out.push(("access_token".to_owned(), token));
                }
                out
            }
            Self::Httpreq {
                auth_token,
                password,
                headers,
                ..
            } => {
                let mut out = Vec::new();
                if let Some(secret) = auth_token {
                    out.push(("auth_token".to_owned(), secret));
                }
                if let Some(secret) = password {
                    out.push(("password".to_owned(), secret));
                }
                for (name, secret) in headers {
                    out.push((format!("headers.{name}"), secret));
                }
                out
            }
            Self::Exec { env, .. } => env
                .iter_mut()
                .map(|(name, secret)| (format!("env.{name}"), secret))
                .collect(),
        }
    }

    /// Effective httpreq present URL: explicit `present_url`, else
    /// `<endpoint>/present` when `endpoint` is non-empty.
    pub fn httpreq_present_url(&self) -> Option<String> {
        match self {
            Self::Httpreq {
                endpoint,
                present_url,
                ..
            } => opt_url(present_url.as_ref()).or_else(|| derived_url(endpoint, "present")),
            _ => None,
        }
    }

    /// Effective httpreq cleanup URL: explicit `cleanup_url`, else
    /// `<endpoint>/cleanup` when `endpoint` is non-empty.
    pub fn httpreq_cleanup_url(&self) -> Option<String> {
        match self {
            Self::Httpreq {
                endpoint,
                cleanup_url,
                ..
            } => opt_url(cleanup_url.as_ref()).or_else(|| derived_url(endpoint, "cleanup")),
            _ => None,
        }
    }

    pub(super) fn preserve_secrets(&mut self, live: &Self) {
        // A provider switch must never silently reuse another provider's credentials.
        if std::mem::discriminant(self) != std::mem::discriminant(live) {
            return;
        }
        let mut original = live.clone();
        let originals = original.secrets_mut();
        for (name, secret) in self.secrets_mut() {
            if secret.expose() == REDACTED_SENTINEL
                && let Some((_, old)) = originals.iter().find(|(key, _)| key == &name)
            {
                secret.clone_from(old);
            }
        }
    }

    /// Validates secrets even when disabled; checks operational readiness when required.
    pub fn validate(&self, required: bool) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();
        let mut copy = self.clone();
        for (name, secret) in copy.secrets_mut() {
            if secret.expose() == REDACTED_SENTINEL
                || (required && secret.expose().trim().is_empty())
            {
                issues.push(ValidationIssue::new(
                    format!("acme.dns.{name}"),
                    "supply a non-empty credential, not a redaction marker",
                ));
            }
        }
        if !required {
            return issues;
        }
        match self {
            Self::Route53 { region, .. } => require_dns_field(&mut issues, "region", region),
            Self::AzureDns {
                subscription_id,
                resource_group,
                zone_name,
                tenant_id,
                client_id,
                client_secret,
                access_token,
                ..
            } => {
                require_dns_field(&mut issues, "subscription_id", subscription_id);
                require_dns_field(&mut issues, "resource_group", resource_group);
                require_dns_field(&mut issues, "zone_name", zone_name);
                if access_token.is_none() {
                    require_dns_field(&mut issues, "tenant_id", tenant_id.as_deref().unwrap_or(""));
                    require_dns_field(&mut issues, "client_id", client_id.as_deref().unwrap_or(""));
                    require_dns_field(
                        &mut issues,
                        "client_secret",
                        client_secret.as_ref().map_or("", SecretString::expose),
                    );
                }
            }
            Self::GoogleCloudDns {
                project,
                managed_zone,
                service_account_json,
                service_account_file,
                access_token,
                ..
            } => {
                require_dns_field(&mut issues, "project", project);
                require_dns_field(&mut issues, "managed_zone", managed_zone);
                if access_token.is_none()
                    && service_account_json.is_none()
                    && service_account_file
                        .as_ref()
                        .is_none_or(|p| p.as_os_str().is_empty())
                {
                    require_dns_field(&mut issues, "credentials", "");
                }
            }
            Self::Httpreq { .. } => issues.extend(self.httpreq_issues()),
            Self::Exec { .. } => issues.extend(self.exec_issues()),
            _ => {}
        }
        issues
    }
}

impl DnsProviderConfig {
    fn httpreq_issues(&self) -> Vec<ValidationIssue> {
        let Self::Httpreq {
            auth_header,
            auth_token,
            username,
            password,
            headers,
            allow_insecure_http,
            timeout,
            ..
        } = self
        else {
            return Vec::new();
        };
        let mut issues = Vec::new();
        let present = self.httpreq_present_url();
        let cleanup = self.httpreq_cleanup_url();
        if present.is_none() || cleanup.is_none() {
            issues.push(ValidationIssue::new(
                "acme.dns.endpoint",
                "set a non-empty endpoint or both present_url and cleanup_url",
            ));
        }
        for (name, url) in [
            ("present_url", present.as_deref()),
            ("cleanup_url", cleanup.as_deref()),
        ] {
            if let Some(url) = url
                && !is_valid_webhook_url(url, *allow_insecure_http)
            {
                issues.push(ValidationIssue::new(
                    format!("acme.dns.{name}"),
                    if *allow_insecure_http {
                        "must be a valid http:// or https:// URL"
                    } else {
                        "must be a valid https:// URL (set allow_insecure_http for http://)"
                    },
                ));
            }
        }
        if timeout.as_duration().is_zero() {
            issues.push(ValidationIssue::new(
                "acme.dns.timeout",
                "timeout must be greater than zero",
            ));
        }
        if let Some(header) = auth_header {
            if !is_valid_header_name(header) {
                issues.push(ValidationIssue::new(
                    "acme.dns.auth_header",
                    "must be a valid HTTP header name",
                ));
            }
            if auth_token.is_none() {
                issues.push(ValidationIssue::new(
                    "acme.dns.auth_header",
                    "auth_header requires auth_token",
                ));
            }
        }
        if username.is_some() != password.is_some() {
            issues.push(ValidationIssue::new(
                "acme.dns.username",
                "username and password must be set together",
            ));
        }
        for name in headers.keys() {
            if !is_valid_header_name(name) {
                issues.push(ValidationIssue::new(
                    format!("acme.dns.headers.{name}"),
                    "must be a valid HTTP header name",
                ));
            }
        }
        issues
    }

    fn exec_issues(&self) -> Vec<ValidationIssue> {
        let Self::Exec {
            program,
            args,
            timeout,
            env_allowlist,
            env,
        } = self
        else {
            return Vec::new();
        };
        let mut issues = Vec::new();
        if program.as_os_str().is_empty() || program.to_string_lossy().contains('\0') {
            issues.push(ValidationIssue::new(
                "acme.dns.program",
                "program is required and must not contain NUL bytes",
            ));
        }
        if timeout.as_duration().is_zero() {
            issues.push(ValidationIssue::new(
                "acme.dns.timeout",
                "timeout must be greater than zero",
            ));
        }
        for arg in args {
            if arg.contains('\0') {
                issues.push(ValidationIssue::new(
                    "acme.dns.args",
                    "arguments must not contain NUL bytes",
                ));
            }
        }
        for name in env_allowlist {
            if !is_valid_env_name(name) {
                issues.push(ValidationIssue::new(
                    format!("acme.dns.env_allowlist.{name}"),
                    "must be a valid environment variable name",
                ));
            }
        }
        for name in env.keys() {
            if !is_valid_env_name(name) {
                issues.push(ValidationIssue::new(
                    format!("acme.dns.env.{name}"),
                    "must be a valid environment variable name",
                ));
            }
        }
        issues
    }
}
