//! DNS-01 configuration and credential lifecycle.

use crate::error::ValidationIssue;
use crate::types::{ConfigDuration, REDACTED_SENTINEL, SecretString};
use serde::{Deserialize, Serialize};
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
}

impl DnsProviderConfig {
    /// Visits every configured credential with its provider-local field name.
    pub fn secrets_mut(&mut self) -> Vec<(&'static str, &mut SecretString)> {
        match self {
            Self::Cloudflare { api_token, .. } => vec![("api_token", api_token)],
            Self::Porkbun {
                api_key,
                secret_api_key,
                ..
            } => vec![("api_key", api_key), ("secret_api_key", secret_api_key)],
            Self::Route53 {
                access_key_id,
                secret_access_key,
                session_token,
                ..
            } => {
                let mut out = vec![
                    ("access_key_id", access_key_id),
                    ("secret_access_key", secret_access_key),
                ];
                if let Some(token) = session_token {
                    out.push(("session_token", token));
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
                    out.push(("client_secret", secret));
                }
                if let Some(token) = access_token {
                    out.push(("access_token", token));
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
                    out.push(("service_account_json", secret));
                }
                if let Some(token) = access_token {
                    out.push(("access_token", token));
                }
                out
            }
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
                && let Some((_, old)) = originals.iter().find(|(key, _)| *key == name)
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
        let mut field = |name: &str, value: &str| {
            if value.trim().is_empty() {
                issues.push(ValidationIssue::new(
                    format!("acme.dns.{name}"),
                    "field is required",
                ));
            }
        };
        match self {
            Self::Route53 { region, .. } => field("region", region),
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
                field("subscription_id", subscription_id);
                field("resource_group", resource_group);
                field("zone_name", zone_name);
                if access_token.is_none() {
                    field("tenant_id", tenant_id.as_deref().unwrap_or(""));
                    field("client_id", client_id.as_deref().unwrap_or(""));
                    field(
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
                field("project", project);
                field("managed_zone", managed_zone);
                if access_token.is_none()
                    && service_account_json.is_none()
                    && service_account_file
                        .as_ref()
                        .is_none_or(|p| p.as_os_str().is_empty())
                {
                    field("credentials", "");
                }
            }
            _ => {}
        }
        issues
    }
}
