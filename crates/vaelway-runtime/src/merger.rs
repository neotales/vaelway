//! Deterministic, transactional provider layering. Never serialize redacted secrets into live state.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use vaelway_core::VaelwayError;
use vaelway_core::config::{IpListConfig, SlotConfig, VaelwayConfig};
use vaelway_core::traits::ConfigPatch;
use vaelway_deploy::DeploymentManager;

#[derive(Clone, Debug)]
pub(crate) struct ConfigMerger {
    base: VaelwayConfig,
    patches: BTreeMap<String, ConfigPatch>,
    admin: Option<VaelwayConfig>,
}

impl ConfigMerger {
    pub(crate) fn new(base: VaelwayConfig) -> Self {
        Self {
            base,
            patches: BTreeMap::new(),
            admin: None,
        }
    }

    pub(crate) fn update(&mut self, patch: ConfigPatch) {
        self.patches.insert(patch.source_name.clone(), patch);
    }

    pub(crate) fn override_config(&mut self, config: VaelwayConfig) {
        self.admin = Some(config);
    }

    pub(crate) fn merge(&self) -> Result<VaelwayConfig, VaelwayError> {
        let mut value = private_json(&self.base)?;
        let mut patches: Vec<_> = self.patches.values().collect();
        patches.sort_by_key(|patch| (patch.priority, &patch.source_name));
        let mut domains = BTreeSet::new();
        for patch in patches {
            if !patch.fragment.is_object() {
                return Err(VaelwayError::Config(
                    "provider fragment must be an object".into(),
                ));
            }
            if let Some(patch_lists) = patch.fragment.get("ip_lists").and_then(Value::as_object)
                && let Some(target_lists) = value.get_mut("ip_lists").and_then(Value::as_object_mut)
            {
                for (name, entry) in patch_lists {
                    if let Some(new_source) = entry.get("source")
                        && let Some(existing) = target_lists.get(name)
                        && existing.get("source") != Some(new_source)
                    {
                        target_lists.remove(name);
                    }
                }
            }
            deep_merge(&mut value, patch.fragment.clone());
            // Typed entries are complete definitions, not recursive partial fragments.
            for (field, entries) in [
                ("services", serde_json::to_value(&patch.services)),
                ("routes", serde_json::to_value(&patch.routes)),
                ("tcp_services", serde_json::to_value(&patch.tcp_services)),
            ] {
                let entries = entries.map_err(|error| config_error(&error))?;
                for (name, entry) in entries.as_object().into_iter().flatten() {
                    value[field][name] = entry.clone();
                }
            }
            domains.extend(
                patch
                    .acme_domains
                    .iter()
                    .map(|d| d.trim().to_ascii_lowercase()),
            );
        }
        let mut config = if let Some(admin) = &self.admin {
            admin.clone()
        } else {
            serde_json::from_value(value).map_err(|error| config_error(&error))?
        };
        domains.extend(
            config
                .acme
                .domains
                .iter()
                .map(|d| d.trim().to_ascii_lowercase()),
        );
        domains.remove("");
        config.acme.domains = domains.into_iter().collect();
        Ok(config)
    }
}

pub(crate) fn overlay_deployments(config: &mut VaelwayConfig, deployments: &DeploymentManager) {
    let staged = deployments.staged_upstreams();
    let weights = deployments.authoritative_weights();
    let views: BTreeMap<_, _> = deployments
        .list_deployments()
        .into_iter()
        .map(|view| (view.service.clone(), view))
        .collect();
    for (name, service) in &mut config.services {
        let overrides = staged.get(name);
        let named_weights = weights
            .get(name)
            .is_some_and(|slots| slots.keys().any(|slot| slot != "default"));
        if service.slots.is_empty() && (overrides.is_some() || named_weights) {
            service.slots.insert(
                "default".into(),
                SlotConfig {
                    weight: 100,
                    upstreams: std::mem::take(&mut service.upstreams),
                },
            );
        }
        if let Some(slots) = overrides {
            for (slot, upstreams) in slots {
                service
                    .slots
                    .entry(slot.clone())
                    .or_default()
                    .upstreams
                    .clone_from(upstreams);
            }
        }
        if let Some(authoritative) = weights.get(name) {
            // The manager deliberately retains removed, non-zero slots. Preserve their last
            // known endpoints until an operator moves traffic away; discovery cannot silently
            // discard active operator weights when a container temporarily disappears.
            if let Some(view) = views.get(name) {
                for (slot, previous) in &view.slots {
                    if authoritative.get(slot).is_some_and(|weight| *weight > 0)
                        && !service.slots.is_empty()
                    {
                        service
                            .slots
                            .entry(slot.clone())
                            .or_insert_with(|| previous.clone());
                    }
                }
            }
            for (slot, cfg) in &mut service.slots {
                cfg.weight = authoritative.get(slot).copied().unwrap_or(0);
            }
        }
    }
}

fn deep_merge(target: &mut Value, patch: Value) {
    match (target, patch) {
        (Value::Object(target), Value::Object(patch)) => {
            for (key, value) in patch {
                deep_merge(target.entry(key).or_insert(Value::Null), value);
            }
        }
        (target, patch) => *target = patch,
    }
}

// SecretString deliberately masks Serialize. Restore only the known secret fields in this
// private, short-lived tree. This must never be written to logs, revisions, or API responses.
fn private_json(config: &VaelwayConfig) -> Result<Value, VaelwayError> {
    let mut value = serde_json::to_value(config).map_err(|error| config_error(&error))?;
    for (idx, user) in config.admin.users.iter().enumerate() {
        value["admin"]["users"][idx]["password_hash"] =
            Value::String(user.password_hash.expose().to_owned());
    }
    value["admin"]["session_secret"] = config
        .admin
        .session_secret
        .as_ref()
        .map_or(Value::Null, |s| Value::String(s.expose().to_owned()));
    if let Some(proxy) = &config.admin.trusted_proxy {
        value["admin"]["trusted_proxy"]["shared_secret"] = proxy
            .shared_secret
            .as_ref()
            .map_or(Value::Null, |s| Value::String(s.expose().to_owned()));
    }
    value["admin"]["bearer_tokens"] = config
        .admin
        .bearer_tokens
        .iter()
        .map(|token| Value::String(token.expose().to_owned()))
        .collect();
    for (name, route) in &config.routes {
        if let Some(oidc) = &route.oidc {
            value["routes"][name]["oidc"]["cookie_secret"] =
                Value::String(oidc.cookie_secret.expose().to_owned());
            value["routes"][name]["oidc"]["client_secret"] = oidc
                .client_secret
                .as_ref()
                .map_or(Value::Null, |s| Value::String(s.expose().to_owned()));
        }
    }
    if let Some(oidc) = &config.admin.oidc {
        value["admin"]["oidc"]["cookie_secret"] =
            Value::String(oidc.cookie_secret.expose().to_owned());
        value["admin"]["oidc"]["client_secret"] = oidc
            .client_secret
            .as_ref()
            .map_or(Value::Null, |s| Value::String(s.expose().to_owned()));
    }
    value["acme"]["eab_hmac_key"] = config
        .acme
        .eab_hmac_key
        .as_ref()
        .map_or(Value::Null, |key| Value::String(key.expose().to_owned()));
    if let Some(dns) = &config.acme.dns {
        let mut provider = dns.provider.clone();
        for (name, secret) in provider.secrets_mut() {
            let replacement = Value::String(secret.expose().to_owned());
            if let Some(key) = name.strip_prefix("headers.") {
                value["acme"]["dns"]["headers"][key] = replacement;
            } else if let Some(key) = name.strip_prefix("env.") {
                value["acme"]["dns"]["env"][key] = replacement;
            } else {
                value["acme"]["dns"][&name] = replacement;
            }
        }
    }
    for (list_name, list_cfg) in &config.ip_lists {
        if let IpListConfig::Http { headers, .. } = list_cfg {
            for (header_name, secret) in headers {
                value["ip_lists"][list_name]["headers"][header_name] =
                    Value::String(secret.expose().to_owned());
            }
        }
    }
    Ok(value)
}

fn config_error(error: &serde_json::Error) -> VaelwayError {
    VaelwayError::Config(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use vaelway_core::config::{ServiceConfig, UpstreamConfig};
    use vaelway_core::types::SecretString;

    #[test]
    fn deterministic_priority_replacement_secrets_and_domains() {
        let mut base = VaelwayConfig::default();
        base.admin
            .bearer_tokens
            .push(SecretString::new("real-token"));
        let mut merger = ConfigMerger::new(base);
        let mut high = ConfigPatch::empty("z", 200);
        high.fragment = serde_json::json!({"observability":{"log_level":"error"}});
        high.acme_domains = vec!["EXAMPLE.COM".into(), "example.com".into()];
        let mut low = ConfigPatch::empty("a", 100);
        low.fragment = serde_json::json!({"observability":{"log_level":"debug"}});
        merger.update(high);
        merger.update(low);
        let cfg = merger.merge().unwrap();
        assert_eq!(cfg.observability.log_level, "error");
        assert_eq!(cfg.admin.bearer_tokens[0].expose(), "real-token");
        assert_eq!(cfg.acme.domains, ["example.com"]);
        merger.update(ConfigPatch::empty("z", 200));
        assert_eq!(merger.merge().unwrap().observability.log_level, "debug");
        assert_eq!(merger.merge().unwrap().acme.domains, Vec::<String>::new());
        let mut admin = cfg;
        admin.observability.log_level = "warn".into();
        merger.override_config(admin);
        assert_eq!(merger.merge().unwrap().observability.log_level, "warn");
    }

    #[test]
    fn initial_config_admin_secrets_survive_merge() {
        use vaelway_core::config::{AdminUserConfig, TrustedProxyAuthConfig};
        let mut base = VaelwayConfig::default();
        base.admin.users = vec![AdminUserConfig {
            username: "admin".into(),
            password_hash: SecretString::new("$argon2id$hash"),
            roles: vec!["admin".into()],
        }];
        base.admin.session_secret = Some(SecretString::new("session-secret-value"));
        base.admin.trusted_proxy = Some(TrustedProxyAuthConfig {
            enabled: true,
            shared_secret: Some(SecretString::new("proxy-shared-secret")),
            ..TrustedProxyAuthConfig::default()
        });
        let merger = ConfigMerger::new(base);
        let cfg = merger.merge().unwrap();
        assert_eq!(cfg.admin.users[0].password_hash.expose(), "$argon2id$hash");
        assert_eq!(
            cfg.admin.session_secret.as_ref().unwrap().expose(),
            "session-secret-value"
        );
        assert_eq!(
            cfg.admin
                .trusted_proxy
                .as_ref()
                .unwrap()
                .shared_secret
                .as_ref()
                .unwrap()
                .expose(),
            "proxy-shared-secret"
        );
    }

    #[test]
    fn authoritative_weights_and_staged_membership_are_last() {
        let upstream = UpstreamConfig {
            address: "127.0.0.1:1234".into(),
            ..Default::default()
        };
        let mut cfg = VaelwayConfig::default();
        cfg.services.insert(
            "api".into(),
            ServiceConfig {
                slots: BTreeMap::from([(
                    "blue".into(),
                    SlotConfig {
                        weight: 100,
                        upstreams: vec![upstream],
                    },
                )]),
                ..Default::default()
            },
        );
        let manager = DeploymentManager::in_memory();
        manager.sync_from_config(&cfg);
        cfg.services
            .get_mut("api")
            .unwrap()
            .slots
            .get_mut("blue")
            .unwrap()
            .weight = 0;
        overlay_deployments(&mut cfg, &manager);
        assert_eq!(cfg.services["api"].slots["blue"].weight, 100);
    }

    #[test]
    fn preserves_ip_list_http_secrets_and_replaces_changed_source_variants() {
        let mut base = VaelwayConfig::default();
        base.ip_lists.insert(
            "feed".into(),
            IpListConfig::Http {
                url: "https://lists.example.org/feed.txt".into(),
                interval: vaelway_core::types::ConfigDuration::from_secs(900),
                timeout: vaelway_core::types::ConfigDuration::from_secs(30),
                headers: BTreeMap::from([(
                    "Authorization".into(),
                    SecretString::new("Bearer super-secret"),
                )]),
                allow_insecure_http: false,
                allow_private_ips: false,
                max_bytes: vaelway_core::types::ConfigByteSize::from_bytes(1024 * 1024),
                max_entries: 1000,
                min_entries: 0,
                max_stale: vaelway_core::types::ConfigDuration::from_secs(3600),
                allow_catch_all: false,
            },
        );
        let mut merger = ConfigMerger::new(base);
        let initial = merger.merge().unwrap();
        let IpListConfig::Http { headers, .. } = &initial.ip_lists["feed"] else {
            panic!("expected http list");
        };
        assert_eq!(headers["Authorization"].expose(), "Bearer super-secret");

        // Higher-priority provider changing `source` from http to inline cleanly replaces variant.
        let mut override_patch = ConfigPatch::empty("override", 200);
        override_patch.fragment = serde_json::json!({
            "ip_lists": {
                "feed": {
                    "source": "inline",
                    "cidrs": ["192.0.2.0/24"]
                }
            }
        });
        merger.update(override_patch);
        let replaced = merger.merge().unwrap();
        assert!(matches!(
            replaced.ip_lists["feed"],
            IpListConfig::Inline { .. }
        ));
    }
}
