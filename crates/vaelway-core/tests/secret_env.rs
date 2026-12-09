//! Secret-only interpolation and enabled-feature validation.

use serde_json::json;
use vaelway_core::{SecretString, VaelwayConfig};

#[test]
fn all_provider_secrets_eab_and_admin_resolve_and_redact() {
    for provider in [
        json!({"provider":"cloudflare", "api_token":"${CF_API_TOKEN}"}),
        json!({"provider":"porkbun", "api_key":"${CF_API_TOKEN}", "secret_api_key":"${CF_API_TOKEN}"}),
        json!({"provider":"route53", "access_key_id":"${CF_API_TOKEN}", "secret_access_key":"${CF_API_TOKEN}", "session_token":"${CF_API_TOKEN}"}),
        json!({"provider":"azure_dns", "subscription_id":"sub", "resource_group":"rg", "zone_name":"example.com", "client_secret":"${CF_API_TOKEN}", "access_token":"${CF_API_TOKEN}"}),
        json!({"provider":"google_cloud_dns", "project":"project", "managed_zone":"zone", "service_account_json":"${CF_API_TOKEN}", "access_token":"${CF_API_TOKEN}"}),
    ] {
        let mut config: VaelwayConfig = serde_json::from_value(json!({
            "admin": {"enabled":true, "bearer_tokens":["${VAELWAY_ADMIN_TOKEN}"]},
            "acme": {"enabled":true, "agree_tos":true, "challenge":"dns-01", "email":"ops@example.com", "domains":["example.com"], "eab_kid":"kid", "eab_hmac_key":"${EAB_KEY}", "dns":provider}
        })).unwrap();
        config
            .resolve_secret_env_vars(|_| Some("resolved$raw${literal}".into()))
            .unwrap();
        for (_, secret) in config.acme.dns.as_mut().unwrap().provider.secrets_mut() {
            assert_eq!(secret.expose(), "resolved$raw${literal}");
        }
        assert_eq!(
            config.admin.bearer_tokens[0].expose(),
            "resolved$raw${literal}"
        );
        assert_eq!(
            config.acme.eab_hmac_key.as_ref().unwrap().expose(),
            "resolved$raw${literal}"
        );
        config.validate().unwrap();
        let public = config.redacted_json().to_string();
        assert!(!public.contains("resolved"));
        assert!(public.contains("[REDACTED]"));
    }
}

#[test]
fn missing_required_references_report_exact_paths_and_names() {
    let mut config: VaelwayConfig = serde_json::from_value(json!({
        "admin":{"enabled":true,"bearer_tokens":["${VAELWAY_ADMIN_TOKEN}"]},
        "acme":{"enabled":true,"challenge":"dns-01","eab_kid":"kid","eab_hmac_key":"${EAB_KEY}",
        "dns":{"provider":"cloudflare","api_token":"${CF_API_TOKEN}"}}
    }))
    .unwrap();
    let issues = config.resolve_secret_env_vars(|_| None).unwrap_err();
    for (path, name) in [
        ("admin.bearer_tokens[0]", "VAELWAY_ADMIN_TOKEN"),
        ("acme.eab_hmac_key", "EAB_KEY"),
        ("acme.dns.api_token", "CF_API_TOKEN"),
    ] {
        assert!(issues.iter().any(|issue| issue.path == path
            && issue.message == format!("environment variable '{name}' is not set (or empty)")));
    }
}

#[test]
fn disabled_acme_allows_unset_secret() {
    let mut config: VaelwayConfig = serde_json::from_value(json!({
        "acme":{"enabled":false,"dns":{"provider":"cloudflare","api_token":"${CF_API_TOKEN}"}}
    }))
    .unwrap();
    config.resolve_secret_env_vars(|_| None).unwrap();
    config.validate().unwrap();
    assert!(
        config.acme.dns.as_mut().unwrap().provider.secrets_mut()[0]
            .1
            .is_empty()
    );
}

#[test]
fn defaults_explicit_errors_escapes_and_literal_passwords() {
    for (input, expected) in [
        ("${VAR:-default}", "default"),
        ("${VAR:default}", "default"),
        ("p$ssw0rd$foo", "p$ssw0rd$foo"),
        ("bcrypt$2b$$", "bcrypt$2b$$"),
        ("pré$$${VAR:-世界}$foo", "pré$世界$foo"),
        ("$${VAR}", "${VAR}"),
    ] {
        let mut config = VaelwayConfig::default();
        config.admin.bearer_tokens = vec![SecretString::new(input)];
        config
            .resolve_secret_env_vars(|_| Some(String::new()))
            .unwrap();
        assert_eq!(config.admin.bearer_tokens[0].expose(), expected);
    }
    let mut config = VaelwayConfig::default();
    config.admin.enabled = false;
    config.admin.bearer_tokens = vec![SecretString::new("${VAR:?export the token}")];
    let issues = config.resolve_secret_env_vars(|_| None).unwrap_err();
    assert_eq!(issues[0].message, "export the token");
}

#[test]
fn empty_and_whitespace_admin_tokens_are_invalid_only_when_enabled() {
    for token in ["", " \t\n"] {
        let mut config = VaelwayConfig::default();
        config.admin.enabled = true;
        config.admin.bearer_tokens = vec![SecretString::new(token)];
        assert!(
            config
                .validate()
                .unwrap_err()
                .iter()
                .any(|issue| issue.path == "admin.bearer_tokens[0]")
        );
        config.admin.enabled = false;
        config.validate().unwrap();
    }
}
