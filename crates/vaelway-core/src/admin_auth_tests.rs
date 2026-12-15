use super::*;

const HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";

fn configured() -> VaelwayConfig {
    let mut config = VaelwayConfig::default();
    config.admin.enabled = true;
    config.admin.bind = "0.0.0.0:9090".parse().unwrap();
    config.admin.users = vec![AdminUserConfig {
        username: "Admin".into(),
        password_hash: HASH.into(),
        roles: vec!["admin".into()],
    }];
    config.admin.session_secret = Some("a-long-session-secret".into());
    config.admin.trusted_proxy = Some(TrustedProxyAuthConfig {
        enabled: true,
        trusted_cidrs: vec!["127.0.0.1/32".parse().unwrap()],
        groups_header: Some("X-Groups".into()),
        required_groups: vec!["admins".into()],
        shared_secret_header: Some("X-Proxy-Secret".into()),
        shared_secret: Some("proxy-secret".into()),
        ..TrustedProxyAuthConfig::default()
    });
    config
}

#[test]
fn validates_local_accounts_and_phc_structure() {
    let config = configured();
    assert!(config.validate().is_ok());
    for name in [
        "",
        "with space",
        "with:colon",
        "ümlaut",
        "line\nbreak",
        &"a".repeat(129),
    ] {
        let mut bad = config.clone();
        bad.admin.users[0].username = name.into();
        assert!(bad.validate().is_err(), "{name:?}");
    }
    let mut duplicate = config.clone();
    duplicate.admin.users.push(AdminUserConfig {
        username: "ADMIN".into(),
        ..config.admin.users[0].clone()
    });
    assert!(duplicate.validate().is_err());
    for hash in [
        "",
        "plaintext",
        REDACTED_SENTINEL,
        "$argon2i$v=19$m=1,t=1,p=1$salt$hash",
        "$argon2id$v=x$m=1,t=1,p=1$salt$hash",
        "$argon2id$v=19$m=1,t=1$salt$hash",
        "$argon2id$v=19$m=1,t=1,p=1$$hash",
        "$argon2id$v=19$m=1,t=0,p=1$salt$hash",
    ] {
        let mut bad = config.clone();
        bad.admin.users[0].password_hash = hash.into();
        assert!(bad.validate().is_err(), "{hash}");
    }
}

#[test]
fn validates_session_secret_and_ttl_boundaries() {
    let config = configured();
    for secret in ["", "too-short", REDACTED_SENTINEL] {
        let mut bad = config.clone();
        bad.admin.session_secret = Some(secret.into());
        assert!(bad.validate().is_err());
    }
    for (secs, valid) in [
        (0, false),
        (59, false),
        (60, true),
        (30 * 86_400, true),
        (30 * 86_400 + 1, false),
    ] {
        let mut candidate = config.clone();
        candidate.admin.session_ttl = ConfigDuration::from_secs(secs);
        assert_eq!(candidate.validate().is_ok(), valid);
    }
    let mut no_secret = config;
    no_secret.admin.session_ttl = ConfigDuration::from_millis(30 * 86_400 * 1_000 + 1);
    assert!(no_secret.validate().is_err());
    no_secret.admin.session_ttl = ConfigDuration::from_secs(60);
    no_secret.admin.session_secret = None;
    assert!(no_secret.validate().is_ok());
}

#[test]
fn validates_proxy_trust_and_header_pairs() {
    let config = configured();
    for cidrs in [
        vec![],
        vec!["0.0.0.0/0"],
        vec!["::/0"],
        vec!["::ffff:0:0/95"],
        vec!["::/1"],
    ] {
        let mut bad = config.clone();
        bad.admin.trusted_proxy.as_mut().unwrap().trusted_cidrs =
            cidrs.iter().map(|c| c.parse().unwrap()).collect();
        assert!(bad.validate().is_err());
    }
    for name in ["", "bad header", "bad:header", "bad\nheader", "é"] {
        for field in 0..3 {
            let mut bad = config.clone();
            let proxy = bad.admin.trusted_proxy.as_mut().unwrap();
            match field {
                0 => proxy.user_header = name.into(),
                1 => proxy.groups_header = Some(name.into()),
                _ => proxy.shared_secret_header = Some(name.into()),
            }
            assert!(bad.validate().is_err(), "{name:?}");
        }
    }
    for secret in [None, Some(""), Some(REDACTED_SENTINEL)] {
        let mut bad = config.clone();
        bad.admin.trusted_proxy.as_mut().unwrap().shared_secret = secret.map(Into::into);
        assert!(bad.validate().is_err());
    }
    let mut bad = config.clone();
    bad.admin
        .trusted_proxy
        .as_mut()
        .unwrap()
        .shared_secret_header = None;
    assert!(bad.validate().is_err());
    let mut proxy_only = config.clone();
    proxy_only.admin.users.clear();
    assert!(proxy_only.validate().is_ok());
    let mut users_only = config;
    users_only.admin.trusted_proxy = None;
    assert!(users_only.validate().is_ok());
    users_only.admin.users.clear();
    assert!(users_only.validate().is_err());
}

#[test]
fn redacted_secrets_rejected_on_disabled_trusted_proxy_and_oidc() {
    // Disabled trusted_proxy with [REDACTED] shared_secret.
    let mut bad = configured();
    let proxy = bad.admin.trusted_proxy.as_mut().unwrap();
    proxy.enabled = false;
    proxy.shared_secret = Some(REDACTED_SENTINEL.into());
    assert!(bad.validate().is_err());
    assert!(bad.admin.validate_auth_settings().is_err());
    // Disabled admin.oidc with [REDACTED] secrets.
    let mut bad = configured();
    bad.admin.oidc = Some(crate::config::OidcConfig {
        enabled: false,
        cookie_secret: REDACTED_SENTINEL.into(),
        ..crate::config::OidcConfig::default()
    });
    assert!(bad.validate().is_err());
    assert!(bad.admin.validate_auth_settings().is_err());
    let mut bad2 = bad.clone();
    bad2.admin.oidc.as_mut().unwrap().cookie_secret = "0123456789abcdef0123456789abcdef".into();
    bad2.admin.oidc.as_mut().unwrap().client_secret = Some(REDACTED_SENTINEL.into());
    assert!(bad2.validate().is_err());
    assert!(bad2.admin.validate_auth_settings().is_err());
}

#[test]
fn restores_all_admin_secrets_by_case_insensitive_username() {
    let live = configured();
    let json = live.redacted_json();
    assert_eq!(
        json["admin"]["users"][0]["password_hash"],
        REDACTED_SENTINEL
    );
    assert_eq!(json["admin"]["session_secret"], REDACTED_SENTINEL);
    assert_eq!(
        json["admin"]["trusted_proxy"]["shared_secret"],
        REDACTED_SENTINEL
    );
    let mut roundtrip: VaelwayConfig = serde_json::from_value(json).unwrap();
    assert!(roundtrip.validate().is_err());
    roundtrip.admin.users[0].username = "ADMIN".into();
    roundtrip.admin.users.insert(
        0,
        AdminUserConfig {
            username: "another".into(),
            password_hash: HASH.into(),
            roles: vec![],
        },
    );
    roundtrip.preserve_redacted_secrets_from(&live);
    assert_eq!(roundtrip.admin.users[1].password_hash.expose(), HASH);
    assert_eq!(roundtrip.admin.session_secret, live.admin.session_secret);
    assert_eq!(roundtrip.admin.trusted_proxy, live.admin.trusted_proxy);
    assert!(roundtrip.validate().is_ok());
    roundtrip.admin.users[0].password_hash = REDACTED_SENTINEL.into();
    roundtrip.preserve_redacted_secrets_from(&live);
    assert_eq!(
        roundtrip.admin.users[0].password_hash.expose(),
        REDACTED_SENTINEL
    );
}
