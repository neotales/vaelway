//! File secret references share the dotenv/environment snapshot and survive provider merging.

use std::fs;
use tempfile::tempdir;
use vaelway_config::{ConfigLoader, LoadOptions};

#[test]
fn ucl_and_toml_secret_references_use_dotenv_and_environment_precedence() {
    for extension in ["ucl", "toml"] {
        let dir = tempdir().unwrap();
        let path = dir.path().join(format!("config.{extension}"));
        let dotenv = dir.path().join(".env");
        fs::write(&dotenv, "CF_API_TOKEN=dotenv-secret\n").unwrap();
        let text = if extension == "ucl" {
            r#"acme { enabled = true; agree_tos = true; email = "ops@example.com"; domains = ["example.com"]; challenge = "dns-01"; dns { provider = "cloudflare"; api_token = "${CF_API_TOKEN}"; } }"#
        } else {
            "[acme]\nenabled = true\nagree_tos = true\nemail = \"ops@example.com\"\ndomains = [\"example.com\"]\nchallenge = \"dns-01\"\n[acme.dns]\nprovider = \"cloudflare\"\napi_token = \"${CF_API_TOKEN}\"\n"
        };
        fs::write(&path, text).unwrap();
        let options = LoadOptions::for_file(&path)
            .with_env_prefix(None)
            .with_env_overrides(Vec::<(String, String)>::new())
            .with_dotenv_file(&dotenv);
        for (options, expected) in [
            (options.clone(), "dotenv-secret"),
            (
                options
                    .clone()
                    .with_env_overrides([("CF_API_TOKEN", "env$raw${literal}")]),
                "env$raw${literal}",
            ),
        ] {
            let mut loaded = ConfigLoader::load(&options).unwrap();
            assert_eq!(
                loaded
                    .config
                    .acme
                    .dns
                    .as_mut()
                    .unwrap()
                    .provider
                    .secrets_mut()[0]
                    .1
                    .expose(),
                expected
            );
            assert_eq!(
                loaded.to_config_patch("file", 100).fragment["acme"]["dns"]["api_token"],
                expected
            );
        }
        fs::write(&dotenv, "").unwrap();
        let error = ConfigLoader::load(&options).unwrap_err().to_string();
        assert!(error.contains("CF_API_TOKEN"), "{error}");
        assert!(error.contains("acme.dns.api_token"), "{error}");
    }
}

#[test]
fn httpreq_and_exec_secrets_use_single_pass_substitution_and_sync_patch() {
    let dir = tempdir().unwrap();

    let path = dir.path().join("httpreq.ucl");
    fs::write(
        &path,
        r#"acme {
            enabled = true; agree_tos = true; email = "ops@example.com";
            domains = ["example.com"]; challenge = "dns-01";
            dns {
                provider = "httpreq";
                endpoint = "https://hooks.example.com/dns";
                auth_token = "${HOOK_TOKEN}";
                username = "hook-user";
                password = "${HOOK_PASS}";
                headers { "X-API-Key" = "${HOOK_KEY}"; }
            }
        }"#,
    )
    .unwrap();
    let base = LoadOptions::for_file(&path)
        .with_env_prefix(None)
        .with_env_overrides(Vec::<(String, String)>::new());
    let missing = ConfigLoader::load(&base).unwrap_err().to_string();
    assert!(missing.contains("HOOK_TOKEN"), "{missing}");
    assert!(missing.contains("acme.dns.auth_token"), "{missing}");
    assert!(missing.contains("acme.dns.headers.X-API-Key"), "{missing}");

    let loaded = ConfigLoader::load(&base.with_env_overrides([
        ("HOOK_TOKEN", "tok$raw${NO_DOUBLE_EXPAND}"),
        ("HOOK_PASS", "pass$raw${NO_DOUBLE_EXPAND}"),
        ("HOOK_KEY", "key$raw${NO_DOUBLE_EXPAND}"),
    ]))
    .unwrap();
    let vaelway_core::config::DnsProviderConfig::Httpreq {
        auth_token,
        password,
        headers,
        ..
    } = &loaded.config.acme.dns.as_ref().unwrap().provider
    else {
        panic!("expected httpreq provider");
    };
    assert_eq!(
        auth_token.as_ref().unwrap().expose(),
        "tok$raw${NO_DOUBLE_EXPAND}"
    );
    assert_eq!(
        password.as_ref().unwrap().expose(),
        "pass$raw${NO_DOUBLE_EXPAND}"
    );
    assert_eq!(headers["X-API-Key"].expose(), "key$raw${NO_DOUBLE_EXPAND}");
    let fragment = loaded.to_config_patch("file", 100).fragment;
    assert_eq!(
        fragment["acme"]["dns"]["auth_token"],
        "tok$raw${NO_DOUBLE_EXPAND}"
    );
    assert_eq!(
        fragment["acme"]["dns"]["password"],
        "pass$raw${NO_DOUBLE_EXPAND}"
    );
    assert_eq!(
        fragment["acme"]["dns"]["headers"]["X-API-Key"],
        "key$raw${NO_DOUBLE_EXPAND}"
    );

    let path = dir.path().join("exec.ucl");
    fs::write(
        &path,
        r#"acme {
            enabled = true; agree_tos = true; email = "ops@example.com";
            domains = ["example.com"]; challenge = "dns-01";
            dns {
                provider = "exec";
                program = "/usr/local/bin/dns-hook";
                args = ["--zone", "example.com"];
                env { HOOK_TOKEN = "${HOOK_TOKEN}"; }
            }
        }"#,
    )
    .unwrap();
    let base = LoadOptions::for_file(&path)
        .with_env_prefix(None)
        .with_env_overrides(Vec::<(String, String)>::new());
    let missing = ConfigLoader::load(&base).unwrap_err().to_string();
    assert!(missing.contains("acme.dns.env.HOOK_TOKEN"), "{missing}");
    let loaded = ConfigLoader::load(
        &base.with_env_overrides([("HOOK_TOKEN", "tok$raw${NO_DOUBLE_EXPAND}")]),
    )
    .unwrap();
    let vaelway_core::config::DnsProviderConfig::Exec { env, .. } =
        &loaded.config.acme.dns.as_ref().unwrap().provider
    else {
        panic!("expected exec provider");
    };
    assert_eq!(env["HOOK_TOKEN"].expose(), "tok$raw${NO_DOUBLE_EXPAND}");
    let fragment = loaded.to_config_patch("file", 100).fragment;
    assert_eq!(
        fragment["acme"]["dns"]["env"]["HOOK_TOKEN"],
        "tok$raw${NO_DOUBLE_EXPAND}"
    );
}

#[test]
fn literal_passwords_and_disabled_interpolation_are_preserved() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("config.toml");
    fs::write(
        &path,
        "[admin]\nenabled = true\nbearer_tokens = [\"p$ssw0rd\", \"${TOKEN:-fallback}\"]\n",
    )
    .unwrap();
    let options = LoadOptions::for_file(&path)
        .with_env_prefix(None)
        .with_env_overrides(Vec::<(String, String)>::new());
    let loaded = ConfigLoader::load(&options).unwrap();
    assert_eq!(loaded.config.admin.bearer_tokens[0].expose(), "p$ssw0rd");
    assert_eq!(loaded.config.admin.bearer_tokens[1].expose(), "fallback");
    let loaded = ConfigLoader::load(&options.with_interpolate_env(false)).unwrap();
    assert_eq!(
        loaded.config.admin.bearer_tokens[1].expose(),
        "${TOKEN:-fallback}"
    );
}

#[test]
fn admin_hash_and_session_references_are_resolved_once_and_synced() {
    const HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQxMjM0NTY3OA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let dir = tempdir().unwrap();
    let path = dir.path().join("config.ucl");
    fs::write(
        &path,
        r#"admin {
        enabled = true;
        session_secret = "${SESSION_SECRET}";
        users = [{ username = "alice"; password_hash = "${PASSWORD_HASH}"; roles = ["admin"]; }];
        trusted_proxy {
            enabled = true;
            trusted_cidrs = ["127.0.0.1/32"];
            shared_secret_header = "X-Proxy-Secret";
            shared_secret = "${PROXY_SECRET}";
        }
    }"#,
    )
    .unwrap();
    let options = LoadOptions::for_file(&path)
        .with_env_prefix(None)
        .with_env_overrides([
            ("PASSWORD_HASH", HASH),
            ("SESSION_SECRET", "session$literal${not_expanded}"),
            ("PROXY_SECRET", "proxy$literal${not_expanded}"),
        ]);
    let loaded = ConfigLoader::load(&options).unwrap();
    assert_eq!(loaded.config.admin.users[0].password_hash.expose(), HASH);
    assert_eq!(
        loaded
            .config
            .admin
            .session_secret
            .as_ref()
            .unwrap()
            .expose(),
        "session$literal${not_expanded}"
    );
    let fragment = loaded.to_config_patch("file", 100).fragment;
    assert_eq!(fragment["admin"]["users"][0]["password_hash"], HASH);
    assert_eq!(
        fragment["admin"]["session_secret"],
        "session$literal${not_expanded}"
    );
    assert_eq!(
        fragment["admin"]["trusted_proxy"]["shared_secret"],
        "proxy$literal${not_expanded}"
    );
    assert!(
        ConfigLoader::load(&options.with_env_overrides(Vec::<(String, String)>::new())).is_err()
    );
}

#[test]
fn http_ip_list_headers_use_secret_only_single_pass_substitution_and_sync_patch() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("config.ucl");
    fs::write(
        &path,
        r#"ip_lists "corp.feed" {
            source = "http";
            url = "https://feeds.example.com/ips.txt";
            headers {
                Authorization = "Bearer ${FEED_TOKEN}";
                "X-Literal" = "prefix$foo";
            }
        }"#,
    )
    .unwrap();
    let base_options = LoadOptions::for_file(&path).with_env_prefix(None);

    let missing_err = ConfigLoader::load(
        &base_options
            .clone()
            .with_env_overrides([("FEED_TOKEN_OTHER", "unused")]),
    )
    .unwrap_err()
    .to_string();
    assert!(missing_err.contains("FEED_TOKEN"), "{missing_err}");
    assert!(
        missing_err.contains("ip_lists.corp.feed.headers.Authorization"),
        "{missing_err}"
    );

    let missing_explicit = {
        let p = dir.path().join("missing.ucl");
        fs::write(
            &p,
            r#"ip_lists "feed" {
                source = "http";
                url = "https://feeds.example.com/ips.txt";
                headers { Authorization = "${MISSING_FEED_TOKEN}"; }
            }"#,
        )
        .unwrap();
        p
    };
    let err = ConfigLoader::load(
        &LoadOptions::for_file(&missing_explicit)
            .with_env_prefix(None)
            .with_env_overrides(Vec::<(String, String)>::new()),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("MISSING_FEED_TOKEN"), "{err}");
    assert!(err.contains("ip_lists.feed.headers.Authorization"), "{err}");

    let loaded = ConfigLoader::load(
        &base_options.with_env_overrides([("FEED_TOKEN", "tok$raw${NO_DOUBLE_EXPAND}")]),
    )
    .unwrap();
    let vaelway_core::config::IpListConfig::Http { headers, .. } =
        loaded.config.ip_lists.get("corp.feed").unwrap()
    else {
        panic!("expected http ip_list");
    };
    assert_eq!(
        headers["Authorization"].expose(),
        "Bearer tok$raw${NO_DOUBLE_EXPAND}"
    );
    assert_eq!(headers["X-Literal"].expose(), "prefix$foo");

    let fragment = loaded.to_config_patch("file", 100).fragment;
    assert_eq!(
        fragment["ip_lists"]["corp.feed"]["headers"]["Authorization"],
        "Bearer tok$raw${NO_DOUBLE_EXPAND}"
    );
    assert_eq!(
        fragment["ip_lists"]["corp.feed"]["headers"]["X-Literal"],
        "prefix$foo"
    );
}
