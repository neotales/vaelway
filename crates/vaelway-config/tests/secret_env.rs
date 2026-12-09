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
