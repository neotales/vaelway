//! File-backed credential CLI and real-runtime cookie login coverage.
#![allow(deprecated)] // Workspace-mandated ring provider.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use vaelway_admin::password::verify_password;

const BIN: &str = env!("CARGO_BIN_EXE_vaelway");
const PASSWORD: &str = "auth-cli-private-password";

fn command(dir: &Path, args: &[&str], input: Option<&str>) -> Output {
    let mut child = Command::new(BIN)
        .current_dir(dir)
        .env_remove("VAELWAY_CONFIG")
        .env("AUTH_TEST_PASSWORD", PASSWORD)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(input) = input {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
    }
    child.wait_with_output().unwrap()
}

fn report(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn password_sources_and_user_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("password"), format!("{PASSWORD}\r\n")).unwrap();
    for (index, flags) in [
        vec!["--password-file", "password"],
        vec!["--password-env", "AUTH_TEST_PASSWORD"],
        vec!["--password-stdin"],
        vec!["--generate"],
    ]
    .iter()
    .enumerate()
    {
        let file = format!("config-{index}.ucl");
        std::fs::write(
            dir.path().join(&file),
            "# untouched\nsecret = \"${CF_API_TOKEN}\";\n",
        )
        .unwrap();
        let mut args = vec![
            "auth",
            "set-user",
            "alice",
            "-c",
            &file,
            "--roles",
            "admin,viewer",
            "--json",
        ];
        args.extend(flags);
        let result = report(&command(dir.path(), &args, Some(&format!("{PASSWORD}\n"))));
        assert_eq!(result["action"], "created");
        assert!(result.get("password_hash").is_none());
        let text = std::fs::read_to_string(dir.path().join(&file)).unwrap();
        assert!(text.contains("$argon2id$"));
        assert!(!text.contains(PASSWORD));
        assert!(text.contains("# untouched\nsecret = \"${CF_API_TOKEN}\";"));
        let raw = vaelway_config::value_to_json(&vaelway_config::parse_ucl_str(&text).unwrap());
        let password = result["generated_password"].as_str().unwrap_or(PASSWORD);
        assert!(verify_password(
            password,
            raw["admin"]["users"][0]["password_hash"].as_str().unwrap()
        ));
        if flags == &["--generate"] {
            assert_eq!(password.len(), 24);
            assert!(!text.contains(password));
        }
        let updated = report(&command(
            dir.path(),
            &[
                "auth",
                "add-user",
                "ALICE",
                "-c",
                &file,
                "--password-stdin",
                "--json",
            ],
            Some(PASSWORD),
        ));
        assert_eq!(updated["action"], "updated");
        assert_eq!(updated["roles"], json!(["admin", "viewer"]));
        let listed = command(
            dir.path(),
            &["auth", "list-users", "-c", &file, "--json"],
            None,
        );
        assert_eq!(report(&listed)["users"][0]["username"], "ALICE");
        assert!(!String::from_utf8_lossy(&listed.stdout).contains("argon2"));
        let removed = report(&command(
            dir.path(),
            &["auth", "remove-user", "alice", "-c", &file, "--json"],
            None,
        ));
        assert_eq!(removed["removed"], true);
        assert!(
            !command(
                dir.path(),
                &["auth", "remove-user", "alice", "-c", &file],
                None
            )
            .status
            .success()
        );
        assert_eq!(
            report(&command(
                dir.path(),
                &[
                    "auth",
                    "remove-user",
                    "alice",
                    "-c",
                    &file,
                    "--if-exists",
                    "--json"
                ],
                None
            ))["removed"],
            false
        );
    }
}

#[test]
fn hash_password_inputs_and_errors() {
    let dir = tempfile::tempdir().unwrap();
    for flags in [vec!["--password-stdin"], vec!["--generate"]] {
        let mut args = vec!["auth", "hash-password", "--json"];
        args.extend(&flags);
        let result = report(&command(dir.path(), &args, Some(PASSWORD)));
        let password = result["generated_password"].as_str().unwrap_or(PASSWORD);
        assert!(verify_password(
            password,
            result["password_hash"].as_str().unwrap()
        ));
    }
    for args in [
        vec!["auth", "hash-password", "--password-stdin", "--generate"],
        vec!["auth", "hash-password", "--password", PASSWORD],
        vec![
            "auth",
            "hash-password",
            "--password-env",
            "AUTH_MISSING_PASSWORD_VARIABLE",
        ],
        vec!["auth", "hash-password", "--password-stdin"],
        vec!["auth", "set-user", "alice"],
    ] {
        let output = command(dir.path(), &args, Some(""));
        assert!(!output.status.success());
        if args == ["auth", "set-user", "alice"] {
            let text = String::from_utf8_lossy(&output.stdout);
            for flag in [
                "--password-file",
                "--password-env",
                "--password-stdin",
                "--generate",
            ] {
                assert!(text.contains(flag));
            }
        }
    }
    let plain = command(
        dir.path(),
        &["auth", "hash-password", "--password-stdin"],
        Some(PASSWORD),
    );
    assert!(plain.status.success());
    assert!(verify_password(
        PASSWORD,
        String::from_utf8_lossy(&plain.stdout).trim()
    ));
}

#[test]
fn default_path_and_env_lookup() {
    let dir = tempfile::tempdir().unwrap();
    report(&command(
        dir.path(),
        &["auth", "set-user", "alice", "--generate", "--json"],
        None,
    ));
    assert!(dir.path().join("vaelway.ucl").exists());
    let output = Command::new(BIN)
        .current_dir(dir.path())
        .env("VAELWAY_CONFIG", "from-env.toml")
        .args(["auth", "set-user", "bob", "--generate", "--json"])
        .output()
        .unwrap();
    report(&output);
    assert!(dir.path().join("from-env.toml").exists());
    let output = Command::new(BIN)
        .current_dir(dir.path())
        .env("VAELWAY_CONFIG", "from-env.toml")
        .args(["validate", "--json"])
        .output()
        .unwrap();
    report(&output);
}

#[tokio::test]
async fn written_config_validates_and_authenticates_real_runtime() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vaelway.ucl");
    std::fs::write(&path, format!(
        "state_dir = {};\nadmin {{ enabled = true; bind = \"127.0.0.1:0\"; }}\ntls {{ store {{ type = \"memory\"; }} }}\n",
        serde_json::to_string(&dir.path().join("state")).unwrap()
    )).unwrap();
    report(&command(
        dir.path(),
        &[
            "auth",
            "set-user",
            "alice",
            "--password-stdin",
            "--config",
            "vaelway.ucl",
            "--json",
        ],
        Some(PASSWORD),
    ));
    report(&command(
        dir.path(),
        &["validate", "--config", "vaelway.ucl", "--json"],
        None,
    ));
    let loaded =
        vaelway_config::ConfigLoader::load(&vaelway_config::LoadOptions::for_file(&path)).unwrap();
    let runtime = vaelway_runtime::VaelwayRuntime::start(vaelway_runtime::RuntimeOptions {
        config_path: Some(path),
        initial_config: Some(loaded.config),
        init_global_logging: false,
        ..Default::default()
    })
    .await
    .unwrap();
    let base = format!("http://{}", runtime.admin_addr().unwrap());
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let login = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({"username": "alice", "password": PASSWORD}))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 200);
    let cookie = login
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert!(cookie.starts_with("vaelway_session="));
    let status = client
        .get(format!("{base}/api/v1/status"))
        .header(reqwest::header::COOKIE, cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(status.status(), 200);
    runtime.shutdown().await.unwrap();
}
