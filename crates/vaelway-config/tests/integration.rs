//! Integration tests for `vaelway-config`.

use std::fs;
use std::sync::Arc;
use std::time::Duration;

use neotales_config::Source;
use tempfile::tempdir;
use tokio::sync::mpsc;
use vaelway_config::{
    ConfDirSource, ConfigFormat, ConfigLoader, FileConfigProvider, LoadOptions, MAX_INCLUDE_DEPTH,
    UclError, UclSource, parse_ucl_file, parse_ucl_str, render_starter_config,
};
use vaelway_core::VaelwayConfig;
use vaelway_core::traits::ConfigProvider;

#[test]
fn ucl_deserializes_durations_and_byte_sizes_into_vaelway_config() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vaelway.ucl");
    fs::write(
        &path,
        r#"
        version = 1
        listeners "https" {
            bind = 0.0.0.0:443
            protocol = https
            tls = on
            read_timeout = 500ms
            write_timeout = 45s
            idle_timeout = 2m
            drain_timeout = 1h
        }
        services "api" "slots" "blue" {
            weight = 100
            upstreams = [{ address = "127.0.0.1:8081" }]
        }
        routes "api" {
            hosts = [api.example.com]
            paths = [/api/{*rest}]
            service = api
            max_body_bytes = 64kib
        }
        security {
            default_max_body_bytes = 10mb
        }
        acme {
            check_interval = 7d
        }
        "#,
    )
    .unwrap();

    let loaded = ConfigLoader::load(&LoadOptions::for_file(&path).with_env_prefix(None))
        .expect("load ucl into VaelwayConfig");
    let cfg: VaelwayConfig = loaded.config;

    let https = &cfg.listeners["https"];
    assert_eq!(https.bind.to_string(), "0.0.0.0:443");
    assert!(https.tls);
    assert_eq!(https.read_timeout.as_duration(), Duration::from_millis(500));
    assert_eq!(https.write_timeout.as_duration(), Duration::from_secs(45));
    assert_eq!(https.idle_timeout.as_duration(), Duration::from_secs(120));
    assert_eq!(https.drain_timeout.as_duration(), Duration::from_secs(3600));

    assert_eq!(
        cfg.routes["api"].max_body_bytes.unwrap().as_u64(),
        64 * 1024
    );
    assert_eq!(cfg.security.default_max_body_bytes.as_u64(), 10_000_000);
    assert_eq!(
        cfg.acme.check_interval.as_duration(),
        Duration::from_hours(168)
    );
}

#[test]
fn ucl_diamond_include_succeeds_and_excess_depth_fails() {
    let dir = tempdir().unwrap();

    // Diamond: root -> left -> leaf, root -> right -> leaf (must NOT be flagged as cycle)
    let leaf = dir.path().join("leaf.ucl");
    let left = dir.path().join("left.ucl");
    let right = dir.path().join("right.ucl");
    let root = dir.path().join("root.ucl");

    fs::write(&leaf, "leaf_val = 42\n").unwrap();
    fs::write(&left, ".include \"leaf.ucl\"\nleft_val = 1\n").unwrap();
    fs::write(&right, ".include \"leaf.ucl\"\nright_val = 2\n").unwrap();
    fs::write(
        &root,
        ".include \"left.ucl\"\n.include \"right.ucl\"\nversion = 1\n",
    )
    .unwrap();

    let (val, paths) = parse_ucl_file(&root).expect("diamond include succeeds");
    let map = val.as_map().unwrap();
    assert_eq!(map["leaf_val"], neotales_config::Value::Integer(42));
    assert_eq!(map["left_val"], neotales_config::Value::Integer(1));
    assert_eq!(map["right_val"], neotales_config::Value::Integer(2));
    assert_eq!(paths.len(), 4);

    // Depth limit: chain of MAX_INCLUDE_DEPTH + 1 includes must fail with IncludeDepth
    for i in 0..=MAX_INCLUDE_DEPTH + 1 {
        let f = dir.path().join(format!("chain_{i}.ucl"));
        if i <= MAX_INCLUDE_DEPTH {
            fs::write(&f, format!(".include \"chain_{}.ucl\"\n", i + 1)).unwrap();
        } else {
            fs::write(&f, "done = true\n").unwrap();
        }
    }

    let err = parse_ucl_file(&dir.path().join("chain_0.ucl")).unwrap_err();
    assert!(matches!(
        err.cause(),
        UclError::IncludeDepth {
            max_depth: MAX_INCLUDE_DEPTH,
            ..
        }
    ));
}

#[test]
fn ucl_tight_brace_bareword_and_comments_work() {
    let val = parse_ucl_str("{ mode = postgres, path = /api/{*rest}}").unwrap();
    let map = val.as_map().unwrap();
    assert_eq!(
        map["mode"],
        neotales_config::Value::String("postgres".to_owned())
    );
    assert_eq!(
        map["path"],
        neotales_config::Value::String("/api/{*rest}".to_owned())
    );
}

#[test]
fn loads_multi_format_main_files_including_yml_and_ini() {
    let dir = tempdir().unwrap();

    let yml_path = dir.path().join("vaelway.yml");
    fs::write(&yml_path, render_starter_config(ConfigFormat::Yaml)).unwrap();
    let loaded_yml =
        ConfigLoader::load(&LoadOptions::for_file(&yml_path).with_env_prefix(None)).unwrap();
    assert_eq!(loaded_yml.format, Some(ConfigFormat::Yaml));
    assert_eq!(loaded_yml.config.version, 1);

    let ini_path = dir.path().join("vaelway.ini");
    fs::write(
        &ini_path,
        "state_dir = /tmp/ini-state\n[observability]\nlog_level = debug\n",
    )
    .unwrap();
    let loaded_ini =
        ConfigLoader::load(&LoadOptions::for_file(&ini_path).with_env_prefix(None)).unwrap();
    assert_eq!(loaded_ini.format, None);
    assert_eq!(
        loaded_ini.config.state_dir,
        std::path::PathBuf::from("/tmp/ini-state")
    );
    assert_eq!(loaded_ini.config.observability.log_level, "debug");
}

#[tokio::test]
async fn hot_reload_detects_included_file_and_conf_dir_additions() {
    let dir = tempdir().unwrap();
    let main_path = dir.path().join("vaelway.ucl");
    let inc_path = dir.path().join("routes.ucl");
    let conf_d = dir.path().join("conf.d");
    fs::create_dir(&conf_d).unwrap();

    fs::write(
        &inc_path,
        r#"
routes "api" {
    hosts = ["api.example.com"]
    paths = ["/v1/{*rest}"]
    service = app
}
"#,
    )
    .unwrap();

    fs::write(
        &main_path,
        r#"
version = 1
listeners "http" {
    bind = 127.0.0.1:8080
    protocol = http
}
services "app" {
    upstreams = [{ address = 127.0.0.1:3000 }]
}
.include "routes.ucl"
"#,
    )
    .unwrap();

    // Verify UclSource and ConfDirSource expose expected watch paths
    let ucl_watch = UclSource::new(&main_path).watch_paths();
    assert_eq!(ucl_watch, vec![main_path.clone(), inc_path.clone()]);
    let conf_watch = ConfDirSource::new(&conf_d).watch_paths();
    assert_eq!(conf_watch, vec![conf_d.clone()]);

    let opts = LoadOptions::for_file(&main_path)
        .with_conf_dir(&conf_d)
        .with_env_prefix(None);
    let provider =
        Arc::new(FileConfigProvider::new(opts).with_poll_interval(Duration::from_millis(25)));

    let initial = provider.initial_load().await.unwrap();
    assert_eq!(initial.routes["api"].paths, vec!["/v1/{*rest}"]);

    let (tx, mut rx) = mpsc::channel(8);
    let watch_provider = Arc::clone(&provider);
    let handle = tokio::spawn(async move { watch_provider.watch(tx).await });

    tokio::time::sleep(Duration::from_millis(40)).await;

    // 1. Edit included file -> emits patch!
    fs::write(
        &inc_path,
        r#"
routes "api" {
    hosts = ["api.example.com"]
    paths = ["/v2/{*rest}"]
    service = app
}
"#,
    )
    .unwrap();

    let patch1 = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("include reload timeout")
        .expect("channel open");
    assert_eq!(patch1.routes["api"].paths, vec!["/v2/{*rest}"]);

    // 2. Drop a new fragment into conf.d/ -> emits patch!
    fs::write(
        conf_d.join("99-override.toml"),
        "state_dir = \"/tmp/new-conf-d-state\"\n",
    )
    .unwrap();

    let patch2 = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("conf.d addition timeout")
        .expect("channel open");
    assert_eq!(patch2.fragment["state_dir"], "/tmp/new-conf-d-state");

    provider.shutdown().await.unwrap();
    handle.await.unwrap().unwrap();
}
