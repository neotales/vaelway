//! Offline commands and Admin API command dispatch.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use vaelway_config::{ConfigLoadError, ConfigLoader, render_starter_config};
use vaelway_core::VaelwayError;
use vaelway_core::traits::CertificateStore;
use vaelway_runtime::{RuntimeOptions, VaelwayRuntime, run_until_signal};
use vaelway_tls::{DevCa, FileCertificateStore};

use crate::cli::{Cert, Cli, Command, Config, Deploy, Format, IpListCommand, SchemaKind, Source};
use crate::client::Client;
use crate::output;

pub(crate) async fn run(args: &Cli) -> Result<u8> {
    match &args.command {
        Command::Auth { command } => crate::auth_cmd::run(command, args.json),
        Command::Serve { source, log_level } => {
            Box::pin(serve(args, source, log_level.as_deref())).await
        }
        Command::Init {
            format,
            output,
            force,
            with_dev_ca,
            state_dir,
        } => {
            init(*format, output, *force, *with_dev_ca, state_dir).await?;
            output::print(
                args.json,
                &json!({"ok": true, "output": output, "dev_ca": with_dev_ca}),
            );
            Ok(0)
        }
        Command::Validate {
            source,
            print_resolved,
        } => Ok(validate(args, source, *print_resolved)),
        Command::Schema { kind, output: path } => {
            let document = match kind {
                SchemaKind::Config => vaelway_core::schema::vaelway_config_json_schema(),
                SchemaKind::Openapi => vaelway_admin::build_openapi_spec(),
            };
            if let Some(path) = path {
                fs::write(path, serde_json::to_string_pretty(&document)? + "\n")?;
                output::print(args.json, &json!({"ok": true, "output": path}));
            } else {
                // Schema stdout is always the unwrapped JSON document.
                output::print(true, &document);
            }
            Ok(0)
        }
        Command::Doctor {
            source,
            check_upstreams,
        } => {
            let report = crate::doctor::run(source, *check_upstreams).await;
            let code = u8::from(report["ok"] != true);
            if args.json {
                output::print(true, &report);
            } else {
                crate::doctor::print_table(&report);
            }
            Ok(code)
        }
        Command::Explain(request) => {
            let report = crate::explain::run(args, request).await?;
            output::print(args.json, &report);
            Ok(0)
        }
        Command::Cert {
            command:
                Cert::SelfSigned {
                    domains,
                    days,
                    local: true,
                    state_dir,
                },
        } => {
            let store = FileCertificateStore::open(state_dir.join("certs"))?;
            let metadata = store
                .put(DevCa::generate_self_signed(domains, *days)?)
                .await?;
            output::print(
                args.json,
                &json!({"ok": true, "certificate": metadata, "store": state_dir.join("certs")}),
            );
            Ok(0)
        }
        _ => {
            let report = remote(args, &Client::new(args)?).await?;
            if matches!(args.command, Command::Audit { .. }) {
                ensure!(
                    report["chain_valid"].is_boolean(),
                    "Admin API audit response has no hash-chain integrity result"
                );
            }
            let tampered =
                matches!(args.command, Command::Audit { .. }) && report["chain_valid"] == false;
            if !args.json && matches!(args.command, Command::Audit { .. }) {
                println!(
                    "Hash chain: {}",
                    if tampered { "TAMPERED" } else { "VALID" }
                );
            }
            output::print(args.json, &report);
            Ok(u8::from(tampered))
        }
    }
}

async fn serve(args: &Cli, source: &Source, log_level: Option<&str>) -> Result<u8> {
    let options = source.options();
    let mut loaded = ConfigLoader::load(&options)?.config;
    if let Some(level) = log_level {
        loaded.observability.log_level = level.to_owned();
    }
    let _logging = vaelway_observability::init_logging(&loaded.observability)?;
    let dashboard = loaded.dashboard.clone();
    let running = VaelwayRuntime::start(RuntimeOptions {
        config_path: options.main_file,
        conf_dir: options.conf_dir,
        dotenv_path: options.dotenv_file,
        initial_config: Some(loaded),
        init_global_logging: false,
        ..Default::default()
    })
    .await?;
    let admin = running.admin_addr().map(|addr| format!("http://{addr}"));
    let revision = running
        .deployments()
        .ledger()
        .latest_revision_id()
        .unwrap_or_else(|| "boot".into());
    output::print(
        args.json,
        &json!({
            "ok": true, "event": "started", "listeners": running.listeners(),
            "admin_url": admin,
            "dashboard_url": admin.as_ref().filter(|_| dashboard.enabled).map(|url| format!("{url}{}", dashboard.base_path)),
            "revision_id": revision
        }),
    );
    run_until_signal(running).await?;
    Ok(0)
}

fn validate(args: &Cli, source: &Source, print_resolved: bool) -> u8 {
    match ConfigLoader::load(&source.options()) {
        Ok(loaded) => {
            let routing = vaelway_core::RuntimeSnapshot::compile(
                "validate",
                1,
                loaded.config.clone(),
                &std::collections::BTreeMap::new(),
            )
            .and_then(|snapshot| {
                vaelway_runtime::CompiledRouter::new(std::sync::Arc::new(snapshot))
            });
            if let Err(error) = routing {
                output::print(
                    args.json,
                    &json!({"ok": false, "issues": [{"path": "routes", "message": error.to_string()}], "error": error.to_string()}),
                );
                return 2;
            }
            let mut report = json!({
                "ok": true, "listeners": loaded.config.listeners.len(),
                "routes": loaded.config.routes.len(), "services": loaded.config.services.len()
            });
            if print_resolved {
                report["config"] = loaded.config.redacted_json();
            }
            output::print(args.json, &report);
            0
        }
        Err(error) => {
            output::print(
                args.json,
                &json!({
                    "ok": false, "issues": validation_issues(&error), "error": error.to_string()
                }),
            );
            2
        }
    }
}

pub(crate) fn validation_issues(error: &ConfigLoadError) -> Value {
    match error {
        ConfigLoadError::Validation(VaelwayError::Validation(issues)) => json!(issues),
        other => json!([{"path": "$", "message": other.to_string()}]),
    }
}

async fn init(format: Format, path: &Path, force: bool, dev_ca: bool, state: &Path) -> Result<()> {
    ensure!(
        force || !path.exists(),
        "{} already exists; use --force to overwrite",
        path.display()
    );
    let mut text = render_starter_config(format.into());
    let state = state.to_str().context("state directory must be UTF-8")?;
    let state_json = serde_json::to_string(state)?;
    let cert_dir = serde_json::to_string(&format!("{state}/certs"))?;
    match format {
        Format::Json => {
            let mut value: Value = serde_json::from_str(&text)?;
            value["state_dir"] = json!(state);
            if dev_ca {
                value["tls"] = json!({"store": {"type": "file", "dir": format!("{state}/certs")}, "dev_ca": {"enabled": true}});
            }
            text = serde_json::to_string_pretty(&value)? + "\n";
        }
        Format::Ucl | Format::Toml => {
            text = text.replace("\"./vaelway-state\"", &state_json);
            if dev_ca {
                match format {
                    Format::Ucl => write!(
                        text,
                        "\n# Local development CA; trust dev-ca.crt.pem only on development machines.\ntls {{ store {{ type = file; dir = {cert_dir}; }} dev_ca {{ enabled = true; }} }}\n"
                    )?,
                    _ => write!(
                        text,
                        "\n# Local development CA (not for production).\n[tls.store]\ntype = \"file\"\ndir = {cert_dir}\n[tls.dev_ca]\nenabled = true\n"
                    )?,
                }
            }
        }
        Format::Yaml => {
            text = text.replace(
                "state_dir: ./vaelway-state",
                &format!("state_dir: {state_json}"),
            );
            if dev_ca {
                write!(
                    text,
                    "\n# Local development CA (not for production).\ntls:\n  store:\n    type: file\n    dir: {cert_dir}\n  dev_ca:\n    enabled: true\n"
                )?;
            }
        }
    }
    if dev_ca {
        let certs = Path::new(state).join("certs");
        let ca = DevCa::load_or_create(&certs, &vaelway_core::config::DevCaConfig::default())?;
        FileCertificateStore::open(&certs)?
            .put(ca.sign_leaf(
                &["localhost".into(), "127.0.0.1".into(), "::1".into()],
                None,
            )?)
            .await?;
    }
    let mut options = OpenOptions::new();
    options.write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    options.open(path)?.write_all(text.as_bytes())?;
    Ok(())
}

async fn remote(args: &Cli, client: &Client) -> Result<Value> {
    match &args.command {
        Command::Status => {
            let mut status = client.get(&["status"], &[]).await?;
            status["metrics"] = client.get(&["metrics", "summary"], &[]).await?;
            Ok(status)
        }
        Command::Route { .. } => client.get(&["routes"], &[]).await,
        Command::Deploy { command } => deploy(client, command).await,
        Command::Cert { command } => match command {
            Cert::List => client.get(&["certs"], &[]).await,
            Cert::Issue { domains } => {
                client
                    .post(&["certs", "issue"], json!({"domains": domains}))
                    .await
            }
            Cert::Renew { force } => {
                client
                    .post(&["certs", "renew"], json!({"force": force}))
                    .await
            }
            Cert::SelfSigned { domains, days, .. } => {
                client
                    .post(
                        &["certs", "self-signed"],
                        json!({"domains": domains, "days": days}),
                    )
                    .await
            }
        },
        Command::Audit { limit, prefix } => {
            let mut query = vec![("limit".into(), limit.to_string())];
            if let Some(prefix) = prefix {
                query.push(("name_prefix".into(), prefix.clone()));
            }
            client.get(&["audit"], &query).await
        }
        Command::Config { command } => match command {
            Config::Show => client.get(&["config"], &[]).await,
            Config::Reload => client.post(&["config", "reload"], json!({})).await,
            Config::Rollback {
                revision_id,
                reason,
            } => {
                client
                    .post(
                        &["revisions", revision_id, "rollback"],
                        json!({"reason": reason}),
                    )
                    .await
            }
        },
        Command::IpList { command } => ip_list(client, command).await,
        _ => unreachable!("offline command dispatched before remote command"),
    }
}

async fn deploy(client: &Client, command: &Deploy) -> Result<Value> {
    match command {
        Deploy::List => client.get(&["deployments"], &[]).await,
        Deploy::History { service, limit } => {
            let mut query = Vec::new();
            if let Some(service) = service {
                query.push(("service".into(), service.clone()));
            }
            if let Some(limit) = limit {
                query.push(("limit".into(), limit.to_string()));
            }
            client.get(&["revisions"], &query).await
        }
        Deploy::Stage { service, slot, upstream, reason } => client.post(
            &["deployments", service, "stage"],
            json!({"slot": slot, "upstreams": upstream.iter().map(|address| json!({"address": address})).collect::<Vec<_>>(), "reason": reason}),
        ).await,
        Deploy::Shift { service, weight, force, reason } => {
            let weights: BTreeMap<_, _> = weight.iter().cloned().collect();
            ensure!(weights.len() == weight.len(), "duplicate slot weights");
            client.post(&["deployments", service, "shift"], json!({"weights": weights, "force": force, "reason": reason})).await
        }
        Deploy::Promote { service, slot, force, reason } => client.post(&["deployments", service, "promote"], json!({"slot": slot, "force": force, "reason": reason})).await,
        Deploy::Rollback { service, revision, reason } => client.post(&["deployments", service, "rollback"], json!({"revision_id": revision, "reason": reason})).await,
    }
}

async fn ip_list(client: &Client, command: &IpListCommand) -> Result<Value> {
    match command {
        IpListCommand::List => client.get(&["ip-lists"], &[]).await,
        IpListCommand::Entries {
            name,
            offset,
            limit,
        } => {
            client
                .get(
                    &["ip-lists", name, "entries"],
                    &[
                        ("offset".into(), offset.to_string()),
                        ("limit".into(), limit.to_string()),
                    ],
                )
                .await
        }
        IpListCommand::Ban {
            name,
            cidr,
            ttl,
            reason,
        } => {
            let parsed = vaelway_core::ip_matcher::parse_ip_entry(cidr, true)
                .map_err(|msg| anyhow::anyhow!("{msg}"))?;
            let mut body = json!({ "cidr": parsed.to_string() });
            if let Some(ttl) = ttl {
                let _: vaelway_core::types::ConfigDuration =
                    serde_json::from_value(json!(ttl)).context("invalid --ttl duration")?;
                body["ttl"] = json!(ttl);
            }
            if let Some(reason) = reason {
                body["reason"] = json!(reason);
            }
            client.post(&["ip-lists", name, "entries"], body).await
        }
        IpListCommand::Unban { name, cidr } => {
            let parsed = vaelway_core::ip_matcher::parse_ip_entry(cidr, true)
                .map_err(|msg| anyhow::anyhow!("{msg}"))?;
            client
                .delete(
                    &["ip-lists", name, "entries"],
                    &[("cidr".into(), parsed.to_string())],
                )
                .await
        }
        IpListCommand::Refresh { name } => {
            client.post(&["ip-lists", name, "refresh"], json!({})).await
        }
    }
}
