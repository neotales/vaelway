//! Non-destructive prerequisite checks with remediation for every unhealthy result.

use std::fs::{self, OpenOptions};
use std::net::TcpListener;
use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};
use time::OffsetDateTime;
use vaelway_config::ConfigLoader;
use vaelway_core::config::{IpListConfig, VaelwayConfig};
use vaelway_core::ip_lists::LkgFeedFile;
use vaelway_core::ip_matcher::parse_ip_list_text;
use vaelway_tls::FileCertificateStore;

use crate::cli::Source;

#[allow(clippy::needless_pass_by_value)] // Accept owned formatted diagnostics and borrowed paths alike.
fn check(check: &str, status: &str, message: impl ToString, hint: &str) -> Value {
    json!({"check": check, "status": status, "message": message.to_string(), "hint": hint})
}

pub(crate) async fn run(source: &Source, upstreams: bool) -> Value {
    let mut checks = Vec::new();
    match ConfigLoader::load(&source.options()) {
        Err(error) => checks.push(check(
            "config",
            "fail",
            error,
            "Run vaelway validate --print-resolved and fix the reported field paths.",
        )),
        Ok(loaded) => {
            let routing = vaelway_core::RuntimeSnapshot::compile(
                "doctor",
                1,
                loaded.config.clone(),
                &std::collections::BTreeMap::new(),
            )
            .and_then(|snapshot| {
                vaelway_runtime::CompiledRouter::new(std::sync::Arc::new(snapshot))
            });
            checks.push(match routing {
                Ok(_) => check("config", "pass", "Configuration is valid", ""),
                Err(error) => check(
                    "config",
                    "fail",
                    error,
                    "Fix the reported route path pattern.",
                ),
            });
            inspect(&loaded.config, upstreams, &mut checks).await;
        }
    }
    json!({"ok": !checks.iter().any(|item| item["status"] == "fail"), "checks": checks})
}

#[allow(clippy::too_many_lines)] // Operational checks are deliberately presented in report order.
async fn inspect(config: &VaelwayConfig, upstreams: bool, checks: &mut Vec<Value>) {
    if config.acme.enabled
        && config.acme.challenge == vaelway_core::config::AcmeChallengeType::Dns01
    {
        let (ready, message, hint) = match config.acme.dns.as_ref().map(|dns| &dns.provider) {
            Some(vaelway_core::config::DnsProviderConfig::Exec { program, .. }) => {
                let ready = exec_program_ready(program);
                (
                    ready,
                    if ready {
                        format!(
                            "exec DNS hook {} is an executable file (not executed)",
                            program.display()
                        )
                    } else {
                        format!(
                            "exec DNS hook {} is missing, not a regular file, or not executable",
                            program.display()
                        )
                    },
                    if ready {
                        ""
                    } else {
                        "Set acme.dns.program to an existing executable file."
                    },
                )
            }
            Some(
                provider @ vaelway_core::config::DnsProviderConfig::Httpreq {
                    allow_insecure_http,
                    ..
                },
            ) => {
                let ready = httpreq_urls_ready(provider, *allow_insecure_http);
                (
                    ready,
                    if ready {
                        "httpreq webhook URLs are valid (endpoint not network-tested)".to_owned()
                    } else {
                        "httpreq webhook present/cleanup URLs are missing or invalid".to_owned()
                    },
                    if ready {
                        ""
                    } else {
                        "Set acme.dns.endpoint (or both present_url and cleanup_url) to valid https:// URLs, or allow http:// with allow_insecure_http."
                    },
                )
            }
            _ => {
                let file = config
                    .acme
                    .dns
                    .as_ref()
                    .and_then(|dns| match &dns.provider {
                        vaelway_core::config::DnsProviderConfig::GoogleCloudDns {
                            service_account_file,
                            ..
                        } => service_account_file.as_ref(),
                        _ => None,
                    });
                let ready =
                    file.is_none_or(|path| path.is_file() && std::fs::File::open(path).is_ok());
                (
                    ready,
                    if ready {
                        "DNS-01 provider configuration ready (credentials not network-tested)"
                            .to_owned()
                    } else {
                        "Service account file is absent or unreadable".to_owned()
                    },
                    if ready {
                        ""
                    } else {
                        "Set acme.dns.service_account_file to a readable service account JSON file."
                    },
                )
            }
        };
        checks.push(check(
            "acme.dns",
            if ready { "pass" } else { "fail" },
            message,
            hint,
        ));
    }
    checks.push(match writable(&config.state_dir) {
        Ok(()) => check("state_dir", "pass", config.state_dir.display(), ""),
        Err(error) => check(
            "state_dir",
            "fail",
            error,
            "Create the state directory and grant the Vaelway user write/search permission.",
        ),
    });
    // Avoid creating an absent certificate store merely to inspect it.
    let absent = matches!(&config.tls.store, vaelway_core::config::CertStoreConfig::File { dir, .. } if !dir.exists());
    if absent {
        checks.push(check(
            "certificates",
            "pass",
            "0 certificates (store not yet created)",
            "",
        ));
    } else {
        match FileCertificateStore::inspect_readonly(&config.tls.store) {
            Err(error) => checks.push(check(
                "certificates",
                "fail",
                error,
                "Check store permissions, certificate metadata and configured age identity.",
            )),
            Ok(certs) => {
                checks.push(check(
                    "certificates",
                    "pass",
                    format!("{} certificates", certs.len()),
                    "",
                ));
                for cert in certs {
                    let days = (cert.not_after - OffsetDateTime::now_utc()).whole_days();
                    if days < 30 {
                        checks.push(check(
                                &format!("certificate.{}", cert.id),
                                if cert.not_after <= OffsetDateTime::now_utc() { "fail" } else { "warn" },
                                format!("{days} days remaining"),
                                "Run vaelway cert renew (ACME) or replace the configured certificate before expiry.",
                            ));
                    }
                }
            }
        }
    }
    let addresses = config
        .listeners
        .iter()
        .map(|(name, listener)| (name.as_str(), listener.bind))
        .chain(config.admin.enabled.then_some(("admin", config.admin.bind)));
    for (name, listener) in &config.listeners {
        if let Some(http3) = &listener.http3
            && http3.enabled
        {
            let udp_bind = http3.udp_bind.unwrap_or(listener.bind);
            let ready = listener.protocol == vaelway_core::config::ListenerProtocol::Https
                && listener.tls
                && !listener.proxy_protocol.enabled;
            match std::net::UdpSocket::bind(udp_bind) {
                Ok(_probe) if ready => checks.push(check(
                    &format!("http3.{name}"),
                    "pass",
                    format!("UDP bind {udp_bind} (HTTPS+TLS configured, UDP available)"),
                    "",
                )),
                Ok(_probe) => checks.push(check(
                    &format!("http3.{name}"),
                    "fail",
                    format!("UDP bind {udp_bind} (HTTPS+TLS incomplete)"),
                    "HTTP/3 requires protocol = https, tls = true, and proxy_protocol disabled; check the UDP bind syntax.",
                )),
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                    checks.push(check(
                        &format!("http3.{name}"),
                        "warn",
                        format!("UDP bind {udp_bind} in use (possibly running Vaelway)"),
                        "If Vaelway is running, check vaelway status; otherwise stop the conflicting process or change the UDP bind address.",
                    ));
                }
                Err(error) => checks.push(check(
                    &format!("http3.{name}"),
                    "fail",
                    format!("UDP bind {udp_bind} unavailable: {error}"),
                    "Choose an available local UDP bind address/port and check bind permissions.",
                )),
            }
        }
    }
    for (name, address) in addresses {
        checks.push(match TcpListener::bind(address) {
            Ok(_probe) => check(&format!("listener.{name}"), "pass", format!("{address} available"), ""),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => check(&format!("listener.{name}"), "warn", format!("{address} in use (possibly running Vaelway)"), "If Vaelway is running, check vaelway status; otherwise stop the conflicting process or change the bind address."),
            Err(error) => check(&format!("listener.{name}"), "fail", error, "Choose an available local bind address/port and check bind permissions."),
        });
    }
    if config.docker.enabled {
        let endpoint = &config.docker.endpoint;
        let reachable = if let Some(path) = endpoint.strip_prefix("unix://") {
            #[cfg(unix)]
            {
                tokio::time::timeout(
                    Duration::from_secs(2),
                    tokio::net::UnixStream::connect(path),
                )
                .await
                .is_ok_and(|result| result.is_ok())
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                false
            }
        } else {
            let url = endpoint.replacen("tcp://", "http://", 1);
            match reqwest::Url::parse(&url) {
                Ok(url) => {
                    if let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default())
                    {
                        connects(&format!("{host}:{port}")).await
                    } else {
                        false
                    }
                }
                Err(_) => false,
            }
        };
        checks.push(check("docker", if reachable { "pass" } else { "warn" }, format!("{endpoint}: {}", if reachable { "reachable" } else { "unreachable" }), if reachable { "" } else { "Start Docker and grant socket access, or correct docker.endpoint; static routes still work." }));
    }
    if !config.ip_lists.is_empty() {
        inspect_ip_lists(config, checks);
    }
    inspect_on_demand_and_oidc(config, checks);
    inspect_file_servers(config, checks);
    if upstreams {
        let mut addresses = std::collections::BTreeSet::new();
        for service in config.services.values() {
            for upstream in service
                .upstreams
                .iter()
                .chain(service.slots.values().flat_map(|slot| &slot.upstreams))
            {
                addresses.insert(&upstream.address);
            }
        }
        for service in config.tcp_services.values() {
            addresses.extend(service.upstreams.iter().map(|upstream| &upstream.address));
        }
        for address in addresses {
            let reachable = connects(address).await;
            checks.push(check(
                &format!("upstream.{address}"),
                if reachable { "pass" } else { "fail" },
                if reachable {
                    "TCP reachable"
                } else {
                    "TCP connection failed"
                },
                if reachable {
                    ""
                } else {
                    "Start the upstream and check DNS, port, firewall and network reachability."
                },
            ));
        }
    }
}

async fn connects(address: &str) -> bool {
    tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::TcpStream::connect(address),
    )
    .await
    .is_ok_and(|result| result.is_ok())
}

fn writable(path: &Path) -> std::io::Result<()> {
    // Probe the closest existing ancestor, without creating the configured state directory.
    let mut parent = path;
    while !parent.exists() {
        parent = parent
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
    }
    let probe = parent.join(format!(".vaelway-doctor-{}", std::process::id()));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)?;
    drop(file);
    fs::remove_file(probe)
}

fn inspect_on_demand_and_oidc(config: &VaelwayConfig, checks: &mut Vec<Value>) {
    if let Some(od) = &config.acme.on_demand {
        if od.enabled {
            let mut warned = false;
            if !config.acme.enabled && !config.tls.dev_ca.enabled {
                warned = true;
                checks.push(check(
                    "acme.on_demand",
                    "warn",
                    "acme.on_demand is enabled but neither acme.enabled nor tls.dev_ca is enabled",
                    "Enable acme.enabled (with a configured issuer) or tls.dev_ca.enabled so on-demand certificates can be issued.",
                ));
            }
            let has_ask = od
                .ask_url
                .as_ref()
                .is_some_and(|url| !url.trim().is_empty());
            if !has_ask && od.allowed_domain_suffixes.is_empty() {
                warned = true;
                checks.push(check(
                    "acme.on_demand",
                    "warn",
                    "acme.on_demand is enabled without ask_url or allowed_domain_suffixes",
                    "Set acme.on_demand.ask_url and/or acme.on_demand.allowed_domain_suffixes to bound on-demand issuance.",
                ));
            }
            if !warned {
                checks.push(check(
                    "acme.on_demand",
                    "pass",
                    "on-demand TLS is enabled with an issuer and an approval guard",
                    "",
                ));
            }
        } else {
            checks.push(check(
                "acme.on_demand",
                "warn",
                "acme.on_demand is configured but enabled = false",
                "Set acme.on_demand.enabled = true, or remove the block if on-demand TLS is not wanted.",
            ));
        }
    }
    if config.admin.oidc.as_ref().is_some_and(|oidc| !oidc.enabled) {
        checks.push(check(
            "admin.oidc",
            "warn",
            "admin.oidc is configured but enabled = false",
            "Set admin.oidc.enabled = true with issuer/client_id/redirect_url/cookie_secret, or remove the block.",
        ));
    }
    for (name, route) in &config.routes {
        if route.oidc.as_ref().is_some_and(|oidc| !oidc.enabled) {
            checks.push(check(
                &format!("route.{name}.oidc"),
                "warn",
                format!("routes.{name}.oidc is configured but enabled = false"),
                "Set routes.<name>.oidc.enabled = true with issuer/client_id/redirect_url/cookie_secret, or remove the block.",
            ));
        }
    }
}

fn inspect_ip_lists(config: &VaelwayConfig, checks: &mut Vec<Value>) {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let dir = config.state_dir.join("ip_lists");
    for (name, list_cfg) in &config.ip_lists {
        match list_cfg {
            IpListConfig::Inline { .. } | IpListConfig::Api { .. } => {}
            IpListConfig::File {
                path,
                max_entries,
                min_entries,
                allow_catch_all,
                ..
            } => match fs::read_to_string(path) {
                Err(error) => checks.push(check(
                    &format!("ip_list.{name}"),
                    "fail",
                    format!("cannot read {}: {error}", path.display()),
                    "Create the IP list file and grant Vaelway read permission.",
                )),
                Ok(text) => match parse_ip_list_text(&text, *max_entries, *allow_catch_all) {
                    Err(error) => checks.push(check(
                        &format!("ip_list.{name}"),
                        "fail",
                        error,
                        "Fix invalid entries, max_entries, or /0 catch-all rules in the IP list file.",
                    )),
                    Ok(cidrs) if cidrs.len() < *min_entries => checks.push(check(
                        &format!("ip_list.{name}"),
                        "fail",
                        format!("{} entries below min_entries ({min_entries})", cidrs.len()),
                        "Ensure the IP list file satisfies min_entries.",
                    )),
                    Ok(cidrs) => checks.push(check(
                        &format!("ip_list.{name}"),
                        "pass",
                        format!("{} ({} entries)", path.display(), cidrs.len()),
                        "",
                    )),
                },
            },
            IpListConfig::Http { max_stale, .. } => {
                let lkg_path = dir.join(format!("{name}.lkg.json"));
                match fs::read(&lkg_path) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => checks.push(check(
                        &format!("ip_list.{name}"),
                        "warn",
                        format!("no last-known-good cache at {}", lkg_path.display()),
                        "Start Vaelway or run vaelway ip-list refresh to populate the LKG cache.",
                    )),
                    Err(error) => checks.push(check(
                        &format!("ip_list.{name}"),
                        "warn",
                        format!("cannot read LKG cache {}: {error}", lkg_path.display()),
                        "Check permissions on the ip_lists state directory.",
                    )),
                    Ok(bytes) => match serde_json::from_slice::<LkgFeedFile>(&bytes) {
                        Err(error) => checks.push(check(
                            &format!("ip_list.{name}"),
                            "warn",
                            format!("corrupt LKG cache {}: {error}", lkg_path.display()),
                            "Remove or refresh the corrupted LKG cache file.",
                        )),
                        Ok(lkg) => {
                            let max_stale_secs =
                                i64::try_from(max_stale.as_duration().as_secs()).unwrap_or(i64::MAX);
                            let age = now.saturating_sub(lkg.fetched_at);
                            if age > max_stale_secs {
                                checks.push(check(
                                    &format!("ip_list.{name}"),
                                    "warn",
                                    format!(
                                        "LKG cache stale ({} entries, age {}s > max_stale {}s)",
                                        lkg.cidrs.len(),
                                        age,
                                        max_stale_secs
                                    ),
                                    "Check outbound HTTP connectivity or run vaelway ip-list refresh.",
                                ));
                            } else {
                                checks.push(check(
                                    &format!("ip_list.{name}"),
                                    "pass",
                                    format!("LKG cache fresh ({} entries)", lkg.cidrs.len()),
                                    "",
                                ));
                            }
                        }
                    },
                }
            }
        }
    }
}

fn inspect_file_servers(config: &VaelwayConfig, checks: &mut Vec<Value>) {
    for (name, route) in &config.routes {
        let Some(fs_cfg) = &route.file_server else {
            continue;
        };
        match fs::canonicalize(&fs_cfg.root) {
            Err(error) => checks.push(check(
                &format!("file_server.{name}.root"),
                "fail",
                format!("cannot resolve {}: {error}", fs_cfg.root.display()),
                "Create the static root directory and grant Vaelway read/search permission.",
            )),
            Ok(root_canon) => {
                let is_readable_dir = root_canon.is_dir() && fs::read_dir(&root_canon).is_ok();
                if !is_readable_dir {
                    checks.push(check(
                        &format!("file_server.{name}.root"),
                        "fail",
                        format!("{} is not a readable directory", fs_cfg.root.display()),
                        "Ensure file_server.root is an existing directory readable by Vaelway.",
                    ));
                    continue;
                }
                checks.push(check(
                    &format!("file_server.{name}.root"),
                    "pass",
                    format!("{} (readable directory)", root_canon.display()),
                    "",
                ));
                if let Some(fallback) = &fs_cfg.fallback {
                    let fb_ok = vaelway_core::config::is_clean_file_server_fallback(fallback) && {
                        let mut fb_cand = root_canon.clone();
                        for seg in fallback.split('/') {
                            fb_cand.push(seg);
                        }
                        fs::canonicalize(&fb_cand).is_ok_and(|fb_canon| {
                            fb_canon.starts_with(&root_canon)
                                && fb_canon.is_file()
                                && fs::File::open(&fb_canon).is_ok()
                        })
                    };
                    checks.push(check(
                        &format!("file_server.{name}.fallback"),
                        if fb_ok { "pass" } else { "fail" },
                        if fb_ok {
                            format!("{fallback} (readable inside root)")
                        } else {
                            format!(
                                "fallback '{fallback}' in {} is missing, escapes root, or is unreadable",
                                fs_cfg.root.display()
                            )
                        },
                        if fb_ok {
                            ""
                        } else {
                            "Ensure file_server.fallback points to a readable file inside file_server.root."
                        },
                    ));
                }
            }
        }
    }
}

fn exec_program_ready(program: &Path) -> bool {
    if !program.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::metadata(program).is_ok_and(|meta| meta.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn httpreq_urls_ready(
    provider: &vaelway_core::config::DnsProviderConfig,
    allow_insecure_http: bool,
) -> bool {
    let valid = |url: &str| {
        reqwest::Url::parse(url).is_ok_and(|parsed| {
            parsed.host_str().is_some_and(|host| !host.is_empty())
                && (parsed.scheme() == "https"
                    || (allow_insecure_http && parsed.scheme() == "http"))
        })
    };
    provider
        .httpreq_present_url()
        .is_some_and(|url| valid(&url))
        && provider
            .httpreq_cleanup_url()
            .is_some_and(|url| valid(&url))
}

pub(crate) fn print_table(report: &Value) {
    println!("{:<6} {:<28} MESSAGE / REMEDIATION", "STATE", "CHECK");
    if let Some(checks) = report["checks"].as_array() {
        for check in checks {
            println!(
                "{:<6} {:<28} {}",
                check["status"].as_str().unwrap_or("fail").to_uppercase(),
                check["check"].as_str().unwrap_or(""),
                check["message"].as_str().unwrap_or("")
            );
            if let Some(hint) = check["hint"].as_str().filter(|hint| !hint.is_empty()) {
                println!("       Fix: {hint}");
            }
        }
    }
}
