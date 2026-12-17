//! Read-only routing debugger. Weighted/health-dependent decisions are never invented.

use std::collections::BTreeMap;

use anyhow::{Result, ensure};
use serde_json::{Value, json};
use vaelway_config::{ConfigLoader, LoadOptions};
use vaelway_core::config::{
    HeaderMatch, IpFilterConfig, IpListConfig, PathRewriteConfig, VaelwayConfig,
    host_matches_pattern, normalize_http_path, normalize_http_path_strict,
};
use vaelway_core::ip_lists::{ApiBanFile, IpListRegistry, IpListSourceKind, LkgFeedFile};
use vaelway_core::ip_matcher::parse_ip_list_text;
use vaelway_core::snapshot::{CompiledService, RuntimeSnapshot};

use crate::cli::{Cli, Explain};
use crate::client::Client;

pub(crate) async fn run(args: &Cli, request: &Explain) -> Result<Value> {
    let config_path = request
        .config
        .clone()
        .or_else(crate::cli::default_config_path);
    let (config, origin) = if let Some(path) = &config_path {
        (
            ConfigLoader::load(&LoadOptions::for_file(path))?.config,
            "file",
        )
    } else {
        let client = Client::new(args)?;
        let mut config: VaelwayConfig =
            serde_json::from_value(client.get(&["config"], &[]).await?)?;
        // This is a read-only routing projection, not an operational config. Public
        // redaction markers must never be passed through operational validation.
        config.admin.enabled = false;
        if let Some(oidc) = &mut config.admin.oidc {
            oidc.client_secret = None;
            oidc.cookie_secret = vaelway_core::types::SecretString::new("x".repeat(32));
            oidc.enabled = false;
        }
        for route in config.routes.values_mut() {
            if let Some(oidc) = &mut route.oidc {
                oidc.client_secret = None;
                oidc.cookie_secret = vaelway_core::types::SecretString::new("x".repeat(32));
                oidc.enabled = false;
            }
        }
        config.admin.bearer_tokens.clear();
        config.admin.users.clear();
        config.admin.session_secret = None;
        config.admin.trusted_proxy = None;
        config.acme.eab_hmac_key = None;
        // Redacted DNS credentials (httpreq headers/token/password, exec env,
        // and every other provider) must not reach operational validation.
        if let Some(dns) = &mut config.acme.dns {
            for (_, secret) in dns.provider.secrets_mut() {
                *secret = vaelway_core::types::SecretString::default();
            }
        }
        config.acme.enabled = false;
        for list_cfg in config.ip_lists.values_mut() {
            if let IpListConfig::Http { headers, .. } = list_cfg {
                headers.clear();
            }
        }
        // GET /config retains file weights. Overlay the authoritative deployment ledger.
        let deployments: Vec<vaelway_core::traits::ServiceDeploymentView> =
            serde_json::from_value(client.get(&["deployments"], &[]).await?)?;
        for deployment in deployments {
            if let Some(service) = config.services.get_mut(&deployment.service) {
                service.slots = deployment.slots;
                service.upstreams.clear();
                for (name, weight) in deployment.weights {
                    if let Some(slot) = service.slots.get_mut(&name) {
                        slot.weight = weight;
                    }
                }
            }
        }
        (config, "live")
    };
    explain(config, request, origin)
}

#[allow(clippy::too_many_lines)] // Keep the ordered candidate evaluation and its report together.
fn explain(config: VaelwayConfig, request: &Explain, origin: &str) -> Result<Value> {
    let method = reqwest::Method::from_bytes(request.method.as_bytes())?;
    ensure!(request.path.starts_with('/'), "--path must start with /");
    let path = normalize_http_path_strict(request.path.split('?').next().unwrap_or("/"))?;
    let host = vaelway_runtime::routing_host(&request.host)?;
    let headers: BTreeMap<_, _> = request.header.iter().cloned().collect();
    let snapshot = RuntimeSnapshot::compile("explain", 1, config, &BTreeMap::new())?;
    vaelway_runtime::CompiledRouter::new(std::sync::Arc::new(snapshot.clone()))?;
    let bucket = snapshot
        .http_hosts
        .exact
        .get(&host)
        .or_else(|| {
            snapshot
                .http_hosts
                .wildcards
                .iter()
                .find(|(pattern, _)| host_matches_pattern(&host, pattern))
                .map(|(_, bucket)| bucket)
        })
        .unwrap_or(&snapshot.http_hosts.fallback);
    let mut candidates = Vec::new();
    let mut matches = Vec::new();
    for (name, route) in &snapshot.config.routes {
        let mut reasons = Vec::new();
        let selected = bucket.routes.iter().find(|route| &route.name == name);
        if selected.is_none() {
            let host_matches = route.hosts.is_empty()
                || route
                    .hosts
                    .iter()
                    .any(|pattern| host_matches_pattern(&host, pattern));
            reasons.push(if host_matches {
                "host: shadowed by a more-specific host bucket".to_owned()
            } else {
                format!("host: {host} does not match {:?}", route.hosts)
            });
        }
        if !route.paths.is_empty()
            && !route
                .paths
                .iter()
                .any(|pattern| path_rank(pattern, &path).is_some())
        {
            reasons.push(format!("path: {path} does not match {:?}", route.paths));
        }
        if !route.methods.is_empty()
            && !route
                .methods
                .iter()
                .any(|allowed| allowed == method.as_str())
        {
            reasons.push(format!("method: {method} not in {:?}", route.methods));
        }
        for (name, predicate) in &route.headers {
            if !header_matches(
                predicate,
                headers.get(&name.to_ascii_lowercase()).map(String::as_str),
            ) {
                reasons.push(format!("header: {name} predicate not satisfied"));
            }
        }
        if reasons.is_empty()
            && let Some(route) = selected
        {
            matches.push(route);
        }
        candidates.push(json!({"route": name, "priority": route.priority, "matched": reasons.is_empty(), "rejections": reasons}));
    }
    // The proxy considers every matching path alternative in this host bucket.
    let winner = matches.into_iter().max_by_key(|route| route.priority);
    let mut report = json!({
        "ok": true, "source": origin, "host": host, "method": method.as_str(),
        "raw_path": request.path, "normalized_path": path,
        "host_bucket": bucket.host_pattern, "candidates": candidates,
        "matched_route": Value::Null, "priority": Value::Null, "rewritten_path": path,
        "middleware": Value::Null, "service": Value::Null, "mirror": Value::Null,
        "slot_weights": {}, "effective_slot": Value::Null, "upstreams": [],
        "selection_note": "No route matched."
    });
    for candidate in report["candidates"].as_array_mut().into_iter().flatten() {
        if candidate["matched"] == true
            && winner.is_none_or(|route| candidate["route"] != route.name)
        {
            candidate["matched"] = json!(false);
            candidate["rejections"] =
                json!(["selection: shadowed by a higher-priority route or route-name tie break"]);
        }
    }
    if let Some(route) = winner {
        report["matched_route"] = json!(route.name);
        report["priority"] = json!(route.priority);
        report["rewritten_path"] = json!(rewrite(&path, route.rewrite.as_ref()));
        report["middleware"] = json!({
            "cidr": route.ip_filter, "rate_limit": route.rate_limit,
            "jwt": route.jwt_auth.is_some(), "oidc": route.oidc.as_ref().is_some_and(|c| c.enabled),
            "max_body_bytes": route.max_body_bytes,
            "effective_max_body_bytes": if route.max_body_bytes == 0 { json!("unlimited") } else { json!(route.max_body_bytes) },
            "forward_auth": route.forward_auth,
            "security_headers": route.security_headers, "cors": route.cors, "retry": route.retry,
            "compression": route.compression.as_ref().or(snapshot.compression.as_ref()),
            "mirror": route.mirror,
            "request_headers": route.request_headers, "response_headers": route.response_headers
        });
        report["mirror"] = json!(route.mirror);
        report["service"] = json!(route.service);
        report["respond"] = json!(route.respond);
        report["redirect"] = json!(route.redirect);
        report["file_server"] = json!(route.file_server);
        if let Some(service) = snapshot.services.get(&route.service) {
            report["preserve_host"] = json!(service.preserve_host);
            report["upstream_host"] = json!(service.upstream_host);
            explain_slots(&mut report, service, request, &headers)?;
        } else {
            report["service"] = Value::Null;
            report["selection_note"] = json!(if route.file_server.is_some() {
                "Edge-local static file server; no upstream selected."
            } else {
                "Edge-local action; no upstream selected."
            });
        }
    }
    if let Some(client_ip) = request.client_ip {
        let (registry, warnings) = build_offline_registry(&snapshot.config);
        let global = eval_filter(&registry, snapshot.global_ip_filter.as_ref(), client_ip);
        let route_eval =
            winner.map(|route| eval_filter(&registry, route.ip_filter.as_ref(), client_ip));
        report["ip_filter"] = json!({
            "client_ip": client_ip.to_string(),
            "ip_filter_use_forwarded_ip": snapshot.ip_filter_use_forwarded_ip,
            "global": global,
            "route": route_eval,
            "warnings": warnings,
        });
    }
    Ok(report)
}

fn eval_filter(
    registry: &IpListRegistry,
    filter: Option<&IpFilterConfig>,
    client_ip: std::net::IpAddr,
) -> Value {
    match filter {
        None => json!({ "configured": false, "allowed": true, "denied_by": Value::Null }),
        Some(filter) => {
            let denied_by = registry.matches_filter(filter, client_ip);
            json!({
                "configured": true,
                "allowed": denied_by.is_none(),
                "denied_by": denied_by,
            })
        }
    }
}

fn build_offline_registry(config: &VaelwayConfig) -> (IpListRegistry, Vec<String>) {
    let registry = IpListRegistry::new();
    let mut warnings = Vec::new();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let dir = config.state_dir.join("ip_lists");

    for (name, list_cfg) in &config.ip_lists {
        load_offline_list_entry(&registry, &dir, name, list_cfg, now, &mut warnings);
    }

    (registry, warnings)
}

fn load_offline_list_entry(
    registry: &IpListRegistry,
    dir: &std::path::Path,
    name: &str,
    list_cfg: &IpListConfig,
    now: i64,
    warnings: &mut Vec<String>,
) {
    match list_cfg {
        IpListConfig::Inline {
            cidrs,
            allow_catch_all,
        } => {
            registry.upsert_list(
                name,
                IpListSourceKind::Inline,
                cidrs.len().max(1),
                *allow_catch_all,
            );
            if let Err(err) = registry.update_compiled(name, cidrs, None, now) {
                warnings.push(format!("ip_lists.{name}: {err}"));
            }
        }
        IpListConfig::File {
            path,
            max_entries,
            min_entries,
            allow_catch_all,
            ..
        } => {
            registry.upsert_list(name, IpListSourceKind::File, *max_entries, *allow_catch_all);
            match std::fs::read_to_string(path) {
                Ok(text) => match parse_ip_list_text(&text, *max_entries, *allow_catch_all) {
                    Ok(cidrs) => {
                        if cidrs.len() < *min_entries {
                            warnings.push(format!(
                                "ip_lists.{name}: {} entries below min_entries ({min_entries})",
                                cidrs.len()
                            ));
                        } else if let Err(err) = registry.update_compiled(name, &cidrs, None, now) {
                            warnings.push(format!("ip_lists.{name}: {err}"));
                        }
                    }
                    Err(err) => warnings.push(format!("ip_lists.{name}: {err}")),
                },
                Err(err) => {
                    warnings.push(format!(
                        "ip_lists.{name}: cannot read {}: {err}",
                        path.display()
                    ));
                }
            }
        }
        IpListConfig::Http {
            url,
            max_entries,
            min_entries,
            allow_catch_all,
            ..
        } => {
            registry.upsert_list(name, IpListSourceKind::Http, *max_entries, *allow_catch_all);
            let lkg_path = dir.join(format!("{name}.lkg.json"));
            match std::fs::read(&lkg_path) {
                Ok(bytes) => match serde_json::from_slice::<LkgFeedFile>(&bytes) {
                    Ok(lkg) => {
                        if lkg.url.as_ref().is_some_and(|cached_url| cached_url != url) {
                            warnings
                                .push(format!("ip_lists.{name}: LKG belongs to a different URL"));
                        } else if lkg.cidrs.len() < *min_entries {
                            warnings.push(format!(
                                "ip_lists.{name}: LKG below min_entries ({min_entries})"
                            ));
                        } else if let Err(err) =
                            registry.update_compiled(name, &lkg.cidrs, lkg.etag, lkg.fetched_at)
                        {
                            warnings.push(format!("ip_lists.{name}: {err}"));
                        }
                    }
                    Err(err) => warnings.push(format!(
                        "ip_lists.{name}: invalid LKG {}: {err}",
                        lkg_path.display()
                    )),
                },
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => warnings.push(format!(
                    "ip_lists.{name}: cannot read LKG {}: {err}",
                    lkg_path.display()
                )),
            }
        }
        IpListConfig::Api {
            max_entries,
            allow_catch_all,
            ..
        } => {
            registry.upsert_list(name, IpListSourceKind::Api, *max_entries, *allow_catch_all);
            load_offline_api_snapshot(registry, dir, name, now, warnings);
        }
    }
}

fn load_offline_api_snapshot(
    registry: &IpListRegistry,
    dir: &std::path::Path,
    name: &str,
    now: i64,
    warnings: &mut Vec<String>,
) {
    let api_path = dir.join(format!("{name}.api.json"));
    match std::fs::read(&api_path) {
        Ok(bytes) => match serde_json::from_slice::<ApiBanFile>(&bytes) {
            Ok(file) => {
                for entry in file.entries {
                    if entry.expires_at.is_some_and(|exp| exp <= now) {
                        continue;
                    }
                    if let Err(err) = registry.add_api_entry(name, entry) {
                        warnings.push(format!("ip_lists.{name}: {err}"));
                        break;
                    }
                }
            }
            Err(err) => warnings.push(format!(
                "ip_lists.{name}: invalid API snapshot {}: {err}",
                api_path.display()
            )),
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => warnings.push(format!(
            "ip_lists.{name}: cannot read API snapshot {}: {err}",
            api_path.display()
        )),
    }
}

fn explain_slots(
    report: &mut Value,
    service: &CompiledService,
    request: &Explain,
    headers: &BTreeMap<String, String>,
) -> Result<()> {
    let pinning = service.slot_pinning.as_ref();
    let header_pin = pinning
        .and_then(|pin| pin.header.as_ref())
        .and_then(|name| headers.get(&name.to_ascii_lowercase()))
        .filter(|slot| service.slots.contains_key(*slot));
    let cookie_pin = pinning
        .and_then(|pin| pin.cookie.as_ref())
        .and_then(|name| {
            headers.get("cookie")?.split(';').find_map(|cookie| {
                let (key, value) = cookie.trim().split_once('=')?;
                (key == name && service.slots.contains_key(value)).then(|| value.to_owned())
            })
        });
    let pin = request
        .slot_pin
        .as_ref()
        .or(header_pin)
        .or(cookie_pin.as_ref());
    if let Some(pin) = pin {
        ensure!(
            service.slots.contains_key(pin),
            "unknown slot pin {pin:?} for {}",
            service.name
        );
    }
    let weighted: Vec<_> = service
        .slots
        .values()
        .filter(|slot| slot.weight > 0)
        .collect();
    let effective = pin
        .cloned()
        .or_else(|| (weighted.len() == 1).then(|| weighted[0].name.clone()));
    report["slot_weights"] = json!(
        service
            .slots
            .iter()
            .map(|(name, slot)| (name, slot.weight))
            .collect::<BTreeMap<_, _>>()
    );
    report["effective_slot"] = json!(effective);
    report["upstreams"] = json!(
        service
            .slots
            .iter()
            .map(|(name, slot)| (
                name,
                slot.upstreams
                    .iter()
                    .map(|upstream| &upstream.address)
                    .collect::<Vec<_>>()
            ))
            .collect::<BTreeMap<_, _>>()
    );
    report["selection_note"] = json!(if pin.is_some() {
        "Pinned slot; live health eligibility is not evaluated by this dry run."
    } else if effective.is_some() {
        "Only weighted slot; live health eligibility is not evaluated by this dry run."
    } else {
        "Weighted selection depends on the runtime request counter and health; no deterministic effective slot."
    });
    Ok(())
}

fn header_matches(rule: &HeaderMatch, value: Option<&str>) -> bool {
    match rule {
        HeaderMatch::Exact(expected) => value == Some(expected),
        HeaderMatch::Rule {
            exact,
            prefix,
            present,
        } => {
            present.is_none_or(|present| present == value.is_some())
                && exact
                    .as_ref()
                    .is_none_or(|expected| value == Some(expected))
                && prefix
                    .as_ref()
                    .is_none_or(|prefix| value.is_some_and(|value| value.starts_with(prefix)))
        }
    }
}

// Match matchit's segment grammar, including parameter suffixes and escaped braces.
fn path_rank(pattern: &str, path: &str) -> Option<Vec<usize>> {
    let mut input = path.split('/');
    let mut rank = Vec::new();
    for part in pattern.split('/') {
        let segment = input.next()?;
        if part.starts_with("{*") && part.ends_with('}') {
            return (!segment.is_empty()).then(|| {
                rank.push(0);
                rank
            });
        }
        let escaped = part.replace("{{", "\u{1}").replace("}}", "\u{2}");
        if let Some(start) = escaped.find('{') {
            let end = escaped.find('}')?;
            let prefix = &escaped[..start];
            let suffix = &escaped[end + 1..];
            if !segment.starts_with(prefix)
                || !segment.ends_with(suffix)
                || segment.len() <= prefix.len() + suffix.len()
            {
                return None;
            }
            rank.push(1 + prefix.len() + suffix.len());
        } else {
            if escaped.replace('\u{1}', "{").replace('\u{2}', "}") != segment {
                return None;
            }
            rank.push(usize::MAX);
        }
    }
    input.next().is_none().then_some(rank)
}

fn rewrite(path: &str, rule: Option<&PathRewriteConfig>) -> String {
    let mut path = path.to_owned();
    if let Some(rule) = rule {
        if let Some(prefix) = &rule.strip_prefix
            && (path == *prefix
                || path
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/')))
        {
            path.drain(..prefix.len());
        }
        if let Some(prefix) = &rule.add_prefix {
            path = format!(
                "{}/{}",
                prefix.trim_end_matches('/'),
                path.trim_start_matches('/')
            );
        }
        if let Some(replacement) = &rule.replace_path {
            path.clone_from(replacement);
        }
    }
    normalize_http_path(&path)
}
