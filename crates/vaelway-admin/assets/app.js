const TOKEN_KEY = "vaelway.admin.token";
const tabs = [...document.querySelectorAll("[role='tab']")];
const panels = {
  overview: document.querySelector("#panel-overview"),
  deployments: document.querySelector("#panel-deployments"),
  routes: document.querySelector("#panel-routes"),
  certs: document.querySelector("#panel-certs"),
  audit: document.querySelector("#panel-audit"),
};
const flash = document.querySelector("#flash");
const tokenDialog = document.querySelector("#token-dialog");
const loginDialog = document.querySelector("#login-dialog");
let authMethods = {};
let authenticated = false;
const confirmDialog = document.querySelector("#confirm-dialog");
let pollTimer = 0;
let lastRequests = null;
let lastPollAt = 0;
let confirmResolve = null;

function token() {
  return sessionStorage.getItem(TOKEN_KEY) || "";
}

function setToken(value) {
  if (value) sessionStorage.setItem(TOKEN_KEY, value);
  else sessionStorage.removeItem(TOKEN_KEY);
}

function showFlash(message) {
  flash.textContent = message || "";
}

async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  headers.set("accept", "application/json");
  if (options.body !== undefined) headers.set("content-type", "application/json");
  const bearer = token();
  if (bearer) headers.set("authorization", `Bearer ${bearer}`);
  if (["POST", "PUT", "DELETE", "PATCH"].includes(options.method)) {
    headers.set("X-Vaelway-Requested-With", "dashboard");
  }
  const response = await fetch(path, {
    credentials: "same-origin",
    method: options.method || "GET",
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });
  if (response.status === 401) {
    if (path !== "/api/v1/auth/login") {
      authenticated = false;
      document.querySelector("#identity").hidden = true;
      document.querySelector("#sign-out").hidden = true;
      openSignIn();
    }
    const error = new Error("authentication required");
    error.status = 401;
    throw error;
  }
  const text = await response.text();
  const data = text ? JSON.parse(text) : null;
  if (!response.ok) {
    const message = data && data.error ? data.error.message : response.statusText;
    const error = new Error(message || "request failed");
    error.status = response.status;
    throw error;
  }
  return data;
}

function openTokenDialog() {
  loginDialog.close();
  document.querySelector("#token-input").value = "";
  if (!tokenDialog.open) tokenDialog.showModal();
}

function openSignIn() {
  if (tokenDialog.open || loginDialog.open) return;
  if (authMethods.password) loginDialog.showModal();
  else openTokenDialog();
}

async function discoverAuth() {
  const info = await api("/api/v1/auth/me");
  authMethods = info.methods;
  authenticated = info.authenticated;
  const identity = document.querySelector("#identity");
  identity.textContent = info.actor ? info.actor.id : "";
  identity.hidden = !authenticated;
  document.querySelector("#sign-out").hidden = info.actor?.auth_kind !== "session";
  document.querySelector("#login-token").hidden = !(authMethods.bearer || authMethods.jwt);
  if (!authenticated) openSignIn();
}

function selectTab(id) {
  for (const tab of tabs) {
    const selected = tab.id === id;
    tab.setAttribute("aria-selected", selected ? "true" : "false");
    tab.tabIndex = selected ? 0 : -1;
  }
  panels.overview.hidden = id !== "tab-overview";
  panels.deployments.hidden = id !== "tab-deployments";
  panels.routes.hidden = id !== "tab-routes";
  panels.certs.hidden = id !== "tab-certs";
  panels.audit.hidden = id !== "tab-audit";
}

function card(label, value) {
  const el = document.createElement("article");
  el.className = "card";
  const name = document.createElement("span");
  name.textContent = label;
  const strong = document.createElement("strong");
  strong.textContent = value;
  el.append(name, strong);
  return el;
}

function pill(text, kind) {
  const el = document.createElement("span");
  el.className = `pill ${kind || ""}`.trim();
  el.textContent = text;
  return el;
}

function clear(node) {
  node.replaceChildren();
}

function fmt(value) {
  if (value === undefined || value === null || Number.isNaN(value)) return "—";
  return String(value);
}

function weightBar(weights) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 100 8");
  svg.setAttribute("class", "weight-bar");
  svg.setAttribute("role", "img");
  const entries = Object.entries(weights || {});
  const total = entries.reduce((sum, [, weight]) => sum + Number(weight || 0), 0) || 1;
  svg.setAttribute("aria-label", entries.map(([name, weight]) => `${name} ${weight}`).join(", "));
  let x = 0;
  for (const [name, weight] of entries) {
    const width = (Number(weight) / total) * 100;
    const rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    rect.setAttribute("x", String(x));
    rect.setAttribute("y", "0");
    rect.setAttribute("width", String(width));
    rect.setAttribute("height", "8");
    rect.setAttribute("class", `slot-fill slot-${name}`);
    svg.append(rect);
    x += width;
  }
  return svg;
}

function expiryMeter(days) {
  const wrap = document.createElement("div");
  const clamped = Math.max(0, Math.min(100, Number(days)));
  const bucket = Math.round(clamped / 5) * 5;
  const kind = days < 7 ? "crit" : days < 30 ? "warn" : "";
  wrap.className = `meter ${kind}`.trim();
  const span = document.createElement("span");
  span.className = `pct-${bucket}`;
  wrap.append(span);
  return wrap;
}

async function confirmAction(title, message, confirmLabel) {
  document.querySelector("#confirm-title").textContent = title;
  document.querySelector("#confirm-message").textContent = message;
  document.querySelector("#confirm-ok").textContent = confirmLabel;
  document.querySelector("#confirm-reason").value = "";
  confirmDialog.showModal();
  return new Promise((resolve) => {
    confirmResolve = resolve;
  });
}

async function refresh() {
  if (!authenticated) return;
  const statusNode = document.querySelector("#connection-status");
  try {
    const [status, summary, routes, services, tcp, deployments, certs, revisions, audit] = await Promise.all([
      api("/api/v1/status"),
      api("/api/v1/metrics/summary"),
      api("/api/v1/routes"),
      api("/api/v1/services"),
      api("/api/v1/tcp-services"),
      api("/api/v1/deployments"),
      api("/api/v1/certs"),
      api("/api/v1/revisions?limit=50"),
      api("/api/v1/audit?limit=50"),
    ]);
    const now = Date.now();
    const rps = lastRequests === null || !lastPollAt ? 0 : Math.max(0, (summary.total_requests - lastRequests) / ((now - lastPollAt) / 1000));
    lastRequests = summary.total_requests;
    lastPollAt = now;
    renderOverview(status, summary, rps);
    renderRoutes(routes, tcp, services);
    renderDeployments(deployments, services);
    renderCerts(certs);
    renderAudit(revisions, audit);
    statusNode.textContent = `rev ${status.revision_id || "none"}`;
    statusNode.className = "status-pill ok";
  } catch (error) {
    statusNode.textContent = error.status === 401 ? "Sign in required" : "Degraded";
    statusNode.className = error.status === 401 ? "status-pill warn" : "status-pill crit";
    if (error.status !== 401) showFlash(error.message);
  }
}

function renderOverview(status, summary, rps) {
  const cards = document.querySelector("#overview-cards");
  clear(cards);
  cards.append(
    card("Listeners", fmt((status.listeners || []).length)),
    card("RPS", rps.toFixed(2)),
    card("2xx", fmt(summary.status_2xx)),
    card("4xx", fmt(summary.status_4xx)),
    card("5xx", fmt(summary.status_5xx)),
    card("p50 ms", fmt(summary.latency_p50_ms)),
    card("p95 ms", fmt(summary.latency_p95_ms)),
    card("p99 ms", fmt(summary.latency_p99_ms)),
    card("Connections", fmt(summary.active_connections)),
    card("Version", fmt(status.version)),
    card("Uptime", `${fmt(status.uptime_secs)}s`),
    card("Revision", fmt(status.revision_id)),
  );
  const listeners = document.querySelector("#overview-listeners");
  clear(listeners);
  for (const listener of status.listeners || []) {
    const row = document.createElement("article");
    row.className = "panel";
    const title = document.createElement("strong");
    title.textContent = `${listener.name} ${listener.bind}`;
    row.append(title, pill(listener.listening ? "listening" : "down", listener.listening ? "ok" : "crit"), pill(listener.protocol || "tcp"));
    listeners.append(row);
  }
  const providers = document.querySelector("#overview-providers");
  clear(providers);
  for (const provider of status.provider_health || []) {
    const kind = provider.healthy ? "ok" : provider.degraded ? "warn" : "crit";
    providers.append(pill(`${provider.name}: ${provider.healthy ? "healthy" : "unhealthy"}`, kind));
  }
}

function renderRoutes(routes, tcp, services) {
  const body = document.querySelector("#routes-body");
  clear(body);
  for (const route of routes || []) {
    const tr = document.createElement("tr");
    for (const value of [route.name, (route.hosts || []).join(", "), (route.paths || []).join(", "), (route.methods || []).join(", ") || "any", route.service]) {
      const td = document.createElement("td");
      td.textContent = value || "—";
      tr.append(td);
    }
    body.append(tr);
  }
  const tcpBody = document.querySelector("#tcp-body");
  clear(tcpBody);
  for (const service of tcp || []) {
    const tr = document.createElement("tr");
    const upstreams = (service.upstreams || []).map((item) => item.address).join(", ");
    for (const value of [service.name, service.mode, service.listener, upstreams]) {
      const td = document.createElement("td");
      td.textContent = value || "—";
      tr.append(td);
    }
    tcpBody.append(tr);
  }
  const health = document.querySelector("#upstream-health");
  clear(health);
  for (const service of services.upstream_health || []) {
    const panel = document.createElement("article");
    panel.className = "panel";
    const title = document.createElement("strong");
    title.textContent = service.name;
    panel.append(title, pill(service.protocol || "http"), pill(service.lb || "lb"));
    for (const slot of service.slots || []) {
      const line = document.createElement("div");
      line.append(pill(`${slot.name} ${slot.weight}%`));
      for (const upstream of slot.upstreams || []) {
        const kind = upstream.circuit_state === "open" ? "crit" : upstream.circuit_state === "half_open" ? "warn" : upstream.healthy ? "ok" : "crit";
        line.append(pill(`${upstream.address} ${upstream.circuit_state || "closed"}`, kind));
      }
      panel.append(line);
    }
    health.append(panel);
  }
}

function renderDeployments(deployments, services) {
  const list = document.querySelector("#deployment-list");
  clear(list);
  const healthByService = new Map((services.upstream_health || []).map((item) => [item.name, item]));
  for (const deployment of deployments || []) {
    const panel = document.createElement("article");
    panel.className = "panel";
    const title = document.createElement("h3");
    title.textContent = deployment.service;
    panel.append(title, pill(deployment.state || "unconfigured"), weightBar(deployment.weights));
    const health = healthByService.get(deployment.service);
    for (const [slot, weight] of Object.entries(deployment.weights || {})) {
      const slotHealth = health && (health.slots || []).find((item) => item.name === slot);
      const healthy = slotHealth ? (slotHealth.upstreams || []).every((item) => item.healthy) : null;
      panel.append(pill(`${slot} ${weight}`, healthy === false ? "crit" : "ok"));
    }
    if (deployment.watch) {
      panel.append(pill(`watch until ${deployment.watch.watch_until || "active"}`, "warn"));
    }
    const form = document.createElement("form");
    form.className = "inline-form";
    const slotInput = document.createElement("input");
    slotInput.name = "slot";
    slotInput.placeholder = "slot";
    slotInput.required = true;
    const weightInput = document.createElement("input");
    weightInput.name = "weight";
    weightInput.type = "number";
    weightInput.min = "0";
    weightInput.max = "100";
    weightInput.placeholder = "canary %";
    const shift = document.createElement("button");
    shift.type = "submit";
    shift.textContent = "Shift";
    const promote = document.createElement("button");
    promote.type = "button";
    promote.textContent = "Promote";
    const rollback = document.createElement("button");
    rollback.type = "button";
    rollback.textContent = "Rollback";
    form.append(slotInput, weightInput, shift);
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const slot = slotInput.value.trim();
      const weight = Number(weightInput.value);
      const weights = { ...(deployment.weights || {}) };
      weights[slot] = weight;
      const rest = Object.entries(weights).filter(([name]) => name !== slot);
      const used = rest.reduce((sum, [, value]) => sum + Number(value), 0);
      if (used + weight !== 100 && rest.length === 1) weights[rest[0][0]] = 100 - weight;
      shiftWeights(deployment.service, weights);
    });
    promote.addEventListener("click", () => promoteSlot(deployment.service, slotInput.value.trim()));
    rollback.addEventListener("click", () => rollbackService(deployment.service));
    panel.append(form, promote, rollback);
    list.append(panel);
  }
}

async function shiftWeights(service, weights) {
  const reason = await confirmAction("Shift weights", `Shift ${service} to the entered canary weights?`, "Shift");
  if (reason === null) return;
  try {
    await api(`/api/v1/deployments/${encodeURIComponent(service)}/shift`, {
      method: "POST",
      body: { weights, force: false, reason },
    });
    showFlash(`Shifted ${service}`);
    await refresh();
  } catch (error) {
    showFlash(error.message);
  }
}

async function promoteSlot(service, slot) {
  if (!slot) {
    showFlash("Enter a slot name before promoting.");
    return;
  }
  const reason = await confirmAction("Promote slot", `Promote ${slot} on ${service} to 100%?`, "Promote");
  if (reason === null) return;
  try {
    await api(`/api/v1/deployments/${encodeURIComponent(service)}/promote`, {
      method: "POST",
      body: { slot, force: false, reason },
    });
    showFlash(`Promoted ${service}/${slot}`);
    await refresh();
  } catch (error) {
    showFlash(error.message);
  }
}

async function rollbackService(service) {
  const reason = await confirmAction("Rollback service", `Rollback ${service} to the previous stable weights?`, "Rollback");
  if (reason === null) return;
  try {
    await api(`/api/v1/deployments/${encodeURIComponent(service)}/rollback`, {
      method: "POST",
      body: { reason },
    });
    showFlash(`Rolled back ${service}`);
    await refresh();
  } catch (error) {
    showFlash(error.message);
  }
}

function renderCerts(certs) {
  const list = document.querySelector("#cert-list");
  clear(list);
  for (const cert of certs || []) {
    const panel = document.createElement("article");
    panel.className = "panel";
    const title = document.createElement("strong");
    title.textContent = (cert.domains || []).join(", ") || cert.id;
    const days = Number(cert.days_remaining);
    const kind = days < 7 ? "crit" : days < 30 ? "warn" : "ok";
    panel.append(title, pill(cert.source || "cert"), pill(cert.issuer || "issuer"), pill(`${fmt(days)}d`, kind), expiryMeter(days));
    list.append(panel);
  }
}

function renderAudit(revisions, audit) {
  const badge = document.querySelector("#chain-badge");
  badge.textContent = audit.chain_valid ? "Verified" : "Tampered";
  badge.className = audit.chain_valid ? "status-pill ok" : "status-pill crit";
  const revisionList = document.querySelector("#revision-list");
  clear(revisionList);
  for (const revision of revisions || []) {
    const item = document.createElement("li");
    item.className = "panel";
    const title = document.createElement("strong");
    title.textContent = `${revision.revision_id} · ${revision.kind}`;
    const meta = document.createElement("span");
    meta.className = "muted";
    meta.textContent = `${revision.actor || ""} ${revision.reason || ""}`.trim();
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = "Rollback config";
    button.addEventListener("click", () => rollbackRevision(revision.revision_id));
    item.append(title, meta, button);
    revisionList.append(item);
  }
  const auditList = document.querySelector("#audit-list");
  clear(auditList);
  for (const record of audit.records || []) {
    const item = document.createElement("li");
    item.className = "panel";
    const title = document.createElement("strong");
    title.textContent = record.name || "audit";
    item.append(title, pill(record.outcome || "ok", record.outcome === "ok" ? "ok" : "warn"));
    auditList.append(item);
  }
}

async function rollbackRevision(revisionId) {
  const reason = await confirmAction("Rollback revision", `Restore whole config from ${revisionId}?`, "Rollback");
  if (reason === null) return;
  try {
    await api(`/api/v1/revisions/${encodeURIComponent(revisionId)}/rollback`, {
      method: "POST",
      body: { reason },
    });
    showFlash(`Restored ${revisionId}`);
    await refresh();
  } catch (error) {
    showFlash(error.message);
  }
}

document.querySelector("#token-button").addEventListener("click", openTokenDialog);
document.querySelector("#token-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  setToken(document.querySelector("#token-input").value.trim());
  document.querySelector("#token-input").value = "";
  tokenDialog.close();
  await discoverAuth();
  await refresh();
});
document.querySelector("#token-clear").addEventListener("click", async () => {
  setToken("");
  tokenDialog.close();
  await discoverAuth();
  await refresh();
});
document.querySelector("#login-token").addEventListener("click", openTokenDialog);
document.querySelector("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const error = document.querySelector("#login-error");
  const submit = form.querySelector("button[type=submit]");
  error.textContent = "";
  submit.disabled = true;
  try {
    setToken("");
    await api("/api/v1/auth/login", {
      method: "POST",
      body: { username: form.elements.username.value, password: form.elements.password.value },
    });
    form.reset();
    loginDialog.close();
    await discoverAuth();
    await refresh();
  } catch (failure) {
    error.textContent = failure.status === 401 ? "Invalid username or password." : failure.message;
  } finally {
    form.elements.password.value = "";
    submit.disabled = false;
  }
});
document.querySelector("#sign-out").addEventListener("click", async () => {
  try {
    await api("/api/v1/auth/logout", { method: "POST", body: {} });
    authenticated = false;
    for (const id of ["overview-cards", "overview-listeners", "overview-providers",
      "routes-body", "tcp-body", "upstream-health", "deployment-list",
      "cert-list", "revision-list", "audit-list"]) {
      clear(document.getElementById(id));
    }
    lastRequests = null;
    lastPollAt = 0;
    await discoverAuth();
    selectTab("tab-overview");
  } catch (error) {
    showFlash(error.message);
  }
});
document.querySelector("#confirm-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const reason = document.querySelector("#confirm-reason").value.trim();
  confirmDialog.close();
  if (confirmResolve) confirmResolve(reason);
  confirmResolve = null;
});
document.querySelector("#confirm-cancel").addEventListener("click", () => {
  confirmDialog.close();
  if (confirmResolve) confirmResolve(null);
  confirmResolve = null;
});
document.querySelector("#reload-config").addEventListener("click", async () => {
  try {
    const result = await api("/api/v1/config/reload", { method: "POST", body: {} });
    showFlash(`Reloaded ${result.revision_id}`);
    await refresh();
  } catch (error) {
    showFlash(error.message);
  }
});
document.querySelector("#renew-certs").addEventListener("click", async () => {
  try {
    await api("/api/v1/certs/renew", { method: "POST", body: { force: false } });
    showFlash("Renewal check finished");
    await refresh();
  } catch (error) {
    showFlash(error.message);
  }
});
document.querySelector("#renew-force").addEventListener("click", async () => {
  try {
    await api("/api/v1/certs/renew", { method: "POST", body: { force: true } });
    showFlash("Forced renewal finished");
    await refresh();
  } catch (error) {
    showFlash(error.message);
  }
});
document.querySelector("#self-signed-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = new FormData(event.currentTarget);
  const domains = String(data.get("domains") || "").split(",").map((item) => item.trim()).filter(Boolean);
  try {
    await api("/api/v1/certs/self-signed", {
      method: "POST",
      body: { domains, days: Number(data.get("days") || 90) },
    });
    showFlash("Self-signed certificate generated");
    await refresh();
  } catch (error) {
    showFlash(error.message);
  }
});

for (const tab of tabs) {
  tab.addEventListener("click", () => selectTab(tab.id));
  tab.addEventListener("keydown", (event) => {
    const index = tabs.indexOf(tab);
    if (event.key === "ArrowRight") {
      event.preventDefault();
      const next = tabs[(index + 1) % tabs.length];
      next.focus();
      selectTab(next.id);
    }
    if (event.key === "ArrowLeft") {
      event.preventDefault();
      const next = tabs[(index - 1 + tabs.length) % tabs.length];
      next.focus();
      selectTab(next.id);
    }
  });
}

selectTab("tab-overview");
discoverAuth().then(refresh).catch((error) => showFlash(error.message));
pollTimer = window.setInterval(refresh, 5000);
void pollTimer;
