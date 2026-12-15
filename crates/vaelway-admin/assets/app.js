const TOKEN_KEY = "vaelway.admin.token";
const DEFAULT_THEME = "graphite-copper";
const LIGHT_THEMES = [
  "porcelain-copper",
  "alabaster-amethyst",
  "high-contrast-light",
  "spring-blossom",
  "summer-solstice",
  "storybook-chronicle",
];
const THEMES = [
  ...LIGHT_THEMES,
  DEFAULT_THEME,
  "obsidian-forge",
  "shades-of-jade",
  "obsidian-silver",
  "system",
  "obsidian-amethyst",
  "high-contrast-dark",
  "winter-yuletide",
  "autumn-harvest",
  "hd2d-chronicle",
  "starforge-hud",
];
const colorPreference = matchMedia("(prefers-color-scheme: dark)");
let theme = DEFAULT_THEME;
try {
  theme = localStorage.getItem("vael-theme") || DEFAULT_THEME;
  if (theme === "porcelain-light") {
    theme = "porcelain-copper";
    localStorage.setItem("vael-theme", theme);
  }
} catch {
  /* Storage may be disabled. */
}
function applyTheme() {
  if (!THEMES.includes(theme)) theme = DEFAULT_THEME;
  const selected =
    theme === "system"
      ? colorPreference.matches
        ? DEFAULT_THEME
        : "porcelain-copper"
      : theme;
  document.documentElement.setAttribute("data-vael-theme", selected);
  document.documentElement.setAttribute(
    "data-theme",
    LIGHT_THEMES.includes(selected) ? "light" : "dark",
  );
  const select = document.querySelector("#theme-select");
  if (select) select.value = theme;
}
// Synchronous, external head script applies the saved theme before first paint.
// Dashboard initialization waits for its DOM; CSP never needs inline code.
applyTheme();
document.addEventListener("DOMContentLoaded", () => {
  const themeSelect = document.querySelector("#theme-select");
  themeSelect.value = theme;
  themeSelect.addEventListener("change", () => {
    theme = themeSelect.value;
    try {
      localStorage.setItem("vael-theme", theme);
    } catch {
      /* Theme still works without storage. */
    }
    applyTheme();
  });
  colorPreference.addEventListener("change", applyTheme);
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
  let authEpoch = 0;
  const confirmDialog = document.querySelector("#confirm-dialog");
  let pollTimer = 0;
  let lastRequests = null;
  let lastPollAt = 0;
  let confirmResolve = null;
  let paused = false;
  let refreshing = false;
  let mutationBusy = false;
  let routeSnapshot = null;
  let auditSnapshot = null;
  let revisionsSnapshot = [];
  let auditCursor = null;
  let stageService = "";
  const resourceDialog = document.querySelector("#resource-dialog");
  const stageDialog = document.querySelector("#stage-dialog");
  const detailDialog = document.querySelector("#detail-dialog");

  function token() {
    try {
      return sessionStorage.getItem(TOKEN_KEY) || "";
    } catch {
      return memoryToken;
    }
  }

  let memoryToken = "";
  function setToken(value) {
    memoryToken = value;
    try {
      if (value) sessionStorage.setItem(TOKEN_KEY, value);
      else sessionStorage.removeItem(TOKEN_KEY);
    } catch {
      /* Use memory when session storage is unavailable. */
    }
  }

  function showFlash(message) {
    flash.textContent = message || "";
  }

  async function api(path, options = {}) {
    const mutating = ["POST", "PUT", "DELETE", "PATCH"].includes(
      options.method,
    );
    if (mutating && mutationBusy)
      throw new Error(
        "A change is already in progress. Wait for it to finish.",
      );
    if (mutating) mutationBusy = true;
    try {
      const headers = new Headers(options.headers || {});
      headers.set("accept", "application/json");
      if (options.body !== undefined)
        headers.set("content-type", "application/json");
      const bearer = token();
      if (bearer) headers.set("authorization", `Bearer ${bearer}`);
      if (["POST", "PUT", "DELETE", "PATCH"].includes(options.method)) {
        headers.set("X-Vaelway-Requested-With", "dashboard");
      }
      const response = await fetch(path, {
        credentials: "same-origin",
        method: options.method || "GET",
        headers,
        body:
          options.body === undefined ? undefined : JSON.stringify(options.body),
      });
      if (response.status === 401) {
        if (path !== "/api/v1/auth/login") {
          authenticated = false;
          authEpoch += 1;
          document.querySelector("#identity").hidden = true;
          document.querySelector("#sign-out").hidden = true;
          document.querySelector("#token-button").hidden = !(
            authMethods.password ||
            authMethods.bearer ||
            authMethods.jwt ||
            authMethods.oidc
          );
          openSignIn();
        }
        const error = new Error("authentication required");
        error.status = 401;
        throw error;
      }
      const text = await response.text();
      let data = null;
      try {
        data = text ? JSON.parse(text) : null;
      } catch {
        throw new Error(
          `Unexpected response (${response.status}). Refresh or check the Admin API.`,
        );
      }
      if (!response.ok) {
        const message =
          data && data.error ? data.error.message : response.statusText;
        const error = new Error(message || "request failed");
        error.status = response.status;
        throw error;
      }
      return options.withEtag
        ? { data, etag: response.headers.get("etag") }
        : data;
    } finally {
      if (mutating) mutationBusy = false;
    }
  }

  function openTokenDialog() {
    loginDialog.close();
    document.querySelector("#token-input").value = "";
    if (!tokenDialog.open) tokenDialog.showModal();
  }

  function ensureSsoLink() {
    let link = document.querySelector("#oidc-signin");
    if (link) return link;
    link = document.createElement("a");
    link.id = "oidc-signin";
    link.href = "/api/v1/auth/oidc/login";
    link.textContent = "Sign in with SSO";
    link.className = "primary";
    const actions = document.querySelector(".top-actions");
    if (actions) actions.append(link);
    else document.querySelector("#main")?.append(link);
    return link;
  }

  function setSsoVisible(visible) {
    ensureSsoLink().hidden = !visible;
    const tokenLink = document.querySelector("#oidc-signin-token");
    if (tokenLink) tokenLink.hidden = !visible;
  }

  function openSignIn(event) {
    if (tokenDialog.open || loginDialog.open || authenticated) return;
    for (const dialog of [
      confirmDialog,
      resourceDialog,
      stageDialog,
      detailDialog,
    ])
      dialog.close();
    if (authMethods.password) loginDialog.showModal();
    else if (authMethods.oidc && !authMethods.bearer && !authMethods.jwt) {
      setSsoVisible(true);
      if (event) {
        window.location.href = "/api/v1/auth/oidc/login";
      } else {
        showFlash("Sign in with SSO to continue.");
      }
    } else if (authMethods.bearer || authMethods.jwt) openTokenDialog();
    else
      showFlash(
        "Access is not authorized. Check the trusted proxy identity or contact your administrator.",
      );
  }

  async function discoverAuth() {
    let info = await api("/api/v1/auth/me");
    if (!info.authenticated && token()) {
      setToken("");
      info = await api("/api/v1/auth/me");
      showFlash("The saved API token was not accepted and has been cleared.");
    }
    authEpoch += 1;
    authMethods = info.methods;
    authenticated = info.authenticated;
    const identity = document.querySelector("#identity");
    identity.textContent = info.actor ? info.actor.id : "";
    identity.hidden = !authenticated;
    document.querySelector("#sign-out").hidden =
      !authenticated || (info.actor?.auth_kind !== "session" && !token());
    const tokenButton = document.querySelector("#token-button");
    tokenButton.hidden =
      authenticated ||
      !(
        authMethods.password ||
        authMethods.bearer ||
        authMethods.jwt ||
        authMethods.oidc
      );
    setSsoVisible(!!(info.oidc ?? authMethods.oidc) && !authenticated);
    tokenButton.textContent = authMethods.password
      ? "Sign in"
      : authMethods.oidc && !authMethods.bearer && !authMethods.jwt
        ? "Sign in with SSO"
        : "API token";
    document.querySelector("#login-token").hidden = !(
      authMethods.bearer || authMethods.jwt
    );
    document.querySelector("#token-password").hidden = !authMethods.password;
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

  function metric(label, value) {
    const pair = node("div");
    pair.append(node("dt", label), node("dd", fmt(value)));
    return pair;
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
    if (value === undefined || value === null || Number.isNaN(value))
      return "—";
    return String(value);
  }

  function weightBar(weights) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 100 8");
    svg.setAttribute("preserveAspectRatio", "none");
    svg.setAttribute("class", "weight-bar");
    svg.setAttribute("role", "img");
    const entries = Object.entries(weights || {});
    const total =
      entries.reduce((sum, [, weight]) => sum + Number(weight || 0), 0) || 1;
    svg.setAttribute(
      "aria-label",
      entries.map(([name, weight]) => `${name} ${weight}`).join(", "),
    );
    let x = 0;
    for (const [name, weight] of entries) {
      const width = (Number(weight) / total) * 100;
      const rect = document.createElementNS(
        "http://www.w3.org/2000/svg",
        "rect",
      );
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

  async function confirmAction(title, message, confirmLabel) {
    if (confirmDialog.open) return null;
    document.querySelector("#confirm-title").textContent = title;
    document.querySelector("#confirm-message").textContent = message;
    document.querySelector("#confirm-ok").textContent = confirmLabel;
    document.querySelector("#confirm-reason").value = "";
    confirmDialog.showModal();
    document.querySelector("#confirm-cancel").focus();
    return new Promise((resolve) => {
      confirmResolve = resolve;
    });
  }

  async function refresh(manual = false) {
    if (!authenticated || refreshing || mutationBusy) return;
    if (
      manual === "poll" &&
      (document.hidden ||
        [...document.querySelectorAll("dialog")].some(
          (dialog) => dialog.open,
        ) ||
        ["INPUT", "SELECT", "TEXTAREA"].includes(
          document.activeElement.tagName,
        ) ||
        document
          .querySelector('[role="tabpanel"]:not([hidden])')
          ?.contains(document.activeElement))
    )
      return;
    refreshing = true;
    document.querySelector("#main").setAttribute("aria-busy", "true");
    const epoch = authEpoch;
    document.querySelector("#refresh-now").disabled = true;
    const statusNode = document.querySelector("#connection-status");
    try {
      const [
        status,
        summary,
        routes,
        services,
        tcp,
        deployments,
        certs,
        revisions,
        audit,
      ] = await Promise.all([
        api("/api/v1/status"),
        api("/api/v1/metrics/summary"),
        api("/api/v1/routes"),
        api("/api/v1/services"),
        api("/api/v1/tcp-services"),
        api("/api/v1/deployments"),
        api("/api/v1/certs"),
        api("/api/v1/revisions?limit=50"),
        api(auditPath()),
      ]);
      if (!authenticated || epoch !== authEpoch) return;
      const now = Date.now();
      const rps =
        lastRequests === null || !lastPollAt
          ? null
          : Math.max(
              0,
              (summary.total_requests - lastRequests) /
                ((now - lastPollAt) / 1000),
            );
      lastRequests = summary.total_requests;
      lastPollAt = now;
      renderOverview(status, summary, rps);
      renderRoutes(routes, tcp, services);
      renderDeployments(deployments, services);
      renderCerts(certs);
      renderAudit(revisions, audit);
      addEmptyStates();
      labelTableCells();
      document.querySelector("#updated-at").textContent =
        `Updated ${new Date(now).toLocaleTimeString()}${paused ? " · Auto-refresh paused" : " · Every 5 seconds"}`;
      statusNode.textContent = `Revision ${status.revision_id || "none"}`;
      statusNode.className = "status-pill ok";
      if (manual === true) showFlash("Dashboard refreshed.");
    } catch (error) {
      statusNode.textContent =
        error.status === 401 ? "Sign in required" : "Degraded";
      statusNode.className =
        error.status === 401 ? "status-pill warn" : "status-pill crit";
      if (error.status !== 401) showFlash(error.message);
    } finally {
      refreshing = false;
      document.querySelector("#main").setAttribute("aria-busy", "false");
      document.querySelector("#refresh-now").disabled = false;
    }
  }

  function renderOverview(status, summary, rps) {
    document.querySelector("#version").textContent = status.version;
    const seconds = status.uptime_secs;
    const uptime =
      seconds < 60
        ? `${seconds}s`
        : seconds < 3600
          ? `${Math.floor(seconds / 60)}m ${seconds % 60}s`
          : seconds < 86400
            ? `${Math.floor(seconds / 3600)}h ${Math.floor(seconds / 60) % 60}m`
            : `${Math.floor(seconds / 86400)}d ${Math.floor(seconds / 3600) % 24}h`;
    document
      .querySelector("#metrics")
      .replaceChildren(
        metric("Requests / second", rps === null ? "—" : rps.toFixed(2)),
        metric("Active connections", summary.active_connections),
        metric("Listeners", status.listeners?.length || 0),
        metric("Uptime", uptime),
      );
    document
      .querySelector("#responses")
      .replaceChildren(
        metric("2xx · Success", summary.status_2xx),
        metric("4xx · Client error", summary.status_4xx),
        metric("5xx · Server error", summary.status_5xx),
      );
    document
      .querySelector("#latency")
      .replaceChildren(
        ...[50, 95, 99].map((p) =>
          metric(`p${p}`, `${fmt(summary[`latency_p${p}_ms`])} ms`),
        ),
      );
    const listeners = document.querySelector("#overview-listeners");
    clear(listeners);
    for (const listener of status.listeners || []) {
      const row = document.createElement("tr");
      for (const value of [
        listener.name,
        listener.bind,
        listener.protocol || "tcp",
      ])
        row.append(node("td", value));
      const state = node("td");
      state.append(
        pill(
          listener.listening ? "Listening" : "Down",
          listener.listening ? "ok" : "crit",
        ),
      );
      row.append(state);
      listeners.append(row);
    }
    const providers = document.querySelector("#overview-providers");
    clear(providers);
    for (const provider of status.provider_health || []) {
      const kind = provider.healthy
        ? "ok"
        : provider.degraded
          ? "warn"
          : "crit";
      const row = node("div");
      row.append(
        node("strong", provider.name),
        pill(
          provider.healthy
            ? "Healthy"
            : provider.degraded
              ? "Degraded"
              : "Unhealthy",
          kind,
        ),
      );
      providers.append(row);
    }
  }

  function renderRoutes(routes, tcp, services) {
    routeSnapshot = { routes, tcp, services };
    const query = document
      .querySelector("#route-search")
      .value.trim()
      .toLowerCase();
    const matches = (item) =>
      JSON.stringify(item).toLowerCase().includes(query);
    const body = document.querySelector("#routes-body");
    clear(body);
    for (const route of (routes || []).filter(matches)) {
      const tr = document.createElement("tr");
      for (const value of [
        route.name,
        (route.hosts || []).join(", "),
        (route.paths || []).join(", "),
        (route.methods || []).join(", ") || "any",
        route.service,
      ]) {
        const td = document.createElement("td");
        td.textContent = value || "—";
        tr.append(td);
      }
      tr.append(resourceActions("routes", route.name, "td"));
      body.append(tr);
    }
    const tcpBody = document.querySelector("#tcp-body");
    clear(tcpBody);
    for (const service of (tcp || []).filter(matches)) {
      const tr = document.createElement("tr");
      const upstreams = (service.upstreams || [])
        .map((item) => item.address)
        .join(", ");
      for (const value of [
        service.name,
        service.mode,
        service.listener,
        upstreams,
      ]) {
        const td = document.createElement("td");
        td.textContent = value || "—";
        tr.append(td);
      }
      tr.append(resourceActions("tcp-services", service.name, "td"));
      tcpBody.append(tr);
    }
    const health = document.querySelector("#upstream-health");
    clear(health);
    for (const service of (services.upstream_health || []).filter(matches)) {
      const panel = document.createElement("article");
      panel.className = "panel";
      const title = document.createElement("strong");
      title.textContent = service.name;
      panel.append(
        title,
        pill(service.protocol || "http"),
        pill(humanize(service.lb || "lb")),
      );
      for (const slot of service.slots || []) {
        const line = document.createElement("div");
        line.className = "health-row";
        line.append(pill(`${slot.name} ${slot.weight}%`));
        for (const upstream of slot.upstreams || []) {
          const kind =
            upstream.circuit_state === "open"
              ? "crit"
              : upstream.circuit_state === "half_open"
                ? "warn"
                : upstream.healthy
                  ? "ok"
                  : "crit";
          line.append(
            pill(
              `${upstream.address} · ${upstream.healthy ? "healthy" : "unhealthy"} · circuit ${upstream.circuit_state || "closed"}`,
              kind,
            ),
          );
        }
        panel.append(line);
      }
      health.append(panel);
    }
    const serviceList = document.querySelector("#service-list");
    clear(serviceList);
    for (const service of (services.services || []).filter(matches)) {
      const row = node("article", "", "panel");
      row.append(
        node("strong", service.name),
        resourceActions("services", service.name),
      );
      serviceList.append(row);
    }
    addEmptyStates();
    labelTableCells();
  }

  function renderDeployments(deployments, services) {
    const list = document.querySelector("#deployment-list");
    clear(list);
    const healthByService = new Map(
      (services.upstream_health || []).map((item) => [item.name, item]),
    );
    for (const deployment of deployments || []) {
      const panel = document.createElement("article");
      panel.className = "panel";
      const title = document.createElement("h3");
      title.textContent = deployment.service;
      panel.append(
        title,
        pill(humanize(deployment.state || "unconfigured")),
        weightBar(deployment.weights),
      );
      const health = healthByService.get(deployment.service);
      const legend = node("div", "", "weight-legend");
      for (const [slot, weight] of Object.entries(deployment.weights || {})) {
        const slotHealth =
          health && (health.slots || []).find((item) => item.name === slot);
        const healthy = slotHealth?.upstreams?.length
          ? slotHealth.upstreams.every((item) => item.healthy)
          : null;
        legend.append(
          pill(
            `${slot} ${weight}% · ${healthy === null ? "health unknown" : healthy ? "healthy" : "unhealthy"}`,
            healthy === null ? "" : healthy ? "ok" : "crit",
          ),
        );
      }
      panel.append(legend);
      if (deployment.watch) {
        panel.append(
          pill(
            `watch until ${deployment.watch.watch_until || "active"}`,
            "warn",
          ),
        );
      }
      const form = document.createElement("form");
      form.className = "inline-form";
      const slotInput = document.createElement("input");
      slotInput.name = "slot";
      slotInput.placeholder = "slot";
      slotInput.required = true;
      slotInput.setAttribute(
        "aria-label",
        `Target slot for ${deployment.service}`,
      );
      const weightInput = document.createElement("input");
      weightInput.name = "weight";
      weightInput.type = "number";
      weightInput.min = "0";
      weightInput.max = "100";
      weightInput.placeholder = "canary %";
      weightInput.required = true;
      weightInput.step = "1";
      weightInput.setAttribute(
        "aria-label",
        `Traffic percentage for ${deployment.service}`,
      );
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
        if (!Object.hasOwn(deployment.weights || {}, slot)) {
          showFlash("Stage this slot before shifting traffic.");
          return;
        }
        const weights = { ...(deployment.weights || {}) };
        weights[slot] = weight;
        const rest = Object.entries(weights).filter(([name]) => name !== slot);
        const used = rest.reduce((sum, [, value]) => sum + Number(value), 0);
        if (used + weight !== 100 && rest.length === 1)
          weights[rest[0][0]] = 100 - weight;
        if (
          Object.values(weights).reduce(
            (sum, value) => sum + Number(value),
            0,
          ) > 100
        ) {
          showFlash("Total traffic weight must not exceed 100%.");
          return;
        }
        shiftWeights(deployment.service, weights);
      });
      promote.addEventListener("click", () =>
        promoteSlot(deployment.service, slotInput.value.trim()),
      );
      rollback.addEventListener("click", () =>
        rollbackService(deployment.service),
      );
      const stage = actionButton("Stage slot", () => {
        stageService = deployment.service;
        document.querySelector("#stage-title").textContent =
          `Stage slot · ${deployment.service}`;
        document.querySelector("#stage-form").reset();
        stageDialog.showModal();
      });
      const actions = node("div", "", "row-actions");
      actions.append(stage, promote, rollback);
      panel.append(form, actions);
      list.append(panel);
    }
  }

  async function shiftWeights(service, weights) {
    const reason = await confirmAction(
      "Shift weights",
      `Change ${service} traffic to ${Object.entries(weights)
        .map(([name, weight]) => `${name} ${weight}%`)
        .join(", ")}? Health gates remain enabled.`,
      "Shift",
    );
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
    const reason = await confirmAction(
      "Promote slot",
      `Promote ${slot} on ${service} to 100%?`,
      "Promote",
    );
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
    const reason = await confirmAction(
      "Rollback service",
      `Rollback ${service} to the previous stable weights?`,
      "Rollback",
    );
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
      panel.append(
        title,
        pill(humanize(cert.source || "certificate")),
        pill(cert.issuer || "Unknown issuer"),
        pill(
          days < 0
            ? `Expired ${Math.abs(days)} days ago`
            : `${fmt(days)} days remaining`,
          kind,
        ),
        node("p", `Expires ${dateTime(cert.not_after)}`, "cert-meta"),
      );
      list.append(panel);
    }
  }

  function renderAudit(revisions, audit) {
    revisionsSnapshot = revisions;
    auditSnapshot = audit;
    auditCursor = audit.next_cursor;
    const badge = document.querySelector("#chain-badge");
    badge.textContent = audit.chain_valid
      ? "Hash chain verified"
      : "Hash chain invalid";
    badge.className = audit.chain_valid ? "status-pill ok" : "status-pill crit";
    const revisionList = document.querySelector("#revision-list");
    clear(revisionList);
    for (const revision of revisions || []) {
      const item = document.createElement("li");
      item.className = "panel";
      const title = document.createElement("strong");
      title.textContent = `${revision.revision_id} · ${humanize(revision.kind)}`;
      const meta = document.createElement("span");
      meta.className = "muted";
      meta.textContent = `${dateTime(revision.timestamp)} · ${revision.actor || "Unknown actor"} · ${revision.reason || "No reason recorded"}`;
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = "Rollback config";
      button.addEventListener("click", () =>
        rollbackRevision(revision.revision_id),
      );
      button.disabled = !revision.config_snapshot;
      if (button.disabled)
        button.title = "No whole-config snapshot in this revision";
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
      item.append(
        title,
        pill(
          record.outcome || "ok",
          record.outcome === "error"
            ? "crit"
            : record.outcome === "denied"
              ? "warn"
              : "ok",
        ),
      );
      item.append(
        node(
          "span",
          `${dateTime(record.timestamp)} · ${record.user_id || "Unknown actor"}`,
          "muted",
        ),
      );
      const details = node("details");
      details.append(
        node("summary", "Event details"),
        node("pre", JSON.stringify(record, null, 2)),
      );
      item.append(details);
      auditList.append(item);
    }
    document.querySelector("#audit-count").textContent =
      `${audit.records?.length || 0} of ${audit.total || 0} events`;
    document.querySelector("#audit-more").hidden = !auditCursor;
  }

  async function rollbackRevision(revisionId) {
    const reason = await confirmAction(
      "Rollback revision",
      `Restore whole config from ${revisionId}?`,
      "Rollback",
    );
    if (reason === null) return;
    try {
      await api(
        `/api/v1/revisions/${encodeURIComponent(revisionId)}/rollback`,
        {
          method: "POST",
          body: { reason },
        },
      );
      showFlash(`Restored ${revisionId}`);
      await refresh();
    } catch (error) {
      showFlash(error.message);
    }
  }

  document.querySelector("#token-button").addEventListener("click", openSignIn);
  document
    .querySelector("#token-form")
    .addEventListener("submit", async (event) => {
      event.preventDefault();
      setToken(document.querySelector("#token-input").value.trim());
      document.querySelector("#token-input").value = "";
      tokenDialog.close();
      try {
        await discoverAuth();
        await refresh();
      } catch (error) {
        showFlash(error.message);
      }
    });
  document.querySelector("#token-clear").addEventListener("click", async () => {
    setToken("");
    tokenDialog.close();
    try {
      await discoverAuth();
      await refresh();
    } catch (error) {
      showFlash(error.message);
    }
  });
  document
    .querySelector("#login-token")
    .addEventListener("click", openTokenDialog);
  document
    .querySelector("#login-form")
    .addEventListener("submit", async (event) => {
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
          body: {
            username: form.elements.username.value,
            password: form.elements.password.value,
          },
        });
        form.reset();
        loginDialog.close();
        await discoverAuth();
        await refresh();
      } catch (failure) {
        error.textContent =
          failure.status === 401
            ? "Invalid username or password."
            : failure.message;
      } finally {
        form.elements.password.value = "";
        submit.disabled = false;
      }
    });
  document.querySelector("#sign-out").addEventListener("click", async () => {
    try {
      authEpoch += 1;
      await api("/api/v1/auth/logout", { method: "POST", body: {} });
      setToken("");
      authenticated = false;
      for (const id of [
        "metrics",
        "responses",
        "latency",
        "version",
        "connection-status",
        "overview-listeners",
        "overview-providers",
        "routes-body",
        "tcp-body",
        "upstream-health",
        "deployment-list",
        "cert-list",
        "revision-list",
        "audit-list",
        "service-list",
      ]) {
        clear(document.getElementById(id));
      }
      lastRequests = null;
      lastPollAt = 0;
      routeSnapshot = null;
      auditSnapshot = null;
      revisionsSnapshot = [];
      auditCursor = null;
      await discoverAuth();
      selectTab("tab-overview");
    } catch (error) {
      showFlash(error.message);
    }
  });
  document
    .querySelector("#confirm-form")
    .addEventListener("submit", (event) => {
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
  confirmDialog.addEventListener("close", () => {
    if (confirmResolve) confirmResolve(null);
    confirmResolve = null;
  });
  document
    .querySelector("#reload-config")
    .addEventListener("click", async () => {
      const reason = await confirmAction(
        "Reload configuration",
        "Reload configured providers? Invalid configuration leaves the current generation unchanged.",
        "Reload config",
      );
      if (reason === null) return;
      try {
        const result = await api("/api/v1/config/reload", {
          method: "POST",
          body: { reason },
        });
        showFlash(`Reloaded ${result.revision_id}`);
        await refresh();
      } catch (error) {
        showFlash(error.message);
      }
    });
  document.querySelector("#renew-certs").addEventListener("click", async () => {
    try {
      await api("/api/v1/certs/renew", {
        method: "POST",
        body: { force: false },
      });
      showFlash("Renewal check finished");
      await refresh();
    } catch (error) {
      showFlash(error.message);
    }
  });
  document.querySelector("#renew-force").addEventListener("click", async () => {
    const reason = await confirmAction(
      "Force renew all certificates",
      "Renew certificates even when not due? Certificate authority rate limits may apply.",
      "Force renew",
    );
    if (reason === null) return;
    try {
      await api("/api/v1/certs/renew", {
        method: "POST",
        body: { force: true },
      });
      showFlash("Forced renewal finished");
      await refresh();
    } catch (error) {
      showFlash(error.message);
    }
  });
  document
    .querySelector("#self-signed-form")
    .addEventListener("submit", async (event) => {
      event.preventDefault();
      const data = new FormData(event.currentTarget);
      const domains = String(data.get("domains") || "")
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean);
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
      if (["Home", "End", "ArrowUp", "ArrowDown"].includes(event.key)) {
        event.preventDefault();
        const next =
          event.key === "Home"
            ? tabs[0]
            : event.key === "End"
              ? tabs.at(-1)
              : tabs[
                  (index + (event.key === "ArrowDown" ? 1 : tabs.length - 1)) %
                    tabs.length
                ];
        next.focus();
        selectTab(next.id);
      }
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

  function node(tag, text = "", className = "") {
    const element = document.createElement(tag);
    element.textContent = text;
    if (className) element.className = className;
    return element;
  }

  function actionButton(label, action) {
    const button = node("button", label);
    button.type = "button";
    button.addEventListener("click", action);
    return button;
  }

  function humanize(value) {
    return String(value).replaceAll("_", " ");
  }

  function dateTime(value) {
    if (!value) return "Time unavailable";
    const date = new Date(value);
    return Number.isNaN(date.getTime())
      ? "Time unavailable"
      : date.toLocaleString();
  }

  function resourceActions(kind, name, tag = "div") {
    const cell = node(tag);
    const actions = node("div", "", "row-actions");
    const view = actionButton("Details", async () => {
      try {
        const value = await api(`/api/v1/${kind}/${encodeURIComponent(name)}`);
        document.querySelector("#detail-title").textContent = name;
        const summary = document.querySelector("#detail-summary");
        summary.replaceChildren();
        const fields =
          kind === "routes"
            ? ["service", "hosts", "paths", "methods", "priority", "websocket"]
            : kind === "tcp-services"
              ? ["listener", "mode", "sni", "require_tls", "lb", "upstreams"]
              : [
                  "protocol",
                  "lb",
                  "upstreams",
                  "slots",
                  "connect_timeout",
                  "request_timeout",
                ];
        for (const field of fields) {
          if (value[field] === undefined) continue;
          let text = value[field];
          if (field === "slots")
            text = Object.entries(text)
              .map(
                ([slot, config]) =>
                  `${slot}: ${config.weight}% · ${(config.upstreams || []).map((item) => item.address).join(", ")}`,
              )
              .join("\n");
          else if (Array.isArray(text))
            text =
              text
                .map((item) => (typeof item === "object" ? item.address : item))
                .join(", ") || "Any";
          else if (typeof text === "boolean")
            text = text ? "Enabled" : "Disabled";
          summary.append(node("dt", humanize(field)), node("dd", String(text)));
        }
        document.querySelector("#detail-content").textContent = JSON.stringify(
          value,
          null,
          2,
        );
        detailDialog.showModal();
      } catch (error) {
        showFlash(error.message);
      }
    });
    view.setAttribute("aria-label", `Details for ${name}`);
    const remove = actionButton("Delete", async () => {
      try {
        const path = `/api/v1/${kind}/${encodeURIComponent(name)}`;
        const current = await api(path, { withEtag: true });
        if (!current.etag)
          throw new Error("Cannot safely delete without a resource version.");
        const reason = await confirmAction(
          "Delete resource",
          `Delete ${name}? Traffic using this resource may be interrupted. Referenced HTTP services cannot be deleted.`,
          "Delete",
        );
        if (reason === null) return;
        await api(path, {
          method: "DELETE",
          headers: { "If-Match": current.etag },
        });
        showFlash(`Deleted ${name}.`);
        await refresh();
      } catch (error) {
        showFlash(
          error.status === 412
            ? "Resource changed. Review its latest version before deleting."
            : error.message,
        );
      }
    });
    remove.className = "danger";
    remove.setAttribute("aria-label", `Delete ${name}`);
    const edit = actionButton("Edit", async () => {
      try {
        const path = `/api/v1/${kind}/${encodeURIComponent(name)}`;
        const { data, etag } = await api(path, { withEtag: true });
        if (!etag)
          throw new Error("Missing resource version. Refresh and try again.");
        openResourceForm({ kind, name, path, data, etag });
      } catch (error) {
        showFlash(error.message);
      }
    });
    edit.setAttribute("aria-label", `Edit ${name}`);
    actions.append(view, edit, remove);
    cell.append(actions);
    return cell;
  }

  function labelTableCells() {
    for (const table of document.querySelectorAll("table")) {
      const headers = [...table.querySelectorAll("thead th")].map(
        (header) => header.textContent,
      );
      for (const row of table.querySelectorAll("tbody tr")) {
        [...row.children].forEach((cell, index) =>
          cell.setAttribute("data-label", headers[index] || ""),
        );
      }
    }
  }

  function addEmptyStates() {
    const lists = {
      "overview-listeners": "No listeners configured.",
      "overview-providers": "No provider health reported.",
      "deployment-list":
        "No deployments configured. Create an HTTP service to begin.",
      "routes-body": "No matching HTTP routes.",
      "tcp-body": "No matching TCP or database services.",
      "service-list": "No matching HTTP services.",
      "upstream-health": "No matching upstream health reported.",
      "cert-list":
        "No certificates stored. Issue an ACME certificate or generate a development certificate.",
      "revision-list": "No revisions recorded.",
      "audit-list": "No audit events match this filter.",
    };
    for (const [id, text] of Object.entries(lists)) {
      const list = document.getElementById(id);
      if (list.children.length) continue;
      if (list.tagName === "TBODY") {
        const cell = node("td", text, "empty");
        cell.colSpan = list.closest("table").querySelectorAll("th").length;
        const row = node("tr");
        row.append(cell);
        list.append(row);
      } else {
        list.append(node(list.tagName === "OL" ? "li" : "p", text, "empty"));
      }
    }
  }

  function auditPath(cursor = "") {
    const filter = new FormData(document.querySelector("#audit-filter"));
    const query = new URLSearchParams({ limit: "50" });
    for (const [key, value] of filter)
      if (String(value).trim()) query.set(key, String(value).trim());
    if (cursor) query.set("cursor", cursor);
    return `/api/v1/audit?${query}`;
  }

  async function change(path, body, message) {
    try {
      await api(path, { method: "POST", body });
      showFlash(message);
      await refresh();
    } catch (error) {
      showFlash(error.message);
    }
  }

  document.querySelector("#refresh-now").addEventListener("click", async () => {
    if (!authenticated) {
      try {
        await discoverAuth();
      } catch (error) {
        showFlash(error.message);
      }
    }
    await refresh(true);
  });
  document.querySelector("#poll-toggle").addEventListener("click", (event) => {
    paused = !paused;
    event.currentTarget.setAttribute("aria-pressed", String(paused));
    event.currentTarget.textContent = paused
      ? "Resume auto-refresh"
      : "Pause auto-refresh";
    if (lastPollAt) {
      document.querySelector("#updated-at").textContent =
        `Updated ${new Date(lastPollAt).toLocaleTimeString()} · ${paused ? "Auto-refresh paused" : "Every 5 seconds"}`;
    }
    if (!paused) void refresh();
  });
  document.querySelector("#route-search").addEventListener("input", () => {
    if (routeSnapshot)
      renderRoutes(
        routeSnapshot.routes,
        routeSnapshot.tcp,
        routeSnapshot.services,
      );
  });
  document
    .querySelector("#token-cancel")
    .addEventListener("click", () => tokenDialog.close());
  document.querySelector("#token-password").addEventListener("click", () => {
    tokenDialog.close();
    loginDialog.showModal();
  });
  document
    .querySelector("#login-cancel")
    .addEventListener("click", () => loginDialog.close());
  document
    .querySelector("#detail-close")
    .addEventListener("click", () => detailDialog.close());
  document
    .querySelector("#resource-cancel")
    .addEventListener("click", () => resourceDialog.close());
  document
    .querySelector("#stage-cancel")
    .addEventListener("click", () => stageDialog.close());
  tokenDialog.addEventListener("close", () => {
    document.querySelector("#token-input").value = "";
  });
  loginDialog.addEventListener("close", () => {
    document.querySelector("#login-form").elements.password.value = "";
  });

  document
    .querySelector("#issue-form")
    .addEventListener("submit", async (event) => {
      event.preventDefault();
      const domains = event.currentTarget.elements.domains.value
        .split(/[,\s]+/)
        .filter(Boolean);
      const reason = await confirmAction(
        "Issue ACME certificate",
        `Request a certificate for ${domains.join(", ")}? DNS validation and certificate authority rate limits apply.`,
        "Issue certificate",
      );
      if (reason === null) return;
      showFlash(
        "Issuing certificate. DNS validation may take several minutes.",
      );
      await change(
        "/api/v1/certs/issue",
        { domains },
        "ACME certificate issued.",
      );
    });

  document
    .querySelector("#stage-form")
    .addEventListener("submit", async (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      const service = stageService;
      const slot = form.elements.slot.value.trim();
      const upstreams = form.elements.upstreams.value
        .split(/[,\s]+/)
        .filter(Boolean)
        .map((address) => ({ address }));
      if (!slot || !upstreams.length) return;
      stageDialog.close();
      const reason = await confirmAction(
        "Stage slot",
        `Assign ${upstreams.map((item) => item.address).join(", ")} to ${service}/${slot} at 0% traffic? Existing staged endpoints will be replaced.`,
        "Stage",
      );
      if (reason === null) {
        stageDialog.showModal();
        return;
      }
      await change(
        `/api/v1/deployments/${encodeURIComponent(service)}/stage`,
        { slot, upstreams, reason },
        `Staged ${service}/${slot}.`,
      );
    });

  const templates = {
    routes: { service: "app", hosts: ["app.example.com"], paths: ["/"] },
    services: { upstreams: [{ address: "127.0.0.1:9000" }] },
    "tcp-services": {
      listener: "tcp",
      mode: "tcp",
      upstreams: [{ address: "127.0.0.1:5432" }],
    },
  };
  const resourceForm = document.querySelector("#resource-form");
  function resourceTemplate() {
    resourceForm.elements.config.value = JSON.stringify(
      templates[resourceForm.elements.kind.value],
      null,
      2,
    );
  }
  resourceForm.elements.kind.addEventListener("change", resourceTemplate);
  let editing = null;
  function openResourceForm(resource = null) {
    editing = resource;
    resourceForm.reset();
    resourceForm.elements.kind.disabled = !!resource;
    resourceForm.elements.name.readOnly = !!resource;
    document.querySelector("#resource-title").textContent = resource
      ? "Edit resource"
      : "Create resource";
    resourceForm.querySelector("[type=submit]").textContent = resource
      ? "Review changes"
      : "Review creation";
    if (resource) {
      resourceForm.elements.kind.value = resource.kind;
      resourceForm.elements.name.value = resource.name;
      resourceForm.elements.config.value = JSON.stringify(
        resource.data,
        null,
        2,
      );
    } else resourceTemplate();
    document.querySelector("#resource-error").textContent = "";
    resourceDialog.showModal();
  }
  document
    .querySelector("#create-resource")
    .addEventListener("click", () => openResourceForm());
  resourceForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const errorNode = document.querySelector("#resource-error");
    errorNode.textContent = "";
    let pending = false;
    try {
      const kind = resourceForm.elements.kind.value;
      const name = resourceForm.elements.name.value.trim();
      if (!name || ["__proto__", "constructor", "prototype"].includes(name))
        throw new Error("Choose a different resource name.");
      const value = JSON.parse(resourceForm.elements.config.value);
      if (!value || Array.isArray(value) || typeof value !== "object")
        throw new Error("Configuration must be a JSON object.");
      if (editing) {
        const { path, etag } = editing;
        resourceDialog.close();
        pending = true;
        const reason = await confirmAction(
          "Edit resource",
          `Apply changes to “${name}”?`,
          "Apply",
        );
        if (reason === null) {
          resourceDialog.showModal();
          return;
        }
        await api(`${path}?${new URLSearchParams({ reason })}`, {
          method: "PUT",
          headers: { "If-Match": etag },
          body: value,
        });
        showFlash(`Updated ${name}.`);
        await refresh();
        return;
      }
      // Per-resource PUT is an upsert, not create-only. A conditional full-config
      // apply prevents a racing creator from accidentally replacing another resource.
      const current = await api("/api/v1/config", { withEtag: true });
      if (!current.etag)
        throw new Error(
          "Cannot safely create without a configuration version.",
        );
      const field = kind === "tcp-services" ? "tcp_services" : kind;
      const collection = current.data[field] || {};
      if (Object.hasOwn(collection, name))
        throw new Error("This name already exists. Choose a unique name.");
      Object.defineProperty(collection, name, {
        value,
        enumerable: true,
        configurable: true,
        writable: true,
      });
      current.data[field] = collection;
      resourceDialog.close();
      pending = true;
      const reason = await confirmAction(
        "Create resource",
        `Create ${humanize(kind)} “${name}”? The whole configuration will be validated before applying.`,
        "Create",
      );
      if (reason === null) {
        resourceDialog.showModal();
        return;
      }
      await api(`/api/v1/config?${new URLSearchParams({ reason })}`, {
        method: "PUT",
        headers: { "If-Match": current.etag },
        body: current.data,
      });
      showFlash(`Created ${name}.`);
      await refresh();
    } catch (error) {
      if (pending && authenticated) resourceDialog.showModal();
      errorNode.textContent =
        error.status === 412
          ? "Configuration changed. Reopen the resource to review the latest version."
          : error.message;
    }
  });

  document
    .querySelector("#audit-filter")
    .addEventListener("submit", async (event) => {
      event.preventDefault();
      try {
        const audit = await api(auditPath());
        renderAudit(revisionsSnapshot, audit);
        addEmptyStates();
        showFlash("Audit filter applied.");
      } catch (error) {
        showFlash(error.message);
      }
    });
  document
    .querySelector("#audit-more")
    .addEventListener("click", async (event) => {
      const button = event.currentTarget;
      button.disabled = true;
      try {
        const page = await api(auditPath(auditCursor));
        renderAudit(revisionsSnapshot, {
          ...page,
          records: [...(auditSnapshot?.records || []), ...page.records],
        });
        showFlash("More audit events loaded.");
      } catch (error) {
        showFlash(error.message);
      } finally {
        button.disabled = false;
      }
    });

  selectTab("tab-overview");
  discoverAuth()
    .then(refresh)
    .catch((error) => showFlash(error.message));
  pollTimer = window.setInterval(() => {
    if (!paused) void refresh("poll");
  }, 5000);
  void pollTimer;
});
