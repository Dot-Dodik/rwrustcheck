const state = {
  user: null,
  theme: localStorage.getItem("rustmon_theme") || "dark",
  sidebarCollapsed: false,
  view: "dashboard",
  selectedHostId: null,
  selectedHostName: null,
  selectedServiceName: null,
  serviceDetail: null,
  serviceDetailRange: "4h",
  serviceDetailMetrics: [],
  searchQuery: "",
  sseConnected: false,
  sseSource: null,
  globalError: null,
  loading: false,
  viewError: null,
  tactical: {
    hosts_total: 0, hosts_problems: 0, hosts_unhandled: 0, hosts_stale: 0,
    services_total: 0, services_problems: 0, services_unhandled: 0, services_stale: 0,
  },
  pendingCount: 0,
  hosts: [],
  services: [],
  hostInventory: null,
  invSearch: "",
  branches: [],
  downtimes: [],
  events: [],
  folders: [],
  templates: [],
  selectedTemplateId: "",
  templateDraft: "",
  templateValidateMsg: null,
  credentials: [],
  channels: [],
  notifRules: [],
  contactGroups: [],
  users: [],
  tokens: [],
  newTokenPlain: null,
  pendingChanges: [],
  auditLogs: [],
  modal: null,       // { type: 'ack'|'downtime'|'createHost'|'createFolder'|..., data }
  graphDrawer: null, // { host_id, service_name, metric_key, range, data, hoverIdx }
};

function esc(v) {
  return String(v ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    credentials: "include",
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  if (res.status === 401 && path !== "/api/v1/auth/login") {
    disconnectSse();
    state.user = null;
    render();
    throw new Error("Session expired; please log in again.");
  }
  if (res.status === 204) return null;
  const text = await res.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = null; }
  if (!res.ok) {
    throw new Error((json && json.error) || text || `HTTP ${res.status}`);
  }
  return json;
}

function hostPill(code) {
  switch (Number(code)) {
    case 0: return `<span class="pill pill-ok">UP</span>`;
    case 1: return `<span class="pill pill-crit">DOWN</span>`;
    case 2: return `<span class="pill pill-unreach">UNREACH</span>`;
    default: return `<span class="pill pill-pend">PEND</span>`;
  }
}

function svcPill(code) {
  switch (Number(code)) {
    case 0: return `<span class="pill pill-ok">OK</span>`;
    case 1: return `<span class="pill pill-warn">WARN</span>`;
    case 2: return `<span class="pill pill-crit">CRIT</span>`;
    case 3: return `<span class="pill pill-unkn">UNKN</span>`;
    default: return `<span class="pill pill-pend">PEND</span>`;
  }
}

function brandLogoSvg(size = 22) {
  return `<svg class="brand-logo" width="${size}" height="${size}" viewBox="0 0 32 32" aria-hidden="true"><rect width="32" height="32" rx="7" fill="#11161d" stroke="#2f3d4f" stroke-width="1.5"/><path d="M16 4L6 8.2v7.3c0 6.1 4.2 11.4 10 12.8 5.8-1.4 10-6.7 10-12.8V8.2L16 4z" fill="#13d389" fill-opacity="0.18" stroke="#13d389" stroke-width="2" stroke-linejoin="round"/><path d="M8.5 16h4l2-4.5 3 9 2-4.5h4" fill="none" stroke="#13d389" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
}

function modeBadge(mode) {
  if (!mode) return "";
  if (mode === "FALLBACK VPN") return `<span class="badge badge-fallback">FALLBACK VPN</span>`;
  if (mode === "PROXY") return `<span class="badge badge-proxy">PROXY</span>`;
  if (mode === "PUSH") return `<span class="badge badge-push">PUSH</span>`;
  if (mode === "PULL") return `<span class="badge badge-pull">PULL</span>`;
  return `<span class="badge badge-direct">${esc(mode)}</span>`;
}

function perfOMeter(metrics) {
  if (!Array.isArray(metrics) || metrics.length === 0) return `<span class="muted">-</span>`;
  const m = metrics[0];
  let pct = 0;
  const val = Number(m.value) || 0;
  if (m.unit === "%") {
    pct = Math.max(0, Math.min(100, val));
  } else if (m.max && m.max > 0) {
    pct = Math.max(0, Math.min(100, (val / m.max) * 100));
  } else {
    pct = Math.max(4, Math.min(100, Math.log10(Math.max(1, val) + 1) * 16));
  }
  let cls = "";
  if (m.crit != null && val >= m.crit && m.unit !== "s") cls = "crit";
  else if (m.warn != null && val >= m.warn && m.unit !== "s") cls = "warn";
  const label = `${val.toFixed(val >= 100 ? 0 : 1)}${m.unit || ""}`;
  return `<span class="perf-bar" title="${esc(m.key)}: ${esc(label)}"><span class="perf-fill ${cls}" style="width:${pct.toFixed(0)}%;display:block"></span></span><span class="perf-txt">${esc(label)}</span>`;
}

function relAge(iso) {
  if (!iso) return "-";
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return esc(iso);
  const diff = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diff < 60) return `${diff}s`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h`;
  return `${Math.floor(diff / 86400)}d`;
}

function connectSse() {
  disconnectSse();
  if (!state.user) return;
  const es = new EventSource("/api/v1/events/stream", { withCredentials: true });
  es.onopen = () => {
    state.sseConnected = true;
    const dot = document.querySelector(".sse-dot");
    if (dot) dot.classList.remove("offline");
  };
  es.onerror = () => {
    state.sseConnected = false;
    const dot = document.querySelector(".sse-dot");
    if (dot) dot.classList.add("offline");
  };
  const onUpdate = () => {
    refreshHeaderCounters();
    if (["dashboard", "hosts", "host_problems", "services", "service_problems", "host_services", "service_detail", "branches", "events"].includes(state.view)) {
      loadViewData(false);
    }
  };
  es.addEventListener("state_change", onUpdate);
  es.addEventListener("activated", onUpdate);
  es.addEventListener("pending_changed", () => refreshHeaderCounters());
  state.sseSource = es;
}

function disconnectSse() {
  if (state.sseSource) {
    state.sseSource.close();
    state.sseSource = null;
  }
  state.sseConnected = false;
}

async function refreshHeaderCounters() {
  if (!state.user) return;
  try {
    const tac = await api("/api/v1/monitor/tactical-overview");
    state.tactical = tac;
    if (["SuperAdmin", "SysAdmin", "BranchAdmin"].includes(state.user.role)) {
      const pend = await api("/api/v1/setup/pending-changes");
      state.pendingChanges = pend.items || [];
      state.pendingCount = pend.count ?? state.pendingChanges.length;
    }
    updateChromeCounters();
  } catch (e) {
    state.globalError = e.message;
  }
}

function updateChromeCounters() {
  const el = document.getElementById("sidebar-tactical");
  if (el) el.innerHTML = renderTacticalSnapin();
  const pendBtn = document.getElementById("pending-btn");
  if (pendBtn) {
    pendBtn.textContent = `${state.pendingCount} changes`;
    pendBtn.className = state.pendingCount > 0 ? "warn-btn" : "ghost";
  }
}

async function loadViewData(showLoading = true) {
  if (!state.user) return;
  if (showLoading) {
    state.loading = true;
    state.viewError = null;
    render();
  }
  try {
    const q = encodeURIComponent(state.searchQuery.trim());
    await refreshHeaderCounters();

    if (state.view === "dashboard") {
      const [hosts, svcs, branches] = await Promise.all([
        api(`/api/v1/monitor/hosts?unhandled_only=true&q=${q}`),
        api(`/api/v1/monitor/services?unhandled_only=true&q=${q}`),
        api("/api/v1/monitor/branches/failover"),
      ]);
      state.hosts = hosts;
      state.services = svcs;
      state.branches = branches;
    } else if (state.view === "hosts" || state.view === "host_problems") {
      const uh = state.view === "host_problems" ? "true" : "false";
      state.hosts = await api(`/api/v1/monitor/hosts?unhandled_only=${uh}&q=${q}`);
    } else if (state.view === "services" || state.view === "service_problems") {
      const uh = state.view === "service_problems" ? "true" : "false";
      state.services = await api(`/api/v1/monitor/services?unhandled_only=${uh}&q=${q}`);
    } else if (state.view === "host_services") {
      state.services = await api(`/api/v1/monitor/services?host_id=${encodeURIComponent(state.selectedHostId || "")}&q=${q}`);
    } else if (state.view === "service_detail") {
      const svcs = await api(`/api/v1/monitor/services?host_id=${encodeURIComponent(state.selectedHostId || "")}`);
      const svc = svcs.find((x) => x.service_name === state.selectedServiceName) || null;
      state.serviceDetail = svc;
      if (svc && svc.host_display_name) state.selectedHostName = svc.host_display_name;
      const metricsList = (svc && Array.isArray(svc.metrics)) ? svc.metrics : [];
      if (metricsList.length > 0) {
        const range = state.serviceDetailRange || "4h";
        state.serviceDetailMetrics = await Promise.all(
          metricsList.map((m) =>
            api(`/api/v1/monitor/metrics?host_id=${encodeURIComponent(svc.host_id)}&service_name=${encodeURIComponent(svc.service_name)}&metric_key=${encodeURIComponent(m.key)}&range=${encodeURIComponent(range)}`)
              .then((data) => ({ metric: m, data }))
              .catch(() => ({ metric: m, data: null }))
          )
        );
      } else {
        state.serviceDetailMetrics = [];
      }
    } else if (state.view === "host_inventory") {
      state.hostInventory = await api(`/api/v1/monitor/hosts/${encodeURIComponent(state.selectedHostId || "")}/inventory`);
    } else if (state.view === "branches") {
      state.branches = await api("/api/v1/monitor/branches/failover");
    } else if (state.view === "downtimes") {
      state.downtimes = await api("/api/v1/monitor/downtimes");
    } else if (state.view === "events") {
      state.events = await api(`/api/v1/monitor/events?host_id=${q}`);
    } else if (state.view === "setup_folders") {
      state.folders = await api("/api/v1/setup/folders");
    } else if (state.view === "setup_hosts") {
      const [hosts, folders, branches, creds] = await Promise.all([
        api(`/api/v1/monitor/hosts?q=${q}`),
        api("/api/v1/setup/folders"),
        api("/api/v1/setup/branches"),
        canGlobalSetup() ? api("/api/v1/setup/credentials") : Promise.resolve([]),
      ]);
      state.hosts = hosts;
      state.folders = folders;
      state.branches = branches;
      state.credentials = creds;
    } else if (state.view === "setup_branches") {
      state.branches = await api("/api/v1/setup/branches");
    } else if (state.view === "setup_templates") {
      state.templates = await api("/api/v1/setup/snmp-templates");
      if (!state.selectedTemplateId && state.templates.length > 0) {
        state.selectedTemplateId = state.templates[0].id;
        state.templateDraft = state.templates[0].yaml;
      }
    } else if (state.view === "setup_notifications") {
      const [channels, rules, groups] = await Promise.all([
        api("/api/v1/setup/channels"),
        api("/api/v1/setup/notification-rules"),
        api("/api/v1/setup/contact-groups"),
      ]);
      state.channels = channels;
      state.notifRules = rules;
      state.contactGroups = groups;
    } else if (state.view === "setup_users") {
      const [users, groups, folders] = await Promise.all([
        state.user.role === "SuperAdmin" ? api("/api/v1/setup/users") : Promise.resolve([]),
        api("/api/v1/setup/contact-groups"),
        api("/api/v1/setup/folders"),
      ]);
      state.users = users;
      state.contactGroups = groups;
      state.folders = folders;
    } else if (state.view === "setup_tokens") {
      const [tokens, branches] = await Promise.all([
        api("/api/v1/setup/tokens"),
        api("/api/v1/setup/branches"),
      ]);
      state.tokens = tokens;
      state.branches = branches;
    } else if (state.view === "setup_activate") {
      const [pend, logs] = await Promise.all([
        api("/api/v1/setup/pending-changes"),
        api("/api/v1/setup/audit-log"),
      ]);
      state.pendingChanges = pend.items || [];
      state.pendingCount = pend.count ?? 0;
      state.auditLogs = logs;
    }
  } catch (e) {
    state.viewError = e.message;
  } finally {
    state.loading = false;
    render();
  }
}

function canGlobalSetup() {
  return state.user && ["SuperAdmin", "SysAdmin"].includes(state.user.role);
}
function canHostSetup() {
  return state.user && ["SuperAdmin", "SysAdmin", "BranchAdmin"].includes(state.user.role);
}
function canAck() {
  return state.user && ["SuperAdmin", "SysAdmin", "BranchAdmin", "Operator"].includes(state.user.role);
}

function renderTacticalSnapin() {
  const t = state.tactical;
  return `
    <div class="snapin-title">Tactical Overview</div>
    <div style="font-size:10px;color:var(--text-muted);margin:2px 0">Hosts</div>
    <div class="tactical-grid">
      <div class="tac-cell" data-nav="hosts"><span class="num">${t.hosts_total}</span><span class="lbl">Total</span></div>
      <div class="tac-cell ${t.hosts_problems > 0 ? "has-prob" : ""}" data-nav="host_problems"><span class="num">${t.hosts_problems}</span><span class="lbl">Prob</span></div>
      <div class="tac-cell ${t.hosts_unhandled > 0 ? "has-prob" : ""}" data-nav="host_problems"><span class="num">${t.hosts_unhandled}</span><span class="lbl">Unhand</span></div>
      <div class="tac-cell ${t.hosts_stale > 0 ? "has-warn" : ""}" data-nav="hosts"><span class="num">${t.hosts_stale}</span><span class="lbl">Stale</span></div>
    </div>
    <div style="font-size:10px;color:var(--text-muted);margin:6px 0 2px">Services</div>
    <div class="tactical-grid">
      <div class="tac-cell" data-nav="services"><span class="num">${t.services_total}</span><span class="lbl">Total</span></div>
      <div class="tac-cell ${t.services_problems > 0 ? "has-prob" : ""}" data-nav="service_problems"><span class="num">${t.services_problems}</span><span class="lbl">Prob</span></div>
      <div class="tac-cell ${t.services_unhandled > 0 ? "has-prob" : ""}" data-nav="service_problems"><span class="num">${t.services_unhandled}</span><span class="lbl">Unhand</span></div>
      <div class="tac-cell ${t.services_stale > 0 ? "has-warn" : ""}" data-nav="services"><span class="num">${t.services_stale}</span><span class="lbl">Stale</span></div>
    </div>`;
}

function renderLogin() {
  return `
    <div class="login-shell">
      <form class="login-card" id="login-form">
        <h1>${brandLogoSvg(26)} RustMon</h1>
        <p class="muted" style="margin:0 0 16px">Checkmk-Parity Multi-Branch Monitoring</p>
        ${state.globalError ? `<div class="error-banner"><span>${esc(state.globalError)}</span></div>` : ""}
        <div class="form-row">
          <label for="login-user">Username</label>
          <input id="login-user" name="username" required autocomplete="username" />
        </div>
        <div class="form-row">
          <label for="login-pass">Password</label>
          <input id="login-pass" name="password" type="password" required autocomplete="current-password" />
        </div>
        <button class="primary" type="submit" style="width:100%;margin-top:8px">Sign In</button>
      </form>
    </div>`;
}

function renderServiceTable(rows) {
  if (!rows.length) return `<div class="empty-box">Tidak ada service sesuai filter.</div>`;
  return `
    <div class="table-wrap">
      <table class="cmk-table">
        <thead>
          <tr>
            <th>State</th><th>Host</th><th>Service</th><th>Icons</th>
            <th>Status Detail</th><th>Perf-O-Meter</th><th>Checked</th><th>Age</th>
          </tr>
        </thead>
        <tbody>
          ${rows.map((s) => {
            const metricKey = s.metrics && s.metrics[0] ? s.metrics[0].key : "";
            return `<tr>
              <td>${svcPill(s.state)}</td>
              <td><a href="#" class="host-link" data-open-host="${esc(s.host_id)}" data-open-host-name="${esc(s.host_display_name || s.host_id)}" title="Lihat services ${esc(s.host_display_name || s.host_id)}"><strong>${esc(s.host_id)}</strong></a></td>
              <td><a href="#" class="host-link" data-open-svc-host="${esc(s.host_id)}" data-open-svc-host-name="${esc(s.host_display_name || s.host_id)}" data-open-svc-name="${esc(s.service_name)}" title="Lihat detail & grafik service"><strong>${esc(s.service_name)}</strong></a></td>
              <td style="white-space:nowrap">
                ${modeBadge(s.mode_badge)}
                ${s.is_acknowledged ? `<span class="badge badge-ack" title="Ack by ${esc(s.ack_by)}">ACK</span>` : ""}
                ${s.in_downtime ? `<span class="badge badge-dt">DT</span>` : ""}
                <button class="icon-btn" data-open-svc-host="${esc(s.host_id)}" data-open-svc-host-name="${esc(s.host_display_name || s.host_id)}" data-open-svc-name="${esc(s.service_name)}" title="Detail Service">🔎</button>
                ${metricKey ? `<button class="icon-btn" data-graph-host="${esc(s.host_id)}" data-graph-svc="${esc(s.service_name)}" data-graph-key="${esc(metricKey)}" title="Grafik">📈</button>` : ""}
                ${canAck() ? `<button class="icon-btn" data-ack-host="${esc(s.host_id)}" data-ack-svc="${esc(s.service_name)}" title="Acknowledge">✓</button>` : ""}
                ${canAck() ? `<button class="icon-btn" data-dt-host="${esc(s.host_id)}" data-dt-svc="${esc(s.service_name)}" title="Downtime">🕒</button>` : ""}
              </td>
              <td>${esc(s.summary)}</td>
              <td style="white-space:nowrap">${perfOMeter(s.metrics)}</td>
              <td>${relAge(s.last_check_utc)}</td>
              <td>${relAge(s.last_state_change)}</td>
            </tr>`;
          }).join("")}
        </tbody>
      </table>
    </div>`;
}

function renderHostTable(rows) {
  if (!rows.length) return `<div class="empty-box">Tidak ada host sesuai filter.</div>`;
  return `
    <div class="table-wrap">
      <table class="cmk-table">
        <thead>
          <tr>
            <th>State</th><th>Host</th><th>IP / Type</th><th>Mode & Icons</th>
            <th>Status Detail</th><th>Last Seen</th><th>Action</th>
          </tr>
        </thead>
        <tbody>
          ${rows.map((h) => `<tr>
            <td>${hostPill(h.state)}</td>
            <td><a href="#" class="host-link" data-open-host="${esc(h.id)}" data-open-host-name="${esc(h.display_name)}" title="Lihat services host ini"><strong>${esc(h.display_name)}</strong></a><div class="muted" style="font-size:10px">${esc(h.id)} • ${esc(h.folder_path || h.folder_id)}</div></td>
            <td>${esc(h.ip_address || "-")}<div class="muted" style="font-size:10px">${esc(h.host_type)}</div></td>
            <td>
              ${modeBadge(h.mode_badge)}
              ${h.tls_registered ? `<span class="badge badge-mtls" title="Checkmk mTLS Terdaftar">mTLS</span>` : ""}
              ${h.is_flapping ? `<span class="badge badge-fallback">FLAP</span>` : ""}
              ${h.is_acknowledged ? `<span class="badge badge-ack">ACK</span>` : ""}
              ${h.in_downtime ? `<span class="badge badge-dt">DT</span>` : ""}
            </td>
            <td>${esc(h.summary)}</td>
            <td>${relAge(h.last_seen_utc)}</td>
            <td style="white-space:nowrap">
              <button class="icon-btn" data-open-host="${esc(h.id)}" data-open-host-name="${esc(h.display_name)}" title="Services">⚙</button>
              <button class="icon-btn" data-open-inv="${esc(h.id)}" data-open-inv-name="${esc(h.display_name)}" title="HW/SW Inventory">📦</button>
              ${canAck() ? `<button class="icon-btn" data-ack-host="${esc(h.id)}" title="Ack">✓</button>` : ""}
              ${canAck() ? `<button class="icon-btn" data-dt-host="${esc(h.id)}" title="Downtime">🕒</button>` : ""}
              ${canAck() ? `<button class="icon-btn" data-force-host="${esc(h.id)}" title="Force Check">↻</button>` : ""}
              ${canHostSetup() ? `<button class="icon-btn icon-btn-danger" data-del-host="${esc(h.id)}" data-del-host-name="${esc(h.display_name)}" title="Hapus Host">🗑</button>` : ""}
            </td>
          </tr>`).join("")}
        </tbody>
      </table>
    </div>`;
}

function renderTlsRegisterBanner(hostId, services) {
  if (!hostId || !services.some((s) => (s.summary || "").includes("'16' banner") || (s.summary || "").includes("Checkmk TLS"))) {
    return "";
  }
  const srvHost = window.location.hostname || "<IP_SERVER_RUSTMON>";
  const cmd = `"C:\\Program Files\\cmkagent\\cmkagent.exe" register --server ${srvHost}:8001 --site rustmon --user admin --hostname ${hostId} --trust-cert`;
  return `
    <div class="tls-hint-box">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
        <strong>Agent aktif memakai TLS ("16" banner) — Daftarkan RustMon sebagai site mTLS tambahan (Checkmk tetap aman)</strong>
        <button class="ghost" id="copy-tls-cmd" data-cmd="${esc(cmd)}">📋 Salin Perintah</button>
      </div>
      <div class="muted" style="font-size:11px">Jalankan sekali di Command Prompt / PowerShell Administrator pada host target (pastikan port TCP 8001 / RUSTMON_RECEIVER_PORT terbuka di server RustMon):</div>
      <div class="cmd-code">${esc(cmd)}</div>
    </div>`;
}

function renderInventoryKvCard(title, obj) {
  const entries = Object.entries(obj || {});
  if (!entries.length) return "";
  return `
    <div class="inv-card">
      <h3>${esc(title)}</h3>
      <div class="inv-kv">
        ${entries.map(([k, v]) => `<div class="inv-kv-k">${esc(k)}</div><div class="inv-kv-v">${esc(v)}</div>`).join("")}
      </div>
    </div>`;
}

function renderInventoryMapTable(title, items) {
  if (!items || !items.length) return "";
  const cols = [];
  items.forEach((row) => {
    Object.keys(row || {}).forEach((k) => {
      if (!cols.includes(k)) cols.push(k);
    });
  });
  return `
    <div style="margin-bottom:12px">
      <div class="toolbar"><strong>${esc(title)} (${items.length})</strong></div>
      <div class="table-wrap">
        <table class="cmk-table">
          <thead><tr>${cols.map((c) => `<th>${esc(c)}</th>`).join("")}</tr></thead>
          <tbody>
            ${items.map((row) => `<tr>${cols.map((c) => `<td>${esc(row[c] ?? "")}</td>`).join("")}</tr>`).join("")}
          </tbody>
        </table>
      </div>
    </div>`;
}

function filterInventoryPackages(pkgs, query) {
  const needle = (query || "").trim().toLowerCase();
  if (!needle) return pkgs || [];
  return (pkgs || []).filter((p) =>
    [p.name, p.pkg_type, p.version, p.publisher, p.install_date, p.path]
      .some((v) => String(v || "").toLowerCase().includes(needle))
  );
}

function renderInventorySoftwareRows(pkgs) {
  if (!pkgs.length) return `<tr><td colspan="7" class="empty-box">Tidak ada paket software yang cocok.</td></tr>`;
  return pkgs.map((p) => `<tr>
    <td><strong>${esc(p.name)}</strong></td>
    <td>${esc(p.pkg_type || "-")}</td>
    <td>${esc(p.version || "-")}</td>
    <td>${esc(p.publisher || "-")}</td>
    <td>${esc(p.install_date || "-")}</td>
    <td>${esc(p.size || "-")}</td>
    <td style="font-size:11px">${esc(p.path || "-")}</td>
  </tr>`).join("");
}

function renderHostInventory() {
  const dto = state.hostInventory;
  const hostLabel = (dto && dto.display_name) || state.selectedHostName || state.selectedHostId || "";
  const hostId = (dto && dto.host_id) || state.selectedHostId || "";
  const inv = (dto && dto.inventory) || {};
  const pkgs = inv.software_packages || [];
  const filtered = filterInventoryPackages(pkgs, state.invSearch);
  const hwCards = [
    renderInventoryKvCard("System", inv.system),
    renderInventoryKvCard("BIOS", inv.bios),
    renderInventoryKvCard("Operating system", inv.os),
    renderInventoryKvCard("CPU", inv.cpu),
    renderInventoryKvCard("Memory (RAM)", inv.memory),
  ].join("");

  return `
    <div class="toolbar">
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
        <button class="ghost" data-nav="hosts">← All Hosts</button>
        <button class="ghost" data-open-host="${esc(hostId)}" data-open-host-name="${esc(hostLabel)}">⚙ Services</button>
        <strong>Inventory of host ${esc(hostLabel)} (${dto ? dto.total_entries : 0} entries)</strong>
        ${dto && dto.updated_at_utc ? `<span class="muted" style="font-size:11px">Updated ${relAge(dto.updated_at_utc)}</span>` : ""}
      </div>
      ${canAck() && hostId ? `<button class="primary" data-force-host="${esc(hostId)}">↻ Force Check</button>` : ""}
    </div>
    ${!dto || dto.total_entries === 0
      ? `<div class="empty-box">Belum ada data HW/SW Inventory untuk host ini. Pastikan agent terdaftar mTLS/pull aktif dan lakukan Force Check.</div>`
      : `
        ${hwCards ? `<div class="inv-grid">${hwCards}</div>` : ""}
        ${renderInventoryMapTable("Storage / Block devices", inv.disks || [])}
        ${renderInventoryMapTable("Graphic cards", inv.gpus || [])}
        <div>
          <div class="toolbar">
            <strong>Software packages (<span id="inv-sw-count">${filtered.length}</span> / ${pkgs.length})</strong>
            <input id="inv-search" type="search" value="${esc(state.invSearch)}" placeholder="Filter software / publisher / versi..." style="min-width:260px" />
          </div>
          <div class="table-wrap">
            <table class="cmk-table">
              <thead>
                <tr><th>Name</th><th>Type</th><th>Version</th><th>Publisher</th><th>Install date</th><th>Size</th><th>Path</th></tr>
              </thead>
              <tbody id="inv-sw-tbody">${renderInventorySoftwareRows(filtered)}</tbody>
            </table>
          </div>
        </div>`}`;
}

function svcStateBar(code) {
  switch (Number(code)) {
    case 0: return `<span class="state-bar state-bar-ok">OK</span>`;
    case 1: return `<span class="state-bar state-bar-warn">WARN</span>`;
    case 2: return `<span class="state-bar state-bar-crit">CRIT</span>`;
    case 3: return `<span class="state-bar state-bar-unkn">UNKN</span>`;
    default: return `<span class="state-bar state-bar-pend">PEND</span>`;
  }
}

function renderServiceDetail() {
  const svc = state.serviceDetail;
  const hostId = (svc && svc.host_id) || state.selectedHostId || "";
  const hostLabel = (svc && svc.host_display_name) || state.selectedHostName || hostId;
  const svcName = (svc && svc.service_name) || state.selectedServiceName || "";
  const toolbar = `
    <div class="toolbar">
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
        <button class="ghost" data-nav="hosts">← All Hosts</button>
        ${hostId ? `<button class="ghost" data-open-host="${esc(hostId)}" data-open-host-name="${esc(hostLabel)}">⚙ Services of ${esc(hostLabel)}</button>` : ""}
        ${hostId ? `<button class="ghost" data-open-inv="${esc(hostId)}" data-open-inv-name="${esc(hostLabel)}">📦 Inventory</button>` : ""}
        <strong>Service ${esc(svcName)}${hostLabel ? `, ${esc(hostLabel)}` : ""}</strong>
      </div>
      <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
        ${svc && canAck() ? `<button class="ghost" data-ack-host="${esc(svc.host_id)}" data-ack-svc="${esc(svc.service_name)}">✓ Acknowledge</button>` : ""}
        ${svc && canAck() ? `<button class="ghost" data-dt-host="${esc(svc.host_id)}" data-dt-svc="${esc(svc.service_name)}">🕒 Downtime</button>` : ""}
        ${hostId && canAck() ? `<button class="primary" data-force-host="${esc(hostId)}">↻ Force Check</button>` : ""}
      </div>
    </div>`;

  if (!svc) {
    return `${toolbar}<div class="empty-box">Service "${esc(svcName)}" tidak ditemukan pada host "${esc(hostId)}".</div>`;
  }

  const fmtStat = (v, unit) => (v == null ? "-" : `${Number(v).toFixed(2)}${unit ? ` ${esc(unit)}` : ""}`);
  const rawMetricsText = (svc.metrics && svc.metrics.length)
    ? svc.metrics.map((m) => `${m.key}=${Number(m.value).toFixed(Math.abs(Number(m.value)) >= 100 ? 0 : 2)}${m.unit || ""}`).join(" • ")
    : "-";
  const ranges = ["1h", "4h", "24h", "7d", "30d", "180d"];

  return `
    ${toolbar}
    <div class="table-wrap">
      <table class="svc-detail-table">
        <tbody>
          <tr>
            <th>Host name</th>
            <td><a href="#" class="host-link" data-open-host="${esc(svc.host_id)}" data-open-host-name="${esc(hostLabel)}"><strong>${esc(hostLabel)}</strong></a> <span class="muted">(${esc(svc.host_id)})</span></td>
          </tr>
          <tr>
            <th>Service name</th>
            <td><strong>${esc(svc.service_name)}</strong></td>
          </tr>
          <tr>
            <th>Service icons</th>
            <td style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
              ${modeBadge(svc.mode_badge)}
              ${svc.is_flapping ? `<span class="badge badge-fallback">FLAPPING</span>` : ""}
              ${svc.is_acknowledged ? `<span class="badge badge-ack">ACK by ${esc(svc.ack_by || "-")}${svc.ack_comment ? `: ${esc(svc.ack_comment)}` : ""}</span>` : ""}
              ${svc.in_downtime ? `<span class="badge badge-dt">IN DOWNTIME</span>` : ""}
              ${svc.service_name === "Check_MK_HW_SW_Inventory" ? `<button class="ghost" style="padding:2px 8px;font-size:11px" data-open-inv="${esc(svc.host_id)}" data-open-inv-name="${esc(hostLabel)}">📦 Buka HW/SW Inventory</button>` : ""}
            </td>
          </tr>
          <tr>
            <th>Service state</th>
            <td>${svcStateBar(svc.state)}</td>
          </tr>
          <tr>
            <th>State type / Attempt</th>
            <td>${esc(svc.state_type || "-")} (attempt ${esc(svc.current_attempt)})</td>
          </tr>
          <tr>
            <th>Summary / Output</th>
            <td>${esc(svc.summary)}</td>
          </tr>
          <tr>
            <th>Service Perf-O-Meter</th>
            <td><div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap"><div>${perfOMeter(svc.metrics)}</div><span class="muted" style="font-size:11px">${esc(rawMetricsText)}</span></div></td>
          </tr>
          <tr>
            <th>Last checked</th>
            <td>${esc(svc.last_check_utc)} <span class="muted">(${relAge(svc.last_check_utc)} ago)</span></td>
          </tr>
          <tr>
            <th>Age (Last state change)</th>
            <td>${esc(svc.last_state_change)} <span class="muted">(${relAge(svc.last_state_change)} ago)</span></td>
          </tr>
          <tr>
            <th>Last source</th>
            <td>${esc(svc.last_source || "-")}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <div style="margin-top:14px">
      <div class="toolbar">
        <strong>Service Graphs (${state.serviceDetailMetrics.length})</strong>
        <div style="display:flex;gap:5px;flex-wrap:wrap">
          ${ranges.map((r) => `<button class="${state.serviceDetailRange === r ? "primary" : "ghost"}" data-svc-range="${r}">${r}</button>`).join("")}
        </div>
      </div>
      ${state.serviceDetailMetrics.length === 0
        ? `<div class="empty-box">Service ini tidak mengirimkan metrik time-series.${svc.service_name === "Check_MK_HW_SW_Inventory" ? ` <button class="primary" style="margin-left:8px" data-open-inv="${esc(svc.host_id)}" data-open-inv-name="${esc(hostLabel)}">📦 Lihat HW/SW Inventory</button>` : ""}</div>`
        : `<div class="svc-graphs-grid">
            ${state.serviceDetailMetrics.map((entry, idx) => {
              const d = entry.data;
              const unit = (d && d.unit) || entry.metric.unit || "";
              return `
                <div class="svc-graph-card">
                  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:6px">
                    <strong>${esc(entry.metric.key)}${unit ? ` (${esc(unit)})` : ""}</strong>
                    <span class="badge">${esc((d && d.resolution) || state.serviceDetailRange)}</span>
                  </div>
                  <canvas class="chart-canvas" data-svc-chart-idx="${idx}" width="920" height="230"></canvas>
                  <div id="svc-chart-hover-${idx}" class="muted" style="font-size:11px;min-height:15px"></div>
                  ${d ? `<div class="svc-graph-stats">
                    <div><span class="muted">Min:</span> <strong>${fmtStat(d.min, unit)}</strong></div>
                    <div><span class="muted">Avg:</span> <strong>${fmtStat(d.avg, unit)}</strong></div>
                    <div><span class="muted">Max:</span> <strong>${fmtStat(d.max, unit)}</strong></div>
                    <div><span class="muted">Last:</span> <strong>${fmtStat(d.last, unit)}</strong></div>
                  </div>` : `<div class="muted" style="font-size:11px">Gagal memuat data grafik.</div>`}
                </div>`;
            }).join("")}
          </div>`}
    </div>`;
}

function renderBody() {
  if (state.loading) return `<div class="empty-box">Memuat data...</div>`;
  if (state.viewError) {
    return `<div class="error-banner"><span>Gagal memuat: ${esc(state.viewError)}</span><button id="retry-btn">Coba Lagi</button></div>`;
  }

  switch (state.view) {
    case "dashboard":
      return `
        <div class="cards-row">
          <div class="card"><h3>Hosts Health</h3><div style="font-size:22px;font-weight:800">${state.tactical.hosts_total - state.tactical.hosts_problems} / ${state.tactical.hosts_total} UP</div><div class="muted">Unhandled: ${state.tactical.hosts_unhandled} | Stale: ${state.tactical.hosts_stale}</div></div>
          <div class="card"><h3>Services Health</h3><div style="font-size:22px;font-weight:800">${state.tactical.services_total - state.tactical.services_problems} / ${state.tactical.services_total} OK</div><div class="muted">Unhandled: ${state.tactical.services_unhandled} | Stale: ${state.tactical.services_stale}</div></div>
          <div class="card"><h3>Branch Failover</h3><div style="font-size:22px;font-weight:800">${state.branches.filter((b) => b.current_mode !== "ACTIVE_PROXY").length} Fallback</div><div class="muted">Total cabang: ${state.branches.length}</div></div>
        </div>
        <div class="toolbar"><strong>Unhandled Service Problems (${state.services.length})</strong></div>
        ${renderServiceTable(state.services)}
        <div class="toolbar" style="margin-top:14px"><strong>Unhandled Host Problems (${state.hosts.length})</strong></div>
        ${renderHostTable(state.hosts)}`;

    case "hosts":
    case "host_problems":
      return `<div class="toolbar"><strong>${state.view === "host_problems" ? "Host Problems (Unhandled)" : "All Hosts"} (${state.hosts.length})</strong></div>${renderHostTable(state.hosts)}`;

    case "services":
    case "service_problems":
      return `<div class="toolbar"><strong>${state.view === "service_problems" ? "Service Problems (Unhandled)" : "All Services"} (${state.services.length})</strong></div>${renderServiceTable(state.services)}`;

    case "host_services":
      return `
        <div class="toolbar">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
            <button class="ghost" data-nav="hosts">← All Hosts</button>
            <strong>Services of host ${esc(state.selectedHostName || state.selectedHostId || "")} (${state.services.length})</strong>
          </div>
          <div style="display:flex;align-items:center;gap:6px">
            ${state.selectedHostId ? `<button class="ghost" data-open-inv="${esc(state.selectedHostId)}" data-open-inv-name="${esc(state.selectedHostName || state.selectedHostId)}">📦 Inventory</button>` : ""}
            ${canAck() && state.selectedHostId ? `<button class="primary" data-force-host="${esc(state.selectedHostId)}">↻ Force Check</button>` : ""}
          </div>
        </div>
        ${renderTlsRegisterBanner(state.selectedHostId, state.services)}
        ${renderServiceTable(state.services)}`;

    case "host_inventory":
      return renderHostInventory();

    case "service_detail":
      return renderServiceDetail();

    case "branches":
      return `
        <div class="toolbar"><strong>Hybrid Branch Failover Matrix</strong></div>
        <div class="table-wrap"><table class="cmk-table"><thead><tr><th>Cabang</th><th>Strategy</th><th>Current Mode</th><th>Proxy Host</th><th>TTL</th><th>Last Proxy Seen</th></tr></thead><tbody>
        ${state.branches.map((b) => `<tr>
          <td><strong>${esc(b.name)}</strong> <span class="muted">(${esc(b.id)})</span></td>
          <td>${esc(b.polling_strategy)}</td>
          <td>${b.current_mode === "ACTIVE_PROXY" ? `<span class="pill pill-ok">ACTIVE_PROXY</span>` : b.current_mode === "FALLBACK_DIRECT" ? `<span class="pill pill-unreach">FALLBACK_DIRECT</span>` : `<span class="pill pill-warn">STABILIZING</span>`}</td>
          <td>${esc(b.proxy_host_id || "-")}</td>
          <td>${b.proxy_ttl_sec}s</td>
          <td>${relAge(b.last_proxy_seen_utc)}</td>
        </tr>`).join("")}
        </tbody></table></div>`;

    case "downtimes":
      return `
        <div class="toolbar"><strong>Scheduled Downtimes</strong>${canAck() ? `<button class="primary" id="new-dt-btn">+ Schedule Downtime</button>` : ""}</div>
        <div class="table-wrap"><table class="cmk-table"><thead><tr><th>Scope</th><th>Target</th><th>Service</th><th>Start UTC</th><th>End UTC</th><th>Comment</th><th>Action</th></tr></thead><tbody>
        ${state.downtimes.map((d) => `<tr>
          <td>${esc(d.scope_type)}</td><td>${esc(d.target_id)}</td><td>${esc(d.service_name || "-")}</td>
          <td>${esc(d.start_utc)}</td><td>${esc(d.end_utc)}</td><td>${esc(d.comment)}</td>
          <td>${canAck() ? `<button class="danger-btn" data-del-dt="${esc(d.id)}">Hapus</button>` : ""}</td>
        </tr>`).join("")}
        </tbody></table></div>`;

    case "events":
      return `
        <div class="toolbar"><strong>Event History (${state.events.length})</strong></div>
        <div class="table-wrap"><table class="cmk-table"><thead><tr><th>Time</th><th>Host</th><th>Service</th><th>Transition</th><th>Type</th><th>Source</th><th>Summary</th></tr></thead><tbody>
        ${state.events.map((e) => `<tr>
          <td>${esc(e.occurred_utc)}</td><td>${esc(e.host_id)}</td><td>${esc(e.service_name || "_HOST_")}</td>
          <td>${e.prev_state} → ${e.new_state}</td><td>${esc(e.state_type)}</td><td>${esc(e.source)}</td><td>${esc(e.summary)}</td>
        </tr>`).join("")}
        </tbody></table></div>`;

    case "setup_folders":
      return `
        <div class="toolbar"><strong>Folders & Attribute Inheritance (WATO)</strong>${canGlobalSetup() ? `<button class="primary" id="new-folder-btn">+ Folder</button>` : ""}</div>
        <div class="table-wrap"><table class="cmk-table"><thead><tr><th>Path</th><th>ID</th><th>Inherited Branch</th><th>Inherited Parent</th><th>Interval</th><th>Tags</th></tr></thead><tbody>
        ${state.folders.map((f) => `<tr>
          <td><strong>${esc(f.effective.path_names.join(" / "))}</strong></td>
          <td><code>${esc(f.id)}</code></td>
          <td>${esc(f.effective.branch_id || "-")}</td>
          <td>${esc(f.effective.parent_host_id || "-")}</td>
          <td>${f.effective.check_interval_sec}s</td>
          <td><code>${esc(JSON.stringify(f.effective.tags))}</code></td>
        </tr>`).join("")}
        </tbody></table></div>`;

    case "setup_hosts":
      return `
        <div class="toolbar"><strong>Setup Hosts (${state.hosts.length})</strong>${canHostSetup() ? `<button class="primary" id="new-host-btn">+ Tambah Host</button>` : ""}</div>
        ${renderHostTable(state.hosts)}`;

    case "setup_branches":
      return `
        <div class="toolbar"><strong>Branch & Satellite Proxy Setup</strong>${canGlobalSetup() ? `<button class="primary" id="new-branch-btn">+ Cabang</button>` : ""}</div>
        <div class="table-wrap"><table class="cmk-table"><thead><tr><th>ID</th><th>Name</th><th>Strategy</th><th>VPN Fallback</th><th>TTL</th><th>Recovery Cycles</th></tr></thead><tbody>
        ${state.branches.map((b) => `<tr>
          <td><code>${esc(b.id)}</code></td><td>${esc(b.name)}</td><td>${esc(b.polling_strategy)}</td>
          <td>${b.vpn_fallback_enabled ? "Ya" : "Tidak"}</td><td>${b.proxy_ttl_sec}s</td><td>${b.recovery_confirm_count}</td>
        </tr>`).join("")}
        </tbody></table></div>`;

    case "setup_templates":
      return `
        <div class="toolbar">
          <div>
            <strong>SNMP YAML Template Editor</strong>
            <select id="tpl-select" style="margin-left:8px">
              ${state.templates.map((t) => `<option value="${esc(t.id)}" ${t.id === state.selectedTemplateId ? "selected" : ""}>${esc(t.id)} — ${esc(t.name)}</option>`).join("")}
            </select>
          </div>
          <div>
            <button id="tpl-validate-btn">Validate YAML</button>
            <button class="primary" id="tpl-save-btn">Save Template</button>
          </div>
        </div>
        ${state.templateValidateMsg ? `<div class="card" style="margin-bottom:8px">${esc(state.templateValidateMsg)}</div>` : ""}
        <textarea id="tpl-editor" class="yaml-editor">${esc(state.templateDraft)}</textarea>`;

    case "setup_notifications":
      return `
        <div class="toolbar"><strong>Notification Channels & Rules</strong><button class="primary" id="new-channel-btn">+ Channel</button></div>
        <div class="table-wrap" style="margin-bottom:12px"><table class="cmk-table"><thead><tr><th>Channel ID</th><th>Name</th><th>Provider</th><th>Secret</th><th>Enabled</th></tr></thead><tbody>
        ${state.channels.map((c) => `<tr><td><code>${esc(c.id)}</code></td><td>${esc(c.name)}</td><td>${esc(c.provider)}</td><td><code>${esc(c.secret_masked)}</code></td><td>${c.is_enabled ? "ON" : "OFF"}</td></tr>`).join("")}
        </tbody></table></div>
        <div class="toolbar"><strong>Notification Rules</strong><button class="primary" id="new-rule-btn">+ Rule</button></div>
        <div class="table-wrap"><table class="cmk-table"><thead><tr><th>Priority</th><th>Name</th><th>Channel</th><th>Contact Group</th><th>Timeperiod</th><th>Escalate</th><th>Bulk</th></tr></thead><tbody>
        ${state.notifRules.map((r) => `<tr><td>${r.priority}</td><td>${esc(r.name)}</td><td>${esc(r.channel_id)}</td><td>${esc(r.contact_group_id)}</td><td>${esc(r.timeperiod_id)}</td><td>${r.escalate_after_min}m</td><td>${r.bulk_window_sec}s</td></tr>`).join("")}
        </tbody></table></div>`;

    case "setup_users":
      return `
        <div class="toolbar"><strong>Users & Contact Groups</strong>${state.user.role === "SuperAdmin" ? `<button class="primary" id="new-user-btn">+ User</button>` : ""}</div>
        <div class="table-wrap"><table class="cmk-table"><thead><tr><th>Username</th><th>Display</th><th>Role</th><th>Email</th><th>Telegram</th><th>WhatsApp</th><th>Active</th></tr></thead><tbody>
        ${state.users.map((u) => `<tr><td><strong>${esc(u.username)}</strong></td><td>${esc(u.display_name)}</td><td>${esc(u.role)}</td><td>${esc(u.email || "-")}</td><td>${esc(u.telegram_chat_id || "-")}</td><td>${esc(u.whatsapp_target || "-")}</td><td>${u.is_active ? "Yes" : "No"}</td></tr>`).join("")}
        </tbody></table></div>`;

    case "setup_tokens":
      return `
        <div class="toolbar"><strong>Agent & Satellite Proxy Bearer Tokens</strong><button class="primary" id="new-token-btn">+ Generate Token</button></div>
        ${state.newTokenPlain ? `<div class="card" style="margin-bottom:10px;border-color:var(--cmk-ok)"><strong>Token baru (salin sekarang, hanya tampil sekali):</strong><br/><code>${esc(state.newTokenPlain)}</code></div>` : ""}
        <div class="table-wrap"><table class="cmk-table"><thead><tr><th>Name</th><th>Scope</th><th>Branch</th><th>Bound Host</th><th>Last Used</th><th>Action</th></tr></thead><tbody>
        ${state.tokens.map((t) => `<tr><td>${esc(t.name)}</td><td>${esc(t.scope)}</td><td>${esc(t.branch_id || "-")}</td><td>${esc(t.bound_host_id || "-")}</td><td>${relAge(t.last_used_utc)}</td><td><button class="danger-btn" data-del-tok="${esc(t.id)}">Revoke</button></td></tr>`).join("")}
        </tbody></table></div>`;

    case "setup_activate":
      return `
        <div class="toolbar">
          <strong>Pending Changes (${state.pendingChanges.length})</strong>
          <button class="${state.pendingChanges.length ? "warn-btn" : "primary"}" id="activate-now-btn">Activate Changes (Atomic Hot-Reload)</button>
        </div>
        <div class="table-wrap" style="margin-bottom:14px"><table class="cmk-table"><thead><tr><th>#</th><th>Actor</th><th>Action</th><th>Entity</th><th>Summary</th><th>Time</th></tr></thead><tbody>
        ${state.pendingChanges.length ? state.pendingChanges.map((p) => `<tr><td>${p.id}</td><td>${esc(p.actor)}</td><td>${esc(p.action)}</td><td>${esc(p.entity_type)}:${esc(p.entity_id)}</td><td>${esc(p.summary)}</td><td>${esc(p.created_at)}</td></tr>`).join("") : `<tr><td colspan="6" class="muted">Tidak ada pending changes.</td></tr>`}
        </tbody></table></div>
        <div class="toolbar"><strong>Audit Log</strong></div>
        <div class="table-wrap"><table class="cmk-table"><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead><tbody>
        ${state.auditLogs.map((a) => `<tr><td>${esc(a.occurred_utc)}</td><td>${esc(a.actor)}</td><td>${esc(a.action)}</td><td>${esc(a.target)}</td><td><code>${esc(a.detail_json || "")}</code></td></tr>`).join("")}
        </tbody></table></div>`;

    default:
      return `<div class="empty-box">View tidak ditemukan</div>`;
  }
}

function renderModal() {
  if (!state.modal) return "";
  const m = state.modal;
  if (m.type === "ack") {
    return `<div class="backdrop"><form class="modal" id="modal-form">
      <h3 style="margin-top:0">Acknowledge Problem</h3>
      <div class="muted" style="margin-bottom:8px">${esc(m.host_id)} ${m.service_name ? `/ ${esc(m.service_name)}` : ""}</div>
      <div class="form-row"><label>Komentar</label><input name="comment" required value="Sedang ditangani NOC" /></div>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:12px">
        <button type="button" id="modal-cancel">Batal</button>
        <button class="primary" type="submit">Acknowledge</button>
      </div>
    </form></div>`;
  }
  if (m.type === "downtime") {
    const now = new Date();
    const end = new Date(now.getTime() + 2 * 3600 * 1000);
    return `<div class="backdrop"><form class="modal" id="modal-form">
      <h3 style="margin-top:0">Schedule Downtime</h3>
      <div class="form-row"><label>Scope</label><select name="scope_type"><option value="${m.service_name ? "service" : "host"}">${m.service_name ? "service" : "host"}</option><option value="folder">folder</option><option value="branch">branch</option></select></div>
      <div class="form-row"><label>Target ID</label><input name="target_id" required value="${esc(m.host_id || "")}" /></div>
      <div class="form-row"><label>Service (opsional)</label><input name="service_name" value="${esc(m.service_name || "")}" /></div>
      <div class="form-grid">
        <div class="form-row"><label>Start UTC</label><input name="start_utc" required value="${now.toISOString().slice(0, 19)}Z" /></div>
        <div class="form-row"><label>End UTC</label><input name="end_utc" required value="${end.toISOString().slice(0, 19)}Z" /></div>
      </div>
      <div class="form-row"><label>Comment</label><input name="comment" required value="Scheduled maintenance" /></div>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:12px">
        <button type="button" id="modal-cancel">Batal</button>
        <button class="primary" type="submit">Simpan Downtime</button>
      </div>
    </form></div>`;
  }
  if (m.type === "createHost") {
    return `<div class="backdrop"><form class="modal" id="modal-form">
      <h3 style="margin-top:0">Tambah Host Baru</h3>
      <div class="form-grid">
        <div class="form-row"><label>Host ID</label><input name="id" required placeholder="sby-sw-01" /></div>
        <div class="form-row"><label>Display Name</label><input name="display_name" required placeholder="Switch SBY 01" /></div>
        <div class="form-row"><label>Folder</label><select name="folder_id">${state.folders.map((f) => `<option value="${esc(f.id)}">${esc(f.effective.path_names.join(" / "))}</option>`).join("")}</select></div>
        <div class="form-row"><label>Type</label><select name="host_type"><option value="cmk_agent_pull">cmk_agent_pull (Pull TCP 6556)</option><option value="snmp_device">snmp_device</option><option value="push_agent">push_agent</option><option value="unifi_ap">unifi_ap</option><option value="icmp_only">icmp_only</option><option value="satellite_proxy">satellite_proxy</option></select></div>
        <div class="form-row"><label>IP Address</label><input name="ip_address" placeholder="10.10.1.2 atau 10.10.1.2:6556" /></div>
        <div class="form-row"><label>SNMP Template</label><input name="snmp_template" placeholder="ruijie-switch-poe" /></div>
      </div>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:12px">
        <button type="button" id="modal-cancel">Batal</button>
        <button class="primary" type="submit">Stage Host</button>
      </div>
    </form></div>`;
  }
  if (m.type === "createFolder") {
    return `<div class="backdrop"><form class="modal" id="modal-form">
      <h3 style="margin-top:0">Tambah Folder WATO</h3>
      <div class="form-grid">
        <div class="form-row"><label>ID</label><input name="id" required placeholder="f-sby" /></div>
        <div class="form-row"><label>Nama</label><input name="name" required placeholder="Cabang_Surabaya" /></div>
        <div class="form-row"><label>Parent Folder</label><select name="parent_folder_id">${state.folders.map((f) => `<option value="${esc(f.id)}">${esc(f.effective.path_names.join(" / "))}</option>`).join("")}</select></div>
        <div class="form-row"><label>Branch ID (opsional)</label><input name="branch_id" placeholder="depo-surabaya" /></div>
      </div>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:12px">
        <button type="button" id="modal-cancel">Batal</button>
        <button class="primary" type="submit">Stage Folder</button>
      </div>
    </form></div>`;
  }
  if (m.type === "createBranch") {
    return `<div class="backdrop"><form class="modal" id="modal-form">
      <h3 style="margin-top:0">Tambah Cabang / Depo</h3>
      <div class="form-grid">
        <div class="form-row"><label>Branch ID</label><input name="id" required placeholder="depo-surabaya" /></div>
        <div class="form-row"><label>Nama</label><input name="name" required placeholder="Depo Surabaya" /></div>
        <div class="form-row"><label>Strategy</label><select name="polling_strategy"><option value="HYBRID_PROXY_FIRST">HYBRID_PROXY_FIRST</option><option value="PROXY_ONLY">PROXY_ONLY</option><option value="DIRECT_ONLY">DIRECT_ONLY</option></select></div>
        <div class="form-row"><label>Proxy TTL (detik)</label><input name="proxy_ttl_sec" type="number" value="90" /></div>
      </div>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:12px">
        <button type="button" id="modal-cancel">Batal</button>
        <button class="primary" type="submit">Stage Branch</button>
      </div>
    </form></div>`;
  }
  if (m.type === "createToken") {
    return `<div class="backdrop"><form class="modal" id="modal-form">
      <h3 style="margin-top:0">Generate Bearer Token</h3>
      <div class="form-row"><label>Nama Token</label><input name="name" required placeholder="Proxy Depo Surabaya" /></div>
      <div class="form-row"><label>Scope</label><select name="scope"><option value="agent_push">agent_push</option><option value="satellite_proxy">satellite_proxy</option><option value="enrollment">enrollment</option></select></div>
      <div class="form-row"><label>Branch ID (opsional)</label><input name="branch_id" /></div>
      <div class="form-row"><label>Bound Host ID (opsional)</label><input name="bound_host_id" /></div>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:12px">
        <button type="button" id="modal-cancel">Batal</button>
        <button class="primary" type="submit">Generate</button>
      </div>
    </form></div>`;
  }
  return "";
}

function renderGraphDrawer() {
  const g = state.graphDrawer;
  if (!g) return "";
  const d = g.data;
  const fmt = (v) => (v == null ? "-" : Number(v).toFixed(2));
  return `
    <div class="drawer">
      <div style="display:flex;justify-content:space-between;align-items:center">
        <div>
          <strong style="font-size:15px">${esc(g.host_id)} / ${esc(g.service_name)}</strong>
          <div class="muted">${esc(g.metric_key)} ${d ? `• <span class="badge">${esc(d.resolution)}</span>` : ""}</div>
        </div>
        <button id="drawer-close">Tutup ✕</button>
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap">
        ${["1h", "4h", "24h", "7d", "30d", "180d"].map((r) => `<button class="${g.range === r ? "primary" : ""}" data-graph-range="${r}">${r}</button>`).join("")}
      </div>
      <canvas id="metric-canvas" class="chart-canvas" width="630" height="260"></canvas>
      <div id="chart-hover" class="muted" style="font-size:11px;min-height:16px"></div>
      ${d ? `<div class="cards-row" style="margin:0">
        <div class="card"><h3>Min</h3><strong>${fmt(d.min)} ${esc(d.unit || "")}</strong></div>
        <div class="card"><h3>Avg</h3><strong>${fmt(d.avg)} ${esc(d.unit || "")}</strong></div>
        <div class="card"><h3>Max</h3><strong>${fmt(d.max)} ${esc(d.unit || "")}</strong></div>
        <div class="card"><h3>Last</h3><strong>${fmt(d.last)} ${esc(d.unit || "")}</strong></div>
      </div>` : `<div class="muted">Memuat metrik...</div>`}
    </div>`;
}

function renderChartCanvas(canvas, hoverEl, metricData) {
  if (!canvas || !metricData) return;
  const ctx = canvas.getContext("2d");
  const w = canvas.width;
  const h = canvas.height;
  ctx.clearRect(0, 0, w, h);

  const pts = metricData.points || [];
  const pad = { l: 48, r: 16, t: 18, b: 26 };
  if (pts.length === 0) {
    ctx.fillStyle = "#93a4b8";
    ctx.font = "13px sans-serif";
    ctx.fillText("Belum ada data metrik pada rentang ini.", 180, 120);
    return;
  }

  let yMin = Math.min(...pts.map((p) => p.min));
  let yMax = Math.max(...pts.map((p) => p.max));
  if (metricData.warn != null) yMax = Math.max(yMax, metricData.warn);
  if (metricData.crit != null) yMax = Math.max(yMax, metricData.crit);
  if (yMax <= yMin) yMax = yMin + 1;

  const tMin = pts[0].ts;
  const tMax = pts[pts.length - 1].ts === tMin ? tMin + 1 : pts[pts.length - 1].ts;
  const px = (ts) => pad.l + ((ts - tMin) / (tMax - tMin)) * (w - pad.l - pad.r);
  const py = (val) => h - pad.b - ((val - yMin) / (yMax - yMin)) * (h - pad.t - pad.b);

  ctx.strokeStyle = "#2b3848";
  ctx.lineWidth = 1;
  ctx.fillStyle = "#93a4b8";
  ctx.font = "10px sans-serif";
  for (let i = 0; i <= 4; i++) {
    const val = yMin + ((yMax - yMin) * i) / 4;
    const y = py(val);
    ctx.beginPath();
    ctx.moveTo(pad.l, y);
    ctx.lineTo(w - pad.r, y);
    ctx.stroke();
    ctx.fillText(val.toFixed(1), 4, y + 3);
  }

  const drawThresh = (val, color, label) => {
    if (val == null) return;
    const y = py(val);
    ctx.save();
    ctx.strokeStyle = color;
    ctx.setLineDash([5, 4]);
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.moveTo(pad.l, y);
    ctx.lineTo(w - pad.r, y);
    ctx.stroke();
    ctx.fillStyle = color;
    ctx.fillText(`${label} ${val}`, pad.l + 4, y - 4);
    ctx.restore();
  };
  drawThresh(metricData.warn, "#ffd703", "WARN");
  drawThresh(metricData.crit, "#ff3232", "CRIT");

  ctx.strokeStyle = "#13d389";
  ctx.lineWidth = 2;
  ctx.beginPath();
  pts.forEach((p, idx) => {
    const x = px(p.ts);
    const y = py(p.val);
    if (idx === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  });
  ctx.stroke();

  canvas.onmousemove = (ev) => {
    const rect = canvas.getBoundingClientRect();
    const xRel = ((ev.clientX - rect.left) / rect.width) * w;
    let best = pts[0];
    let bestDist = Infinity;
    for (const p of pts) {
      const dist = Math.abs(px(p.ts) - xRel);
      if (dist < bestDist) { bestDist = dist; best = p; }
    }
    if (hoverEl && best) {
      hoverEl.textContent = `${new Date(best.ts * 1000).toISOString()} — val=${best.val.toFixed(2)} (min=${best.min.toFixed(2)}, max=${best.max.toFixed(2)})`;
    }
  };
}

function drawChart() {
  const g = state.graphDrawer;
  if (!g || !g.data) return;
  renderChartCanvas(
    document.getElementById("metric-canvas"),
    document.getElementById("chart-hover"),
    g.data,
  );
}

function drawServiceDetailCharts() {
  if (state.view !== "service_detail" || !Array.isArray(state.serviceDetailMetrics)) return;
  document.querySelectorAll("[data-svc-chart-idx]").forEach((canvas) => {
    const idx = Number(canvas.getAttribute("data-svc-chart-idx"));
    const entry = state.serviceDetailMetrics[idx];
    if (entry && entry.data) {
      renderChartCanvas(
        canvas,
        document.getElementById(`svc-chart-hover-${idx}`),
        entry.data,
      );
    }
  });
}

async function openGraph(hostId, serviceName, metricKey, range = "1h") {
  state.graphDrawer = { host_id: hostId, service_name: serviceName, metric_key: metricKey, range, data: null };
  render();
  try {
    const data = await api(`/api/v1/monitor/metrics?host_id=${encodeURIComponent(hostId)}&service_name=${encodeURIComponent(serviceName)}&metric_key=${encodeURIComponent(metricKey)}&range=${range}`);
    if (state.graphDrawer) {
      state.graphDrawer.data = data;
      render();
    }
  } catch (e) {
    state.globalError = e.message;
    render();
  }
}

function render() {
  document.documentElement.setAttribute("data-theme", state.theme);
  const root = document.getElementById("app");
  if (!state.user) {
    root.innerHTML = renderLogin();
    bindEvents();
    return;
  }

  const navItem = (id, icon, label) =>
    `<button class="nav-btn ${state.view === id ? "active" : ""}" data-nav="${id}"><span>${icon}</span><span class="sidebar-hide">${label}</span></button>`;

  root.innerHTML = `
    <div class="layout ${state.sidebarCollapsed ? "collapsed" : ""}">
      <aside class="sidebar">
        <div class="brand-row">
          <div class="brand-title">${brandLogoSvg(22)}<span class="sidebar-hide">RustMon</span></div>
          <button id="toggle-sidebar" class="ghost" title="Toggle Sidebar">☰</button>
        </div>
        <div id="sidebar-tactical" class="snapin sidebar-hide">${renderTacticalSnapin()}</div>
        <div class="nav-section sidebar-hide">Monitor</div>
        ${navItem("dashboard", "◈", "Main Dashboard")}
        ${navItem("hosts", "🖥", "All Hosts")}
        ${navItem("host_problems", "⚠", "Host Problems")}
        ${navItem("services", "⚙", "All Services")}
        ${navItem("service_problems", "🔴", "Service Problems")}
        ${navItem("branches", "⇄", "Branch Failover")}
        ${navItem("downtimes", "🕒", "Downtimes")}
        ${navItem("events", "📜", "Event History")}
        ${canHostSetup() ? `
          <div class="nav-section sidebar-hide">Setup (WATO)</div>
          ${navItem("setup_hosts", "＋", "Hosts")}
          ${canGlobalSetup() ? navItem("setup_folders", "📁", "Folders & Inheritance") : ""}
          ${canGlobalSetup() ? navItem("setup_branches", "🏢", "Branch & Proxy") : ""}
          ${canGlobalSetup() ? navItem("setup_templates", "📄", "SNMP Templates") : ""}
          ${canGlobalSetup() ? navItem("setup_notifications", "🔔", "Notifications") : ""}
          ${canGlobalSetup() ? navItem("setup_users", "👥", "Users & Groups") : ""}
          ${canGlobalSetup() ? navItem("setup_tokens", "🔑", "Agent Tokens") : ""}
          ${navItem("setup_activate", "⚡", "Activate Changes")}
        ` : ""}
      </aside>
      <div class="main-col">
        <header class="topbar">
          <div class="topbar-left">
            <input id="quick-search" class="search-input" placeholder="Quick Search Host / Service / IP (Ctrl+K atau /)" value="${esc(state.searchQuery)}" />
          </div>
          <div class="topbar-right">
            <span class="sse-pill"><span class="sse-dot ${state.sseConnected ? "" : "offline"}"></span> Live SSE</span>
            ${canHostSetup() ? `<button id="pending-btn" class="${state.pendingCount > 0 ? "warn-btn" : "ghost"}">${state.pendingCount} changes</button>` : ""}
            <button id="theme-btn" class="ghost" title="Toggle Dark/Light">${state.theme === "dark" ? "☀" : "🌙"}</button>
            <span class="muted">${esc(state.user.username)} (${esc(state.user.role)})</span>
            <button id="logout-btn" class="ghost">Logout</button>
          </div>
        </header>
        <main class="content">
          ${state.globalError ? `<div class="error-banner"><span>${esc(state.globalError)}</span><button id="dismiss-err">✕</button></div>` : ""}
          ${renderBody()}
        </main>
      </div>
    </div>
    ${renderModal()}
    ${renderGraphDrawer()}`;

  bindEvents();
  drawChart();
  drawServiceDetailCharts();
}

function bindEvents() {
  const loginForm = document.getElementById("login-form");
  if (loginForm) {
    loginForm.onsubmit = async (e) => {
      e.preventDefault();
      state.globalError = null;
      const fd = new FormData(loginForm);
      try {
        state.user = await api("/api/v1/auth/login", {
          method: "POST",
          body: JSON.stringify({ username: fd.get("username"), password: fd.get("password") }),
        });
        connectSse();
        await loadViewData(true);
      } catch (err) {
        state.globalError = err.message;
        render();
      }
    };
    return;
  }

  document.querySelectorAll("[data-nav]").forEach((el) => {
    el.onclick = () => {
      state.view = el.getAttribute("data-nav");
      loadViewData(true);
    };
  });

  document.querySelectorAll("[data-open-host]").forEach((el) => {
    el.onclick = (ev) => {
      ev.preventDefault();
      state.selectedHostId = el.getAttribute("data-open-host");
      state.selectedHostName = el.getAttribute("data-open-host-name") || state.selectedHostId;
      state.view = "host_services";
      loadViewData(true);
    };
  });

  document.querySelectorAll("[data-open-svc-name]").forEach((el) => {
    el.onclick = (ev) => {
      ev.preventDefault();
      state.selectedHostId = el.getAttribute("data-open-svc-host");
      state.selectedHostName = el.getAttribute("data-open-svc-host-name") || state.selectedHostId;
      state.selectedServiceName = el.getAttribute("data-open-svc-name");
      state.serviceDetail = null;
      state.serviceDetailMetrics = [];
      state.view = "service_detail";
      loadViewData(true);
    };
  });

  document.querySelectorAll("[data-svc-range]").forEach((b) => {
    b.onclick = () => {
      state.serviceDetailRange = b.getAttribute("data-svc-range") || "4h";
      loadViewData(true);
    };
  });

  document.querySelectorAll("[data-open-inv]").forEach((el) => {
    el.onclick = (ev) => {
      ev.preventDefault();
      state.selectedHostId = el.getAttribute("data-open-inv");
      state.selectedHostName = el.getAttribute("data-open-inv-name") || state.selectedHostId;
      state.invSearch = "";
      state.view = "host_inventory";
      loadViewData(true);
    };
  });

  const copyTlsBtn = document.getElementById("copy-tls-cmd");
  if (copyTlsBtn) {
    copyTlsBtn.onclick = async () => {
      const cmd = copyTlsBtn.getAttribute("data-cmd") || "";
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(cmd);
        }
        copyTlsBtn.textContent = "✓ Tersalin";
      } catch {
        copyTlsBtn.textContent = "Salin manual di kotak";
      }
    };
  }

  const invSearchEl = document.getElementById("inv-search");
  if (invSearchEl) {
    invSearchEl.oninput = (e) => {
      state.invSearch = e.target.value;
      const pkgs = (state.hostInventory && state.hostInventory.inventory && state.hostInventory.inventory.software_packages) || [];
      const filtered = filterInventoryPackages(pkgs, state.invSearch);
      const tbody = document.getElementById("inv-sw-tbody");
      const cnt = document.getElementById("inv-sw-count");
      if (tbody) tbody.innerHTML = renderInventorySoftwareRows(filtered);
      if (cnt) cnt.textContent = String(filtered.length);
    };
  }

  const sbBtn = document.getElementById("toggle-sidebar");
  if (sbBtn) sbBtn.onclick = () => { state.sidebarCollapsed = !state.sidebarCollapsed; render(); };

  const themeBtn = document.getElementById("theme-btn");
  if (themeBtn) themeBtn.onclick = () => {
    state.theme = state.theme === "dark" ? "light" : "dark";
    localStorage.setItem("rustmon_theme", state.theme);
    render();
  };

  const pendBtn = document.getElementById("pending-btn");
  if (pendBtn) pendBtn.onclick = () => { state.view = "setup_activate"; loadViewData(true); };

  const logoutBtn = document.getElementById("logout-btn");
  if (logoutBtn) logoutBtn.onclick = async () => {
    await api("/api/v1/auth/logout", { method: "POST" }).catch(() => {});
    disconnectSse();
    state.user = null;
    render();
  };

  const dismissErr = document.getElementById("dismiss-err");
  if (dismissErr) dismissErr.onclick = () => { state.globalError = null; render(); };

  const retryBtn = document.getElementById("retry-btn");
  if (retryBtn) retryBtn.onclick = () => loadViewData(true);

  const searchEl = document.getElementById("quick-search");
  if (searchEl) {
    searchEl.oninput = (e) => { state.searchQuery = e.target.value; };
    searchEl.onkeydown = (e) => { if (e.key === "Enter") loadViewData(true); };
  }

  document.querySelectorAll("[data-ack-host]").forEach((b) => {
    b.onclick = () => {
      state.modal = {
        type: "ack",
        host_id: b.getAttribute("data-ack-host"),
        service_name: b.getAttribute("data-ack-svc") || null,
      };
      render();
    };
  });

  document.querySelectorAll("[data-dt-host]").forEach((b) => {
    b.onclick = () => {
      state.modal = {
        type: "downtime",
        host_id: b.getAttribute("data-dt-host"),
        service_name: b.getAttribute("data-dt-svc") || "",
      };
      render();
    };
  });

  document.querySelectorAll("[data-force-host]").forEach((b) => {
    b.onclick = async () => {
      try {
        await api("/api/v1/monitor/force-check", {
          method: "POST",
          body: JSON.stringify({ host_id: b.getAttribute("data-force-host") }),
        });
        loadViewData(false);
      } catch (err) { state.globalError = err.message; render(); }
    };
  });

  document.querySelectorAll("[data-graph-host]").forEach((b) => {
    b.onclick = () => openGraph(
      b.getAttribute("data-graph-host"),
      b.getAttribute("data-graph-svc"),
      b.getAttribute("data-graph-key"),
    );
  });

  document.querySelectorAll("[data-graph-range]").forEach((b) => {
    b.onclick = () => openGraph(
      state.graphDrawer.host_id,
      state.graphDrawer.service_name,
      state.graphDrawer.metric_key,
      b.getAttribute("data-graph-range"),
    );
  });

  const drawerClose = document.getElementById("drawer-close");
  if (drawerClose) drawerClose.onclick = () => { state.graphDrawer = null; render(); };

  document.querySelectorAll("[data-del-dt]").forEach((b) => {
    b.onclick = async () => {
      await api(`/api/v1/monitor/downtimes/${b.getAttribute("data-del-dt")}`, { method: "DELETE" });
      loadViewData(true);
    };
  });
  document.querySelectorAll("[data-del-tok]").forEach((b) => {
    b.onclick = async () => {
      await api(`/api/v1/setup/tokens/${b.getAttribute("data-del-tok")}`, { method: "DELETE" });
      loadViewData(true);
    };
  });
  document.querySelectorAll("[data-del-host]").forEach((b) => {
    b.onclick = async () => {
      const id = b.getAttribute("data-del-host");
      const name = b.getAttribute("data-del-host-name") || id;
      if (!window.confirm(`Hapus host "${name}" (${id})?`)) return;
      try {
        await api(`/api/v1/setup/hosts/${encodeURIComponent(id)}`, { method: "DELETE" });
        await loadViewData(true);
      } catch (err) {
        state.globalError = err.message;
        render();
      }
    };
  });

  const bindBtn = (id, fn) => { const el = document.getElementById(id); if (el) el.onclick = fn; };
  bindBtn("new-dt-btn", () => { state.modal = { type: "downtime" }; render(); });
  bindBtn("new-host-btn", () => { state.modal = { type: "createHost" }; render(); });
  bindBtn("new-folder-btn", () => { state.modal = { type: "createFolder" }; render(); });
  bindBtn("new-branch-btn", () => { state.modal = { type: "createBranch" }; render(); });
  bindBtn("new-token-btn", () => { state.modal = { type: "createToken" }; render(); });

  const tplSel = document.getElementById("tpl-select");
  if (tplSel) tplSel.onchange = (e) => {
    const found = state.templates.find((t) => t.id === e.target.value);
    if (found) {
      state.selectedTemplateId = found.id;
      state.templateDraft = found.yaml;
      state.templateValidateMsg = null;
      render();
    }
  };
  const tplEditor = document.getElementById("tpl-editor");
  if (tplEditor) tplEditor.oninput = (e) => { state.templateDraft = e.target.value; };

  bindBtn("tpl-validate-btn", async () => {
    try {
      const res = await api("/api/v1/setup/snmp-templates/validate", {
        method: "POST",
        body: JSON.stringify({ yaml: state.templateDraft }),
      });
      state.templateValidateMsg = `Valid YAML: ${res.name} (${res.checks_count} checks)`;
    } catch (e) {
      state.templateValidateMsg = `YAML Error: ${e.message}`;
    }
    render();
  });

  bindBtn("tpl-save-btn", async () => {
    try {
      await api(`/api/v1/setup/snmp-templates/${encodeURIComponent(state.selectedTemplateId)}`, {
        method: "PUT",
        body: JSON.stringify({ yaml: state.templateDraft }),
      });
      state.templateValidateMsg = "Template tersimpan ke Pending Changes.";
      await loadViewData(false);
    } catch (e) {
      state.templateValidateMsg = `Simpan gagal: ${e.message}`;
      render();
    }
  });

  bindBtn("activate-now-btn", async () => {
    try {
      await api("/api/v1/setup/activate-changes", { method: "POST" });
      await loadViewData(true);
    } catch (e) { state.globalError = e.message; render(); }
  });

  const modalCancel = document.getElementById("modal-cancel");
  if (modalCancel) modalCancel.onclick = () => { state.modal = null; render(); };

  const modalForm = document.getElementById("modal-form");
  if (modalForm) {
    modalForm.onsubmit = async (e) => {
      e.preventDefault();
      const fd = new FormData(modalForm);
      const m = state.modal;
      try {
        if (m.type === "ack") {
          await api("/api/v1/monitor/acknowledge", {
            method: "POST",
            body: JSON.stringify({ host_id: m.host_id, service_name: m.service_name, comment: fd.get("comment") }),
          });
        } else if (m.type === "downtime") {
          await api("/api/v1/monitor/downtimes", {
            method: "POST",
            body: JSON.stringify({
              scope_type: fd.get("scope_type"),
              target_id: fd.get("target_id"),
              service_name: fd.get("service_name") || null,
              start_utc: fd.get("start_utc"),
              end_utc: fd.get("end_utc"),
              comment: fd.get("comment"),
            }),
          });
        } else if (m.type === "createHost") {
          await api("/api/v1/setup/hosts", {
            method: "POST",
            body: JSON.stringify({
              id: fd.get("id"),
              display_name: fd.get("display_name"),
              folder_id: fd.get("folder_id"),
              host_type: fd.get("host_type"),
              ip_address: fd.get("ip_address") || null,
              snmp_template: fd.get("snmp_template") || null,
            }),
          });
        } else if (m.type === "createFolder") {
          await api("/api/v1/setup/folders", {
            method: "POST",
            body: JSON.stringify({
              id: fd.get("id"),
              name: fd.get("name"),
              parent_folder_id: fd.get("parent_folder_id"),
              branch_id: fd.get("branch_id") || null,
            }),
          });
        } else if (m.type === "createBranch") {
          await api("/api/v1/setup/branches", {
            method: "POST",
            body: JSON.stringify({
              id: fd.get("id"),
              name: fd.get("name"),
              polling_strategy: fd.get("polling_strategy"),
              vpn_fallback_enabled: true,
              proxy_ttl_sec: Number(fd.get("proxy_ttl_sec")) || 90,
              recovery_confirm_count: 2,
            }),
          });
        } else if (m.type === "createToken") {
          const tok = await api("/api/v1/setup/tokens", {
            method: "POST",
            body: JSON.stringify({
              name: fd.get("name"),
              scope: fd.get("scope"),
              branch_id: fd.get("branch_id") || null,
              bound_host_id: fd.get("bound_host_id") || null,
            }),
          });
          state.newTokenPlain = tok.raw_token;
        }
        state.modal = null;
        await loadViewData(true);
      } catch (err) {
        state.globalError = err.message;
        render();
      }
    };
  }
}

window.addEventListener("keydown", (e) => {
  if (!state.user) return;
  if ((e.ctrlKey && e.key.toLowerCase() === "k") || (e.key === "/" && document.activeElement.tagName !== "INPUT" && document.activeElement.tagName !== "TEXTAREA")) {
    e.preventDefault();
    const el = document.getElementById("quick-search");
    if (el) el.focus();
  }
});

(async function boot() {
  try {
    state.user = await api("/api/v1/auth/me");
    connectSse();
    await loadViewData(true);
  } catch {
    state.user = null;
    render();
  }
})();
