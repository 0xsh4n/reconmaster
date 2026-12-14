/* ReconMaster SPA */
"use strict";
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

let CFG = null;
let PROJECT = null;        // current project id
let SCAN_ID = null;        // current scan id shown
let VIEW = "none";         // none | live | stored
let POLL = null;
let CUR = null;            // normalized current data

// ------------------------------------------------------- auth + CSRF plumbing
let ME = null, CSRF = null;
const _fetch = window.fetch.bind(window);
window.fetch = async (url, opts) => {
  opts = opts || {};
  const method = (opts.method || "GET").toUpperCase();
  const u = typeof url === "string" ? url : (url && url.url) || "";
  const same = u.startsWith("/") || u.startsWith(location.origin);
  if (same && CSRF && !["GET", "HEAD", "OPTIONS"].includes(method)) {
    const h = new Headers(opts.headers || {});
    if (!h.has("X-CSRF-Token")) h.set("X-CSRF-Token", CSRF);
    opts.headers = h;
  }
  const res = await _fetch(url, opts);
  if (res.status === 401 && same && !u.includes("/api/auth/")) {
    ME = null; CSRF = null; showAuth("login", "Session expired — sign in again.");
  }
  return res;
};

// ---------------------------------------------------------------- theme
const THEMES = ["light", "dark", "backtrack"];
function applyTheme(t) {
  if (!THEMES.includes(t)) t = "light";
  document.documentElement.dataset.theme = t;
  localStorage.setItem("rm-theme", t);
}
function applyAccent(c) {
  if (c) document.documentElement.style.setProperty("--accent", c);
  else document.documentElement.style.removeProperty("--accent");
  localStorage.setItem("rm-accent", c || "");
}
applyTheme(localStorage.getItem("rm-theme") || "light");
applyAccent(localStorage.getItem("rm-accent") || "");
$("#themebtn").onclick = () => {
  const i = THEMES.indexOf(document.documentElement.dataset.theme);
  applyTheme(THEMES[(i + 1) % THEMES.length]);
};

// ---------------------------------------------------------------- markdown
function md(src) {
  if (!src) return "";
  let o = [], ul = false, ol = false, code = false;
  const inl = (t) => esc(t)
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>');
  const cl = () => { if (ul) { o.push("</ul>"); ul = false; } if (ol) { o.push("</ol>"); ol = false; } };
  src.replace(/\r\n/g, "\n").split("\n").forEach((line) => {
    if (line.trim().startsWith("```")) { if (code) { o.push("</code></pre>"); code = false; } else { cl(); o.push("<pre><code>"); code = true; } return; }
    if (code) { o.push(esc(line)); return; }
    const s = line.trim(); if (!s) { cl(); return; }
    let m;
    if ((m = s.match(/^(#{1,6})\s+(.*)$/))) { cl(); const l = m[1].length; o.push(`<h${l}>${inl(m[2])}</h${l}>`); return; }
    if ((m = s.match(/^\d+[.)]\s+(.*)$/))) { if (!ol) { cl(); o.push("<ol>"); ol = true; } o.push("<li>" + inl(m[1]) + "</li>"); return; }
    if ((m = s.match(/^[-*+]\s+(.*)$/))) { if (!ul) { cl(); o.push("<ul>"); ul = true; } o.push("<li>" + inl(m[1]) + "</li>"); return; }
    cl(); o.push("<p>" + inl(s) + "</p>");
  });
  if (code) o.push("</code></pre>"); cl(); return o.join("");
}

// ---------------------------------------------------------------- auth gate
function showFatal(msg) { const w = $("#authwrap"); if (w) { w.classList.remove("hidden"); $("#auth-msg").textContent = msg; } }
function showAuth(mode, msg) {
  $("#app").classList.add("hidden");
  const w = $("#authwrap"); w.classList.remove("hidden"); w.dataset.mode = mode;
  $("#auth-title").textContent = mode === "setup" ? "Create administrator" : "Sign in";
  $("#auth-sub").textContent = mode === "setup"
    ? "First run — create the admin account. There are no default credentials."
    : "ReconMaster is locked. Authorized users only.";
  $("#auth-confirm-row").classList.toggle("hidden", mode !== "setup");
  $("#auth-confirm").required = (mode === "setup");
  $("#auth-submit").textContent = mode === "setup" ? "Create & sign in" : "Sign in";
  $("#auth-msg").textContent = msg || "";
  $("#auth-user").value = ""; $("#auth-pass").value = ""; $("#auth-confirm").value = "";
  setTimeout(() => $("#auth-user").focus(), 30);
}
function hideAuth() { $("#authwrap").classList.add("hidden"); $("#app").classList.remove("hidden"); }
async function submitAuth(e) {
  e.preventDefault();
  const mode = $("#authwrap").dataset.mode;
  const u = $("#auth-user").value.trim(), p = $("#auth-pass").value;
  if (mode === "setup" && p !== $("#auth-confirm").value) { $("#auth-msg").textContent = "Passwords do not match."; return; }
  $("#auth-submit").disabled = true; $("#auth-msg").textContent = "";
  try {
    const r = await fetch(mode === "setup" ? "/api/auth/setup" : "/api/auth/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: u, password: p }) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) { $("#auth-msg").textContent = d.error || "Authentication failed."; return; }
    ME = d.user; CSRF = d.csrf; await startApp();
  } catch { $("#auth-msg").textContent = "Request failed."; }
  finally { $("#auth-submit").disabled = false; }
}
function renderUserBar() {
  const el = $("#userbar"); if (!el || !ME) return;
  el.innerHTML = `<span class="who">${esc(ME.username)}<small>${esc(ME.role)}</small></span>
    <button class="btn ghost small" id="settingsbtn" title="Settings">⚙ Settings</button>
    <button class="btn ghost small" id="logoutbtn" title="Sign out">Sign out</button>`;
  $("#logoutbtn").onclick = logout;
  $("#settingsbtn").onclick = () => { if (typeof openSettings === "function") openSettings(); };
}
async function logout() { try { await fetch("/api/auth/logout", { method: "POST" }); } catch {} ME = null; CSRF = null; location.reload(); }
async function boot() {
  let st;
  try { st = await (await fetch("/api/auth/status")).json(); }
  catch { showFatal("Backend unreachable."); return; }
  if (st.setup_required) return showAuth("setup");
  if (!st.authenticated) return showAuth("login");
  ME = st.user; CSRF = st.csrf; await startApp();
}
async function startApp() { hideAuth(); renderUserBar(); await init(); }

// ---------------------------------------------------------------- init
async function init() {
  CFG = await (await fetch("/api/config")).json();
  buildWorkflow(); buildModules(); buildProviders();
  bindTabs();
  $("#runbtn").onclick = startScan;
  $("#stopbtn").onclick = stopScan;
  $("#newproj").onclick = newProject;
  $("#newproj-form").addEventListener("submit", submitNewProject);
  $("#newproj-cancel").onclick = () => $("#newproj-dialog").close();
  $("#newproj-dialog").addEventListener("click", (e) => { if (e.target.id === "newproj-dialog") e.target.close(); });
  $("#dlhtml").onclick = () => SCAN_ID && (location.href = `/api/scans/${SCAN_ID}/report.html`);
  $("#dljson").onclick = () => SCAN_ID && (location.href = `/api/scans/${SCAN_ID}/report.json`);
  await loadProjects();
  // Attach to an already-running scan if any.
  const st = await (await fetch("/api/status")).json();
  if (st.status === "running") {
    SCAN_ID = st.scan_id; PROJECT = st.project_id; VIEW = "live";
    await loadProjects(); await loadScans();
    adopt(st); startPoll();
    go(location.hash.startsWith(`#scan/${SCAN_ID}`) ? location.hash : `#scan/${SCAN_ID}`);
  } else {
    route();   // honor a deep link, else show the New Scan form
  }
}

// ---------------------------------------------------------------- builders
function buildWorkflow() {
  const sel = $("#f-workflow");
  sel.innerHTML = Object.entries(CFG.workflows)
    .map(([k, w]) => `<option value="${k}">${esc(w.label)}</option>`).join("");
  sel.value = CFG.default;
  sel.onchange = () => { applyWorkflowToModules(); $("#wf-desc").textContent = CFG.workflows[sel.value].description; };
  $("#wf-desc").textContent = CFG.workflows[sel.value].description;
}
function buildModules() {
  const grid = $("#modgrid");
  let last = "";
  grid.innerHTML = CFG.modules.map((m) => {
    const grp = m.group !== last ? `<div class="grp">${esc(m.group)}</div>` : "";
    last = m.group;
    return `${grp}<label class="chk" title="${esc(m.hint)}"><input type="checkbox" data-mod="${m.key}"> ${esc(m.label)}</label>`;
  }).join("");
  grid.querySelectorAll("input[data-mod]").forEach((cb) =>
    cb.addEventListener("change", () => { $("#f-workflow").value = "custom"; $("#wf-desc").textContent = CFG.workflows.custom.description; }));
  applyWorkflowToModules();
}
function applyWorkflowToModules() {
  const mods = CFG.workflows[$("#f-workflow").value].modules;
  document.querySelectorAll("input[data-mod]").forEach((cb) => { cb.checked = mods.includes(cb.dataset.mod); });
}
function readModules() {
  const out = {};
  document.querySelectorAll("input[data-mod]").forEach((cb) => (out[cb.dataset.mod] = cb.checked));
  return out;
}
function buildProviders() {
  const sel = $("#f-provider");
  sel.innerHTML = Object.entries(CFG.providers)
    .map(([k, p]) => `<option value="${k}">${esc(p.label)}</option>`).join("");
  sel.value = CFG.default_provider;
  sel.onchange = applyProvider;
  applyProvider();
}
function applyProvider() {
  const p = $("#f-provider").value, m = CFG.providers[p] || {};
  $("#f-model").value = m.default_model || ""; $("#f-model").placeholder = m.default_model || "";
  $("#f-baseurl").placeholder = m.base_url || "provider default";
  const models = m.models || [];
  const dl = $("#model-options");
  if (dl) dl.innerHTML = models.map((x) => `<option value="${esc(x)}"></option>`).join("");
  const mh = $("#modelhint");
  if (mh) mh.textContent = models.length ? "Valid models: " + models.join(" · ") : "";
  $("#keyrow").style.display = m.needs_key ? "block" : "none";
  let h = "";
  if (p === "ollama") h = `Local — no key, no data leaves your machine. Needs Ollama running and \`ollama pull ${m.default_model}\`.`;
  else if (m.needs_key && CFG.env_keys[p]) h = `Leave blank to use the ${m.key_env} env var / .env.`;
  else if (m.needs_key) h = `Needs an API key${m.key_env ? " (or set " + m.key_env + ")" : ""}.`;
  $("#aihint").textContent = h;
}

// ---------------------------------------------------------------- projects
async function loadProjects() {
  const ps = await (await fetch("/api/projects")).json();
  const ul = $("#projlist");
  if (!ps.length) { ul.innerHTML = '<li class="muted small">No projects. Click “+ new”.</li>'; return; }
  ul.innerHTML = ps.map((p) => `<li data-pid="${p.id}" class="${p.id === PROJECT ? "sel" : ""}">
      <div class="pname">${esc(p.name)} <span class="mini" data-del="${p.id}" title="delete">✕</span></div>
      <div class="pmeta">${p.scan_count} scan(s)${p.last_scan ? " · " + esc(p.last_scan) : ""}</div></li>`).join("");
  ul.querySelectorAll("li[data-pid]").forEach((li) =>
    li.addEventListener("click", (e) => { if (e.target.dataset.del) return; selectProject(+li.dataset.pid, li.querySelector(".pname").textContent.replace(" ✕", "").trim()); }));
  ul.querySelectorAll("[data-del]").forEach((b) =>
    b.addEventListener("click", async (e) => { e.stopPropagation(); if (confirm("Delete this project and all its scans?")) { await fetch(`/api/projects/${b.dataset.del}`, { method: "DELETE" }); if (PROJECT == b.dataset.del) { PROJECT = null; $("#curproj").textContent = "No project selected"; $("#scanlist").innerHTML = '<li class="muted small">Select a project.</li>'; } loadProjects(); } }));
}
function newProject() {
  const dlg = $("#newproj-dialog");
  $("#newproj-name").value = "";
  dlg.showModal();
  $("#newproj-name").focus();
}
async function submitNewProject(e) {
  e.preventDefault();
  const name = $("#newproj-name").value.trim();
  if (!name) return;
  const btn = $("#newproj-create");
  btn.disabled = true;
  try {
    const p = await (await fetch("/api/projects", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name }) })).json();
    $("#newproj-dialog").close();
    await loadProjects();
    if (p.id) selectProject(p.id, p.name);
  } finally {
    btn.disabled = false;
  }
}
async function selectProject(id, name) {
  PROJECT = id;
  $("#curproj").textContent = name || "Project " + id;
  document.querySelectorAll("#projlist li").forEach((li) => li.classList.toggle("sel", +li.dataset.pid === id));
  await loadScans();
}
async function loadScans() {
  if (!PROJECT) return;
  const ss = await (await fetch(`/api/projects/${PROJECT}/scans`)).json();
  $("#scanhint").textContent = ss.length ? ss.length + "" : "";
  const ul = $("#scanlist");
  if (!ss.length) { ul.innerHTML = '<li class="muted small">No scans yet. Run one →</li>'; return; }
  ul.innerHTML = ss.map((s) => `<li data-sid="${s.id}" class="${s.id === SCAN_ID ? "sel" : ""}">
      <span><b>${esc(s.target)}</b> <span class="st ${esc(s.status)}">${esc(s.status)}</span></span>
      <span class="muted">${esc(s.summary || s.workflow || "")}</span>
      <span class="muted" style="font-size:10px">${esc(s.started || "")}</span></li>`).join("");
  ul.querySelectorAll("li[data-sid]").forEach((li) =>
    li.addEventListener("click", () => go(`#scan/${li.dataset.sid}`)));
}
function projName(pid) {
  const el = document.querySelector(`#projlist li[data-pid="${pid}"] .pname`);
  return el ? el.textContent.replace(/\s*✕\s*$/, "").trim() : "Project " + pid;
}
async function openScan(sid, opts = {}) {
  stopPoll();
  let sc;
  try { sc = await (await fetch(`/api/scans/${sid}`)).json(); } catch { sc = null; }
  if (!sc || !sc.id) { go("#new"); return; }
  SCAN_ID = sid; PROJECT = sc.project_id; VIEW = "stored";
  CUR = {
    scan_id: sid, status: sc.status, progress: sc.status,
    results: sc.results || {}, log: (sc.results && sc.results.log) || [],
    steps: [], traffic: (sc.results && sc.results.traffic) || [],
  };
  // Make the sidebar reflect this scan's project (handles deep links too).
  if (!document.querySelector(`#scanlist li[data-sid="${sid}"]`)) {
    await selectProject(PROJECT, projName(PROJECT));
  }
  document.querySelectorAll("#scanlist li").forEach((li) => li.classList.toggle("sel", +li.dataset.sid === sid));
  $("#curtarget").textContent = sc.target || "";
  render();
  if (!opts.noTab) showTab("overview");
}

// ---------------------------------------------------------------- scan run
async function startScan() {
  if (!PROJECT) { msg("Select or create a project first."); return; }
  const target = $("#f-target").value.trim();
  if (!target) { msg("Enter at least one target."); return; }
  msg("");
  const body = {
    project_id: PROJECT, target, workflow: $("#f-workflow").value,
    modules: readModules(), ports: $("#f-ports").value,
    rate_limit: $("#f-rate").value,
    verify_ssl: $("#f-verify").checked,
    allow_private: $("#f-allowpriv").checked,
    ai_provider: $("#f-provider").value, ai_key: $("#f-key").value,
    ai_model: $("#f-model").value, ai_base_url: $("#f-baseurl").value,
    ai_insecure: $("#f-insecure").checked,
  };
  const r = await fetch("/api/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const j = await r.json();
  if (!r.ok) {
    const extra = (j.warnings || []).join(" ");
    msg([j.error || "Could not start scan.", extra].filter(Boolean).join(" — "));
    return;
  }
  SCAN_ID = j.scan_id; VIEW = "live";
  $("#curtarget").textContent = j.count > 1 ? `${j.count} targets` : j.target;
  const note = [];
  if (j.count > 1) note.push(`Queued ${j.count} scans (running one at a time).`);
  if (j.skipped) note.push(`${j.skipped} internal target(s) skipped by the SSRF guard.`);
  if (j.warnings && j.warnings.length) note.push(...j.warnings);
  if (note.length) msg(note.join(" "));
  await loadScans(); go(`#scan/${SCAN_ID}`); startPoll();
}
async function stopScan() { await fetch("/api/stop", { method: "POST" }); }
function msg(t) { $("#scanmsg").textContent = t; }

function startPoll() { stopPoll(); poll(); POLL = setInterval(poll, 1500); }
function stopPoll() { if (POLL) { clearInterval(POLL); POLL = null; } }
async function poll() {
  let st; try { st = await (await fetch("/api/status")).json(); } catch { return; }
  if (VIEW !== "live") return;
  adopt(st); render();
  if (st.status !== "running" && st.status !== "queued") { stopPoll(); loadScans(); }
}
function adopt(st) {
  CUR = {
    scan_id: st.scan_id, status: st.status, progress: st.progress,
    results: st.results || {}, log: st.log || (st.results && st.results.log) || [],
    steps: st.steps || [], traffic: (st.results && st.results.traffic) || [],
  };
}

// ---------------------------------------------------------- tabs + routing
function bindTabs() {
  $("#tabs").querySelectorAll("button").forEach((b) =>
    b.addEventListener("click", () => {
      const tab = b.dataset.tab;
      if (tab === "scan") go("#new");
      else if (SCAN_ID) go(`#scan/${SCAN_ID}/${tab}`);
      else showTab(tab);
    }));
  window.addEventListener("hashchange", route);
}
// A URL-driven navigation: #new, #scan/<id>/<tab>, #scan/<id>/asset/<name>.
function go(hash) {
  if (location.hash === hash) route();   // same hash fires no event — re-run
  else location.hash = hash;
}
async function route() {
  const parts = location.hash.replace(/^#\/?/, "").split("/").filter(Boolean).map(decodeURIComponent);
  if (!parts.length || parts[0] === "new") { showTab("scan"); return; }
  if (parts[0] === "scan" && parts[1]) {
    const sid = +parts[1];
    if (sid && sid !== SCAN_ID) await openScan(sid, { noTab: true });
    if (!SCAN_ID) return;                 // openScan bailed (404)
    if (parts[2] === "asset" && parts[3]) { showTab("assets"); showAsset(parts[3]); }
    else if (parts[2] === "assets") { showTab("assets"); loadAssetsTab(); }
    else showTab(parts[2] || "overview");
    return;
  }
  showTab("scan");
}
function showTab(name) {
  $("#tabs").querySelectorAll("button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll(".tabpanel").forEach((p) => p.classList.add("hidden"));
  const panel = $("#tab-" + name);
  if (panel) panel.classList.remove("hidden");
  if (name === "tools") loadToolsTab();
  else if (name === "network") loadNetworkTab();
}

// ----------------------------------------------------------- asset pages
let ASSET_VIEW = null;   // null = index; otherwise the asset name being shown
async function loadAssetsTab() {
  ASSET_VIEW = null;
  const el = $("#tab-assets");
  if (!SCAN_ID) { el.innerHTML = '<div class="empty">Open a scan to browse its assets.</div>'; return; }
  el.innerHTML = '<div class="empty">Loading assets…</div>';
  let data = { assets: [] };
  try { data = await (await fetch(`/api/scans/${SCAN_ID}/assets`)).json(); } catch { }
  const list = data.assets || [];
  if (!list.length) { el.innerHTML = '<div class="empty">No assets discovered yet.</div>'; return; }
  const typeTag = (t) => `<span class="atype at-${esc(t)}">${esc(t)}</span>`;
  el.innerHTML = `<div class="card"><h3>Assets <span class="muted">(${list.length})</span></h3>
    <table class="lst assets-tbl"><thead><tr><th>Asset</th><th>Type</th><th>IP(s)</th>
    <th>HTTP</th><th>Ports</th><th>Findings</th></tr></thead><tbody>` +
    list.map((a) => `<tr class="arow" data-name="${esc(a.name)}">
      <td><b>${esc(a.name)}</b></td><td>${typeTag(a.type)}</td>
      <td class="muted small">${esc((a.ips || []).slice(0, 3).join(", "))}</td>
      <td>${a.http ? `${a.http}${a.status ? ` · ${a.status}` : ""}` : "—"}</td>
      <td>${a.ports || "—"}</td>
      <td>${a.findings ? `<span class="acount">${a.findings}</span>` : "—"}</td></tr>`).join("") +
    `</tbody></table></div>`;
  el.querySelectorAll(".arow").forEach((tr) =>
    tr.addEventListener("click", () => go(`#scan/${SCAN_ID}/asset/${encodeURIComponent(tr.dataset.name)}`)));
}

async function showAsset(name) {
  ASSET_VIEW = name;
  const el = $("#tab-assets");
  el.innerHTML = '<div class="empty">Loading asset…</div>';
  let p = null;
  try { p = await (await fetch(`/api/scans/${SCAN_ID}/asset/${encodeURIComponent(name)}`)).json(); } catch { }
  if (!p) { el.innerHTML = '<div class="empty">Could not load this asset.</div>'; return; }
  el.innerHTML = renderAssetDetail(p);
  const back = $("#asset-back");
  if (back) back.onclick = () => go(`#scan/${SCAN_ID}/assets`);
}
function renderAssetDetail(p) {
  const sev = ["critical", "high", "medium", "low", "info"];
  const chips = sev.filter((s) => p.severity_counts[s])
    .map((s) => `<span class="sevchip ${s}">${p.severity_counts[s]} ${s}</span>`).join("");
  let h = `<div class="asset-top">
    <button class="btn ghost small" id="asset-back">← All assets</button>
    <h2 class="asset-name">${esc(p.name)} <span class="atype at-${esc(p.type)}">${esc(p.type)}</span></h2>
    ${chips ? `<div class="sevtiles-row">${chips}</div>` : ""}</div>`;

  if (p.ips && p.ips.length) h += card("Addresses", kvList({ "IP(s)": p.ips.join(", ") }));
  if (p.subdomain_sources && p.subdomain_sources.length)
    h += card("Discovery", kvList({ "Found by": p.subdomain_sources.join(", ") }));

  if (p.ports && p.ports.length)
    h += card(`Open ports (${p.ports.length})`, simpleTable(["Port", "Service", "Banner"],
      p.ports.map((x) => [x.port, x.service || "", x.banner || ""])));

  if (p.http && p.http.length) {
    h += card(`HTTP (${p.http.length})`, simpleTable(["URL", "Status", "Server", "Title"],
      p.http.map((x) => [x.final_url || x.url || "", x.status || "", x.server || "", x.title || ""])));
  }
  if (p.tls) {
    h += card("TLS", kvList({ Issuer: p.tls.issuer, "Valid until": p.tls.not_after,
      Expired: p.tls.expired ? "YES" : "no", Version: p.tls.tls_version, SAN: (p.tls.san || []).join(", ") }));
  }
  if (p.endpoints && p.endpoints.length) {
    h += card(`Endpoints & parameters (${p.endpoints.length})`,
      `<p class="muted small">Parameters seen: ${p.param_names.length ? esc(p.param_names.join(", ")) : "none"}</p>` +
      simpleTable(["Method", "Path", "Params", "Source"],
        p.endpoints.slice(0, 200).map((e) => [e.method || "GET", e.path || e.url || "",
          (e.params || []).join(", "), e.source || ""])));
  }
  if (p.exposures && p.exposures.length) {
    h += card(`Exposures (${p.exposures.length})`, simpleTable(["Severity", "Category", "URL", "Evidence"],
      p.exposures.map((x) => [x.severity || "", x.category || "", x.url || "", x.evidence || ""])));
  }
  if (p.findings && p.findings.length) {
    h += `<div class="card"><h3>Findings (${p.findings.length})</h3><div class="vulnlist">` +
      p.findings.map(vulnRow).join("") + `</div></div>`;
  }
  if (!p.found) h += '<div class="empty">No data recorded for this asset in this scan.</div>';
  return h;
}
function kvList(obj) {
  const rows = Object.entries(obj).filter(([, v]) => v != null && v !== "")
    .map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(String(v))}</td></tr>`).join("");
  return rows ? `<table class="kvtbl">${rows}</table>` : '<p class="muted small">—</p>';
}
function simpleTable(head, rows) {
  if (!rows.length) return '<p class="muted small">None.</p>';
  return `<table class="lst"><thead><tr>${head.map((h) => `<th>${esc(h)}</th>`).join("")}</tr></thead><tbody>` +
    rows.map((r) => `<tr>${r.map((c) => `<td class="small" style="word-break:break-all">${esc(String(c))}</td>`).join("")}</tr>`).join("") +
    `</tbody></table>`;
}

// ---------------------------------------------------------------- render
function render() {
  if (!CUR) return;
  const r = CUR.results || {};
  // status pill + controls
  const pill = $("#statuspill");
  pill.textContent = CUR.progress || CUR.status;
  pill.className = "pill " + (CUR.status === "running" ? "running" : CUR.status === "error" ? "error" : CUR.status === "done" ? "done" : "");
  $("#stopbtn").disabled = CUR.status !== "running";
  const canDl = SCAN_ID && CUR.status && CUR.status !== "running" && CUR.status !== "queued";
  $("#dlhtml").disabled = !canDl; $("#dljson").disabled = !canDl;
  $("#b-traffic").textContent = (CUR.traffic || []).length;
  const ui = r.url_intel || {};
  $("#b-urls").textContent = ui.total || 0;
  $("#b-checklist").textContent = ((r.checklist || {}).counts || {}).covered || 0;
  $("#b-vulns").textContent = (r.assessment || {}).total || 0;
  const truns = r.tool_runs || [];
  const running = truns.filter((x) => x.status === "running").length;
  $("#b-exec").textContent = running ? `${running}▶` : truns.length;
  $("#b-assets").textContent = assetCount(r);

  renderOverview(r);
  renderVulns(r);
  renderExport(r);
  renderExec(r);
  renderChecklist(r);
  renderURLs(r);
  renderDorks(r);
  renderTraffic(CUR.traffic || []);
  renderLogs(CUR.log || [], CUR.steps || []);
  renderAI(r);
  renderScanTools(r);
}

function card(title, inner) { return `<div class="card"><h3>${esc(title)}</h3>${inner}</div>`; }
function assetCount(r) {
  const s = new Set();
  if (r.target) s.add(r.target.toLowerCase());
  ((r.subdomains || {}).subdomains || []).forEach((x) => x && s.add(x.toLowerCase()));
  Object.keys(r.ports || {}).forEach((x) => x && s.add(x.toLowerCase()));
  (r.http || []).forEach((h) => {
    try {
      const u = h.final_url || h.url || "";
      const host = new URL(u.includes("://") ? u : "http://" + u).hostname;
      if (host) s.add(host.toLowerCase());
    } catch { }
  });
  return s.size;
}
function fmt(v) {
  if (Array.isArray(v)) return v.map((x) => esc(x)).join("<br>");
  if (v && typeof v === "object") return Object.entries(v).map(([k, x]) => esc(k) + ": " + esc(x)).join("<br>");
  return esc(v);
}
function kv(pairs) {
  const rows = pairs.filter(([k, v]) => v != null && v !== "" && !(Array.isArray(v) && !v.length))
    .map(([k, v]) => `<tr><th>${esc(k)}</th><td>${fmt(v)}</td></tr>`).join("");
  return rows ? `<table class="kv">${rows}</table>` : '<p class="muted">No data.</p>';
}

// --------------------------------------------------------- severity helpers
const SEV_ORDER = ["critical", "high", "medium", "low", "info"];
const SEV_COLOR = {
  critical: "var(--sev-critical)", high: "var(--sev-high)", medium: "var(--sev-medium)",
  low: "var(--sev-low)", info: "var(--sev-info)",
};
function sevChip(sev) {
  const s = SEV_ORDER.includes(sev) ? sev : "info";
  return `<span class="sevchip ${s}">${s}</span>`;
}
function donutSVG(counts) {
  const total = SEV_ORDER.reduce((a, k) => a + (counts[k] || 0), 0);
  const r = 58, C = 2 * Math.PI * r;
  let off = 0, segs = "";
  if (total) {
    for (const k of SEV_ORDER) {
      const v = counts[k] || 0; if (!v) continue;
      const len = C * v / total;
      segs += `<circle cx="70" cy="70" r="${r}" fill="none" stroke="${SEV_COLOR[k]}" stroke-width="18" stroke-dasharray="${len.toFixed(2)} ${(C - len).toFixed(2)}" stroke-dashoffset="${(-off).toFixed(2)}" transform="rotate(-90 70 70)"></circle>`;
      off += len;
    }
  } else {
    segs = `<circle cx="70" cy="70" r="${r}" fill="none" stroke="var(--line2)" stroke-width="18"></circle>`;
  }
  return `<svg class="donut" viewBox="0 0 140 140">${segs}
    <text x="70" y="68" text-anchor="middle" class="hole">${total}</text>
    <text x="70" y="86" text-anchor="middle" class="holelbl">findings</text></svg>`;
}
function sevSummaryHTML(summary) {
  if (!summary || !summary.counts) return "";
  const c = summary.counts, total = summary.total || 0;
  const tiles = SEV_ORDER.map((k) => `<div class="sevtile ${k}${c[k] ? "" : " zero"}"><b>${c[k] || 0}</b><small>${k}</small></div>`).join("");
  const bar = total ? '<div class="sevbar">' + SEV_ORDER.map((k) => (c[k] ? `<i class="${k}" style="flex:${c[k]}"></i>` : "")).join("") + "</div>" : "";
  const lhf = summary.lhf_count ? `<span class="lhf">${summary.lhf_count} low-hanging fruit</span>` : "";
  const fs = summary.findings || [];
  let table = "";
  if (fs.length) {
    table = '<div class="card"><h3>All findings (' + total + ')</h3><table class="findtable"><thead><tr><th>Severity</th><th>Finding</th><th>Source</th><th>Location</th><th></th></tr></thead><tbody>' +
      fs.slice(0, 150).map((f) => `<tr><td>${sevChip(f.severity)}</td><td>${esc(f.name)}${f.note ? `<div class="muted small">${esc(f.note)}</div>` : ""}</td><td class="muted">${esc(f.source)}</td><td class="muted" style="word-break:break-all">${esc(f.location)}</td><td>${f.lhf ? '<span class="lhf">LHF</span>' : ""}</td></tr>`).join("") +
      "</tbody></table></div>";
  }
  return `<div class="card"><h3>Findings by severity ${lhf}</h3>
    <div class="sevsummary"><div class="donutwrap">${donutSVG(c)}</div>
      <div><div class="sevtiles">${tiles}</div>${bar}</div></div></div>` + table;
}

// ------------------------------------------------- correlation / checklist
function prioritiesHTML(r) {
  const pr = (r.inventory && r.inventory.priorities) || [];
  if (!pr.length) return "";
  return `<div class="card"><h3>Priority follow-ups <span class="muted small">— ranked from everything found</span></h3>
    <ul class="prio">` +
    pr.map((p) => `<li><span class="p ${esc(p.priority)}">${esc(p.priority)}</span><span><span class="s">${esc(p.surface)}</span> <span class="w">— ${esc(p.why)}</span></span></li>`).join("") +
    `</ul></div>`;
}
function covChip(s) {
  const k = ["covered", "partial", "toolbox", "manual"].includes(s) ? s : "manual";
  return `<span class="covchip ${k}">${k === "toolbox" ? "toolbox" : k}</span>`;
}
// ------------------------------------------------------------- vulnerabilities
let VULN_FILTER = { sev: "all", conf: "all" };
function filtOpts(arr, cur) { return arr.map((o) => `<option value="${o}" ${o === cur ? "selected" : ""}>${esc(o)}</option>`).join(""); }
function statusBadge(s) { return s ? `<span class="stbadge st-${esc(s)}">${esc(s)}</span>` : ""; }
function vulnRow(x) {
  const refs = (x.references || []).map((u) => `<a href="${esc(u)}" target="_blank" rel="noopener">${esc(u)}</a>`).join("<br>");
  return `<div class="vuln">
    <div class="vuln-head">
      ${sevChip(x.severity)}
      <span class="vuln-title">${esc(x.title)}</span>
      <span class="confchip c-${esc(x.confidence)}">${esc(x.confidence)}</span>
      ${statusBadge(x.status)}
      ${x.cve && x.cve !== "multiple" ? `<span class="cvechip">${esc(x.cve)}</span>` : ""}
    </div>
    <div class="vuln-body">
      <div class="kv"><b>Category</b> ${esc(x.category)}</div>
      ${x.endpoint ? `<div class="kv"><b>Where</b> <span style="word-break:break-all">${esc(x.endpoint)}</span></div>` : ""}
      ${x.evidence ? `<div class="kv"><b>Evidence</b> ${esc(x.evidence)}</div>` : ""}
      ${x.description ? `<div class="kv"><b>Description</b> ${esc(x.description)}</div>` : ""}
      ${x.remediation ? `<div class="kv"><b>Remediation</b> ${esc(x.remediation)}</div>` : ""}
      ${x.first_seen ? `<div class="kv muted small"><b>First seen</b> ${esc(x.first_seen)} · <b>Last seen</b> ${esc(x.last_seen || "")}</div>` : ""}
      ${refs ? `<div class="kv"><b>References</b> ${refs}</div>` : ""}
    </div></div>`;
}
function renderVulns(r) {
  const el = $("#tab-vulns");
  const a = r.assessment;
  if (!a || !a.findings) { el.innerHTML = '<div class="empty">No vulnerability assessment yet. Run a scan.</div>'; return; }
  const f = a.findings, c = a.counts || {}, cc = a.confidence_counts || {}, sc = a.status_counts || {};
  let html = '<div class="sevtiles">' +
    ["critical", "high", "medium", "low", "info"].map((s) => `<div class="sevtile ${c[s] ? s : "zero"}"><b>${c[s] || 0}</b><small>${s}</small></div>`).join("") + "</div>";
  html += `<div class="statbar">
    <div class="stat"><b>${a.total || 0}</b><small>findings</small></div>
    <div class="stat"><b>${cc.confirmed || 0}</b><small>confirmed</small></div>
    <div class="stat"><b>${cc["needs-validation"] || 0}</b><small>needs validation</small></div>
    <div class="stat"><b>${sc.new || 0}</b><small>new</small></div>
    <div class="stat"><b>${sc.recurring || 0}</b><small>recurring</small></div>
    <div class="stat"><b>${sc.resolved || 0}</b><small>resolved</small></div></div>`;
  html += `<div class="card"><div class="vulnbar">
    <div class="vfilters">
      <label>Severity <select id="vf-sev">${filtOpts(["all", "critical", "high", "medium", "low", "info"], VULN_FILTER.sev)}</select></label>
      <label>Confidence <select id="vf-conf">${filtOpts(["all", "confirmed", "high", "needs-validation", "informational"], VULN_FILTER.conf)}</select></label>
    </div>
    <div class="vdl">${SCAN_ID ? `<a class="btn ghost small" href="/api/scans/${SCAN_ID}/findings.csv">⬇ CSV</a>
      <a class="btn ghost small" href="/api/scans/${SCAN_ID}/findings.json">⬇ JSON</a>` : ""}</div></div>`;
  const shown = f.filter((x) => (VULN_FILTER.sev === "all" || x.severity === VULN_FILTER.sev) &&
    (VULN_FILTER.conf === "all" || x.confidence === VULN_FILTER.conf));
  html += shown.length ? '<div class="vulnlist">' + shown.map(vulnRow).join("") + "</div>"
    : '<p class="muted small">No findings match the filter.</p>';
  html += "</div>";
  if ((a.resolved || []).length) {
    html += `<div class="card"><h3>Resolved since a previous scan (${a.resolved.length})</h3>
      <table class="lst"><thead><tr><th>Severity</th><th>Title</th><th>Endpoint</th></tr></thead><tbody>` +
      a.resolved.map((x) => `<tr><td>${sevChip(x.severity)}</td><td>${esc(x.title)}</td><td class="muted small" style="word-break:break-all">${esc(x.endpoint || "")}</td></tr>`).join("") +
      "</tbody></table></div>";
  }
  el.innerHTML = html;
  $("#vf-sev").onchange = (e) => { VULN_FILTER.sev = e.target.value; renderVulns(r); };
  $("#vf-conf").onchange = (e) => { VULN_FILTER.conf = e.target.value; renderVulns(r); };
  el.querySelectorAll(".vuln .vuln-head").forEach((h) => h.onclick = () => h.parentElement.classList.toggle("open"));
}

// ---------------------------------------------------------------- live exec
function execChip(s) {
  const m = { running: "run", done: "ok", error: "bad", cancelled: "warn" };
  const label = s === "running" ? "▶ running" : esc(s);
  return `<span class="exec-st st-${m[s] || "muted"}">${label}</span>`;
}
function renderExec(r) {
  const el = $("#tab-exec");
  const runs = r.tool_runs || [];
  if (!runs.length) {
    el.innerHTML = '<div class="empty">No external tool commands recorded for this scan. '
      + 'The Docker toolbox tools (subfinder, httpx, katana, nuclei, gau, dalfox …) run in '
      + 'the Bug-bounty workflow or when their modules are enabled and Docker is available.</div>';
    return;
  }
  const items = [...runs].reverse();  // newest / currently-running first
  let html = "";
  for (const t of items) {
    const out = (t.stdout || "").trim();
    const err = (t.stderr || "").trim();
    const meta = [t.started, t.duration != null ? `${t.duration}s` : null,
                  t.lines ? `${t.lines} line(s)` : null,
                  (t.rc != null && t.status !== "running") ? `exit ${t.rc}` : null]
      .filter(Boolean).join(" · ");
    html += `<div class="execcard${t.status === "running" ? " live" : ""}">
      <div class="exec-head">${execChip(t.status)}<b class="exec-tool">${esc(t.tool)}</b>
        <span class="muted small">${esc(meta)}</span></div>
      <div class="exec-cmd">$ ${esc(t.cmd)}</div>
      ${out ? `<pre class="exec-out">${esc(out)}</pre>`
            : (t.status === "running" ? '<pre class="exec-out muted">… waiting for output …</pre>' : "")}
      ${err && t.status !== "done" ? `<pre class="exec-err">${esc(err)}</pre>` : ""}
    </div>`;
  }
  el.innerHTML = html;
}

// -------------------------------------------------------------------- export
function renderExport(r) {
  const el = $("#tab-export");
  if (!SCAN_ID || !CUR || CUR.status === "running" || CUR.status === "queued") {
    el.innerHTML = '<div class="empty">Finish a scan to export its report and data.</div>';
    return;
  }
  const base = `/api/scans/${SCAN_ID}`;
  const inv = (r.inventory && r.inventory.inventory_counts) || {};
  const a = r.assessment || {};
  const covered = ((r.checklist || {}).counts || {}).covered || 0;
  const exp = (href, label, note) =>
    `<a class="exp" href="${base}/${href}"><b>${esc(label)}</b>${note ? `<small>${esc(note)}</small>` : ""}</a>`;

  let html = `<div class="card bundle-card">
    <div><h3>Full bundle</h3><p class="muted small" style="margin:4px 0 0">Every report plus all findings &amp; inventory files, zipped.</p></div>
    <a class="btn big" href="${base}/bundle.zip">⬇ Download ZIP</a></div>`;

  html += `<div class="card"><h3>Report</h3><div class="expgrid">`
    + exp("report.html", "HTML report", "styled, standalone")
    + `<a class="exp" href="${base}/report.html?inline=1" target="_blank" rel="noopener"><b>Print / PDF</b><small>opens report → Ctrl/⌘+P → Save as PDF</small></a>`
    + exp("report.md", "Markdown", "evidence-driven text")
    + exp("report.json", "JSON", "full raw results")
    + `</div></div>`;

  if (a.total) {
    html += `<div class="card"><h3>Vulnerabilities <span class="muted">(${a.total})</span></h3><div class="expgrid">`
      + exp("findings.csv", "findings.csv", "severity · confidence · evidence")
      + exp("findings.json", "findings.json", "normalized + history")
      + `</div></div>`;
  }

  const invNames = [["asset", "Assets"], ["subdomain", "Subdomains"],
                    ["technology", "Technologies"], ["endpoint", "Endpoints"],
                    ["exposure", "Exposures"]];
  html += `<div class="card"><h3>Inventories</h3><div class="expgrid">`
    + invNames.map(([n, lab]) =>
        exp(`inventory/${n}.csv`, `${lab}.csv`, inv[n] != null ? `${inv[n]} row(s)` : "")).join("")
    + `</div></div>`;

  html += `<div class="card"><h3>Methodology</h3><div class="expgrid">`
    + exp("checklist.csv", "checklist.csv", `${covered} covered of 94`)
    + `</div></div>`;

  el.innerHTML = html;
}

function renderChecklist(r) {
  const el = $("#tab-checklist");
  const cl = r.checklist;
  if (!cl || !cl.items) {
    el.innerHTML = '<div class="empty">Run a scan to see 94-item recon-checklist coverage + deliverable inventories.</div>';
    return;
  }
  const c = cl.counts, inv = (r.inventory && r.inventory.inventory_counts) || {};
  const dl = SCAN_ID ? `<div class="dlbar"><span class="muted small">Deliverables:</span>
    <a class="btn small" href="/api/scans/${SCAN_ID}/checklist.csv">checklist.csv</a>` +
    ["asset", "subdomain", "endpoint", "technology", "exposure"].map((n) =>
      `<a class="btn small" href="/api/scans/${SCAN_ID}/inventory/${n}.csv">${n}-inventory.csv <span class="muted">(${inv[n] || 0})</span></a>`).join("") +
    `</div>` : "";
  let html = `<div class="card"><h3>Recon checklist coverage <span class="muted small">— ${cl.covered_pct}% auto-covered of ${cl.total} items</span></h3>
    <div class="covtiles">
      <div class="covtile covered"><b>${c.covered}</b><small>covered</small></div>
      <div class="covtile partial"><b>${c.partial}</b><small>partial</small></div>
      <div class="covtile toolbox"><b>${c.toolbox}</b><small>needs toolbox</small></div>
      <div class="covtile manual"><b>${c.manual}</b><small>manual</small></div>
    </div>
    <p class="muted small" style="margin-top:12px">Covered = this scan has evidence · partial = module available but nothing found · toolbox = needs the Docker tools · manual = OSINT / human analysis no tool can auto-run.</p>
    ${dl}</div>`;
  const phases = {};
  cl.items.forEach((it) => { (phases[it.phase] = phases[it.phase] || []).push(it); });
  for (const [phase, items] of Object.entries(phases)) {
    html += `<div class="card"><h3>${esc(phase)}</h3><table class="findtable"><thead><tr><th>#</th><th>Status</th><th>Task</th><th>Type</th><th>Evidence</th></tr></thead><tbody>` +
      items.map((it) => `<tr><td class="muted">${it.id}</td><td>${covChip(it.status)}</td><td>${esc(it.task)}</td><td class="muted">${esc(it.type)}</td><td class="muted small">${esc(it.evidence)}</td></tr>`).join("") +
      `</tbody></table></div>`;
  }
  el.innerHTML = html;
}

function renderOverview(r) {
  const el = $("#tab-overview");
  if (!r || !r.target) { el.innerHTML = '<div class="empty">No scan loaded.</div>'; return; }
  const ips = (r.resolution && r.resolution.ips) || [];
  const subs = (r.subdomains && r.subdomains.subdomains) || [];
  const ports = r.ports ? Object.values(r.ports).reduce((a, b) => a + b.length, 0) : 0;
  const miss = (r.http || []).reduce((a, h) => a + ((h.security_headers && h.security_headers.missing) || []).length, 0);
  let html = sevSummaryHTML(r.severity_summary) + prioritiesHTML(r) + `<div class="statbar">
    <div class="stat"><b>${ips.length}</b><small>IP addresses</small></div>
    <div class="stat"><b>${subs.length}</b><small>subdomains</small></div>
    <div class="stat"><b>${ports}</b><small>open ports</small></div>
    <div class="stat"><b>${(r.http || []).length}</b><small>HTTP endpoints</small></div>
    <div class="stat"><b>${miss}</b><small>missing headers</small></div>
    <div class="stat"><b>${(r.duration || 0)}s</b><small>duration</small></div></div>`;

  html += card("Target overview", kv([["Target", r.target], ["Type", r.kind], ["Registered domain", r.registered_domain], ["Resolved IPs", ips], ["Workflow", r.workflow], ["Mode", r.active ? "Passive + Active" : "Passive only"], ["Started", r.started], ["Finished", r.finished]]));

  if (r.dns || r.whois) {
    let inner = "";
    if (r.dns && r.dns.records) inner += "<h4>DNS records</h4>" + kv(Object.entries(r.dns.records));
    if (r.dns && r.dns.email_security) { const e = r.dns.email_security; inner += "<h4>Email security</h4>" + kv([["SPF", e.spf || (e.has_spf ? "present" : "MISSING")], ["DMARC", e.dmarc || "MISSING"]]); }
    if (r.whois && r.whois.data) inner += "<h4>WHOIS</h4>" + kv(Object.entries(r.whois.data));
    if (inner) html += card("DNS & WHOIS", inner);
  }
  if (subs.length) {
    const prov = (r.subdomains && r.subdomains.provenance) || {};
    html += card(`Subdomains (${subs.length})`, '<table class="lst"><thead><tr><th>Host</th><th>Source</th></tr></thead><tbody>' +
      subs.map((n) => `<tr><td>${esc(n)}</td><td class="muted">${esc((prov[n] || []).join(", "))}</td></tr>`).join("") + "</tbody></table>");
  }
  if (r.asn_geo && Object.keys(r.asn_geo).length) {
    let inner = "";
    for (const [ip, info] of Object.entries(r.asn_geo)) {
      inner += "<h4>" + esc(ip) + "</h4>" + kv([["Reverse DNS", info.reverse_dns || info.reverse], ["ASN", info.asn], ["Org", info.org], ["ISP", info.isp], ["Location", [info.city, info.region, info.country].filter(Boolean).join(", ")], ["Hosting", String(info.hosting)]]);
      const pl = (r.ports && r.ports[ip]) || [];
      if (pl.length) inner += '<table class="lst"><thead><tr><th>Port</th><th>Service</th><th>Banner</th></tr></thead><tbody>' +
        pl.map((p) => `<tr><td>${p.port}</td><td class="good">${esc(p.service)}</td><td class="muted">${esc(p.banner)}</td></tr>`).join("") + "</tbody></table>";
    }
    html += card("Network / hosting", inner);
  }
  if ((r.http || []).length) {
    let inner = "";
    for (const h of r.http) {
      if (h.error) { inner += "<h4>" + esc(h.url) + "</h4><p class='bad'>" + esc(h.error) + "</p>"; continue; }
      inner += "<h4>" + esc(h.url) + " → " + esc(h.status) + "</h4>";
      inner += kv([["Final URL", h.final_url], ["Server", h.server], ["Title", h.title], ["CORS", h.interesting_headers && h.interesting_headers["access-control-allow-origin"]]]);
      if ((h.technologies || []).length) inner += "<div>" + h.technologies.map((t) => '<span class="tag">' + esc(t) + "</span>").join("") + "</div>";
      const m = (h.security_headers && h.security_headers.missing) || [];
      if (m.length) inner += "<p class='bad'>Missing security headers: " + esc(m.join(", ")) + "</p>";
      if ((h.set_cookie_flags || []).length) inner += "<p class='warn'>Cookie issues: " + esc(h.set_cookie_flags.join("; ")) + "</p>";
    }
    html += card("HTTP fingerprint", inner);
  }
  if (r.tls) {
    const t = r.tls;
    html += card("TLS certificate", t.error ? "<p class='bad'>" + esc(t.error) + "</p>" :
      kv([["Subject", t.subject], ["Issuer", t.issuer], ["Valid from", t.not_before], ["Valid until", t.not_after], ["Days until expiry", t.days_until_expiry], ["Expired", t.expired ? "YES" : "no"], ["TLS version", t.tls_version], ["Cipher", t.cipher], ["SAN", t.san]]));
  }
  if (r.robots && (r.robots.disallowed || []).length) {
    html += card("robots.txt disallowed paths", kv([["Disallowed", r.robots.disallowed], ["Sitemaps", r.robots.sitemaps]]));
  }
  el.innerHTML = html;
}

function renderDorks(r) {
  const el = $("#tab-dorks");
  const dk = r.dorks || [];
  if (!dk.length) { el.innerHTML = '<div class="empty">No dorks (enable the Dorks module).</div>'; return; }
  el.innerHTML = dk.map((c) => card(c.category,
    '<table class="lst"><tbody>' + c.dorks.map((d) =>
      `<tr><td>${esc(d.label)}</td><td><code>${esc(d.query)}</code></td><td><a href="${esc(d.url)}" target="_blank" rel="noopener">search ↗</a></td></tr>`).join("") + "</tbody></table>")).join("");
}

function renderTraffic(tr) {
  const el = $("#tab-traffic");
  if (!tr.length) { el.innerHTML = '<div class="empty">No HTTP traffic captured yet.</div>'; return; }
  el.innerHTML = `<div class="card"><h3>HTTP history (${tr.length})</h3>
    <div class="table-scroll"><table class="lst traffic"><thead><tr><th>#</th><th>Time</th><th>Method</th><th>URL</th><th>Status</th><th>ms</th><th>Size</th><th>Type</th></tr></thead><tbody>` +
    tr.map((e) => {
      const sc = e.status ? "scode-" + String(e.status)[0] : "scode-x";
      return `<tr><td>${e.n}</td><td class="muted">${esc(e.time)}</td><td class="m">${esc(e.method)}</td>
        <td class="traffic-url">${esc(e.url)}</td><td class="${sc}">${e.status || esc(e.error || "ERR")}</td>
        <td class="muted">${e.ms == null ? "—" : e.ms}</td><td class="muted">${e.resp_bytes || 0}</td><td class="muted">${esc(e.content_type || "")}</td></tr>`;
    }).join("") + "</tbody></table></div></div>";
}

function renderLogs(log, steps) {
  const el = $("#tab-logs");
  let html = "";
  if (steps.length) {
    html += `<div class="card"><h3>Phases</h3><div class="table-scroll"><table class="lst phases"><tbody>` +
      steps.map((s) => `<tr><td class="phase-status ${s.status === "error" ? "bad" : s.status === "done" ? "good" : s.status === "running" ? "warn" : "muted"}">${esc(s.status)}</td><td class="phase-name">${esc(s.name)}</td><td class="phase-detail muted">${esc(s.detail || "")}</td></tr>`).join("") + "</tbody></table></div></div>";
  }
  html += `<div class="card"><h3>Event log</h3><div class="logbox">` +
    (log.length ? log.map((l) => `<div class="logline ${esc(l.level)}"><span class="lt">${esc(l.t)}</span><span class="lm">${esc(l.msg)}</span></div>`).join("") : '<span class="muted">No log output.</span>') +
    "</div></div>";
  el.innerHTML = html;
}

function usageBar(ai) {
  const u = ai.usage;
  if (!u || !u.total_tokens) return "";
  const n = (x) => (x || 0).toLocaleString();
  let bits = `<b>${n(u.total_tokens)}</b> tokens <span class="muted">(${n(u.prompt_tokens)} in · ${n(u.completion_tokens)} out)</span>`;
  if (u.prompt_cache_hit_tokens != null)
    bits += ` · cache <span class="good">${n(u.prompt_cache_hit_tokens)} hit</span> / ${n(u.prompt_cache_miss_tokens)} miss`;
  if (u.estimated_cost_usd != null) {
    const c = u.estimated_cost_usd;
    const cost = c === 0 ? "free (local)" : "≈ $" + c.toFixed(c < 0.01 ? 6 : 4);
    bits += ` · cost <b>${esc(cost)}</b>`;
  }
  const note = u.cost_note ? ` <span class="muted small">— ${esc(u.cost_note)}</span>` : "";
  return `<div class="usagebar">💳 ${bits}${note}</div>`;
}
function renderAI(r) {
  const el = $("#tab-ai");
  const ai = r.ai;
  if (!ai) { el.innerHTML = '<div class="empty">AI analysis not run for this scan.</div>'; return; }
  const pl = (CFG.providers[ai.provider] && CFG.providers[ai.provider].label) || ai.provider || "AI";
  const hdr = "🧠 AI analyst — " + esc(pl) + (ai.model ? " · " + esc(ai.model) : "");
  el.innerHTML = ai.markdown
    ? `<div class="card"><h3>${hdr}</h3>${usageBar(ai)}<div class="md">${md(ai.markdown)}</div></div>`
    : `<div class="card"><h3>${hdr}</h3>${usageBar(ai)}<p class="warn">${esc(ai.error || "not run")}</p></div>`;
}

// ---------------------------------------------------------------- URL intel
const BUCKET_LABELS = {
  sqli: "SQL injection", xss: "XSS / reflected", redirect: "Open redirect",
  ssrf: "SSRF", lfi: "LFI / path traversal", ssti: "SSTI / template",
  proto: "Prototype pollution", idor: "IDOR / access control",
};
function urlList(urls, max = 200) {
  const items = (urls || []).slice(0, max).map((u) => {
    const url = typeof u === "string" ? u : u.url;
    const extra = u && u.params ? ` <span class="tag">${u.params.map(esc).join(", ")}</span>` : "";
    return `<li><a href="${esc(url)}" target="_blank" rel="noopener">${esc(url)}</a>${extra}</li>`;
  }).join("");
  const more = urls && urls.length > max ? `<li class="muted">…and ${urls.length - max} more</li>` : "";
  return `<ul class="urllist">${items}${more}</ul>`;
}
function renderURLs(r) {
  const el = $("#tab-urls");
  const ui = r.url_intel, sr = r.search, ja = r.jsanalyze, co = r.content || {}, pm = r.params || {};
  const hasContent = (co.findings || []).length || (co.source_maps || []).length;
  const hasParams = (pm.endpoints || []).length;
  if ((!ui || !ui.total) && (!sr || !sr.total_results) && (!ja || !ja.files_scanned) && !hasContent && !hasParams) {
    el.innerHTML = '<div class="empty">No URL intel yet. Enable the “URL intel”, “JS analyzer”, “Content discovery” and “Search” modules.</div>'; return;
  }
  let html = "";

  if (ui && ui.total) {
    const src = ui.sources || {};
    const historySource = src.gau ? "gau" : "wayback CDX";
    html += `<div class="statbar">
      <div class="stat"><b>${ui.total}</b><small>URLs gathered</small></div>
      <div class="stat"><b>${ui.alive_count || 0}</b><small>alive</small></div>
      <div class="stat"><b>${ui.rate_limited_count || 0}</b><small>429 rate-limited</small></div>
      <div class="stat"><b>${ui.param_urls_total || 0}</b><small>param URLs</small></div>
      <div class="stat"><b>${(ui.admin_login || []).length}</b><small>admin/login</small></div>
      <div class="stat"><b>${(ui.js_files || []).length}</b><small>JS files</small></div>
      <div class="stat"><b>${src.gau || src.wayback || 0}/${src.otx || 0}</b><small>${historySource}/otx</small></div></div>`;

    const cats = ui.categories || {};
    const keys = Object.keys(cats);
    if (keys.length) {
      html += '<div class="card"><h3>Vulnerability test buckets</h3><p class="muted small">URLs grouped by likely bug class from their parameters (gf-style). Test only what you are authorized to.</p>';
      html += '<div class="buckets">';
      for (const k of keys) {
        html += `<details class="bucket"><summary>${esc(BUCKET_LABELS[k] || k)} <span class="badge">${cats[k].length}</span></summary>${urlList(cats[k])}</details>`;
      }
      html += "</div></div>";
    }
    if ((ui.admin_login || []).length)
      html += card("Admin / login pages (" + ui.admin_login.length + ")", urlList(ui.admin_login));
    if ((ui.js_files || []).length)
      html += card("JavaScript files (" + ui.js_files.length + ") — analyze for endpoints & secrets", urlList(ui.js_files));
    const byExt = ui.by_extension || {};
    if (Object.keys(byExt).length) {
      let inner = "";
      for (const [ext, list] of Object.entries(byExt)) inner += `<details class="bucket"><summary>${esc(ext)} <span class="badge">${list.length}</span></summary>${urlList(list)}</details>`;
      html += '<div class="card"><h3>Interesting extensions</h3><div class="buckets">' + inner + "</div></div>";
    }
    if ((ui.alive || []).length) {
      html += '<div class="card"><h3>Alive URLs (' + ui.alive.length + ')</h3><table class="lst"><thead><tr><th>Status</th><th>URL</th><th>Type</th></tr></thead><tbody>' +
        ui.alive.slice(0, 300).map((a) => `<tr><td class="scode-${String(a.status)[0]}">${a.status}</td><td><a href="${esc(a.url)}" target="_blank" rel="noopener">${esc(a.url)}</a></td><td class="muted">${esc(a.content_type || "")}</td></tr>`).join("") +
        "</tbody></table></div>";
    }
  }

  if (hasContent) {
    const f = co.findings || [], sm = co.source_maps || [];
    html += `<div class="card"><h3>Content discovery <span class="muted small">— ${co.checked || 0} path(s) checked, curated &amp; rate-limited</span></h3>`;
    if (f.length) {
      html += '<table class="findtable"><thead><tr><th>Severity</th><th>Category</th><th>Path</th><th>Confidence</th><th>Evidence</th></tr></thead><tbody>' +
        f.map((x) => `<tr><td>${sevChip(x.severity)}</td><td>${esc(x.category)}</td><td style="word-break:break-all"><a href="${esc(x.url)}" target="_blank" rel="noopener"><code>${esc(x.path)}</code></a></td><td class="muted small">${esc(x.confidence)}</td><td class="muted small">${esc(x.evidence)}</td></tr>`).join("") +
        "</tbody></table>";
    } else html += '<p class="muted small">No sensitive files matched the curated path set.</p>';
    if (sm.length) {
      html += `<h4>Exposed source maps (${sm.length})</h4>`;
      html += '<table class="findtable"><thead><tr><th>Severity</th><th>Source map</th><th>From JS</th></tr></thead><tbody>' +
        sm.map((x) => `<tr><td>${sevChip(x.severity || "medium")}</td><td style="word-break:break-all"><a href="${esc(x.map)}" target="_blank" rel="noopener"><code>${esc(x.map)}</code></a></td><td class="muted small" style="word-break:break-all">${esc(x.js)}</td></tr>`).join("") +
        "</tbody></table>";
    }
    html += "</div>";
  }

  if (hasParams) {
    const c = pm.counts || {};
    html += `<div class="card"><h3>Parameters <span class="muted small">— ${c.unique_params || 0} unique across ${c.endpoints || 0} endpoint(s)</span></h3>`;
    html += '<p class="muted small">Aggregated from HTML forms, parameterised URLs and JS endpoints — no extra requests sent.</p>';
    html += '<table class="findtable"><thead><tr><th>Method</th><th>Endpoint</th><th>Parameters</th><th>Source</th></tr></thead><tbody>' +
      pm.endpoints.slice(0, 200).map((e) => `<tr><td><code>${esc(e.method || "GET")}</code></td><td style="word-break:break-all"><a href="${esc(e.url)}" target="_blank" rel="noopener">${esc(e.path || e.url)}</a></td><td>${(e.params || []).map((p) => `<code>${esc(p)}</code>`).join(" ")}</td><td class="muted small">${esc(e.source)}</td></tr>`).join("") +
      "</tbody></table>";
    if ((pm.param_names || []).length)
      html += `<details class="bucket" style="margin-top:12px"><summary>All unique parameter names <span class="badge">${pm.param_names.length}</span></summary><p class="small" style="word-break:break-all;padding:8px 12px">${pm.param_names.map((p) => `<code>${esc(p)}</code>`).join(" ")}</p></details>`;
    html += "</div>";
  }

  if (ja && ja.files_scanned) {
    const secrets = ja.secrets || [], eps = ja.endpoints || [], tpls = ja.nuclei_templates || [];
    const vlibs = ja.vulnerable_libs || [];
    html += `<div class="card"><h3>JS analyzer <span class="muted small">— ${ja.files_scanned} file(s) scanned${ja.ai_triaged ? " · AI-triaged" : ""}</span></h3>`;
    if (vlibs.length) {
      html += `<h4>Outdated libraries with known CVEs (${vlibs.length})</h4>`;
      html += '<table class="findtable"><thead><tr><th>Severity</th><th>Library</th><th>Version</th><th>Fixed in</th><th>Issue</th></tr></thead><tbody>' +
        vlibs.map((l) => `<tr><td>${sevChip(l.severity)}</td><td>${esc(l.library)}</td><td><code>${esc(l.version)}</code></td><td class="muted">&ge; ${esc(l.fixed_in)}</td><td class="muted small">${esc(l.note)}</td></tr>`).join("") +
        "</tbody></table>";
    }
    if (secrets.length) {
      const hi = secrets.filter((s) => s.severity === "critical" || s.severity === "high").length;
      html += `<h4>Potential secrets (${secrets.length}${hi ? ` · ${hi} high/critical` : ""}) — verify before relying on these</h4>`;
      html += '<table class="findtable"><thead><tr><th>Severity</th><th>Type</th><th>Match</th><th>Source</th><th></th></tr></thead><tbody>' +
        secrets.map((s) => `<tr><td>${sevChip(s.severity || "medium")}</td><td>${esc(s.type)}${s.ai_note ? `<div class="muted small">${esc(s.ai_note)}</div>` : ""}</td><td><code>${esc((s.match || "").slice(0, 70))}</code></td><td class="muted"><a href="${esc(s.url)}" target="_blank" rel="noopener">src ↗</a></td><td>${s.lhf ? '<span class="lhf">LHF</span>' : ""}</td></tr>`).join("") +
        "</tbody></table>";
    } else html += '<p class="muted small">No secrets matched the high-signal patterns.</p>';
    if (tpls.length) {
      html += `<h4>nuclei re-validation templates (${tpls.length})</h4>`;
      html += `<p class="muted small">One template per JS file with secrets — re-confirm each exposure (matches by type pattern, never stores the secret). Run: <code>nuclei -u &lt;source-url&gt; -t template.yaml</code></p>`;
      html += '<table class="findtable"><thead><tr><th>Severity</th><th>Template</th><th>Checks</th><th>Target</th><th></th></tr></thead><tbody>' +
        tpls.map((t) => `<tr><td>${sevChip(t.severity)}</td><td><code>${esc(t.id)}</code></td><td class="muted">${esc((t.types || []).join(", "))}</td><td class="muted" style="word-break:break-all">${esc(t.target)}</td><td><a class="btn small" download="${esc(t.id)}.yaml" href="data:text/yaml;charset=utf-8,${encodeURIComponent(t.yaml)}">download</a></td></tr>`).join("") +
        "</tbody></table>";
    }
    if (eps.length) html += `<details class="bucket" style="margin-top:12px"><summary>Extracted endpoints / paths <span class="badge">${eps.length}</span></summary>${urlList(eps)}</details>`;
    if ((ja.per_file || []).length)
      html += '<h4>Per file</h4><table class="lst"><thead><tr><th>JS file</th><th>Secrets</th><th>Endpoints</th></tr></thead><tbody>' +
        ja.per_file.slice(0, 60).map((f) => `<tr><td>${esc(f.url)}</td><td>${f.secret_count}</td><td>${f.endpoint_count}</td></tr>`).join("") + "</tbody></table>";
    html += "</div>";
  }

  if (r.oob && (r.oob.probes_sent != null)) {
    const o = r.oob, hits = o.interactions || [];
    html += `<div class="card"><h3>Out-of-band (OOB) testing</h3>` +
      kv([["Payload domain", o.payload_domain], ["Probes sent", o.probes_sent], ["Injection points", o.targets]]);
    if (hits.length) {
      html += `<h4 class="bad">🎯 ${hits.length} OOB interaction(s) — the target called back!</h4>` +
        '<table class="lst"><thead><tr><th>Vector</th><th>Where</th><th>Protocol</th><th>Remote</th><th>Origin URL</th></tr></thead><tbody>' +
        hits.map((h) => `<tr><td class="bad">${esc(h.vector)}</td><td>${esc(h.where || "")}</td><td>${esc(h.protocol || "")}</td><td class="muted">${esc(h.remote_address || "")}</td><td class="muted">${esc(h.origin_url || "")}</td></tr>`).join("") +
        "</tbody></table>";
    } else html += '<p class="muted small">No callbacks received in the wait window (blind SSRF/SQLi not confirmed — not necessarily absent).</p>';
    html += "</div>";
  }

  if (sr && (sr.queries || []).length) {
    let inner = "";
    for (const q of sr.queries) {
      inner += `<details class="bucket"${q.count ? " open" : ""}><summary>${esc(q.label)} <span class="badge">${q.count}</span> <code>${esc(q.query)}</code></summary>` +
        (q.results && q.results.length
          ? '<ul class="urllist">' + q.results.map((x) => `<li><a href="${esc(x.url)}" target="_blank" rel="noopener">${esc(x.title || x.url)}</a><div class="muted small">${esc(x.url)}</div></li>`).join("") + "</ul>"
          : '<p class="muted small">No results.</p>') + "</details>";
    }
    html += `<div class="card"><h3>Search-engine OSINT (${esc(sr.engine || "search")}) — ${sr.total_results || 0} result(s)</h3><div class="buckets">${inner}</div></div>`;
  }
  el.innerHTML = html || '<div class="empty">No URL intel.</div>';
}

// --------------------------------------------------- per-scan Docker tool output
let SCAN_TOOLS_HTML = "";
function renderScanTools(r) {
  const t = r.tools || {};
  let html = "";
  if ((t.httpx || []).length) {
    html += '<div class="card"><h3>httpx — live hosts (' + t.httpx.length + ')</h3><table class="lst"><thead><tr><th>Status</th><th>URL</th><th>Title</th><th>Tech</th></tr></thead><tbody>' +
      t.httpx.slice(0, 300).map((h) => `<tr><td class="scode-${String(h.status_code || h.status || "x")[0]}">${esc(h.status_code || h.status || "")}</td><td>${esc(h.url || h.input || "")}</td><td class="muted">${esc(h.title || "")}</td><td class="muted">${esc((h.tech || h.technologies || []).join(", "))}</td></tr>`).join("") +
      "</tbody></table></div>";
  }
  if ((t.nuclei || []).length) {
    html += '<div class="card"><h3>nuclei — findings (' + t.nuclei.length + ')</h3><table class="lst"><thead><tr><th>Severity</th><th>Template</th><th>Matched</th></tr></thead><tbody>' +
      t.nuclei.slice(0, 300).map((n) => { const info = n.info || {}; const sev = info.severity || "info"; return `<tr><td class="sev-${esc(sev)}">${esc(sev)}</td><td>${esc(info.name || n["template-id"] || n.templateID || "")}</td><td class="muted">${esc(n["matched-at"] || n.host || "")}</td></tr>`; }).join("") +
      "</tbody></table></div>";
  }
  if ((t.dalfox || []).length) {
    html += '<div class="card"><h3>dalfox — XSS findings (' + t.dalfox.length + ')</h3><table class="lst"><thead><tr><th>Type</th><th>Severity</th><th>Param</th><th>URL / PoC</th></tr></thead><tbody>' +
      t.dalfox.slice(0, 200).map((d) => `<tr><td>${esc(d.type || "")}</td><td class="sev-${esc((d.severity || "medium").toLowerCase())}">${esc(d.severity || "")}</td><td>${esc(d.param || "")}</td><td class="muted" style="word-break:break-all">${esc(d.data || d.poc || d.evidence || "")}</td></tr>`).join("") +
      "</tbody></table></div>";
  }
  if (t.katana && (t.katana.urls || []).length)
    html += card("katana — crawled URLs (" + t.katana.urls.length + ")", urlList(t.katana.urls));
  if (t.subcracker)
    html += card("subcracker — exit " + (t.subcracker.rc == null ? "?" : t.subcracker.rc),
      '<pre class="out">' + esc((t.subcracker.lines || []).join("\n") || "(no output)") + "</pre>");
  SCAN_TOOLS_HTML = html;
}

// ------------------------------------------- Tools tab (Docker + methodology)
async function loadToolsTab() {
  const el = $("#tab-tools");
  el.innerHTML = '<div class="empty">Loading toolbox status…</div>';
  let st = {}, me = {};
  try { st = await (await fetch("/api/tools/status")).json(); } catch { }
  try { me = await (await fetch("/api/methodology")).json(); } catch { }

  const yn = (b) => b ? '<span class="good">yes</span>' : '<span class="bad">no</span>';
  const strow = (k, v) => `<tr><th>${esc(k)}</th><td>${v}</td></tr>`;
  let html = '<div class="card"><h3>🐳 Docker toolbox</h3><table class="kv">' +
    strow("Docker available", yn(st.docker)) + strow("Image built", yn(st.image)) +
    strow("Container running", yn(st.container)) +
    strow("Compose file", `<code>${esc(st.compose_file || "")}</code>`) +
    strow("Last action", esc((st.last && st.last.reason) || "—")) + "</table>";
  if (!st.docker) html += '<p class="warn small">Docker isn’t available on this host. The native modules still run; the Docker tools (subfinder, httpx, katana, nuclei, subcracker) skip until Docker is installed and running.</p>';
  else if (!st.image) html += '<p class="warn small">Image not built yet. Build it once (takes a few minutes): <code>docker compose -f docker/docker-compose.yml build</code></p>';
  else if (!st.container) html += '<p class="muted small">Image is built. Start the toolbox below (or it auto-starts with the app).</p>';
  html += '<div class="runbar"><button class="btn ghost small" id="tools-up">▲ Start toolbox</button> <button class="btn ghost small" id="tools-build">⚙ Build + start (slow)</button> <span id="tools-msg" class="muted small"></span></div></div>';

  // toolchain registry + health-check
  html += '<div class="card"><h3>🧰 Toolchain registry &amp; health</h3>'
    + '<p class="muted small">The toolbox ships a fixed set of recon CLIs. Run a health-check to probe each one inside the container (installed? which version?).</p>'
    + '<div class="runbar"><button class="btn ghost small" id="tools-health-btn">⚕ Run health-check</button> <span id="tools-health-msg" class="muted small"></span></div>'
    + '<div id="tools-health"></div></div>';

  // learned methodology
  const pb = me.playbook || [];
  html += '<div class="card"><h3>🎓 Learned methodology <span class="muted small">— trained over ' + (me.runs || 0) + ' scan(s)</span></h3>';
  if (!pb.length) html += '<p class="muted">No methodology yet — run a few scans and the tool ranks which modules pay off, then replays them first.</p>';
  else {
    html += '<table class="lst"><thead><tr><th>#</th><th>Module</th><th>Yield</th><th>Hits/Runs</th><th>Note</th></tr></thead><tbody>' +
      pb.map((p) => `<tr><td>${p.step}</td><td><b>${esc(p.module)}</b></td><td>${Math.round((p.yield_rate || 0) * 100)}%</td><td class="muted">${p.hits}/${p.runs}</td><td class="muted">${esc(p.note || "")}</td></tr>`).join("") +
      "</tbody></table>";
  }
  const sig = me.signals || {};
  const sigCard = (title, obj) => {
    const keys = Object.keys(obj || {});
    if (!keys.length) return "";
    return `<h4>${esc(title)}</h4><div>` + keys.map((k) => `<span class="tag">${esc(k)} <b>${obj[k]}</b></span>`).join("") + "</div>";
  };
  const sc = sigCard("Common open ports", sig.common_ports) + sigCard("Common technologies", sig.common_tech) + sigCard("Vuln-param classes seen", sig.vuln_param_classes);
  if (sc) html += "<hr>" + sc;
  html += "</div>";

  // per-scan Docker tool output (from the scan currently shown)
  if (SCAN_TOOLS_HTML) html += '<div class="card-sep">Docker tool output — current scan</div>' + SCAN_TOOLS_HTML;

  el.innerHTML = html;
  const up = $("#tools-up"), build = $("#tools-build"), tmsg = $("#tools-msg");
  const doUp = async (withBuild) => {
    tmsg.textContent = withBuild ? "building… this can take several minutes" : "starting…";
    up.disabled = build.disabled = true;
    try {
      const res = await (await fetch("/api/tools/up", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ build: withBuild }) })).json();
      tmsg.textContent = res.reason || (res.ready ? "ready" : "not ready");
    } catch (e) { tmsg.textContent = "request failed"; }
    up.disabled = build.disabled = false;
    setTimeout(loadToolsTab, 800);
  };
  if (up) up.onclick = () => doUp(false);
  if (build) build.onclick = () => doUp(true);

  const hb = $("#tools-health-btn");
  if (hb) hb.onclick = runToolHealth;
  if (st.container) runToolHealth();   // auto-probe when the toolbox is up
}
function toolStat(s) {
  const m = {
    installed: ["good", "✓ installed"], missing: ["bad", "✕ missing"],
    error: ["warn", "⚠ error"], unknown: ["muted", "— unknown"],
  };
  const [cls, lbl] = m[s] || ["muted", s];
  return `<span class="${cls}" style="font-weight:600">${esc(lbl)}</span>`;
}
async function runToolHealth() {
  const box = $("#tools-health"), msg = $("#tools-health-msg");
  if (!box) return;
  msg.textContent = "checking…"; box.innerHTML = "";
  let h;
  // Live probe — never serve a stale result from the browser cache.
  try { h = await (await fetch("/api/tools/health?t=" + Date.now(), { cache: "no-store" })).json(); }
  catch { msg.textContent = "request failed"; return; }
  const c = h.counts || {};
  if (!h.container) {
    msg.textContent = "toolbox not running — start it above, then re-check";
  } else {
    const parts = [`${c.installed || 0}/${c.total || 0} installed`];
    if (c.missing) parts.push(`${c.missing} missing`);
    if (c.error) parts.push(`${c.error} error`);
    msg.textContent = parts.join(" · ");
  }
  const rows = (h.tools || []).map((t) => `<tr>
    <td><b>${esc(t.name)}</b>${t.docs ? ` <a href="${esc(t.docs)}" target="_blank" rel="noopener" class="muted small">↗</a>` : ""}</td>
    <td class="muted small">${esc(t.category)}</td>
    <td>${toolStat(t.status)}${t.version ? ` <span class="muted small">${esc(t.version)}</span>` : ""}</td>
    <td class="muted small">${esc(t.purpose)}</td>
    <td class="muted small">${esc(t.install)}</td></tr>`).join("");
  box.innerHTML = `<table class="lst"><thead><tr><th>Tool</th><th>Category</th><th>Status</th><th>Purpose</th><th>Install</th></tr></thead><tbody>${rows}</tbody></table>`;
}

// ---------------------------------------------------------- network scans
let NET_POLL = null, NET_INV = [];
let NET_NSE = null, NET_SEL = new Set();   // NSE inventory + current selection
let NET_LAST_RES = null;                   // last scan result (for NSE export)
let NET_CAPS = null;                        // local-net / ARP capability report
function stopNetPoll() { if (NET_POLL) { clearInterval(NET_POLL); NET_POLL = null; } }
async function loadNetworkTab() {
  stopNetPoll();
  const el = $("#tab-network");
  if (!PROJECT) { el.innerHTML = '<div class="empty">Select a project to run network scans.</div>'; return; }
  const profs = CFG.nmap_profiles || [];
  const opts = profs.map((p) => `<option value="${esc(p.id)}"${p.id === "standard" ? " selected" : ""}>${esc(p.label)}${p.intrusive ? " ⚠" : ""}</option>`).join("");
  el.innerHTML = `
    <div id="net-viz"></div>
    <div class="card"><h3>🌐 Network scan <span class="muted small">— nmap</span></h3>
      <div class="netform">
        <label>Target <span class="muted">— IP, IPv6, CIDR or hostname</span>
          <input id="net-target" placeholder="192.0.2.10   ·   192.0.2.0/24   ·   host.example.com"></label>
        <div class="netrow">
          <label>Profile <select id="net-profile">${opts}</select></label>
          <label>Ports <span class="muted">(optional)</span> <input id="net-ports" placeholder="80,443,8000-8100"></label>
        </div>
        <label id="net-custom-wrap" class="hidden">Custom nmap arguments <input id="net-custom" placeholder="-sV -T2 --script http-title"></label>
        <div class="netrow">
          <label class="chk"><input type="checkbox" id="net-allowpriv"> Include private / internal ranges <span class="muted">— authorized only</span></label>
          <label class="chk"><input type="checkbox" id="net-skipping"> Skip host discovery (-Pn)</label>
        </div>
        <div id="net-profdesc" class="muted small"></div>
        <div class="runbar">
          <button class="btn primary" id="net-run">▶ Run network scan</button>
          <button class="btn stop" id="net-stop" disabled>■ Stop</button>
          <span id="net-msg" class="muted small"></span>
        </div>
        <p class="warn small">Active network scanning sends packets to the target. Only scan systems you are explicitly authorized to test. ⚠ marks potentially disruptive profiles.</p>
      </div>
    </div>
    <div class="card" id="net-nse-card">
      <h3>NSE scripts <span class="muted small">— Nmap Scripting Engine (optional)</span>
        <button class="btn ghost small" id="net-nse-toggle" type="button">Browse scripts</button></h3>
      <div id="net-nse-sel" class="nse-sel"></div>
      <div id="net-nse-body" class="hidden"></div>
      <div id="net-nse-confirm"></div>
    </div>
    <div id="net-arp"></div>
    <div id="net-live"></div>
    <div id="net-results"></div>
    <div class="card"><h3>Network inventory <span class="muted small" id="net-invcount"></span>
      <a class="btn ghost small" id="net-export" href="/api/projects/${PROJECT}/network.csv">⬇ CSV</a></h3>
      <input id="net-filter" class="netfilter" placeholder="filter by IP / host / service / OS…">
      <div id="net-inv"></div>
    </div>`;
  const prof = $("#net-profile"), desc = $("#net-profdesc"), cw = $("#net-custom-wrap");
  const setDesc = () => { const p = profs.find((x) => x.id === prof.value) || {}; desc.textContent = p.desc || ""; cw.classList.toggle("hidden", p.id !== "custom"); };
  prof.onchange = setDesc; setDesc();
  $("#net-run").onclick = startNetScan;
  $("#net-stop").onclick = async () => { try { await fetch("/api/network/stop", { method: "POST" }); } catch { } };
  $("#net-filter").oninput = (e) => filterNetInv(e.target.value);
  NET_SEL = new Set();
  $("#net-nse-toggle").onclick = toggleNseBrowser;
  renderNseSelection();
  await loadNetInventory();
  loadLocalNet();
  pollNetwork();   // resume if a scan is already running
}
async function startNetScan() {
  const custom = $("#net-custom");
  const okbox = $("#net-nse-ok");
  const body = {
    project_id: PROJECT, target: $("#net-target").value.trim(), profile: $("#net-profile").value,
    ports: $("#net-ports").value.trim(), custom_args: custom ? custom.value.trim() : "",
    allow_private: $("#net-allowpriv").checked, skip_ping: $("#net-skipping").checked,
    scripts: [...NET_SEL], confirm_intrusive: !!(okbox && okbox.checked),
  };
  if (!body.target) { $("#net-msg").textContent = "Enter a target."; return; }
  $("#net-msg").textContent = "starting…";
  let j;
  try { j = await (await fetch("/api/network/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) })).json(); }
  catch { $("#net-msg").textContent = "request failed"; return; }
  if (j.error) { $("#net-msg").textContent = j.error; return; }
  $("#net-msg").textContent = `Scanning ${esc(j.target)} (${esc(j.profile)})${j.intrusive ? " — disruptive profile" : ""}…`;
  $("#net-run").disabled = true; $("#net-stop").disabled = false;
  pollNetwork();
}
async function pollNetwork() {
  stopNetPoll();
  const apply = (s) => {
    renderNetLive(s.tool_runs || [], s.running);
    if (s.result) { s.result.mode === "arp" ? renderArpResult(s.result) : renderNetResult(s.result); }
    const run = $("#net-run"), stop = $("#net-stop"), arp = $("#net-arp-run");
    if (run) run.disabled = !!s.running;
    if (stop) stop.disabled = !s.running;
    if (arp) arp.disabled = !!s.running;
  };
  let s; try { s = await (await fetch("/api/network/status")).json(); } catch { return; }
  apply(s);
  if (!s.running) return;
  NET_POLL = setInterval(async () => {
    let st; try { st = await (await fetch("/api/network/status")).json(); } catch { return; }
    apply(st);
    if (!st.running) {
      stopNetPoll();
      const m = $("#net-msg");
      if (m) m.textContent = st.result && st.result.error ? ("error: " + st.result.error) : "scan complete";
      loadNetInventory();
    }
  }, 1500);
}
function renderNetLive(runs, running) {
  const el = $("#net-live"); if (!el) return;
  if (!runs.length) { el.innerHTML = ""; return; }
  let html = '<div class="card"><h3>Live command</h3>';
  for (const t of [...runs].reverse()) {
    const err = (t.stderr || "").trim();
    const meta = [t.started, t.duration != null ? `${t.duration}s` : null,
      (t.rc != null && t.status !== "running") ? `exit ${t.rc}` : null].filter(Boolean).join(" · ");
    html += `<div class="execcard${t.status === "running" ? " live" : ""}">
      <div class="exec-head">${execChip(t.status)}<b class="exec-tool">${esc(t.tool)}</b><span class="muted small">${esc(meta)}</span></div>
      <div class="exec-cmd">$ ${esc(t.cmd)}</div>
      ${t.status === "running" ? '<pre class="exec-out muted">… scanning, collecting results …</pre>' : ""}
      ${err && t.status !== "done" ? `<pre class="exec-err">${esc(err)}</pre>` : ""}</div>`;
  }
  el.innerHTML = html + "</div>";
}
function nseScriptsOf(res) {
  const out = [];
  for (const h of res.hosts || []) {
    const id = h.ip || h.ipv6;
    for (const s of h.hostscripts || []) out.push({ where: id, id: s.id, output: s.output });
    for (const p of h.ports || []) for (const s of p.scripts || [])
      out.push({ where: `${id}:${p.port}/${p.proto}`, id: s.id, output: s.output });
  }
  return out;
}
function nseExport() {
  if (!NET_LAST_RES) return;
  const lines = [`# NSE results — ${NET_LAST_RES.command || ""}`, ""];
  for (const s of nseScriptsOf(NET_LAST_RES)) lines.push(`## ${s.where} — ${s.id}`, s.output || "", "");
  const blob = new Blob([lines.join("\n")], { type: "text/plain" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob); a.download = "nse-results.txt"; a.click();
  URL.revokeObjectURL(a.href);
}
function renderNetResult(res) {
  const el = $("#net-results"); if (!el) return;
  NET_LAST_RES = res;
  const hosts = res.hosts || [];
  if (res.error && !hosts.length) { el.innerHTML = `<div class="card"><h3>Scan result</h3><p class="bad">${esc(res.error)}</p></div>`; return; }
  const hasScripts = nseScriptsOf(res).length > 0;
  let html = `<div class="card"><h3>Scan result <span class="muted small">${esc(res.command || "")}</span>` +
    (hasScripts ? ' <button class="btn ghost small" id="net-nse-export" type="button">⬇ NSE results</button>' : "") + "</h3>";
  if (res.warnings && res.warnings.length) html += `<p class="warn small">${res.warnings.map(esc).join(" ")}</p>`;
  if (!hosts.length) html += '<p class="muted">No hosts up / no open ports found.</p>';
  for (const h of hosts) {
    const os = (h.os && h.os[0]) ? ` · OS: ${esc(h.os[0].name)} (${h.os[0].accuracy}%)` : "";
    const mac = h.mac ? ` · ${esc(h.mac)}${h.vendor ? " (" + esc(h.vendor) + ")" : ""}` : "";
    const names = (h.hostnames || []).map((n) => n.name).join(", ");
    html += `<div class="nethost"><div class="nethost-h"><b>${esc(h.ip || h.ipv6)}</b>
      <span class="st ${h.state === "up" ? "done" : ""}">${esc(h.state)}</span>
      ${names ? `<span class="muted small">${esc(names)}</span>` : ""}<span class="muted small">${os}${mac}</span></div>`;
    if ((h.ports || []).length) {
      html += '<table class="lst"><thead><tr><th>Port</th><th>State</th><th>Service</th><th>Product</th><th>Version</th></tr></thead><tbody>' +
        h.ports.map((p) => `<tr><td>${p.port}/${esc(p.proto)}</td><td>${esc(p.state)}</td><td>${esc(p.service || "")}</td><td>${esc(p.product || "")}</td><td>${esc(p.version || "")}</td></tr>`).join("") +
        '</tbody></table>';
    } else html += '<p class="muted small">No open ports.</p>';
    html += nseHostBlocks(h);
    html += "</div>";
  }
  const fs = res.findings || [];
  if (fs.length) html += '<h4>Findings</h4><div class="vulnlist">' + fs.map(vulnRow).join("") + "</div>";
  if (res.inventory) html += `<p class="muted small">Inventory updated: ${res.inventory.added} new, ${res.inventory.updated} updated.</p>`;
  el.innerHTML = html + "</div>";
  const exp = $("#net-nse-export"); if (exp) exp.onclick = nseExport;
}
function nseHostBlocks(h) {
  const blocks = [];
  for (const s of h.hostscripts || []) blocks.push([s.id, s.output]);
  for (const p of h.ports || []) for (const s of p.scripts || [])
    blocks.push([`${p.port}/${p.proto} · ${s.id}`, s.output]);
  if (!blocks.length) return "";
  return '<div class="nse-out"><div class="muted small">NSE script output</div>' +
    blocks.map(([id, out]) => `<div class="nse-out-row"><b>${esc(id)}</b><pre>${esc((out || "").slice(0, 4000))}</pre></div>`).join("") + "</div>";
}
async function loadNetInventory() {
  if (!PROJECT) return;
  let d = { assets: [] };
  try { d = await (await fetch(`/api/projects/${PROJECT}/network`)).json(); } catch { }
  NET_INV = d.assets || [];
  const cnt = $("#net-invcount"); if (cnt) cnt.textContent = `(${NET_INV.length})`;
  renderNetInv(NET_INV);
  renderNetViz(NET_INV);
}
function renderNetInv(rows) {
  const el = $("#net-inv"); if (!el) return;
  if (!rows.length) { el.innerHTML = '<div class="empty">No network assets yet. Run a scan above.</div>'; return; }
  el.innerHTML = '<table class="lst"><thead><tr><th>IP</th><th>Host</th><th>MAC / Vendor</th><th>OS</th><th>Open</th><th>Services</th><th>Last seen</th></tr></thead><tbody>' +
    rows.map((a) => `<tr><td><b>${esc(a.ip)}</b></td><td class="small">${esc(a.hostnames || "")}</td>
      <td class="small">${esc(a.mac || "")}${a.vendor ? " " + esc(a.vendor) : ""}</td><td class="small">${esc(a.os_guess || "")}</td>
      <td>${(a.ports || []).length}</td><td class="small" style="max-width:360px;word-break:break-word">${esc(a.services || "")}</td>
      <td class="small muted">${esc(a.last_seen || "")}</td></tr>`).join("") + "</tbody></table>";
}
function filterNetInv(q) {
  q = (q || "").toLowerCase().trim();
  if (!q) { renderNetInv(NET_INV); return; }
  renderNetInv(NET_INV.filter((a) =>
    [a.ip, a.hostnames, a.services, a.os_guess, a.vendor].join(" ").toLowerCase().includes(q)));
}

// ---- network overview visualization (built from the asset inventory) ----
function _subnet24(ip) {
  const m = (ip || "").match(/^(\d+\.\d+\.\d+)\.\d+$/);
  return m ? m[1] + ".0/24" : ((ip || "").includes(":") ? "IPv6" : "other");
}
function renderNetViz(assets) {
  const el = $("#net-viz"); if (!el) return;
  assets = assets || [];
  if (!assets.length) { el.innerHTML = ""; return; }   // keep the tab clean until there's data
  const pc = (a) => (a.ports || []).length;
  const totalPorts = assets.reduce((n, a) => n + pc(a), 0);
  const svc = {};
  for (const a of assets) for (const p of a.ports || []) { const s = (p.service || "").trim(); if (s) svc[s] = (svc[s] || 0) + 1; }
  const svcTop = Object.entries(svc).sort((x, y) => y[1] - x[1]).slice(0, 6);
  const subnets = [...new Set(assets.map((a) => _subnet24(a.ip)))];
  const withOs = assets.filter((a) => a.os_guess).length;
  const exposed = assets.filter((a) => pc(a) >= 4).length;

  const tile = (n, l) => `<div class="viz-tile"><div class="viz-n">${n}</div><div class="viz-l">${esc(l)}</div></div>`;
  const tiles = `<div class="viz-tiles">${tile(assets.length, "hosts")}${tile(totalPorts, "open ports")}${tile(Object.keys(svc).length, "services")}${tile(subnets.length, "subnets")}${tile(withOs, "OS identified")}${tile(exposed, "exposed (4+ ports)")}</div>`;

  const maxc = svcTop.length ? svcTop[0][1] : 1;
  const bars = svcTop.length ? `<div class="viz-svc"><div class="muted small">Top services</div>` +
    svcTop.map(([s, c]) => `<div class="viz-bar"><span class="viz-bar-l">${esc(s)}</span><span class="viz-bar-track"><span class="viz-bar-fill" style="width:${Math.max(6, c / maxc * 100)}%"></span></span><span class="viz-bar-c">${c}</span></div>`).join("") + `</div>` : "";

  el.innerHTML = `<div class="card"><h3>Network overview <span class="muted small">— ${assets.length} host${assets.length != 1 ? "s" : ""} across ${subnets.length} subnet${subnets.length != 1 ? "s" : ""}</span></h3>
    ${tiles}
    <div class="viz-split"><div class="viz-map">${netMapSvg(assets)}</div>${bars}</div>
    <p class="muted small">Node size &amp; colour reflect open-port count (attack surface). Click a host to filter the inventory below.</p></div>`;
  el.querySelectorAll("[data-ip]").forEach((node) => node.addEventListener("click", () => {
    const f = $("#net-filter"); if (!f) return;
    f.value = node.getAttribute("data-ip"); filterNetInv(f.value);
    f.scrollIntoView({ behavior: "smooth", block: "center" });
  }));
}
function netMapSvg(assets) {
  const W = 680, H = 340, cx = W / 2, cy = H / 2, n = assets.length;
  const perRing = 12, rings = Math.ceil(n / perRing);
  const ringCounts = []; for (let r = 0; r < rings; r++) ringCounts[r] = Math.min(perRing, n - r * perRing);
  const Rbase = Math.min(cx, cy) - 46;
  const edges = [], nodes = [];
  assets.forEach((a, i) => {
    const r = Math.floor(i / perRing), k = i % perRing, cnt = ringCounts[r];
    const R = Rbase * ((r + 1) / rings);
    const ang = (k / cnt) * 2 * Math.PI - Math.PI / 2 + r * 0.35;
    const x = cx + R * Math.cos(ang), y = cy + R * Math.sin(ang);
    edges.push(`<line class="viz-edge" x1="${cx}" y1="${cy}" x2="${x.toFixed(1)}" y2="${y.toFixed(1)}"/>`);
    const ports = (a.ports || []).length;
    const rr = 7 + Math.min(ports, 10) * 1.4;
    const cls = ports >= 6 ? "n3" : ports >= 3 ? "n2" : ports >= 1 ? "n1" : "n0";
    const ip = a.ip || "", label = ip.length > 15 ? ip.slice(0, 14) + "…" : ip;
    const svc = (a.services || "").slice(0, 90);
    nodes.push(`<g class="viz-node ${cls}" data-ip="${esc(ip)}"><title>${esc(ip)} — ${ports} open port${ports != 1 ? "s" : ""}${svc ? "\n" + esc(svc) : ""}</title>` +
      `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${rr.toFixed(1)}"/>` +
      `<text x="${x.toFixed(1)}" y="${(y + rr + 11).toFixed(1)}" text-anchor="middle">${esc(label)}</text></g>`);
  });
  const hub = `<circle class="viz-hub" cx="${cx}" cy="${cy}" r="22"/><text class="viz-hub-t" x="${cx}" y="${cy + 4}" text-anchor="middle">${assets.length}</text>`;
  return `<svg viewBox="0 0 ${W} ${H}" class="viz-svg" preserveAspectRatio="xMidYMid meet" role="img" aria-label="Network host map">${edges.join("")}${hub}${nodes.join("")}</svg>`;
}

// ---- NSE script picker ----
function toggleNseBrowser() {
  const body = $("#net-nse-body"); if (!body) return;
  const hidden = body.classList.toggle("hidden");
  $("#net-nse-toggle").textContent = hidden ? "Browse scripts" : "Hide scripts";
  if (!hidden && !NET_NSE) loadNseInventory();
}
async function loadNseInventory() {
  const body = $("#net-nse-body");
  body.innerHTML = '<div class="muted small">Loading script inventory…</div>';
  let inv = {}; try { inv = await (await fetch("/api/network/scripts")).json(); } catch { }
  NET_NSE = inv;
  if (!inv.available) { body.innerHTML = `<div class="muted small">Script inventory unavailable${inv.error ? ": " + esc(inv.error) : ""}.</div>`; return; }
  inv._aggr = new Set((inv.categories || []).filter((c) => c.aggressive).map((c) => c.name));
  inv._safety = {}; (inv.scripts || []).forEach((s) => { inv._safety[s.name] = s.safety; });
  renderNseBrowser();
}
function renderNseBrowser() {
  const inv = NET_NSE, body = $("#net-nse-body"); if (!body || !inv) return;
  const cats = (inv.categories || []).map((c) =>
    `<button type="button" class="nse-cat${NET_SEL.has(c.name) ? " on" : ""}${c.aggressive ? " aggr" : ""}" data-tok="${esc(c.name)}">${esc(c.name)} <span class="muted">${c.count}</span>${c.aggressive ? " ⚠" : ""}</button>`).join("");
  body.innerHTML = `<p class="muted small">${inv.total} scripts installed. Pick whole categories, or search for specific scripts. ⚠ marks intrusive categories/scripts — an explicit confirmation is required before they run.</p>
    <div class="nse-cats">${cats}</div>
    <input id="nse-search" class="netfilter" placeholder="search scripts by name or service (e.g. http-title, smb, ssl)…">
    <div id="nse-results" class="nse-results"></div>
    <div id="nse-help" class="nse-help hidden"></div>`;
  body.querySelectorAll(".nse-cat").forEach((b) => { b.onclick = () => toggleNseToken(b.dataset.tok); });
  $("#nse-search").oninput = (e) => nseSearch(e.target.value);
}
function nseSearch(q) {
  const el = $("#nse-results"); if (!el || !NET_NSE) return;
  q = (q || "").toLowerCase().trim();
  if (q.length < 2) { el.innerHTML = '<div class="muted small">Type at least 2 characters to find scripts.</div>'; return; }
  const hits = (NET_NSE.scripts || []).filter((s) => s.name.toLowerCase().includes(q) || (s.topic || "").toLowerCase().includes(q)).slice(0, 40);
  if (!hits.length) { el.innerHTML = '<div class="muted small">No scripts match.</div>'; return; }
  el.innerHTML = hits.map((s) => {
    const aggr = s.safety === "intrusive" || s.safety === "aggressive";
    return `<div class="nse-row${NET_SEL.has(s.name) ? " on" : ""}">
      <button type="button" class="nse-pick" data-tok="${esc(s.name)}">${NET_SEL.has(s.name) ? "✓ " : "+ "}${esc(s.name)}</button>
      <span class="nse-tag ${aggr ? "aggr" : "safe"}">${esc(s.safety)}</span>
      <span class="muted small">${esc(s.topic)}</span>
      <button type="button" class="nse-info" data-help="${esc(s.name)}" title="description">?</button></div>`;
  }).join("");
  el.querySelectorAll(".nse-pick").forEach((b) => { b.onclick = () => { toggleNseToken(b.dataset.tok); nseSearch($("#nse-search").value); }; });
  el.querySelectorAll(".nse-info").forEach((b) => { b.onclick = () => nseHelp(b.dataset.help); });
}
async function nseHelp(name) {
  const el = $("#nse-help"); if (!el) return;
  el.classList.remove("hidden");
  el.innerHTML = `<div class="muted small">Loading ${esc(name)}…</div>`;
  let d = {}; try { d = await (await fetch(`/api/network/scripts/${encodeURIComponent(name)}`)).json(); } catch { }
  el.innerHTML = `<div class="nse-help-h"><b>${esc(name)}</b> <button type="button" class="btn ghost small" id="nse-help-x">close</button></div><pre>${esc(d.help || "(no description)")}</pre>`;
  $("#nse-help-x").onclick = () => el.classList.add("hidden");
}
function nseTokenAggressive(tok) {
  if (!NET_NSE) return false;
  if (NET_NSE._aggr && NET_NSE._aggr.has(tok)) return true;
  const s = NET_NSE._safety && NET_NSE._safety[tok];
  return s === "intrusive" || s === "aggressive";
}
function toggleNseToken(tok) {
  if (NET_SEL.has(tok)) NET_SEL.delete(tok); else NET_SEL.add(tok);
  renderNseSelection();
  const body = $("#net-nse-body");
  if (body) body.querySelectorAll(".nse-cat").forEach((b) => b.classList.toggle("on", NET_SEL.has(b.dataset.tok)));
}
function renderNseSelection() {
  const el = $("#net-nse-sel"), cf = $("#net-nse-confirm"); if (!el) return;
  const toks = [...NET_SEL];
  if (!toks.length) {
    el.innerHTML = '<span class="muted small">No scripts selected — the scan runs without NSE.</span>';
    if (cf) cf.innerHTML = ""; return;
  }
  el.innerHTML = '<span class="muted small">Selected:</span> ' + toks.map((t) =>
    `<span class="nse-chip${nseTokenAggressive(t) ? " aggr" : ""}">${esc(t)}${nseTokenAggressive(t) ? " ⚠" : ""} <button type="button" data-rm="${esc(t)}">×</button></span>`).join("");
  el.querySelectorAll("[data-rm]").forEach((b) => { b.onclick = () => toggleNseToken(b.dataset.rm); });
  const aggr = toks.some(nseTokenAggressive);
  if (cf) cf.innerHTML = aggr
    ? '<label class="chk aggr-confirm"><input type="checkbox" id="net-nse-ok"> I am authorized to run <b>intrusive</b> NSE scripts against this target.</label>'
    : "";
}

// ---- local network / ARP discovery ----
async function loadLocalNet() {
  const el = $("#net-arp"); if (!el) return;
  el.innerHTML = '<div class="card"><h3>Local network <span class="muted small">— ARP discovery</span></h3><div class="muted small">Checking toolbox network capabilities…</div></div>';
  let caps = {}; try { caps = await (await fetch("/api/network/localnet")).json(); } catch { }
  NET_CAPS = caps;
  renderLocalNet(caps);
}
function renderLocalNet(caps) {
  const el = $("#net-arp"); if (!el) return;
  if (!caps.available) {
    el.innerHTML = `<div class="card"><h3>Local network <span class="muted small">— ARP discovery</span></h3><p class="muted">${esc(caps.note || caps.error || "Toolbox not available.")}</p></div>`;
    return;
  }
  const scopeClass = caps.scope === "host" ? "ok" : "warn";
  const rows = [
    ["Network mode", caps.network_mode || "—"],
    ["Discovery scope", caps.scope_label || "—"],
    ["Container address", caps.container_ip ? `${caps.container_ip}/${caps.prefix} (gw ${caps.gateway || "—"})` : "—"],
    ["Raw packets (CAP_NET_RAW)", caps.net_raw ? "yes" : "no"],
    ["Privileged", caps.privileged ? "yes" : "no"],
  ];
  const limits = (caps.limitations || []).map((l) => `<li>${esc(l)}</li>`).join("");
  const def = esc(caps.default_scan || "");
  el.innerHTML = `<div class="card"><h3>Local network <span class="muted small">— ARP discovery (layer 2)</span></h3>
    <table class="kvtbl cap-tbl"><tbody>${rows.map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(v)}</td></tr>`).join("")}</tbody></table>
    ${limits ? `<div class="limit ${scopeClass}"><b>Scope &amp; limitations</b><ul>${limits}</ul></div>` : ""}
    <div class="netrow">
      <label>Subnet <span class="muted">(ARP sweep)</span><input id="net-arp-subnet" value="${def}" placeholder="${def || "172.18.0.0/24"}"></label>
      <div class="runbar" style="align-self:end">
        <button class="btn primary" id="net-arp-run"${caps.can_arp ? "" : " disabled"}>▶ ARP discovery</button>
        <span id="net-arp-msg" class="muted small"></span>
      </div>
    </div>
    ${caps.can_arp ? "" : `<p class="warn small">ARP discovery is disabled: ${esc((caps.limitations || [])[0] || "CAP_NET_RAW is required.")}</p>`}
  </div>`;
  const b = $("#net-arp-run"); if (b && caps.can_arp) b.onclick = startArpScan;
}
async function startArpScan() {
  const subnet = $("#net-arp-subnet") ? $("#net-arp-subnet").value.trim() : "";
  $("#net-arp-msg").textContent = "starting…";
  let j;
  try { j = await (await fetch("/api/network/arp", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ project_id: PROJECT, subnet }) })).json(); }
  catch { $("#net-arp-msg").textContent = "request failed"; return; }
  if (j.error) { $("#net-arp-msg").textContent = j.error; return; }
  $("#net-arp-msg").textContent = `ARP sweep of ${esc(j.subnet)} on the ${esc(j.scope_label)}…`;
  $("#net-arp-run").disabled = true;
  pollNetwork();
}
function renderArpResult(res) {
  const el = $("#net-results"); if (!el) return;
  NET_LAST_RES = null;   // an ARP sweep has no NSE output to export
  const hosts = res.hosts || [];
  if (res.error && !hosts.length) { el.innerHTML = `<div class="card"><h3>ARP discovery</h3><p class="bad">${esc(res.error)}</p></div>`; return; }
  let html = `<div class="card"><h3>ARP discovery <span class="muted small">${esc(res.command || "")}</span></h3>
    <p class="warn small"><b>Scope:</b> ${esc(res.scope_label || "")} — ${esc(res.note || "")}</p>`;
  if ((res.limitations || []).length) html += `<div class="limit warn"><ul>${res.limitations.map((l) => `<li>${esc(l)}</li>`).join("")}</ul></div>`;
  if (!hosts.length) html += '<p class="muted">No hosts responded to ARP on this network.</p>';
  else html += '<table class="lst"><thead><tr><th>IP</th><th>MAC</th><th>Vendor</th><th>Hostname</th></tr></thead><tbody>' +
    hosts.map((h) => `<tr><td><b>${esc(h.ip || h.ipv6)}</b></td><td class="small">${esc(h.mac || "")}</td><td class="small">${esc(h.vendor || "")}</td><td class="small">${esc((h.hostnames || []).map((n) => n.name).join(", "))}</td></tr>`).join("") + '</tbody></table>';
  if (res.inventory) html += `<p class="muted small">Inventory updated: ${res.inventory.added} new, ${res.inventory.updated} updated.</p>`;
  el.innerHTML = html + "</div>";
}

$("#auth-form").addEventListener("submit", submitAuth);
boot();
