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

// ---------------------------------------------------------------- theme
function applyTheme(t) {
  document.documentElement.dataset.theme = t;
  localStorage.setItem("rm-theme", t);
}
applyTheme(localStorage.getItem("rm-theme") || "dark");
$("#themebtn").onclick = () =>
  applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");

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

// ---------------------------------------------------------------- init
async function init() {
  CFG = await (await fetch("/api/config")).json();
  buildWorkflow(); buildModules(); buildProviders();
  bindTabs();
  $("#runbtn").onclick = startScan;
  $("#stopbtn").onclick = stopScan;
  $("#newproj").onclick = newProject;
  $("#dlhtml").onclick = () => SCAN_ID && (location.href = `/api/scans/${SCAN_ID}/report.html`);
  $("#dljson").onclick = () => SCAN_ID && (location.href = `/api/scans/${SCAN_ID}/report.json`);
  await loadProjects();
  // Attach to an already-running scan if any.
  const st = await (await fetch("/api/status")).json();
  if (st.status === "running") {
    SCAN_ID = st.scan_id; PROJECT = st.project_id; VIEW = "live";
    await loadProjects(); await loadScans();
    adopt(st); showTab("overview"); startPoll();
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
async function newProject() {
  const name = prompt("Project name (e.g. acme-bugbounty):");
  if (!name) return;
  const p = await (await fetch("/api/projects", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name }) })).json();
  await loadProjects();
  if (p.id) selectProject(p.id, p.name);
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
    li.addEventListener("click", () => openScan(+li.dataset.sid)));
}
async function openScan(sid) {
  stopPoll();
  const sc = await (await fetch(`/api/scans/${sid}`)).json();
  SCAN_ID = sid; PROJECT = sc.project_id; VIEW = "stored";
  CUR = {
    scan_id: sid, status: sc.status, progress: sc.status,
    results: sc.results || {}, log: (sc.results && sc.results.log) || [],
    steps: [], traffic: (sc.results && sc.results.traffic) || [],
  };
  document.querySelectorAll("#scanlist li").forEach((li) => li.classList.toggle("sel", +li.dataset.sid === sid));
  $("#curtarget").textContent = sc.target || "";
  render(); showTab("overview");
}

// ---------------------------------------------------------------- scan run
async function startScan() {
  if (!PROJECT) { msg("Select or create a project first."); return; }
  const target = $("#f-target").value.trim();
  if (!target) { msg("Enter a target."); return; }
  msg("");
  const body = {
    project_id: PROJECT, target, workflow: $("#f-workflow").value,
    modules: readModules(), ports: $("#f-ports").value,
    verify_ssl: $("#f-verify").checked,
    ai_provider: $("#f-provider").value, ai_key: $("#f-key").value,
    ai_model: $("#f-model").value, ai_base_url: $("#f-baseurl").value,
    ai_insecure: $("#f-insecure").checked,
  };
  const r = await fetch("/api/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const j = await r.json();
  if (!r.ok) { msg(j.error || "Could not start scan."); return; }
  SCAN_ID = j.scan_id; VIEW = "live"; $("#curtarget").textContent = j.target;
  if (j.warnings && j.warnings.length) msg(j.warnings.join(" "));
  await loadScans(); showTab("overview"); startPoll();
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

// ---------------------------------------------------------------- tabs
function bindTabs() {
  $("#tabs").querySelectorAll("button").forEach((b) =>
    b.addEventListener("click", () => showTab(b.dataset.tab)));
}
function showTab(name) {
  $("#tabs").querySelectorAll("button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll(".tabpanel").forEach((p) => p.classList.add("hidden"));
  $("#tab-" + name).classList.remove("hidden");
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

  renderOverview(r);
  renderDorks(r);
  renderTraffic(CUR.traffic || []);
  renderLogs(CUR.log || [], CUR.steps || []);
  renderAI(r);
}

function card(title, inner) { return `<div class="card"><h3>${esc(title)}</h3>${inner}</div>`; }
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

function renderOverview(r) {
  const el = $("#tab-overview");
  if (!r || !r.target) { el.innerHTML = '<div class="empty">No scan loaded.</div>'; return; }
  const ips = (r.resolution && r.resolution.ips) || [];
  const subs = (r.subdomains && r.subdomains.subdomains) || [];
  const ports = r.ports ? Object.values(r.ports).reduce((a, b) => a + b.length, 0) : 0;
  const miss = (r.http || []).reduce((a, h) => a + ((h.security_headers && h.security_headers.missing) || []).length, 0);
  let html = `<div class="statbar">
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
    <table class="lst traffic"><thead><tr><th>#</th><th>Time</th><th>Method</th><th>URL</th><th>Status</th><th>ms</th><th>Size</th><th>Type</th></tr></thead><tbody>` +
    tr.map((e) => {
      const sc = e.status ? "scode-" + String(e.status)[0] : "scode-x";
      return `<tr><td>${e.n}</td><td class="muted">${esc(e.time)}</td><td class="m">${esc(e.method)}</td>
        <td>${esc(e.url)}</td><td class="${sc}">${e.status || esc(e.error || "ERR")}</td>
        <td class="muted">${e.ms == null ? "—" : e.ms}</td><td class="muted">${e.resp_bytes || 0}</td><td class="muted">${esc(e.content_type || "")}</td></tr>`;
    }).join("") + "</tbody></table></div>";
}

function renderLogs(log, steps) {
  const el = $("#tab-logs");
  let html = "";
  if (steps.length) {
    html += `<div class="card"><h3>Phases</h3><table class="lst"><tbody>` +
      steps.map((s) => `<tr><td class="${s.status === "error" ? "bad" : s.status === "done" ? "good" : s.status === "running" ? "warn" : "muted"}">${esc(s.status)}</td><td>${esc(s.name)}</td><td class="muted">${esc(s.detail || "")}</td></tr>`).join("") + "</tbody></table></div>";
  }
  html += `<div class="card"><h3>Event log</h3><div class="logbox">` +
    (log.length ? log.map((l) => `<div class="logline ${esc(l.level)}"><span class="lt">${esc(l.t)}</span><span class="lm">${esc(l.msg)}</span></div>`).join("") : '<span class="muted">No log output.</span>') +
    "</div></div>";
  el.innerHTML = html;
}

function renderAI(r) {
  const el = $("#tab-ai");
  const ai = r.ai;
  if (!ai) { el.innerHTML = '<div class="empty">AI analysis not run for this scan.</div>'; return; }
  const pl = (CFG.providers[ai.provider] && CFG.providers[ai.provider].label) || ai.provider || "AI";
  const hdr = "🧠 AI analyst — " + esc(pl) + (ai.model ? " · " + esc(ai.model) : "");
  el.innerHTML = ai.markdown
    ? `<div class="card"><h3>${hdr}</h3><div class="md">${md(ai.markdown)}</div></div>`
    : `<div class="card"><h3>${hdr}</h3><p class="warn">${esc(ai.error || "not run")}</p></div>`;
}

init();
