/* Bountrex security testing workspace */
"use strict";
const $ = (s) => document.querySelector(s);
const $$ = (s) => Array.from(document.querySelectorAll(s));
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

// Inline SVG sprite reference. Icons are decorative; every control keeps a label.
const svgIcon = (name, cls = "ico") =>
  `<svg class="${cls}" aria-hidden="true"><use href="#i-${name}"></use></svg>`;

let CFG = null;
let PROJECT = null;        // current project id
let SCAN_ID = null;        // current scan id shown
let VIEW = "none";         // none | live | stored
let POLL = null;
let CUR = null;            // normalized current data
let CUR_TAB = "scan";      // panel currently shown
const TAB_SCROLL = Object.create(null);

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
    ME = null; CSRF = null; showAuth("login", "Session expired. Sign in again.");
  }
  return res;
};

// ---------------------------------------------------------------- theme
const THEMES = ["backtrack", "dark", "light"];
const THEME_NAMES = { backtrack: "BackTrack", dark: "Charcoal", light: "Daylight" };
function themeIcon(t) {
  const b = $("#themebtn");
  if (!b) return;
  b.innerHTML = `<svg class="ico" aria-hidden="true"><use href="#i-${t === "light" ? "sun" : "moon"}"></use></svg>`;
  b.title = `Theme: ${THEME_NAMES[t] || t}. Click to switch.`;
  b.setAttribute("aria-label", `Theme: ${THEME_NAMES[t] || t}. Switch theme.`);
}
function applyTheme(t) {
  if (!THEMES.includes(t)) t = "backtrack";
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem("rm-theme", t); } catch { }
  themeIcon(t);
}
function applyAccent(c) {
  if (c) document.documentElement.style.setProperty("--accent", c);
  else document.documentElement.style.removeProperty("--accent");
  try { localStorage.setItem("rm-accent", c || ""); } catch { }
}
applyTheme(localStorage.getItem("rm-theme") || "backtrack");
applyAccent(localStorage.getItem("rm-accent") || "");
$("#themebtn").onclick = () => {
  const i = THEMES.indexOf(document.documentElement.dataset.theme);
  applyTheme(THEMES[(i + 1) % THEMES.length]);
};

// ------------------------------------------------------------ UI utilities
function toast(message, kind = "info", ms = 4200) {
  const wrap = $("#toasts");
  if (!wrap) return;
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.innerHTML = `${svgIcon(kind === "ok" ? "check" : kind === "err" ? "alert" : "info")}
    <span class="toast-msg">${esc(message)}</span>
    <button class="toast-x" type="button" aria-label="Dismiss">${svgIcon("x")}</button>`;
  let done = false;
  const close = () => {
    if (done) return;
    done = true;
    el.classList.add("out");
    setTimeout(() => el.remove(), 180);
  };
  el.querySelector(".toast-x").onclick = close;
  wrap.appendChild(el);
  setTimeout(close, ms);
}

async function copyText(text, okMsg = "Copied to clipboard.") {
  try {
    await navigator.clipboard.writeText(text);
    toast(okMsg, "ok");
    return true;
  } catch {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      ta.remove();
      toast(ok ? okMsg : "Clipboard access was blocked.", ok ? "ok" : "err");
      return ok;
    } catch {
      toast("Clipboard access was blocked.", "err");
      return false;
    }
  }
}

function downloadText(name, text, mime = "text/plain") {
  const blob = new Blob([text], { type: mime + ";charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 800);
}

function isTyping(target) {
  return !!(target && (target.closest("input, textarea, select, [contenteditable=true]")));
}

// --------------------------------------------------------- table wrapping
let _tableRaf = 0;
function enhanceTables(root = document) {
  const tables = root.querySelectorAll("table.lst, table.findtable");
  tables.forEach((table) => {
    if (table.closest(".table-wrap")) return;
    const wrap = document.createElement("div");
    wrap.className = "table-wrap";
    wrap.tabIndex = 0;
    const titleEl = table.closest(".card")?.querySelector("h2");
    const title = titleEl ? titleEl.textContent.replace(/\s+/g, " ").trim().slice(0, 70) : "Data table";
    wrap.setAttribute("role", "region");
    wrap.setAttribute("aria-label", `${title}. Scrollable table.`);
    table.parentNode.insertBefore(wrap, table);
    wrap.appendChild(table);
    wrap.addEventListener("scroll", () => updateTableShadow(wrap), { passive: true });
    updateTableShadow(wrap);
  });
}
function updateTableShadow(wrap) {
  if (!wrap) return;
  if (wrap.scrollWidth > wrap.clientWidth + 2) wrap.dataset.sh = "x";
  else delete wrap.dataset.sh;
}
function updateTabShadow() {
  const tabs = $("#tabs");
  if (!tabs) return;
  const max = tabs.scrollWidth - tabs.clientWidth;
  let sh = "";
  if (max > 2) {
    const x = tabs.scrollLeft;
    sh = x <= 2 ? "end" : (x >= max - 2 ? "start" : "mid");
  }
  if (sh) tabs.dataset.sh = sh; else delete tabs.dataset.sh;
}
function scheduleTableEnhance() {
  if (_tableRaf) return;
  _tableRaf = requestAnimationFrame(() => {
    _tableRaf = 0;
    enhanceTables(document);
  });
}

// --------------------------------------------------------------- sidebar
function closeNav() {
  const sb = $("#sidebar"), scrim = $("#nav-scrim"), btn = $("#navtoggle");
  if (!sb) return;
  sb.classList.remove("open");
  if (scrim) scrim.hidden = true;
  if (btn) btn.setAttribute("aria-expanded", "false");
}
function toggleNav() {
  const sb = $("#sidebar"), scrim = $("#nav-scrim"), btn = $("#navtoggle");
  if (!sb) return;
  const open = !sb.classList.contains("open");
  sb.classList.toggle("open", open);
  if (scrim) scrim.hidden = !open;
  if (btn) btn.setAttribute("aria-expanded", open ? "true" : "false");
}
function applySideFilter() {
  const input = $("#sidefilter");
  const q = ((input && input.value) || "").trim().toLowerCase();
  ["#projlist li[data-pid]", "#scanlist li[data-sid]"].forEach((sel) => {
    $$(sel).forEach((li) => li.classList.toggle("hidden", !!q && !li.textContent.toLowerCase().includes(q)));
  });
}
function initSidebar() {
  const saved = (() => { try { return JSON.parse(localStorage.getItem("rm-side-collapsed") || "[]"); } catch { return []; } })();
  $$(".sheadd").forEach((b) => {
    const target = document.getElementById(b.dataset.collapse);
    const collapse = saved.includes(b.dataset.collapse);
    if (target) target.classList.toggle("collapsed", collapse);
    b.setAttribute("aria-expanded", collapse ? "false" : "true");
    b.onclick = () => {
      if (!target) return;
      const next = target.classList.toggle("collapsed");
      b.setAttribute("aria-expanded", next ? "false" : "true");
      const list = $$(".sheadd").filter((x) => document.getElementById(x.dataset.collapse)?.classList.contains("collapsed")).map((x) => x.dataset.collapse);
      try { localStorage.setItem("rm-side-collapsed", JSON.stringify(list)); } catch { }
    };
  });
  const sideFilter = $("#sidefilter");
  if (sideFilter) sideFilter.addEventListener("input", applySideFilter);
  $("#navtoggle")?.addEventListener("click", toggleNav);
  $("#nav-scrim")?.addEventListener("click", closeNav);
  if (window.matchMedia("(min-width: 981px)").matches) $("#nav-scrim").hidden = true;
}

// ------------------------------------------------------- live subagent roster
let SIDEBAR_AGENTS = [];
async function loadSidebarSubagents() {
  const list = $("#subagentlist"), count = $("#subagent-count");
  if (!list) return;
  if (!PROJECT) {
    SIDEBAR_AGENTS = [];
    list.innerHTML = '<li class="muted small">Select a project to see subagents.</li>';
    if (count) count.textContent = "";
    return;
  }
  const qs = new URLSearchParams({ project_id: PROJECT, limit: "12" });
  if (SCAN_ID) qs.set("scan_id", SCAN_ID);
  try {
    const j = await (await fetch("/api/subagents?" + qs.toString())).json();
    SIDEBAR_AGENTS = j.items || [];
    renderSidebarSubagents(SIDEBAR_AGENTS, j.counts || {});
  } catch { }
}
function agentElapsed(seconds) {
  const s = Math.max(0, Number(seconds) || 0);
  if (s < 60) return s + "s";
  const m = Math.floor(s / 60);
  return m + "m " + (s % 60) + "s";
}
function renderSidebarSubagents(items, counts) {
  const list = $("#subagentlist"), count = $("#subagent-count");
  if (!list) return;
  const active = (counts.running || 0) + (counts.queued || 0);
  if (count) count.textContent = items.length ? `${active}/${items.length}` : "";
  if (!items.length) {
    list.innerHTML = '<li class="muted small">No subagents yet. Start an assessment; new findings spawn verifiers automatically.</li>';
    return;
  }
  list.innerHTML = items.map((a) => {
    const status = a.status || "queued";
    const role = (a.role_label || a.role || "agent").replace(/ subagent$/i, "");
    const pct = Math.max(0, Math.min(100, Number(a.progress) || 0));
    const activity = a.activity || (status === "queued" ? "Queued" : status);
    return `<li class="sagent st-${esc(status)}" data-agent="${esc(a.id)}" tabindex="0" title="${esc(a.title || "")}">
      <div class="srow-top"><span class="st ${esc(status)}"></span><span class="sagent-role">${esc(role)}</span>
        <span class="sagent-time">${esc(agentElapsed(a.elapsed))}</span></div>
      <b class="sagent-title">${esc(a.title || "Finding")}</b>
      <div class="sagent-act">${esc(activity)}</div>
      <div class="sagent-track"><i style="transform:scaleX(${pct / 100})"></i></div>
    </li>`;
  }).join("");
  list.querySelectorAll(".sagent").forEach((li) => {
    const open = () => {
      if (typeof selectAutoSubtab === "function") {
        if (location.hash !== "#new" && !location.hash.startsWith("#scan")) go("#new");
        showTab("autonomous");
        setTimeout(() => {
          selectAutoSubtab("overview");
          const sub = document.querySelector("#auto-subagents");
          if (sub) sub.scrollIntoView({ behavior: "smooth", block: "center" });
        }, 30);
      }
    };
    li.addEventListener("click", open);
    li.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
  });
}

// ------------------------------------------------------------ command palette
const CMDK = { items: [], index: 0, data: null };
async function loadPaletteData() {
  const data = { projects: [], scans: [] };
  const jobs = [];
  jobs.push(fetch("/api/projects").then((r) => r.json()).then((d) => { data.projects = d || []; }).catch(() => { }));
  if (PROJECT) jobs.push(fetch(`/api/projects/${PROJECT}/scans`).then((r) => r.json()).then((d) => { data.scans = d || []; }).catch(() => { }));
  await Promise.allSettled(jobs);
  CMDK.data = data;
}
function CMDK_OPEN() { const d = $("#cmdk"); return d && d.open; }
function openPalette() {
  const dlg = $("#cmdk");
  if (!dlg) return;
  if (!dlg.open) dlg.showModal();
  const input = $("#cmdk-input");
  input.value = "";
  renderPalette();
  input.focus();
  if (!CMDK.data) loadPaletteData().then(renderPalette);
}
function closePalette() {
  const dlg = $("#cmdk");
  if (dlg && dlg.open) dlg.close();
}
function paletteCommands() {
  const items = [];
  items.push({ group: "Actions", label: "New assessment", meta: "Autonomous pentester", icon: "spark", run: () => { VIEW = "live"; CUR = null; SCAN_ID = null; $("#curtarget").textContent = ""; render(); showTab("autonomous"); } });
  items.push({ group: "Actions", label: "Open settings", meta: "Appearance, AI, defaults, accounts", icon: "settings", run: () => openSettings("appearance") });
  items.push({ group: "Actions", label: "Switch theme", meta: `Current: ${THEME_NAMES[document.documentElement.dataset.theme] || "BackTrack"}`, icon: "moon", run: () => $("#themebtn").click() });
  if (SCAN_ID && CUR && CUR.status !== "running" && CUR.status !== "queued") {
    items.push({ group: "Actions", label: "Download HTML report", meta: `Assessment ${SCAN_ID}`, icon: "file", run: () => { location.href = `/api/scans/${SCAN_ID}/report.html`; } });
    items.push({ group: "Actions", label: "Download JSON report", meta: `Assessment ${SCAN_ID}`, icon: "download", run: () => { location.href = `/api/scans/${SCAN_ID}/report.json`; } });
  }
  [["appearance", "Appearance"], ["ai", "AI provider"], ["scan", "Scan defaults"], ["integrations", "Integrations"], ["account", "Account and security"], ["users", "Users"], ["about", "About and shortcuts"]].forEach(([key, label]) => {
    items.push({ group: "Settings", label, meta: "Open settings section", icon: "settings", run: () => openSettings(key) });
  });
  const d = CMDK.data || { projects: [], scans: [] };
  d.projects.forEach((p) => items.push({ group: "Projects", label: p.name, meta: `${p.scan_count || 0} scan${p.scan_count === 1 ? "" : "s"}`, icon: "folder", run: () => { selectProject(p.id, p.name); toast(`Project selected: ${p.name}`, "ok"); } }));
  d.scans.forEach((s) => items.push({ group: "Assessments", label: s.target || `Assessment ${s.id}`, meta: `${s.status || ""}${s.started ? " · " + s.started : ""}`, icon: "clock", run: () => go(`#scan/${s.id}`) }));
  if (CUR && CUR.results) {
    const r = CUR.results;
    const findings = (r.assessment && r.assessment.findings) || [];
    findings.forEach((f) => items.push({ group: "Findings", label: f.title, meta: `${f.severity || "info"} · ${f.category || f.source || ""}`, icon: "shield", run: () => showTab("autonomous") }));
  }
  return items;
}
function renderPalette() {
  const box = $("#cmdk-results");
  if (!box) return;
  const q = ($("#cmdk-input").value || "").trim().toLowerCase();
  const all = paletteCommands();
  const filtered = q
    ? all.filter((x) => (x.label + " " + (x.meta || "") + " " + x.group).toLowerCase().includes(q))
    : all.slice(0, 36);
  CMDK.items = filtered.slice(0, 90);
  CMDK.index = Math.max(0, Math.min(CMDK.index, CMDK.items.length - 1));
  if (!CMDK.items.length) {
    box.innerHTML = `<div class="cmdk-empty">No matches for “${esc(q)}”. Try a host, path, CVE, project or page name.</div>`;
    return;
  }
  let html = "", last = "";
  CMDK.items.forEach((item, i) => {
    if (item.group !== last) {
      html += `<div class="cmdk-group">${esc(item.group)}</div>`;
      last = item.group;
    }
    html += `<div class="cmdk-item" role="option" id="cmdk-opt-${i}" data-i="${i}" aria-selected="${i === CMDK.index ? "true" : "false"}">
      ${svgIcon(item.icon || "command")}<span class="cmd-label">${esc(item.label)}</span>
      <span class="cmd-meta">${esc(item.meta || "")}</span></div>`;
  });
  box.innerHTML = html;
  const input = $("#cmdk-input");
  if (input) input.setAttribute("aria-activedescendant", `cmdk-opt-${CMDK.index}`);
  box.querySelectorAll(".cmdk-item").forEach((el) => {
    el.addEventListener("mouseenter", () => { CMDK.index = +el.dataset.i; paintPaletteSelection(); });
    el.addEventListener("click", () => runPaletteItem(+el.dataset.i));
  });
  paintPaletteSelection();
}
function paintPaletteSelection(scroll = false) {
  const box = $("#cmdk-results");
  if (!box) return;
  box.querySelectorAll(".cmdk-item").forEach((el) => {
    const on = +el.dataset.i === CMDK.index;
    el.setAttribute("aria-selected", on ? "true" : "false");
    if (on && scroll) el.scrollIntoView({ block: "nearest" });
  });
  const input = $("#cmdk-input");
  if (input) input.setAttribute("aria-activedescendant", `cmdk-opt-${CMDK.index}`);
}
function runPaletteItem(i) {
  const item = CMDK.items[i];
  if (!item) return;
  closePalette();
  item.run();
}
function bindPalette() {
  $("#cmdopen")?.addEventListener("click", openPalette);
  const dlg = $("#cmdk");
  if (!dlg) return;
  const input = $("#cmdk-input");
  input.addEventListener("input", () => { CMDK.index = 0; renderPalette(); });
  input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") { e.preventDefault(); CMDK.index = Math.min(CMDK.index + 1, CMDK.items.length - 1); paintPaletteSelection(true); }
    else if (e.key === "ArrowUp") { e.preventDefault(); CMDK.index = Math.max(0, CMDK.index - 1); paintPaletteSelection(true); }
    else if (e.key === "Home") { e.preventDefault(); CMDK.index = 0; paintPaletteSelection(true); }
    else if (e.key === "End") { e.preventDefault(); CMDK.index = CMDK.items.length - 1; paintPaletteSelection(true); }
    else if (e.key === "Enter") { e.preventDefault(); runPaletteItem(CMDK.index); }
  });
  dlg.addEventListener("click", (e) => { if (e.target === dlg) closePalette(); });
  dlg.addEventListener("close", () => { const box = $("#cmdk-results"); if (box) box.innerHTML = ""; });
}

// --------------------------------------------------------------- workspace
function bindWorkspace() {
  const panels = $("#panels");
  if (panels) {
    panels.addEventListener("scroll", () => {
      $("#topbar")?.classList.toggle("is-scrolled", panels.scrollTop > 4);
    }, { passive: true });
  }
  const mo = new MutationObserver(scheduleTableEnhance);
  if (panels) mo.observe(panels, { childList: true, subtree: true });
  const tabs = $("#tabs");
  if (tabs) tabs.addEventListener("scroll", updateTabShadow, { passive: true });
  updateTabShadow();
  window.addEventListener("resize", () => {
    clearTimeout(bindWorkspace._rt);
    bindWorkspace._rt = setTimeout(() => { $$(".table-wrap").forEach(updateTableShadow); enhanceTables(document); updateTabShadow(); }, 160);
  }, { passive: true });

  bindPalette();
  document.addEventListener("keydown", (e) => {
    const mod = e.ctrlKey || e.metaKey;
    if (mod && e.key.toLowerCase() === "k") { e.preventDefault(); if (CMDK_OPEN()) closePalette(); else openPalette(); return; }
    if (e.key === "/" && !isTyping(e.target) && !CMDK_OPEN()) { e.preventDefault(); $("#sidefilter")?.focus(); return; }
    if (e.key === "Escape") {
      closeNav();
    }
  });
  window.addEventListener("resize", () => {
    if (window.matchMedia("(min-width: 981px)").matches) closeNav();
  }, { passive: true });
  enhanceTables(document);
}

// ---------------------------------------------------------------- auth gate
function showFatal(msg) { const w = $("#authwrap"); if (w) { w.classList.remove("hidden"); $("#auth-msg").textContent = msg; } }
function showAuth(mode, msg) {
  $("#app").classList.add("hidden");
  const w = $("#authwrap"); w.classList.remove("hidden"); w.dataset.mode = mode;
  $("#auth-title").textContent = mode === "setup" ? "Create administrator" : "Sign in";
  $("#auth-sub").textContent = mode === "setup"
    ? "First run. Create the administrator account. There are no default credentials."
    : "Bountrex is locked. Authorized users only.";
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
    <button class="ubtn" id="settingsbtn" type="button" title="Settings" aria-label="Open settings">${svgIcon("settings")}</button>
    <button class="ubtn" id="logoutbtn" type="button" title="Sign out" aria-label="Sign out">${svgIcon("logout")}</button>`;
  $("#logoutbtn").onclick = logout;
  $("#settingsbtn").onclick = () => { if (typeof openSettings === "function") openSettings(); };
  const sideWho = $("#side-who");
  if (sideWho) sideWho.innerHTML = `<b>${esc(ME.username)}</b><small>${esc(ME.role)}</small>`;
  const ms = $("#mob-settings"), ml = $("#mob-logout");
  if (ms) ms.onclick = () => { closeNav(); if (typeof openSettings === "function") openSettings(); };
  if (ml) ml.onclick = logout;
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
  bindTabs();
  bindWorkspace();
  $("#stopbtn").onclick = stopAutonomous;
  $("#newproj").onclick = newProject;
  $("#clearscans")?.addEventListener("click", clearScanHistory);
  $("#newproj-form").addEventListener("submit", submitNewProject);
  $("#newproj-cancel").onclick = () => $("#newproj-dialog").close();
  $("#newproj-dialog").addEventListener("click", (e) => { if (e.target.id === "newproj-dialog") e.target.close(); });
  $("#dlhtml").onclick = () => SCAN_ID && (location.href = `/api/scans/${SCAN_ID}/report.html`);
  $("#dljson").onclick = () => SCAN_ID && (location.href = `/api/scans/${SCAN_ID}/report.json`);
  await loadProjects();
  initSidebar();
  loadSidebarSubagents();
  setInterval(() => { if (PROJECT) loadSidebarSubagents(); }, 3000);
  // Re-attach to an already-running autonomous assessment if any.
  let ast = {};
  try { ast = await (await fetch("/api/autonomous/status")).json(); } catch { }
  if (["running", "awaiting_approval", "paused"].includes(ast.status)) {
    SCAN_ID = ast.scan_id; PROJECT = ast.project_id; VIEW = "live";
    await loadProjects(); await loadScans();
    showTab("autonomous"); startAutoPoll();
  } else {
    route();   // honor a deep link, else show the autonomous console
  }
}

// ---------------------------------------------------------------- projects
async function loadProjects() {
  const ps = await (await fetch("/api/projects")).json();
  const ul = $("#projlist");
  if (!ps.length) { ul.innerHTML = '<li class="muted small">No projects yet. Create one to group scans.</li>'; return; }
  ul.innerHTML = ps.map((p) => `<li data-pid="${p.id}" data-name="${esc(p.name)}" class="${p.id === PROJECT ? "sel" : ""}" tabindex="0">
      <div class="pname"><span class="pnametext">${esc(p.name)}</span>
        <button class="pdel" type="button" data-del="${p.id}" title="Delete project" aria-label="Delete project ${esc(p.name)}">${svgIcon("trash")}</button></div>
      <div class="pmeta">${p.scan_count} scan${p.scan_count === 1 ? "" : "s"}${p.last_scan ? " · " + esc(p.last_scan) : ""}</div></li>`).join("");
  ul.querySelectorAll("li[data-pid]").forEach((li) => {
    const open = () => selectProject(+li.dataset.pid, li.dataset.name);
    li.addEventListener("click", (e) => { if (!e.target.closest("[data-del]")) open(); });
    li.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
  });
  ul.querySelectorAll("[data-del]").forEach((b) =>
    b.addEventListener("click", async (e) => {
      e.stopPropagation();
      if (!confirm("Delete this project and all its scans? This cannot be undone.")) return;
      await fetch(`/api/projects/${b.dataset.del}`, { method: "DELETE" });
      if (PROJECT == b.dataset.del) {
        PROJECT = null; SCAN_ID = null; CUR = null;
        $("#curproj").textContent = "No project selected";
        $("#curtarget").textContent = "";
        $("#scanlist").innerHTML = '<li class="muted small">Select a project.</li>';
        $("#scanhint").textContent = "";
      }
      await loadProjects();
      applySideFilter();
    }));
  applySideFilter();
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
async function selectProject(id, name, opts = {}) {
  PROJECT = id;
  CMDK.data = null;
  $("#curproj").textContent = name || "Project " + id;
  document.querySelectorAll("#projlist li").forEach((li) => li.classList.toggle("sel", +li.dataset.pid === id));
  await loadScans();
  if (!opts.keepScan) {
    // Switching projects clears any open assessment and refreshes the console.
    VIEW = "live"; CUR = null; SCAN_ID = null;
    $("#curtarget").textContent = "";
    if (CUR_TAB === "autonomous") { const p = $("#tab-autonomous"); if (p) p.dataset.mode = ""; loadAutonomousTab(); }
  }
  if (window.matchMedia("(max-width: 980px)").matches) closeNav();
}
async function loadScans() {
  if (!PROJECT) return;
  const ss = await (await fetch(`/api/projects/${PROJECT}/scans`)).json();
  $("#scanhint").textContent = ss.length ? String(ss.length) : "";
  const clr = $("#clearscans");
  if (clr) clr.hidden = !ss.some((s) => !["running", "awaiting_approval", "paused"].includes(s.status));
  const ul = $("#scanlist");
  if (!ss.length) { ul.innerHTML = '<li class="muted small">No assessments yet. Configure one in the Autonomous Pentester.</li>'; return; }
  ul.innerHTML = ss.map((s) => {
    const live = ["running", "awaiting_approval", "paused"].includes(s.status);
    return `<li data-sid="${s.id}" class="${s.id === SCAN_ID ? "sel" : ""}" tabindex="0" data-name="${esc(s.target || "")}">
      <span class="srow-top"><span class="stitle"><b>${esc(s.target)}</b> <span class="st ${esc(s.status)}">${esc(s.status)}</span></span>${live ? "" : `<button class="sdel" type="button" data-del="${s.id}" title="Delete assessment" aria-label="Delete assessment ${esc(s.target)}">${svgIcon("trash")}</button>`}</span>
      <span class="ssum">${esc(s.summary || s.workflow || "")}</span>
      <span class="sdate">${esc(s.started || "")}</span></li>`;
  }).join("");
  ul.querySelectorAll("li[data-sid]").forEach((li) => {
    const open = () => go(`#scan/${li.dataset.sid}`);
    li.addEventListener("click", (e) => { if (!e.target.closest("[data-del]")) open(); });
    li.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
  });
  ul.querySelectorAll("[data-del]").forEach((b) =>
    b.addEventListener("click", async (e) => {
      e.stopPropagation();
      if (!confirm("Delete this assessment from history? This cannot be undone.")) return;
      const sid = +b.dataset.del;
      const r = await fetch(`/api/scans/${sid}`, { method: "DELETE" });
      if (!r.ok) { toast("Could not delete assessment.", "err"); return; }
      if (SCAN_ID === sid) SCAN_ID = null;
      toast("Assessment deleted.", "ok");
      await loadScans();
      applySideFilter();
    }));
  applySideFilter();
}
async function clearScanHistory() {
  if (!PROJECT) return;
  let ss = [];
  try { ss = await (await fetch(`/api/projects/${PROJECT}/scans`)).json(); } catch { return; }
  const dead = ss.filter((s) => !["running", "awaiting_approval", "paused"].includes(s.status));
  if (!dead.length) { toast("No finished assessments to clear.", "info"); return; }
  if (!confirm(`Delete ${dead.length} finished assessment(s) from history? This cannot be undone.`)) return;
  for (const s of dead) {
    try { await fetch(`/api/scans/${s.id}`, { method: "DELETE" }); } catch { }
    if (SCAN_ID === s.id) SCAN_ID = null;
  }
  toast(`Cleared ${dead.length} assessment(s).`, "ok");
  await loadScans();
  applySideFilter();
}
function projName(pid) {
  const el = document.querySelector(`#projlist li[data-pid="${pid}"] .pnametext`);
  return el ? el.textContent.trim() : "Project " + pid;
}
async function openScan(sid, opts = {}) {
  let sc;
  try { sc = await (await fetch(`/api/scans/${sid}`)).json(); } catch { sc = null; }
  if (!sc || !sc.id) { go("#new"); return; }
  SCAN_ID = sid; PROJECT = sc.project_id; VIEW = "stored";
  CMDK.data = null;
  ASSET_VIEW = null;
  Object.keys(TAB_SCROLL).forEach((k) => delete TAB_SCROLL[k]);
  CUR = {
    scan_id: sid, status: sc.status, progress: sc.status,
    results: sc.results || {}, log: (sc.results && sc.results.log) || [],
    steps: [], traffic: (sc.results && sc.results.traffic) || [],
  };
  // Make the sidebar reflect this scan's project (handles deep links too).
  if (!document.querySelector(`#scanlist li[data-sid="${sid}"]`)) {
    await selectProject(PROJECT, projName(PROJECT), { keepScan: true });
  }
  document.querySelectorAll("#scanlist li").forEach((li) => li.classList.toggle("sel", +li.dataset.sid === sid));
  $("#curtarget").textContent = sc.target || "";
  render();
  showTab("autonomous");
}

function adopt(st) {
  CUR = {
    scan_id: st.scan_id, status: st.status, progress: st.progress,
    results: st.results || {}, log: st.log || (st.results && st.results.log) || [],
    steps: st.steps || [], traffic: (st.results && st.results.traffic) || [],
    ai_usage: st.ai_usage || (st.results && st.results.ai_usage) || null,
    subagents: st.subagents || (st.results && st.results.subagents) || [],
    scope: st.scope || (st.results && st.results.scope) || null,
  };
  updateAiLive(CUR.ai_usage, CUR.subagents);
}

// ---------------------------------------------------------- tabs + routing
const TAB_LABELS = { autonomous: "Autonomous Pentester", browser: "AI Browser" };
function bindTabs() {
  const tablist = $("#tabs");
  const buttons = Array.from(tablist.querySelectorAll("button"));
  buttons.forEach((b) => {
    b.id = b.id || `tabbtn-${b.dataset.tab}`;
    const panel = document.getElementById(`tab-${b.dataset.tab}`);
    if (panel) {
      panel.setAttribute("aria-labelledby", b.id);
      b.setAttribute("aria-controls", panel.id);
    }
    b.addEventListener("click", () => openTab(b.dataset.tab));
    b.addEventListener("keydown", (e) => {
      const i = buttons.indexOf(b);
      let next = null;
      if (e.key === "ArrowRight") next = buttons[(i + 1) % buttons.length];
      else if (e.key === "ArrowLeft") next = buttons[(i - 1 + buttons.length) % buttons.length];
      else if (e.key === "Home") next = buttons[0];
      else if (e.key === "End") next = buttons[buttons.length - 1];
      if (!next) return;
      e.preventDefault();
      buttons.forEach((x) => { x.tabIndex = x === next ? 0 : -1; });
      next.focus();
      next.click();
    });
  });
  window.addEventListener("hashchange", route);
}
function openTab(tab) {
  if (tab === "scan") go("#new");
  else if (tab === "autonomous") showTab("autonomous");
  else if (tab === "browser") { if (location.hash !== "#browser") location.hash = "browser"; else showTab("browser"); }
  else if (SCAN_ID) go(`#scan/${SCAN_ID}/${tab}`);
  else showTab(tab);
}
// A URL-driven navigation: #new and #scan/<id>.
function go(hash) {
  if (location.hash === hash) route();   // same hash fires no event — re-run
  else location.hash = hash;
}
async function route() {
  const parts = location.hash.replace(/^#\/?/, "").split("/").filter(Boolean).map(decodeURIComponent);
  if (!parts.length || parts[0] === "new") { showTab("autonomous"); return; }
  if (parts[0] === "browser") { showTab("browser"); return; }
  if (parts[0] === "scan" && parts[1]) {
    const sid = +parts[1];
    if (sid && sid !== SCAN_ID) await openScan(sid, { noTab: true });
    if (!SCAN_ID) return;                 // openScan bailed (404)
    showTab("autonomous");
    return;
  }
  showTab("autonomous");
}
function setBreadcrumb(name) {
  const label = TAB_LABELS[name] || name;
  const crumb = $("#curtabcrumb");
  if (crumb) crumb.textContent = label;
  const h1 = $("#page-h1");
  if (h1) h1.textContent = label;
  const target = $("#curtarget").textContent.trim();
  document.title = `${label}${target ? " · " + target : ""} | Bountrex`;
}
function showTab(name, opts = {}) {
  if (!TAB_LABELS[name]) name = "autonomous";
  const panels = $("#panels");
  if (CUR_TAB && CUR_TAB !== name) TAB_SCROLL[CUR_TAB] = panels.scrollTop;
  CUR_TAB = name;
  $$("#tabs button").forEach((b) => {
    const on = b.dataset.tab === name;
    b.classList.toggle("active", on);
    b.setAttribute("aria-selected", on ? "true" : "false");
    b.tabIndex = on ? 0 : -1;
    if (on) {
      const bar = $("#tabs");
      const left = b.offsetLeft, right = left + b.offsetWidth;
      if (left < bar.scrollLeft + 8) bar.scrollLeft = Math.max(0, left - 8);
      else if (right > bar.scrollLeft + bar.clientWidth - 8) bar.scrollLeft = right - bar.clientWidth + 8;
    }
  });
  $$(".tabpanel").forEach((p) => p.classList.add("hidden"));
  const panel = $("#tab-" + name);
  if (panel) {
    panel.classList.remove("hidden");
    panel.classList.remove("is-entering");
    void panel.offsetWidth;               // restart the entry animation
    panel.classList.add("is-entering");
  }
  if (!opts.keepScroll) panels.scrollTop = TAB_SCROLL[name] || 0;
  setBreadcrumb(name);
  requestAnimationFrame(updateTabShadow);
  if (name === "autonomous") loadAutonomousTab();
  else if (name === "browser") loadBrowserTab();
}

// ---------------------------------------------------------------- render
function render() {
  if (!CUR) return;
  const r = CUR.results || {};
  // status pill + controls
  const pill = $("#statuspill");
  const status = CUR.status || "idle";
  const statusClass = ["running", "done", "error", "queued"].includes(status) ? status : "";
  pill.className = "pill " + statusClass;
  const label = $("#statuslabel");
  if (label) label.textContent = CUR.progress || status;
  else pill.textContent = CUR.progress || status;
  pill.title = `Scan ${status}${CUR.progress ? ": " + CUR.progress : ""}`;
  $("#stopbtn").disabled = status !== "running";
  const canDl = SCAN_ID && status && status !== "running" && status !== "queued";
  $("#dlhtml").disabled = !canDl; $("#dljson").disabled = !canDl;
  updateAiLive(CUR.ai_usage || r.ai_usage, CUR.subagents || r.subagents);
}

// --------------------------------------------------------- severity helpers
const SEV_ORDER = ["critical", "high", "medium", "low", "info"];
function sevChip(sev) {
  const s = SEV_ORDER.includes(sev) ? sev : "info";
  return `<span class="sevchip ${s}">${s}</span>`;
}
// ---------------------------------------------------------------- live exec
function execChip(s) {
  const m = { running: "run", done: "ok", error: "bad", cancelled: "warn" };
  return `<span class="exec-st st-${m[s] || "muted"}">${esc(s)}</span>`;
}
function updateAiLive(usage, subagents) {
  const el = $("#ai-live");
  if (!el) return;
  const agents = Array.isArray(subagents) ? subagents : [];
  const active = agents.filter((a) => a.status === "running" || a.status === "queued").length;
  const tokens = usage && usage.total_tokens ? Number(usage.total_tokens) : 0;
  const parts = [];
  if (tokens) parts.push(`${tokens.toLocaleString()} tok`);
  if (usage && usage.estimated_cost_usd) parts.push("$" + Number(usage.estimated_cost_usd).toFixed(4));
  if (agents.length) parts.push(`${active}/${agents.length} agents`);
  el.textContent = parts.length ? parts.join(" · ") : "";
  el.classList.toggle("live", active > 0);
  el.title = tokens
    ? `Live AI usage: ${tokens.toLocaleString()} tokens` +
      (usage && usage.estimated_cost_usd ? `, $${Number(usage.estimated_cost_usd).toFixed(6)}` : "") +
      (agents.length ? ` · ${agents.length} subagent(s), ${active} active` : "")
    : "Live AI token usage";
}
// ----------------------------------------------- Autonomous Pentester Dashboard
const AUTO_PHASES = [
  ["scope_validation", "1. Scope validation"],
  ["initial_recon", "2. Initial recon"],
  ["asset_discovery", "3. Asset discovery"],
  ["dns_intelligence", "4. DNS & IP intel"],
  ["port_service_discovery", "5. Port & service discovery"],
  ["http_probing", "6. HTTP probing"],
  ["technology_identification", "7. Technology ID"],
  ["url_endpoint_discovery", "8. URL & API discovery"],
  ["js_analysis", "9. JavaScript analysis"],
  ["vuln_candidate_identification", "10. Vuln candidates"],
  ["targeted_vuln_testing", "11. Targeted testing"],
  ["evidence_validation", "12. Evidence validation"],
  ["finding_deduplication", "13. Deduplication"],
  ["risk_assessment", "14. Risk assessment"],
  ["report_generation", "15. Report generation"],
];
let AUTO_POLL = null, AUTO_TERM_EXP = false, AUTO_LAST = null, AUTO_SCOPE_PREVIEW = null;
let IMPORTED_ENDPOINTS = [];
let METHODOLOGY_CACHE = null;
function stopAutoPoll() { if (AUTO_POLL) { clearInterval(AUTO_POLL); AUTO_POLL = null; } }

const AUTO_SUBTABS = [
  ["overview", "Overview"], ["run", "Run"], ["findings", "Findings"],
  ["traffic", "Traffic"], ["intel", "Intel"], ["control", "Control"], ["logs", "Logs"],
];
let AUTO_SUBTAB = "overview";
function autoSubtabsMarkup() {
  return `<nav class="auto-subtabs" id="auto-subtabs" role="tablist" aria-label="Assessment sections">${AUTO_SUBTABS.map(([key, label]) => {
    const badge = key === "findings" ? `<span class="badge" id="autotab-findings"></span>`
      : key === "logs" ? `<span class="badge" id="autotab-logs"></span>` : "";
    return `<button type="button" role="tab" data-subtab="${key}" aria-selected="${key === AUTO_SUBTAB ? "true" : "false"}">${label}${badge}</button>`;
  }).join("")}</nav>`;
}
function selectAutoSubtab(name, opts = {}) {
  const known = AUTO_SUBTABS.some(([key]) => key === name);
  AUTO_SUBTAB = known ? name : "run";
  const bar = $("#auto-subtabs");
  if (bar) {
    bar.querySelectorAll("button[data-subtab]").forEach((b) => {
      const on = b.dataset.subtab === AUTO_SUBTAB;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", on ? "true" : "false");
    });
  }
  $$("#auto-shell .auto-subpanel").forEach((panel) => {
    panel.classList.toggle("hidden", panel.dataset.autoPanel !== AUTO_SUBTAB);
  });
  if (!opts.keepScroll) {
    const panels = $("#panels");
    if (panels) panels.scrollTop = 0;
  }
}
function bindAutoSubtabs() {
  const bar = $("#auto-subtabs");
  if (!bar) return;
  bar.querySelectorAll("button[data-subtab]").forEach((b) => {
    b.onclick = () => selectAutoSubtab(b.dataset.subtab);
  });
  selectAutoSubtab(AUTO_SUBTAB, { keepScroll: true });
}

function reportsMarkup() {
  return `<section class="card auto-report-card"><div class="auto-traffic-head"><div><h3>Reports &amp; exports</h3><div class="muted small">Evidence report, finding data, and a complete assessment bundle.</div></div></div>
    <div class="auto-export-actions">
      <button class="btn ghost small" data-export="report.html">HTML report</button><button class="btn ghost small" data-export="report.pdf">PDF report</button>
      <button class="btn ghost small" data-export="report.md">Markdown</button><button class="btn ghost small" data-export="report.json">Assessment JSON</button>
      <button class="btn ghost small" data-export="findings.csv">Findings CSV</button><button class="btn ghost small" data-export="findings.json">Findings JSON</button>
      <button class="btn primary small" data-export="exports.zip">Download ZIP bundle</button>
    </div></section>
  <section class="card auto-aiusage-card"><div class="auto-traffic-head"><div><h3>AI usage</h3><div id="auto-ai-meta" class="muted small">Model, token totals, and estimated spend for this assessment.</div></div></div>
    <div id="auto-aiusage" class="auto-aiusage"><div class="muted small">AI usage appears once the planner and analyzers run.</div></div></section>`;
}
function intelMarkup() {
  return `<section class="card auto-surface-card"><div class="auto-traffic-head"><div><h3>Discovered API surface</h3><div id="auto-surface-meta" class="muted small">Endpoints the agent mapped by probing generic REST conventions, before it guessed anything.</div></div><span id="auto-surface-count" class="muted small"></span></div>
    <div id="auto-surface" class="auto-surface"><div class="muted small">The surface map builds when the agentic phase runs (advanced profile).</div></div></section>
  <section class="card auto-coverage-card"><div class="auto-traffic-head"><div><h3>Coverage ledger</h3><div id="auto-cov-meta" class="muted small">Every host and check: tested, skipped, blocked, and why.</div></div></div>
    <div id="auto-coverage" class="auto-coverage"><div class="muted small">Coverage builds as hosts are assessed.</div></div></section>
  <section class="card auto-wstg-card"><div class="auto-traffic-head"><div><h3>WSTG methodology coverage</h3><div id="auto-wstg-meta" class="muted small">OWASP WSTG cases for the discovered surface: tested, partial, blocked, and why.</div></div><span id="auto-wstg-count" class="muted small"></span></div>
    <div id="auto-wstg" class="auto-wstg"><div class="muted small">Coverage builds when the agentic phase runs (advanced profile).</div></div></section>
  <section class="card auto-graph-card"><div class="auto-traffic-head"><div><h3>Attack surface graph</h3><div id="auto-graph-meta" class="muted small">Evidence-backed target relationships.</div></div></div>
    <div id="auto-graph-summary" class="auto-graph-pills"></div><div id="auto-graph" class="auto-graph-canvas"><div class="muted small">Graph builds as workers discover the surface.</div></div></section>
  <section class="card auto-method-card"><div class="auto-traffic-head"><div><h3>Learned methodology</h3><div id="auto-method-meta" class="muted small">Yield history across completed assessments.</div></div><button class="btn ghost small" id="auto-method-refresh" type="button">Refresh</button></div>
    <div id="auto-method-chart" class="auto-method-chart"><div class="muted small">Loading assessment history…</div></div><div id="auto-method-signals" class="auto-graph-pills"></div></section>
  <section class="card auto-learn-card"><div class="auto-traffic-head"><div><h3>Learn from a write-up</h3><div class="muted small">Paste a blog, Medium post or bug-bounty write-up. Bountrex distills a reusable methodology and auto-applies the matching ones to future targets.</div></div></div>
    <textarea id="auto-learn-text" class="auto-targets" rows="5" placeholder="Paste the write-up text here…"></textarea>
    <input id="auto-learn-source" type="text" placeholder="Source (optional — the article URL or title)" aria-label="Write-up source" autocomplete="off">
    <div class="auto-import-actions"><button class="btn primary small" id="auto-learn-btn" type="button">Learn methodology</button></div>
    <div id="auto-learn-msg" class="muted small" role="status"></div>
    <div id="auto-learn-list" class="auto-learn-list"></div></section>`;
}
function logsMarkup() {
  return `<section class="card auto-logs-card"><div class="auto-traffic-head"><div><h3>Worker logs</h3><span id="auto-log-count" class="muted small"></span></div></div><div id="auto-logs" class="auto-logs"><div class="muted small">Worker logs appear when the assessment starts.</div></div></section>
  <section class="card auto-tools-card"><div class="auto-traffic-head"><div><h3>Tool runs</h3><span id="auto-term-meta" class="muted small"></span></div></div><div id="auto-term-body" class="auto-term-body"><div class="muted small">No tool runs yet.</div></div></section>`;
}
function controlMarkup() {
  return `<section class="card auto-control-card">
    <div class="auto-traffic-head"><div><h3>Run control</h3><div class="muted small">Skip a phase, disable a tool, or skip whatever is running — live. A disabled capability never touches the target again this run.</div></div>
      <button class="btn stop small" id="auto-skip-current" type="button" disabled>Skip current step</button></div>
    <div class="auto-control-cols">
      <div class="auto-control-col"><h4>Phases</h4>
        <div id="auto-ctl-phases" class="auto-ctl-list"><div class="muted small">Phases appear when an assessment is running.</div></div></div>
      <div class="auto-control-col"><h4>Capabilities <span class="muted small" id="auto-ctl-capcount"></span></h4>
        <input type="search" id="auto-ctl-capfilter" class="auto-ctl-filter" placeholder="Filter tools…" aria-label="Filter capabilities">
        <div id="auto-ctl-caps" class="auto-ctl-list"><div class="muted small">Tools appear when an assessment is running.</div></div></div>
    </div></section>`;
}
function subagentsPanelMarkup() {
  return `<section class="card auto-subagents-card">
    <div class="auto-traffic-head"><div><h3>Subagents</h3><div class="muted small">Background AI workers that verify and report each new finding. Live status updates every second.</div></div><span id="auto-subagent-summary" class="muted small"></span></div>
    <div id="auto-subagents" class="auto-subagents"><div class="muted small">No subagents yet. New findings spawn verifiers automatically.</div></div></section>`;
}
function scopeFormMarkup() {
  return `<section class="card auto-scope-form">
        <label for="auto-engagement-url">Bug bounty program URL <span class="muted">(optional)</span></label>
        <div class="auto-url-row"><input id="auto-engagement-url" placeholder="HackerOne or Bugcrowd engagement URL" autocomplete="url">
          <button class="btn primary" id="auto-scope-load" type="button">Review targets</button></div>
        <label for="auto-targets" style="margin-top:14px">Manual targets</label>
        <textarea id="auto-targets" class="auto-targets" rows="4" placeholder="example.com&#10;api.example.com&#10;https://app.example.com&#10;203.0.113.0/29"></textarea>
        <div class="auto-target-options">
          <label class="chk"><input id="auto-expand-subs" type="checkbox"> Discover and assess in-scope subdomains</label>
          <label class="chk"><input id="auto-allow-private" type="checkbox"> Allow private / lab IP ranges</label>
        </div>
        <label for="auto-exclusions" style="margin-top:12px">Excluded hosts or domains <span class="muted">(optional)</span></label>
        <textarea id="auto-exclusions" class="auto-targets auto-exclusions" rows="2" placeholder="admin.example.com"></textarea>
        <details class="auto-ident">
          <summary class="auto-ident-summary">Authenticated testing identities <span class="muted">(optional)</span><span class="auto-ident-count" id="auto-ident-count"></span></summary>
          <p class="auto-ident-help">Let the agent sign in and crawl behind login on in-scope targets. Session token, cookie, or form login &mdash; used only against authorized targets, and secrets are redacted in evidence.</p>
          <div id="auto-identities" class="auto-identities"></div>
          <button class="btn ghost small" id="auto-ident-add" type="button">+ Add identity</button>
        </details>
        <details class="auto-ident auto-account-harness" open>
          <summary class="auto-ident-summary">Autonomous account creation &amp; OTP harness <span class="muted">(live signup + inbox verification)</span></summary>
          <p class="auto-ident-help">The main engine creates its own test account during Targeted Vulnerability Testing, submits the signup form/API with a generated identity, reads verification mail from a disposable inbox, completes OTP/link verification, then feeds the valid OTP and account email into OTP-bypass logic tests. Default email is <b>mrshan@bugcrowdninja.com</b>; enable the disposable inbox to auto-fill and auto-verify without an external mailbox. Credentials are never stored in reports.</p>
          <label class="chk"><input id="auto-signup-enabled" type="checkbox" checked> Run live signup + verification harness in the engine</label>
          <div class="auto-signup-grid">
            <label>Signup URL <span class="muted">(optional &mdash; auto-discovered from forms/routes when blank)</span><input id="auto-signup-url" type="url" placeholder="https://app.example.com/signup" autocomplete="off"></label>
            <label>Email <span class="muted">(default researcher alias)</span><input id="auto-signup-email" type="email" value="mrshan@bugcrowdninja.com" autocomplete="off"></label>
            <label class="chk"><input id="auto-signup-inbox" type="checkbox"> Provision a disposable inbox (overrides email and auto-verifies)</label>
            <label>Inbox provider
              <select id="auto-signup-provider">
                <option value="auto" selected>auto (mail.tm / mail.gw / guerrilla)</option>
                <option value="mail.tm">mail.tm</option>
                <option value="mail.gw">mail.gw</option>
                <option value="guerrilla">Guerrilla Mail</option>
              </select>
            </label>
            <label>Verify endpoint / OTP URL <span class="muted">(optional &mdash; auto-discovered when blank)</span><input id="auto-signup-verify-url" type="url" placeholder="https://app.example.com/api/verify" autocomplete="off"></label>
            <label class="chk"><input id="auto-signup-bruteforce" type="checkbox"> Run bounded OTP brute force on verification endpoints (advanced, default off)</label>
          </div>
        </details>
        <details class="auto-ident auto-import">
          <summary class="auto-ident-summary">Import API spec <span class="muted">(OpenAPI / Postman, optional)</span><span class="auto-ident-count" id="auto-spec-count"></span></summary>
          <p class="auto-ident-help">Paste an OpenAPI 3 / Swagger 2 or Postman collection (JSON). Declared endpoints seed the crawler so documented routes are tested even when nothing links to them &mdash; only in-scope hosts are used. YAML: export it as JSON first.</p>
          <textarea id="auto-spec" class="auto-targets" rows="4" placeholder='{ "openapi": "3.0.0", "servers": [...], "paths": { ... } }'></textarea>
          <input id="auto-spec-base" type="text" placeholder="Base URL override (optional, e.g. https://api.example.com)" aria-label="Base URL override" autocomplete="off">
          <div class="auto-import-actions"><button class="btn ghost small" id="auto-spec-parse" type="button">Parse spec</button><button class="btn ghost small hidden" id="auto-spec-clear" type="button">Clear</button></div>
          <div id="auto-spec-result" class="auto-spec-result muted small"></div>
        </details>
        <details class="auto-ident auto-discovery-opts" open>
          <summary class="auto-ident-summary">Master spider discovery <span class="muted">(optional)</span></summary>
          <p class="auto-ident-help">The crawler runs an aggressive, scope-aware discovery pass on every in-scope web target and feeds everything it finds to the vulnerability engines (results show live on the <b>Overview</b> tab). Tune what it does:</p>
          <label class="chk"><input id="auto-spider-sitemap" type="checkbox" checked> Seed from <code>robots.txt</code> and <code>sitemap.xml</code> (follow nested indexes)</label>
          <label class="chk"><input id="auto-spider-probe" type="checkbox" checked> Probe high-signal paths (<code>.git</code>, <code>.env</code>, <code>/actuator</code>, <code>/graphql</code>, API schemas)</label>
          <label class="chk"><input id="auto-spider-apidocs" type="checkbox" checked> Ingest discovered OpenAPI/Swagger docs into the tested surface</label>
          <label class="auto-spider-cap-row">Representative URLs per crawl-trap template <input id="auto-spider-cap" type="number" min="1" max="20" value="3"></label>
        </details>
        <details class="auto-ident auto-prerun">
          <summary class="auto-ident-summary">Skip tools or phases <span class="muted">(optional, before launch)</span></summary>
          <p class="auto-ident-help">Turn off anything you don't want this run to do &mdash; e.g. subdomain enumeration. You can also skip tools and phases live from the Control tab once it is running.</p>
          <div id="auto-prerun-ctl" class="auto-prerun-ctl"><div class="muted small">Loading tools…</div></div>
        </details>
        <div id="auto-msg" class="muted small" role="status">Import a bounty scope or enter targets manually. Each in-scope web target gets its own worker.</div>
      </section>
      <section class="card auto-scope-review hidden" id="auto-scope-review">
        <div class="auto-scope-title"><div><h3 id="auto-scope-name"></h3><div class="muted small" id="auto-scope-meta"></div></div><button class="btn run" id="auto-start" type="button" disabled>Start assessment</button></div>
        <div class="auto-scope-columns"><div><h4>In scope</h4><div id="auto-scope-in"></div></div><div><h4>Out of scope / excluded</h4><div id="auto-scope-out"></div></div></div>
        <div id="auto-scope-rules" class="auto-scope-rules hidden"></div>
      </section>`;
}
function overviewMarkup() {
  return `<section class="card ov-hero">
      <div class="ov-risk risk-unknown" id="ov-risk">
        <span class="ov-risk-dot" aria-hidden="true"></span>
        <div class="ov-risk-main"><div class="ov-risk-label">Overall risk</div><div class="ov-risk-val" id="ov-risk-val">—</div></div>
        <div class="ov-risk-sub muted small" id="ov-risk-sub">The command-center digest builds as the assessment discovers surface and confirms findings.</div>
      </div>
      <div class="ov-tiles" id="ov-tiles"><div class="muted small">Attack-surface metrics appear once the crawl starts.</div></div>
    </section>
    <div class="auto-grid ov-grid">
      <section class="card"><div class="auto-traffic-head"><h3>Top findings <span class="muted small" id="ov-find-meta"></span></h3></div><div id="ov-findings"><div class="muted small">No confirmed findings yet.</div></div></section>
      <section class="card"><div class="auto-traffic-head"><h3>Attack chains <span class="muted small" id="ov-chain-meta"></span></h3></div><div id="ov-chains"><div class="muted small">Multi-step kill chains appear as findings correlate.</div></div></section>
    </div>
    <section class="card ov-exp-card"><div class="auto-traffic-head"><div><h3>Exposed surface</h3><div class="muted small">Sensitive endpoints the spider reached — <code>.git</code>, <code>.env</code>, actuator, API schemas, GraphQL.</div></div><span class="muted small" id="ov-exp-count"></span></div>
      <div id="ov-exposures"><div class="muted small">No exposed or sensitive endpoints found yet.</div></div></section>
    <section class="card ov-next-card"><div class="auto-traffic-head"><div><h3>Recommended next steps</h3><div class="muted small">Data-driven suggestions for the highest-value follow-up on this target.</div></div></div>
      <div id="ov-next"><div class="muted small">Recommendations appear as the run discovers surface and findings.</div></div></section>
    ${subagentsPanelMarkup()}
    ${reportsMarkup()}`;
}
function autoShellMarkup(stored) {
  return `<div class="auto-shell" id="auto-shell">
      <header class="auto-min-head"><div><h2>${stored ? `Assessment #${esc(CUR.scan_id)}` : "Autonomous assessment"}</h2><div class="muted small">${stored ? esc((CUR.results || {}).target || "") + " · stored result" : esc(projName(PROJECT))}</div></div>
        <div style="display:flex;gap:8px;align-items:center"><span id="auto-state-pill" class="auto-state">${stored ? esc((CUR.status || "done").toUpperCase()) : "IDLE"}</span>${stored ? '<button class="btn ghost small" id="auto-new" type="button">New assessment</button>' : ""}</div></header>
      ${autoSubtabsMarkup()}
      <div class="auto-subpanels">
        <section class="auto-subpanel" data-auto-panel="overview">${overviewMarkup()}</section>
        <section class="auto-subpanel hidden" data-auto-panel="run">
          ${stored ? "" : scopeFormMarkup()}
          <section class="card auto-target-card"><h3>Target workers</h3><div id="auto-target-status" class="muted small">Review targets to see the work queue.</div></section>
          <div class="auto-grid auto-run-grid">
            <section class="card auto-plan-card"><h3>Assessment plan</h3><ul id="auto-phases" class="auto-phases"></ul><div id="auto-plan-meta" class="muted small"></div><div id="auto-tasks" class="small" style="margin-top:8px"></div></section>
            <section class="card"><h3>Activity <span class="muted small" id="auto-ev-count"></span></h3><div id="auto-feed" class="auto-feed"><div class="muted small">${stored ? "No agent events recorded." : "Assessment decisions and evidence will appear here."}</div></div></section>
          </div>
          <div id="auto-approval-box"></div>
          ${stored ? "" : '<div class="auto-controls"><button class="btn ghost" id="auto-pause" type="button" disabled>Pause</button><button class="btn ghost" id="auto-resume" type="button" disabled>Resume</button><button class="btn stop" id="auto-stop" type="button" disabled>Cancel</button></div>'}
        </section>
        <section class="auto-subpanel hidden" data-auto-panel="control">${controlMarkup()}</section>
        <section class="auto-subpanel hidden" data-auto-panel="findings"><section class="card auto-findings-card"><h3>Findings <span class="muted small" id="auto-f-count"></span></h3><div id="auto-findings"><div class="muted small">No findings yet.</div></div></section></section>
        <section class="auto-subpanel hidden" data-auto-panel="traffic">
          <section class="card auto-traffic-card"><div class="auto-traffic-head"><h3>HTTP traffic</h3><span id="auto-proxy-status" class="muted small">Proxy starts with the assessment.</span></div><div id="auto-traffic" class="auto-traffic muted small">No captured requests yet.</div></section>
          <section class="card auto-authcrawl-card"><div class="auto-traffic-head"><div><h3>Authenticated crawl</h3><div id="auto-ac-meta" class="muted small">Pages and URLs reached behind login.</div></div></div><div id="auto-authcrawl" class="auto-authcrawl"><div class="muted small">Add testing identities in the scope form to crawl behind login.</div></div></section>
        </section>
        <section class="auto-subpanel hidden" data-auto-panel="intel">${intelMarkup()}</section>
        <section class="auto-subpanel hidden" data-auto-panel="logs">${logsMarkup()}</section>
      </div>
    </div>`;
}

async function loadMethodology(refresh = false) {
  if (METHODOLOGY_CACHE && !refresh) { renderMethodology(METHODOLOGY_CACHE); return; }
  try {
    const response = await fetch("/api/methodology");
    if (!response.ok) return;
    METHODOLOGY_CACHE = await response.json();
    renderMethodology(METHODOLOGY_CACHE);
  } catch { }
}

function renderMethodology(data) {
  const meta = $("#auto-method-meta"), chart = $("#auto-method-chart"), signals = $("#auto-method-signals");
  if (meta) meta.textContent = `${data.runs || 0} completed target assessment(s) · updated ${data.updated || "not yet"}`;
  const rows = (data.playbook || []).slice(0, 12);
  if (chart) chart.innerHTML = rows.length ? rows.map((item) => {
    const rate = Math.max(0, Math.min(100, Math.round((Number(item.yield_rate) || 0) * 100)));
    return `<div class="auto-method-row"><span title="${esc(item.note || "")}">${esc(item.module)}</span><div class="auto-method-track"><i style="width:${rate}%"></i></div><b>${rate}%</b><small>${item.hits || 0}/${item.runs || 0}</small></div>`;
  }).join("") : '<div class="muted small">The playbook will rank methods after an assessment completes.</div>';
  const categories = Object.entries((data.signals || {}).finding_categories || {}).slice(0, 8);
  if (signals) signals.innerHTML = categories.length
    ? categories.map(([name, count]) => `<span class="tag">${esc(name)} <b>${count}</b></span>`).join("")
    : '<span class="muted small">No validated finding patterns recorded yet.</span>';
}

async function loadPlaybooks() {
  const host = $("#auto-learn-list");
  if (!host) return;
  try {
    const r = await fetch("/api/methodology/playbooks");
    if (!r.ok) return;
    const j = await r.json();
    renderPlaybooks(j.playbooks || []);
  } catch { }
}
function renderPlaybooks(list) {
  const host = $("#auto-learn-list");
  if (!host) return;
  if (!list.length) {
    host.innerHTML = '<div class="muted small">No learned write-ups yet. Paste one above to teach a methodology.</div>';
    return;
  }
  host.innerHTML = list.map((p) => {
    const tp = p.target_profile || {};
    const chips = [...(tp.target_types || []), ...(tp.tech || [])].slice(0, 8)
      .map((t) => `<span class="tag">${esc(t)}</span>`).join("");
    const tech = (p.techniques || []).slice(0, 5)
      .map((t) => `<li>${esc(t.name)}${t.where ? ` <span class="muted">@ ${esc(t.where)}</span>` : ""}</li>`).join("");
    return `<div class="auto-learn-item"><div class="auto-learn-top"><b>${esc(p.title)}</b><button class="btn ghost xsmall" data-pb-del="${esc(p.id)}">Remove</button></div>
      <div class="muted small">${esc(p.summary || "")}</div>
      ${chips ? `<div class="auto-learn-chips">${chips}</div>` : ""}
      ${tech ? `<ul class="auto-learn-tech">${tech}</ul>` : ""}
      <div class="muted small">${esc(p.source || "")}${p.model ? " · " + esc(p.model) : ""}</div></div>`;
  }).join("");
}
async function learnWriteup() {
  const ta = $("#auto-learn-text"), msg = $("#auto-learn-msg"), btn = $("#auto-learn-btn");
  const text = ((ta && ta.value) || "").trim();
  if (text.length < 80) { if (msg) msg.textContent = "Paste at least a paragraph of the write-up."; return; }
  if (msg) msg.textContent = "Distilling methodology…";
  if (btn) btn.disabled = true;
  try {
    const r = await fetch("/api/methodology/learn", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, source: (($("#auto-learn-source") && $("#auto-learn-source").value) || "").trim() }),
    });
    const j = await r.json();
    if (!r.ok) { if (msg) msg.textContent = j.error || "Could not learn from that write-up."; return; }
    if (msg) msg.textContent = `Learned: ${j.playbook.title}. It will auto-apply to matching targets.`;
    if (ta) ta.value = "";
    const src = $("#auto-learn-source"); if (src) src.value = "";
    await loadPlaybooks();
  } catch { if (msg) msg.textContent = "Network error while learning."; }
  finally { if (btn) btn.disabled = false; }
}

let LAST_CONTROL = null, LAST_CTL_ST = null, CONTROL_CATALOGUE = null;

// Live run-control: render the phase + capability lists from the status snapshot
// so the operator can skip or disable anything mid-run.
function renderRunControl(ctl, st) {
  LAST_CONTROL = ctl; LAST_CTL_ST = st;
  const phasesEl = $("#auto-ctl-phases"), capsEl = $("#auto-ctl-caps"), skipBtn = $("#auto-skip-current");
  if (!phasesEl || !capsEl) return;
  const skipped = new Set(ctl.skipped_phases || []);
  const disabled = new Set(ctl.disabled_capabilities || []);
  const current = ctl.current_phase || "";
  const completed = new Set(st.completed_phases || []);
  const running = ["running", "awaiting_approval", "paused"].includes(st.status);
  if (skipBtn) skipBtn.disabled = !running;
  const phases = ctl.phases || [];
  if (phases.length) {
    phasesEl.innerHTML = phases.map((p) => {
      const isSkipped = skipped.has(p.value);
      const isCurrent = p.value === current && running;
      const isDone = completed.has(p.value) && !isSkipped;
      const stt = isSkipped ? "skipped" : isCurrent ? "current" : isDone ? "done" : "pending";
      const btn = isSkipped
        ? `<button class="btn ghost xsmall" data-ctl="unskip_phase" data-name="${esc(p.value)}">Unskip</button>`
        : (isDone ? "" : `<button class="btn ghost xsmall" data-ctl="skip_phase" data-name="${esc(p.value)}">Skip</button>`);
      return `<div class="auto-ctl-row st-${stt}"><span class="auto-ctl-dot"></span><span class="auto-ctl-name">${esc(p.label)}</span><span class="auto-ctl-badge">${stt}</span>${btn}</div>`;
    }).join("");
  }
  const caps = ctl.capabilities || [];
  const filterEl = $("#auto-ctl-capfilter");
  const filter = ((filterEl && filterEl.value) || "").toLowerCase().trim();
  if (caps.length) {
    const shown = caps.filter((c) => !filter || c.name.toLowerCase().includes(filter) || (c.description || "").toLowerCase().includes(filter));
    capsEl.innerHTML = shown.map((c) => {
      const off = disabled.has(c.name);
      const btn = off
        ? `<button class="btn ghost xsmall" data-ctl="enable_cap" data-name="${esc(c.name)}">Enable</button>`
        : `<button class="btn ghost xsmall" data-ctl="disable_cap" data-name="${esc(c.name)}">Disable</button>`;
      return `<div class="auto-ctl-row ${off ? "st-skipped" : ""}"><span class="auto-ctl-name" title="${esc(c.description || "")}">${esc(c.name)}</span><span class="auto-ctl-mode">${esc((c.mode || "").replace(/_/g, " "))}</span>${btn}</div>`;
    }).join("") || '<div class="muted small">No tools match the filter.</div>';
    const cc = $("#auto-ctl-capcount");
    if (cc) cc.textContent = disabled.size ? `${disabled.size} disabled` : "";
  }
}

async function postControl(action, name) {
  try {
    await fetch("/api/autonomous/control", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action, name: name || "" }),
    });
  } catch { }
  await pollAutonomousOnce();
}

// Populate the launch form's pre-run skip toggles from the static catalogue.
async function loadControlCatalogue() {
  const host = $("#auto-prerun-ctl");
  if (!host) return;
  try {
    if (!CONTROL_CATALOGUE) {
      const r = await fetch("/api/autonomous/control/catalogue");
      if (!r.ok) return;
      CONTROL_CATALOGUE = await r.json();
    }
  } catch { return; }
  const caps = CONTROL_CATALOGUE.capabilities || [];
  const phases = CONTROL_CATALOGUE.phases || [];
  host.innerHTML =
    `<div class="auto-prerun-group"><div class="auto-prerun-h">Phases</div>${phases.map((p) =>
      `<label class="chk"><input type="checkbox" data-phase="${esc(p.value)}"> ${esc(p.label)}</label>`).join("")}</div>`
    + `<div class="auto-prerun-group"><div class="auto-prerun-h">Tools</div>${caps.map((c) =>
      `<label class="chk" title="${esc(c.description || "")}"><input type="checkbox" data-cap="${esc(c.name)}"> ${esc(c.name)} <span class="muted">${esc((c.mode || "").replace(/_/g, " "))}</span></label>`).join("")}</div>`;
}

// Map a stored scan's results onto the shape renderAutonomous() expects, so a
// finished assessment opened from history renders read-only in the console.
function autoStatusFromResults(cur) {
  const r = (cur && cur.results) || {};
  const findings = (r.assessment || {}).findings || [];
  const cands = (r.candidates && r.candidates.length) ? r.candidates.map((f) => ({
    ...f, id: f.id || f.candidate_id, state: f.state || f.validation_status || "confirmed",
    endpoint: f.endpoint || f.asset || "",
  }))
    : findings.map((f, i) => ({
        id: f.id || ("f" + i), title: f.title, severity: f.severity,
        state: f.confidence || "reported",
        endpoint: f.url || f.parameter || f.asset || "",
        evidence: f.evidence || "",
      }));
  return {
    scan_id: cur.scan_id, state: cur.status || "done", status: cur.status || "done", phase: "",
    completed_phases: (r.autonomous_plan || {}).phases || [],
    plan: r.autonomous_plan || {}, graph: r.attack_graph || {},
    events: r.agent_events || [], candidates: cands,
    pending_tasks: [], pending_approval: {},
    log: r.logs || r.log || [],
    results: r,
    coverage: r.coverage || {},
    target_status: r.target_runs || [],
    ai_usage: r.ai_usage || cur.ai_usage || null,
    subagents: r.subagents || cur.subagents || [],
  };
}

async function loadAutonomousTab() {
  const el = $("#tab-autonomous");
  if (!el) return;
  if (!PROJECT) {
    el.innerHTML = `<div class="empty">${svgIcon("spark")}<strong>No project selected</strong><p>Select or create a project in the sidebar to run an autonomous assessment.</p></div>`;
    el.dataset.mode = "";
    return;
  }
  const stored = !!(VIEW === "stored" && CUR && CUR.results);
  const mode = stored ? "stored" : "live";
  if (!$("#auto-shell") || el.dataset.mode !== mode) {
    el.dataset.mode = mode;
    el.innerHTML = autoShellMarkup(stored);
    bindAutoSubtabs();
    $("#auto-method-refresh").onclick = () => loadMethodology(true);
    if (stored) {
      $("#auto-new").onclick = () => {
        VIEW = "live"; CUR = null; SCAN_ID = null; el.dataset.mode = "";
        $("#curtarget").textContent = ""; render(); loadAutonomousTab();
      };
      renderAutonomous(autoStatusFromResults(CUR));
      loadMethodology();
      return;
    }
    $("#auto-scope-load").onclick = previewAutonomousScope;
    ["#auto-engagement-url", "#auto-targets", "#auto-exclusions", "#auto-expand-subs", "#auto-allow-private"].forEach((sel) => {
      const invalidate = () => {
        AUTO_SCOPE_PREVIEW = null;
        $("#auto-scope-review").classList.add("hidden");
        $("#auto-msg").textContent = "Review the updated targets before starting.";
      };
      $(sel).oninput = invalidate;
      $(sel).onchange = invalidate;
    });
    $("#auto-start").onclick = startAutonomous;
    const identWrap = $("#auto-identities");
    $("#auto-ident-add").onclick = () => {
      identWrap.insertAdjacentHTML("beforeend", identityRowMarkup());
      updateIdentCount();
      const last = identWrap.lastElementChild;
      if (last) last.querySelector(".id-name")?.focus();
    };
    identWrap.onclick = (e) => {
      const rm = e.target.closest(".id-remove");
      if (rm) { rm.closest("[data-identity]")?.remove(); updateIdentCount(); }
    };
    identWrap.onchange = (e) => {
      const sel = e.target.closest(".id-method");
      if (sel) toggleIdentityMethod(sel.closest("[data-identity]"), sel.value);
    };
    $("#auto-spec-parse").onclick = parseApiSpec;
    $("#auto-spec-clear").onclick = clearApiSpec;
    IMPORTED_ENDPOINTS = [];
    $("#auto-pause").onclick = pauseAutonomous;
    $("#auto-resume").onclick = resumeAutonomous;
    $("#auto-stop").onclick = stopAutonomous;
  }
  const skipCur = $("#auto-skip-current");
  if (skipCur) skipCur.onclick = () => postControl("skip_current");
  const capFilter = $("#auto-ctl-capfilter");
  if (capFilter) capFilter.oninput = () => { if (LAST_CONTROL) renderRunControl(LAST_CONTROL, LAST_CTL_ST || {}); };
  const ctlPanel = document.querySelector('[data-auto-panel="control"]');
  if (ctlPanel && !ctlPanel.dataset.bound) {
    ctlPanel.dataset.bound = "1";
    ctlPanel.addEventListener("click", (e) => {
      const b = e.target.closest("[data-ctl]");
      if (b) postControl(b.dataset.ctl, b.dataset.name);
    });
  }
  if (!stored) loadControlCatalogue();
  const learnBtn = $("#auto-learn-btn");
  if (learnBtn) learnBtn.onclick = learnWriteup;
  const learnList = $("#auto-learn-list");
  if (learnList && !learnList.dataset.bound) {
    learnList.dataset.bound = "1";
    learnList.addEventListener("click", async (e) => {
      const d = e.target.closest("[data-pb-del]");
      if (!d) return;
      await fetch("/api/methodology/playbooks/" + encodeURIComponent(d.dataset.pbDel), { method: "DELETE" });
      await loadPlaybooks();
    });
  }
  loadPlaybooks();
  loadMethodology();
  if (!stored) await pollAutonomousOnce();
}

function scopeAssetMarkup(items) {
  return items?.length ? items.map((a) => `<div class="auto-scope-asset"><b>${esc(a.asset)}</b>${a.type ? `<span>${esc(a.type)}</span>` : ""}${a.instruction ? `<p>${esc(a.instruction)}</p>` : ""}${a.supported === false && a.eligible ? `<small>Displayed for scope review; this asset type is not scanned automatically.</small>` : ""}</div>`).join("") : '<div class="muted small">None listed by the platform.</div>';
}

async function previewAutonomousScope() {
  const url = $("#auto-engagement-url").value.trim();
  const targets = $("#auto-targets").value.trim();
  if (!url && !targets) { $("#auto-msg").textContent = "Enter a program URL or at least one manual target."; return; }
  AUTO_SCOPE_PREVIEW = null;
  $("#auto-scope-review").classList.add("hidden");
  $("#auto-scope-load").disabled = true;
  $("#auto-msg").textContent = url ? "Fetching published program scope…" : "Validating manual targets and scope…";
  try {
    const payload = {
      engagement_url: url,
      targets,
      include_subdomains: $("#auto-expand-subs").checked,
      allow_private: $("#auto-allow-private").checked,
      excluded_assets: $("#auto-exclusions").value,
    };
    const r = await fetch("/api/autonomous/scope", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
    const j = await r.json();
    if ($("#auto-engagement-url").value.trim() !== url || $("#auto-targets").value.trim() !== targets
      || $("#auto-expand-subs").checked !== payload.include_subdomains
      || $("#auto-allow-private").checked !== payload.allow_private
      || $("#auto-exclusions").value !== payload.excluded_assets) return;
    if (!r.ok) { $("#auto-msg").textContent = j.error || "Could not load scope."; return; }
    AUTO_SCOPE_PREVIEW = j.scope;
    $("#auto-scope-name").textContent = `${j.scope.platform.replace("_", " ")} · ${j.scope.name}`;
    $("#auto-scope-meta").textContent = `${j.scope.scan_targets.length} target(s) · ${j.scope.include_subdomains ? "subdomain expansion on" : "subdomain expansion off"}`;
    $("#auto-scope-in").innerHTML = scopeAssetMarkup(j.scope.in_scope);
    $("#auto-scope-out").innerHTML = scopeAssetMarkup(j.scope.out_of_scope);
    if ($("#auto-target-status")) $("#auto-target-status").innerHTML = j.scope.scan_targets
      .map((target) => `<div class="auto-worker"><b>${esc(target)}</b><span class="auto-worker-state">queued</span><small>awaiting assessment start</small></div>`).join("");
    const rules = $("#auto-scope-rules");
    rules.innerHTML = j.scope.rules?.length ? `<b>Program exclusions / rules</b>${j.scope.rules.map((x) => `<p>${esc(x)}</p>`).join("")}` : "";
    rules.classList.toggle("hidden", !j.scope.rules?.length);
    $("#auto-scope-review").classList.remove("hidden");
    $("#auto-start").disabled = !j.scope.scan_targets.length;
    $("#auto-msg").textContent = url
      ? "Review the published scope. It will be fetched again when the assessment starts."
      : "Review the manual scope. The server validates targets again when the assessment starts.";
    if (j.scope.warnings?.length) $("#auto-msg").textContent += ` ${j.scope.warnings.join(" ")}`;
  } catch { $("#auto-msg").textContent = "Scope lookup failed. Check the app connection and try again."; }
  finally { $("#auto-scope-load").disabled = false; }
}

function identityRowMarkup() {
  return `<div class="auto-identity" data-identity>
    <div class="auto-identity-head">
      <input class="id-name" placeholder="Name (e.g. admin)" aria-label="Identity name" autocomplete="off" spellcheck="false">
      <select class="id-role" aria-label="Role">
        <option value="user">user</option><option value="admin">admin</option>
        <option value="low">low-priv</option><option value="guest">guest</option>
      </select>
      <select class="id-method" aria-label="Auth method">
        <option value="bearer">Bearer token</option><option value="cookie">Session cookie</option><option value="form">Form login</option>
      </select>
      <button class="icon-btn id-remove" type="button" aria-label="Remove identity" title="Remove identity"><svg class="ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 4l8 8M12 4l-8 8"/></svg></button>
    </div>
    <label class="id-field" data-method="bearer"><span>Token</span><input class="id-token" type="password" placeholder="eyJ… (or full &quot;Bearer …&quot;)" autocomplete="off"></label>
    <label class="id-field hidden" data-method="cookie"><span>Cookie header</span><input class="id-cookie" type="text" placeholder="SESSION=abc123; csrftoken=…" autocomplete="off" spellcheck="false"></label>
    <div class="id-field id-form hidden" data-method="form">
      <label><span>Login URL</span><input class="id-login-url" type="url" placeholder="https://app.example.com/login" autocomplete="off" spellcheck="false"></label>
      <div class="id-form-creds">
        <label><span>Username</span><input class="id-username" type="text" autocomplete="off" spellcheck="false"></label>
        <label><span>Password</span><input class="id-password" type="password" autocomplete="off"></label>
      </div>
    </div>
    <div class="id-verify">
      <label><span>Verify URL <span class="muted">(optional)</span></span><input class="id-verify-url" type="url" placeholder="https://app.example.com/account" autocomplete="off" spellcheck="false"></label>
      <label><span>Signed-in text <span class="muted">(optional)</span></span><input class="id-success" type="text" placeholder="Sign out" autocomplete="off" spellcheck="false"></label>
    </div>
  </div>`;
}

function toggleIdentityMethod(row, method) {
  if (!row) return;
  row.querySelectorAll(".id-field[data-method]").forEach((f) => {
    f.classList.toggle("hidden", f.dataset.method !== method);
  });
}

function updateIdentCount() {
  const n = document.querySelectorAll("#auto-identities [data-identity]").length;
  const el = $("#auto-ident-count");
  if (el) el.textContent = n ? `${n} configured` : "";
}

function parseCookieString(s) {
  const out = {};
  (s || "").split(";").forEach((pair) => {
    const i = pair.indexOf("=");
    if (i > 0) {
      const k = pair.slice(0, i).trim();
      if (k) out[k] = pair.slice(i + 1).trim();
    }
  });
  return out;
}

function collectIdentities() {
  const out = [];
  document.querySelectorAll("#auto-identities [data-identity]").forEach((row) => {
    const val = (sel) => (row.querySelector(sel)?.value || "").trim();
    const method = val(".id-method");
    const ident = {};
    const name = val(".id-name");
    if (name) ident.name = name;
    const role = val(".id-role");
    if (role) ident.role = role;
    let ok = false;
    if (method === "bearer") {
      const t = val(".id-token");
      if (t) { ident.token = t; ok = true; }
    } else if (method === "cookie") {
      const cookies = parseCookieString(val(".id-cookie"));
      if (Object.keys(cookies).length) { ident.cookies = cookies; ok = true; }
    } else if (method === "form") {
      const lu = val(".id-login-url");
      const u = row.querySelector(".id-username")?.value || "";
      const p = row.querySelector(".id-password")?.value || "";
      if (lu && u && p) { ident.login_url = lu; ident.username = u; ident.password = p; ok = true; }
    }
    const vu = val(".id-verify-url");
    if (vu) ident.verify_url = vu;
    const sx = val(".id-success");
    if (sx) ident.success = sx;
    if (ok) out.push(ident);
  });
  return out;
}

async function parseApiSpec() {
  const spec = $("#auto-spec").value.trim();
  const out = $("#auto-spec-result");
  if (!spec) { out.innerHTML = '<span class="warn">Paste an OpenAPI or Postman spec (JSON) first.</span>'; return; }
  out.textContent = "Parsing…";
  let j;
  try {
    const r = await fetch("/api/autonomous/import-spec", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ spec, base_url: $("#auto-spec-base").value.trim() }),
    });
    j = await r.json();
    if (!r.ok) { out.innerHTML = `<span class="warn">${esc(j.error || "Could not parse spec.")}</span>`; return; }
  } catch { out.innerHTML = '<span class="warn">Request failed.</span>'; return; }
  if ((!j.count) && (j.errors || []).length) {
    out.innerHTML = `<span class="warn">${esc(j.errors.join("; "))}</span>`;
    IMPORTED_ENDPOINTS = []; updateSpecCount(); return;
  }
  IMPORTED_ENDPOINTS = (j.endpoints || [])
    .filter((e) => e.url && e.url.includes("://"))
    .map((e) => ({ url: e.url, method: e.method, params: e.params || [] }));
  updateSpecCount();
  const tgt = $("#auto-targets");
  if (!tgt.value.trim() && (j.hosts || []).length) {
    tgt.value = j.hosts.join("\n");
    tgt.dispatchEvent(new Event("input"));
  }
  const kind = j.kind === "openapi" ? "OpenAPI 3" : j.kind === "swagger" ? "Swagger 2" : j.kind === "postman" ? "Postman" : "spec";
  const sens = (j.endpoints || []).filter((e) => e.sensitive).length;
  out.innerHTML = `<b>${esc(j.title || kind)}</b> ${esc(j.version || "")} &middot; <b>${j.count}</b> endpoint(s) from ${kind}`
    + (IMPORTED_ENDPOINTS.length !== j.count ? ` (${IMPORTED_ENDPOINTS.length} seedable)` : "")
    + (j.base ? ` &middot; base <code>${esc(j.base)}</code>` : "")
    + ` &middot; ${(j.param_names || []).length} parameter(s)`
    + (sens ? ` &middot; <span class="warn">${sens} sensitive</span>` : "")
    + `<div class="auto-spec-list">${(j.endpoints || []).slice(0, 12).map((e) =>
        `<div class="spec-ep"><span class="spec-m">${esc(e.method)}</span><span class="spec-u">${esc(e.path || e.url)}</span>${e.sensitive ? '<span class="spec-sens">sensitive</span>' : ""}</div>`).join("")}`
    + ((j.endpoints || []).length > 12 ? `<div class="muted">…and ${j.endpoints.length - 12} more</div>` : "")
    + `</div>`;
  $("#auto-spec-clear").classList.remove("hidden");
}
function clearApiSpec() {
  IMPORTED_ENDPOINTS = [];
  $("#auto-spec").value = ""; $("#auto-spec-base").value = "";
  $("#auto-spec-result").textContent = "";
  $("#auto-spec-clear").classList.add("hidden");
  updateSpecCount();
}
function updateSpecCount() {
  const el = $("#auto-spec-count");
  if (el) el.textContent = IMPORTED_ENDPOINTS.length ? `${IMPORTED_ENDPOINTS.length} seeded` : "";
}
async function startAutonomous() {
  if (!AUTO_SCOPE_PREVIEW) { $("#auto-msg").textContent = "Load and review program scope first."; return; }
  $("#auto-msg").textContent = "Starting autonomous assessment…";
  const identities = collectIdentities();
  const body = {
    project_id: PROJECT,
    engagement_url: AUTO_SCOPE_PREVIEW.url,
    targets: $("#auto-targets").value.trim(),
    include_subdomains: $("#auto-expand-subs").checked,
    allow_private: $("#auto-allow-private").checked,
    excluded_assets: $("#auto-exclusions").value,
    profile: "active_controlled",
    require_approval: true,
  };
  if (identities.length) body.test_identities = identities;
  if (IMPORTED_ENDPOINTS.length) body.imported_endpoints = IMPORTED_ENDPOINTS;
  const signupEnable = $("#auto-signup-enabled");
  if (signupEnable) {
    const signup = {
      enabled: signupEnable.checked,
      signup_url: (($("#auto-signup-url") || {}).value || "").trim(),
      email: (($("#auto-signup-email") || {}).value || "").trim(),
      auto_inbox: !!($("#auto-signup-inbox") || {}).checked,
      inbox_provider: (($("#auto-signup-provider") || {}).value || "auto"),
      verify_url: (($("#auto-signup-verify-url") || {}).value || "").trim(),
      otp_bruteforce: !!($("#auto-signup-bruteforce") || {}).checked,
    };
    if (!signup.email && !signup.auto_inbox) signup.email = "mrshan@bugcrowdninja.com";
    body.signup = signup;
    body.otp_bruteforce = signup.otp_bruteforce;
  }
  const preDisabled = $$('#auto-prerun-ctl input[data-cap]:checked').map((c) => c.dataset.cap);
  const preSkip = $$('#auto-prerun-ctl input[data-phase]:checked').map((c) => c.dataset.phase);
  if (preDisabled.length) body.disabled_capabilities = preDisabled;
  if (preSkip.length) body.skip_phases = preSkip;
  if ($("#auto-spider-sitemap")) {
    body.spider_options = {
      discover_sitemap: $("#auto-spider-sitemap").checked,
      probe_common: $("#auto-spider-probe").checked,
      parse_api_docs: $("#auto-spider-apidocs").checked,
      max_per_template: parseInt($("#auto-spider-cap").value, 10) || 3,
    };
  }
  const r = await fetch("/api/autonomous/start", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const j = await r.json();
  if (!r.ok) { $("#auto-msg").textContent = j.error || "Could not start assessment."; return; }
  SCAN_ID = j.scan_id; VIEW = "live";
  $("#curtarget").textContent = j.target || "";
  $("#auto-msg").textContent = `Running ${j.targets.length} target worker(s) in assessment #${j.scan_id}…`
    + (identities.length ? ` Authenticated crawl with ${identities.length} identity(ies).` : "")
    + (IMPORTED_ENDPOINTS.length ? ` ${IMPORTED_ENDPOINTS.length} imported endpoint(s) seeded.` : "");
  await loadScans();
  startAutoPoll();
}

async function pauseAutonomous() { await fetch("/api/autonomous/pause", { method: "POST" }); await pollAutonomousOnce(); }
async function resumeAutonomous() { await fetch("/api/autonomous/resume", { method: "POST" }); startAutoPoll(); }
async function stopAutonomous() { await fetch("/api/autonomous/stop", { method: "POST" }); await pollAutonomousOnce(); }
async function approveAutonomous(ok) {
  await fetch("/api/autonomous/approve", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ approved: ok }) });
  await pollAutonomousOnce();
}
async function triageCandidate(cid, newState) {
  const r = await fetch(`/api/autonomous/candidate/${encodeURIComponent(cid)}`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ state: newState }),
  });
  if (r.ok) { toast(`Updated finding state to ${newState}.`, "ok"); await pollAutonomousOnce(); }
}

function startAutoPoll() { stopAutoPoll(); pollAutonomousOnce(); AUTO_POLL = setInterval(pollAutonomousOnce, 1500); }
async function pollAutonomousOnce() {
  let st; try { st = await (await fetch("/api/autonomous/status")).json(); } catch { return; }
  AUTO_LAST = st;
  updateAiLive(st.ai_usage, st.subagents);
  renderAutonomous(st);
  if (st.scan_id && st.results && (st.status === "done" || st.status === "stopped" || st.status === "error")) {
    adopt(st); render(); loadScans();
    METHODOLOGY_CACHE = null; loadMethodology(true);
    stopAutoPoll();
  }
}

function renderApiSurface(surface) {
  const host = $("#auto-surface");
  const meta = $("#auto-surface-meta");
  const countEl = $("#auto-surface-count");
  if (!host) return;
  const routes = surface.discovered_api_routes || [];
  const unauth = surface.unauthenticated_endpoints || [];
  const openapi = surface.openapi_routes || [];
  if (!routes.length && !openapi.length) {
    host.innerHTML = '<div class="muted small">The surface map builds when the agentic phase runs (advanced profile).</div>';
    if (countEl) countEl.textContent = "";
    return;
  }
  const pathOf = (u) => { try { return new URL(u).pathname; } catch { return u || ""; } };
  const chip = (s) => { const n = Number(s) || 0; const k = n >= 500 ? "err" : n >= 400 ? "warn" : "ok"; return `<span class="surf-status s-${k}">${esc(String(s))}</span>`; };
  const gated = routes.filter((r) => r.gated).length;
  if (countEl) countEl.textContent = `${routes.length} route(s)` + (unauth.length ? ` · ${unauth.length} exposed` : "");
  if (meta) meta.textContent = `${routes.length} endpoint(s) confirmed live · ${unauth.length} reachable unauthenticated · ${gated} auth-gated`;
  const exposed = unauth.length
    ? `<div class="surf-alert"><div class="surf-alert-head"><svg class="ico" aria-hidden="true"><use href="#i-alert"></use></svg>${unauth.length} endpoint(s) reachable without authentication</div>
        <div class="surf-alert-body">${unauth.slice(0, 20).map((r) => `<div class="surf-ep is-exposed">${chip(r.status)}<code>${esc(pathOf(r.url))}</code><small>${esc(r.content_type || "")}</small></div>`).join("")}</div></div>`
    : "";
  const rows = routes.slice(0, 60).map((r) => {
    const n = Number(r.status) || 0;
    const tag = r.gated ? '<span class="surf-tag gated">auth-gated</span>'
      : (n < 300 ? '<span class="surf-tag open">open</span>' : '<span class="surf-tag other">responds</span>');
    return `<div class="surf-ep">${chip(r.status)}<code>${esc(pathOf(r.url))}</code>${tag}<small>${esc(r.content_type || "")}</small></div>`;
  }).join("");
  const specNote = openapi.length
    ? `<div class="muted small surf-spec">+ ${openapi.length} route(s) mapped from an OpenAPI / Swagger spec.</div>`
    : "";
  host.innerHTML = exposed + `<div class="surf-list">${rows}</div>` + specNote;
}

function renderWstgCoverage(wc) {
  const items = (wc && wc.items) || [];
  if (!items.length) return '<div class="muted small">Coverage builds when the agentic phase runs (advanced profile).</div>';
  const c = wc.counts || {};
  const chips = `<div class="wcov-chips">
    <span class="wcov-chip cov">${c.covered || 0} tested</span>
    <span class="wcov-chip par">${c.partial || 0} partial</span>
    <span class="wcov-chip blk">${c.blocked || 0} blocked</span>
    <span class="wcov-chip man">${c.manual || 0} manual</span></div>`;
  const row = (i) => `<div class="wcov-row"><span class="wcov-id">${esc(i.id)}</span><span class="wcov-name">${esc(i.name)}</span>${i.reason ? `<small class="muted">${esc(i.reason)}</small>` : ""}</div>`;
  const cov = items.filter((i) => i.status === "covered");
  const blk = items.filter((i) => i.status === "blocked");
  let body = "";
  if (cov.length) body += `<div class="wcov-group"><div class="wcov-h">Tested</div>${cov.slice(0, 30).map(row).join("")}</div>`;
  if (blk.length) body += `<div class="wcov-group"><div class="wcov-h">Blocked — needs a later-phase capability</div>${blk.slice(0, 20).map(row).join("")}</div>`;
  return chips + body;
}
function renderCoverage(cov) {
  const hosts = cov.hosts || [];
  const rows = hosts.map((h) => {
    const skipped = h.skipped_checks || [];
    const detail = skipped.length
      ? `<details class="cov-skips"><summary>${skipped.length} skipped check(s)</summary><ul>${skipped.slice(0, 60).map((s) => `<li><code>${esc(s.check)}</code> — ${esc(s.reason)}</li>`).join("")}</ul></details>`
      : "";
    return `<div class="cov-row">
      <div class="cov-main"><span class="cov-state st-${esc(h.state)}">${esc(h.state)}</span><b>${esc(h.host)}</b>
        <small class="muted">${h.source && h.source !== "seed" ? "discovered from " + esc(h.source) : "seed"}</small>
        ${h.score && h.source !== "seed" ? `<span class="cov-prio" title="scheduling priority (higher = assessed sooner)">priority ${esc(String(h.score))}</span>` : ""}</div>
      <div class="cov-metrics"><span>${h.checks_run || 0} run</span><span>${h.checks_skipped || 0} skipped</span>${h.finding_count ? `<span class="cov-find">${h.finding_count} finding(s)</span>` : ""}</div>
      ${h.reason ? `<div class="cov-reason muted small">${esc(h.reason)}</div>` : ""}
      ${detail}
    </div>`;
  }).join("");
  return `<div class="cov-list">${rows}</div>`;
}
function renderAuthCrawl(ac) {
  const idents = ac.identities || [];
  if (!idents.length) {
    return `<div class="muted small">${ac.configured ? "Authenticated crawl pending…" : "Add testing identities in the scope form to crawl behind login."}</div>`;
  }
  const rows = idents.map((i) => {
    const okCls = i.authenticated ? "ok" : "warn";
    const methods = (i.methods || []).map((m) => `<code>${esc(m)}</code>`).join(" ");
    return `<div class="ac-row">
      <div class="ac-main"><span class="ac-state ${okCls}">${i.authenticated ? "authenticated" : "not authenticated"}</span><b>${esc(i.name || "identity")}</b>${i.role ? `<small class="muted">${esc(i.role)}</small>` : ""}${methods ? `<span class="ac-methods">${methods}</span>` : ""}</div>
      ${i.verify_note ? `<div class="ac-note muted small">${esc(i.verify_note)}</div>` : ""}
    </div>`;
  }).join("");
  return `<div class="ac-list">${rows}</div>`;
}
function renderAiUsage(u) {
  if (!u || !(u.total_tokens || u.calls || u.estimated_cost_usd)) {
    return `<div class="muted small">AI usage appears once the planner and analyzers run.</div>`;
  }
  const fmt = (n) => Number(n || 0).toLocaleString();
  const cost = Number(u.estimated_cost_usd || 0);
  const costStr = cost ? "$" + cost.toFixed(cost < 1 ? 4 : 2) : "$0.00";
  const rows = [`<div class="aiu-row"><span class="aiu-k">Total tokens</span><span class="aiu-v">${fmt(u.total_tokens)}</span></div>`];
  if (u.prompt_tokens || u.completion_tokens) {
    rows.push(`<div class="aiu-row"><span class="aiu-k">Prompt / completion</span><span class="aiu-v">${fmt(u.prompt_tokens)} / ${fmt(u.completion_tokens)}</span></div>`);
  }
  rows.push(`<div class="aiu-row"><span class="aiu-k">Estimated cost</span><span class="aiu-v aiu-cost">${costStr}</span></div>`);
  if (u.calls) rows.push(`<div class="aiu-row"><span class="aiu-k">AI calls</span><span class="aiu-v">${fmt(u.calls)}</span></div>`);
  if (u.subagent_tokens) {
    rows.push(`<div class="aiu-row"><span class="aiu-k">Subagents</span><span class="aiu-v">${fmt(u.subagent_tokens)} tok${u.subagent_cost_usd ? " · $" + Number(u.subagent_cost_usd).toFixed(4) : ""}</span></div>`);
  }
  return `<div class="aiu-list">${rows.join("")}</div><div class="aiu-note muted small">Cost is an estimate; verify against your provider dashboard.</div>`;
}
function valSummary(cands) {
  const n = cands.length;
  const conf = cands.filter((c) => (c.validation_status || c.state) === "confirmed").length;
  const rep = cands.filter((c) => (c.evidence_package || {}).reproduced).length;
  const comp = cands.filter((c) => (c.evidence_package || {}).complete).length;
  const bl = cands.filter((c) => (c.evidence_package || {}).confirmed_by_baseline).length;
  return `<div class="auto-val-summary"><b>${conf}/${n}</b> confirmed · <b>${bl}</b> baseline-confirmed · <b>${rep}</b> reproduced · <b>${comp}</b> with full evidence</div>`;
}
function renderSubagents(items) {
  const host = $("#auto-subagents");
  if (!host) return;
  if (!items.length) {
    host.innerHTML = '<div class="muted small">No subagents yet. New findings spawn verifiers automatically.</div>';
    return;
  }
  host.innerHTML = items.slice(0, 40).map((a) => {
    const status = a.status || "queued";
    const pct = Math.max(0, Math.min(100, Number(a.progress) || 0));
    const events = (a.events || []).slice(-8).reverse();
    const available = a.steps?.length || a.summary || a.report || a.impact;
    return `<div class="sagent-card st-${esc(status)}">
      <div class="sagent-card-head">
        <span class="st ${esc(status)}"></span>
        <b>${esc(a.title || "Finding")}</b>
        <span class="tag">${esc(a.role_label || a.role || "agent")}</span>
        ${a.severity ? `<span class="tag sev ${esc(a.severity)}">${esc(a.severity)}</span>` : ""}
        <span class="sagent-time" style="margin-left:auto">${esc(agentElapsed(a.elapsed))}</span>
      </div>
      <div class="sagent-activity">${esc(a.activity || status)}</div>
      <div class="sagent-track"><i style="transform:scaleX(${pct / 100})"></i></div>
      <div class="sagent-meta2"><span>${esc(status)}</span><span>${pct}%</span><span>${esc(a.ai_used ? "AI" : "deterministic")}</span>${a.usage?.total_tokens ? `<span>${Number(a.usage.total_tokens).toLocaleString()} tok</span>` : ""}${a.confidence ? `<span>${esc(a.confidence)}</span>` : ""}</div>
      ${events.length ? `<details class="sagent-log"><summary>Live activity log (${events.length})</summary>${events.map((ev) => `<div><time>${esc(ev.t || "")}</time> ${esc(ev.msg || "")}</div>`).join("")}</details>` : ""}
      ${available ? `<details class="sagent-brief"><summary>${a.report ? "Draft report" : "Verification brief"}</summary>
        ${a.summary ? `<p>${esc(a.summary)}</p>` : ""}
        ${a.steps?.length ? `<ol>${a.steps.map((s) => `<li>${esc(s)}</li>`).join("")}</ol>` : ""}
        ${a.impact ? `<p class="muted small"><b>Impact:</b> ${esc(a.impact)}</p>` : ""}
        ${a.remediation ? `<p class="muted small"><b>Fix:</b> ${esc(a.remediation)}</p>` : ""}
        ${a.report ? `<pre class="sagent-report">${esc(a.report)}</pre>` : ""}
      </details>` : ""}
    </div>`;
  }).join("");
}
function renderAutonomous(st) {
  if (!$("#auto-shell")) return;
  const state = st.state || st.status || "idle";
  const pill = $("#auto-state-pill");
  if (pill) { pill.textContent = state.toUpperCase(); pill.className = `auto-state st-${state}`; }
  const activeRun = ["running", "awaiting_approval"].includes(st.status);
  const paused = st.status === "paused";
  if ($("#auto-pause")) $("#auto-pause").disabled = !activeRun;
  if ($("#auto-resume")) $("#auto-resume").disabled = !paused;
  if ($("#auto-stop")) $("#auto-stop").disabled = !(activeRun || paused);

  const workers = st.target_status || [];
  if ($("#auto-target-status")) {
    $("#auto-target-status").innerHTML = workers.length
      ? workers.map((w) => `<div class="auto-worker"><b>${esc(w.target)}</b><span class="auto-worker-state st-${esc(w.status)}">${esc(w.status)}</span><small>${esc(w.phase || "queued")} · ${esc(w.progress || "")}</small></div>`).join("")
      : "Review targets to see the work queue.";
  }
  const cov = st.coverage || (st.results || {}).coverage || {};
  const covSum = cov.summary || {};
  const covHosts = cov.hosts || [];
  if ($("#auto-cov-meta")) {
    const assessable = (covSum.hosts_total || 0) - (covSum.hosts_blocked || 0);
    $("#auto-cov-meta").textContent = covHosts.length
      ? `${covSum.hosts_tested || 0}/${assessable} in-scope hosts assessed · ${covSum.checks_run || 0} checks run · ${covSum.checks_skipped || 0} skipped · ${covSum.hosts_blocked || 0} blocked out of scope`
      : "Every host and check: tested, skipped, blocked, and why.";
  }
  if ($("#auto-coverage")) {
    $("#auto-coverage").innerHTML = covHosts.length
      ? renderCoverage(cov)
      : '<div class="muted small">Coverage builds as hosts are assessed.</div>';
  }
  renderApiSurface((st.results || {}).agentic_surface || {});
  renderRunControl(st.control || {}, st);
  const wc = (st.results || {}).wstg_coverage || {};
  if ($("#auto-wstg-meta")) {
    const wcc = wc.counts || {};
    $("#auto-wstg-meta").textContent = (wc.items && wc.items.length)
      ? `${wcc.covered || 0}/${wc.total || 0} applicable WSTG cases tested · ${wcc.partial || 0} partial · ${wcc.blocked || 0} blocked · ${wcc.manual || 0} manual`
      : "OWASP WSTG cases for the discovered surface: tested, partial, blocked, and why.";
  }
  if ($("#auto-wstg-count")) $("#auto-wstg-count").textContent = wc.source || "";
  if ($("#auto-wstg")) $("#auto-wstg").innerHTML = renderWstgCoverage(wc);
  const ac = st.auth_crawl || (st.results || {}).auth_crawl || {};
  if ($("#auto-ac-meta")) {
    $("#auto-ac-meta").textContent = ac.configured
      ? `${ac.authenticated || 0}/${ac.configured} identity(ies) authenticated · ${ac.pages_behind_auth || 0} pages behind login · ${ac.new_urls || 0} new URL(s)${ac.playwright_available ? " · JS rendering on" : ""}`
      : "Pages and URLs reached behind login.";
  }
  if ($("#auto-authcrawl")) {
    $("#auto-authcrawl").innerHTML = renderAuthCrawl(ac);
  }
  const aiu = st.ai_usage || (st.results || {}).ai_usage || {};
  if ($("#auto-ai-meta")) {
    const pm = [aiu.provider, aiu.model].filter(Boolean).join(" · ");
    const aiCost = Number(aiu.estimated_cost_usd || 0);
    $("#auto-ai-meta").textContent = (aiu.total_tokens || aiu.calls)
      ? `${pm ? pm + " · " : ""}${Number(aiu.total_tokens || 0).toLocaleString()} tokens · ${aiCost ? "$" + aiCost.toFixed(aiCost < 1 ? 4 : 2) : "$0.00"}${aiu.calls ? " · " + aiu.calls + " call(s)" : ""}`
      : "Model, token totals, and estimated spend for this assessment.";
  }
  if ($("#auto-aiusage")) {
    $("#auto-aiusage").innerHTML = renderAiUsage(aiu);
  }
  const proxy = (st.results || {}).proxy || {};
  if ($("#auto-proxy-status")) $("#auto-proxy-status").textContent = proxy.enabled
    ? `Docker proxy active · ${(st.results.proxy_stats || {}).ingested || 0} requests captured`
    : proxy.reason || "Proxy starts with the assessment.";
  const traffic = (st.results || {}).proxy_traffic || [];
  if ($("#auto-traffic")) $("#auto-traffic").innerHTML = traffic.length
    ? [...traffic].reverse().slice(0, 40).map((f) => `<div class="auto-flow"><b>${esc(f.method || "GET")}</b><span class="auto-flow-status">${esc(f.status || "—")}</span><span>${esc(f.url || "")}</span><small>${esc(f.content_type || "")} · ${esc(f.time || "")}</small></div>`).join("")
    : "No captured requests yet.";
  const graph = st.graph || (st.results || {}).attack_graph || {};
  const graphNodes = graph.nodes || [], graphEdges = graph.edges || [];
  if ($("#auto-graph-summary")) {
    const entityCounts = (graph.summary || {}).entity_counts || {};
    $("#auto-graph-summary").innerHTML = Object.entries(entityCounts).length
      ? Object.entries(entityCounts).map(([kind, count]) => `<span class="tag">${esc(kind)} <b>${count}</b></span>`).join("")
      : '<span class="muted small">No graph entities discovered yet.</span>';
  }
  if ($("#auto-graph-meta")) $("#auto-graph-meta").textContent = `${graphNodes.length} entities · ${graphEdges.length} evidence-backed relationships`;
  if ($("#auto-graph")) $("#auto-graph").innerHTML = renderAttackGraph(graph);
  const logs = st.log || (st.results || {}).logs || [];
  if ($("#auto-log-count")) $("#auto-log-count").textContent = `(${logs.length})`;
  if ($("#auto-logs")) $("#auto-logs").innerHTML = logs.length
    ? [...logs].slice(-400).reverse().map((line) => `<div class="auto-log"><time>${esc(line.t || line.ts || "")}</time><span class="auto-log-level ${esc(line.level || "info")}">${esc(line.level || "info")}</span><b>${esc(line.target || "")}</b><span>${esc(line.msg || line.message || "")}</span></div>`).join("")
    : '<div class="muted small">Worker logs appear when the assessment starts.</div>';

  // Approval banner
  const ab = $("#auto-approval-box");
  const pa = st.pending_approval || {};
  if (ab) {
    ab.innerHTML = (st.state === "awaiting_approval" && pa.summary)
      ? `<div class="auto-approval"><div><b>Operator approval required</b><div class="small">${esc(pa.summary)} · targets: ${esc((pa.targets || []).join(", "))}</div></div>
          <div style="display:flex;gap:8px"><button class="btn run small" id="auto-appr-yes" type="button">Approve &amp; proceed</button>
          <button class="btn stop small" id="auto-appr-no" type="button">Decline</button></div></div>`
      : "";
    if ($("#auto-appr-yes")) $("#auto-appr-yes").onclick = () => approveAutonomous(true);
    if ($("#auto-appr-no")) $("#auto-appr-no").onclick = () => approveAutonomous(false);
  }

  // Left: Phases + Plan + Graph + Tasks
  const doneSet = new Set(st.completed_phases || []);
  const phEl = $("#auto-phases");
  if (phEl) {
    phEl.innerHTML = AUTO_PHASES.map(([key, label]) => {
      const cls = doneSet.has(key) ? "is-done" : (st.phase === key && activeRun ? "is-cur" : "");
      const mark = doneSet.has(key) ? "✓" : (st.phase === key && activeRun ? "●" : "○");
      return `<li class="auto-phase ${cls}"><span>${esc(label)}</span><span>${mark}</span></li>`;
    }).join("");
  }
  const plan = st.plan || {};
  if ($("#auto-plan-meta")) {
    const mods = (plan.selected_tools || []).slice(0, 8).join(", ");
    $("#auto-plan-meta").innerHTML = plan.planner_source
      ? `Planner: <b>${esc(plan.planner_source)}</b>${mods ? `<br>Tools: ${esc(mods)}` : ""}`
      : "Waiting for plan.";
  }
  if ($("#auto-tasks")) {
    const tasks = st.pending_tasks || [];
    $("#auto-tasks").innerHTML = tasks.length
      ? tasks.slice(0, 8).map((t) => `<div class="small">• <b>${esc(t.action)}</b>: ${esc(t.reason)}</div>`).join("")
      : '<span class="muted small">No pending follow-up tasks.</span>';
  }

  // Center: Agent activity feed
  const evs = st.events || [];
  if ($("#auto-ev-count")) $("#auto-ev-count").textContent = `(${evs.length})`;
  if ($("#auto-feed")) {
    $("#auto-feed").innerHTML = evs.length
      ? [...evs].reverse().map((e) => `<div class="auto-ev k-${esc(e.kind)}">
          <div class="auto-ev-head"><span class="auto-ev-tag">[${esc(e.kind)}]</span><span>${esc(e.phase)}</span><span class="muted" style="margin-left:auto">${esc(e.ts || "")}</span></div>
          <div class="auto-ev-sum">${esc(e.summary)}</div>
          ${e.rationale ? `<div class="auto-ev-rat">${esc(e.rationale)}</div>` : ""}
          ${e.tool || e.evidence_ref ? `<div class="auto-ev-rat"><code>${esc(e.tool || e.evidence_ref)}</code></div>` : ""}
        </div>`).join("")
      : '<div class="muted small">No agent events recorded yet.</div>';
  }

  // Right: verified DAST findings only
  const cands = st.candidates || [];
  if ($("#auto-f-count")) $("#auto-f-count").textContent = `(${cands.length})`;
  if ($("#auto-findings")) {
    $("#auto-findings").innerHTML = cands.length
      ? valSummary(cands) + cands.slice(0, 40).map((c) => {
          const ep = c.evidence_package || null;
          const gaps = ep ? (ep.gaps || []).length : 0;
          const curl = ep ? (ep.replay || {}).curl : "";
          const req = (ep && ep.request) || c.request_evidence || "";
          const resp = (ep && ep.response) || c.response_evidence || "";
          const bl = ep ? (ep.baseline || null) : null;
          const blText = bl ? (bl.summary || bl.note || "") : "";
          const hasDetail = c.reproduction_steps?.length || req || resp || curl || blText;
          return `<div class="auto-fcard">
          <div class="auto-fcard-head">${sevChip(c.severity || "info")}<b>${esc(c.title)}</b><span class="tag">${esc(c.state)}</span></div>
          <div class="auto-fcard-meta">${esc(c.endpoint || c.asset || "")}</div>
          ${c.evidence ? `<div class="auto-fcard-meta">${esc(c.evidence.slice(0, 140))}</div>` : ""}
          ${ep ? `<div class="auto-fval">${bl && bl.confirmed ? '<span class="fval ok">baseline ✓</span>' : (bl && bl.captured ? '<span class="fval warn">no baseline diff</span>' : "")}<span class="fval ${ep.reproduced ? "ok" : "warn"}">${ep.reproduced ? "reproduced" : "needs manual repeat"}</span><span class="fval ${gaps ? "warn" : "ok"}">${gaps ? gaps + " evidence gap" + (gaps > 1 ? "s" : "") : "evidence complete"}</span></div>` : ""}
          ${hasDetail ? `<details class="auto-repro"><summary>Evidence &amp; manual replay</summary>
            ${c.reproduction_steps?.length ? `<ol>${c.reproduction_steps.map((step) => `<li>${esc(step)}</li>`).join("")}</ol>` : ""}
            ${blText ? `<div class="repro-lbl">Baseline comparison</div><div class="repro-baseline ${bl && bl.confirmed ? "ok" : ""}">${esc(blText)}</div>` : ""}
            ${req ? `<div class="repro-lbl">Request</div><pre>${esc(req)}</pre>` : ""}
            ${resp ? `<div class="repro-lbl">Response</div><pre>${esc(resp)}</pre>` : ""}
            ${curl ? `<div class="repro-lbl">Replay (curl)<button class="mini" type="button" data-copy-curl>Copy</button></div><pre class="repro-curl">${esc(curl)}</pre>` : ""}
          </details>` : ""}
          <div class="auto-fcard-acts">${c.state !== "false_positive" ? `<button class="mini" type="button" data-cand-id="${esc(c.id)}" data-cand-st="false_positive">Mark false positive</button>` : ""}</div>
        </div>`;
        }).join("")
      : '<div class="muted small">No verified DAST findings yet. Unconfirmed signals stay out of this report.</div>';
    $("#auto-findings").querySelectorAll("[data-cand-id]").forEach((b) => {
      b.onclick = () => triageCandidate(b.dataset.candId, b.dataset.candSt);
    });
    $("#auto-findings").querySelectorAll("[data-copy-curl]").forEach((b) => {
      b.onclick = () => {
        const pre = b.closest(".auto-repro")?.querySelector(".repro-curl");
        if (pre && navigator.clipboard) navigator.clipboard.writeText(pre.textContent).then(() => toast("Replay command copied")).catch(() => {});
      };
    });
  }

  // Subagents + tab badges
  const subagents = st.subagents || (st.results || {}).subagents || [];
  renderSubagents(subagents);
  const subActive = subagents.filter((a) => a.status === "running" || a.status === "queued").length;
  if ($("#auto-subagent-summary")) {
    $("#auto-subagent-summary").textContent = subagents.length
      ? `${subActive} active · ${subagents.length} total`
      : "No subagents yet";
  }
  const setBadge = (id, value) => {
    const el = $(id);
    if (!el) return;
    el.textContent = value ? String(value) : "";
    el.hidden = !value;
  };
  setBadge("#autotab-findings", cands.length);
  setBadge("#autotab-logs", logs.length);
  if (Array.isArray(st.subagents)) {
    const counts = { queued: 0, running: 0, done: 0, error: 0 };
    st.subagents.forEach((a) => { const k = a.status || "queued"; counts[k] = (counts[k] || 0) + 1; });
    renderSidebarSubagents(st.subagents, counts);
  }

  // Bottom: Terminal
  const runs = ((st.results || {}).tool_runs) || [];
  if ($("#auto-term-meta")) $("#auto-term-meta").textContent = `${runs.length} tool run(s)`;
  if ($("#auto-term-body")) {
    $("#auto-term-body").innerHTML = runs.length
      ? [...runs].reverse().slice(0, 30).map((t) => `<div class="term-run ${t.status === "running" ? "is-live" : ""}">
          <div class="term-run-head">${execChip(t.status)}<b>${esc(t.tool)}</b><span class="term-meta">${esc(t.started || "")} · ${t.duration != null ? esc(t.duration) + "s" : "running"}</span></div>
          <pre class="term-cmd"><span class="prompt">$</span> ${esc(t.cmd)}</pre>
          ${t.stdout ? `<pre class="term-out">${esc(t.stdout.slice(0, 800))}</pre>` : ""}
          ${t.stderr ? `<pre class="term-out"><span class="line err">${esc(t.stderr.slice(0, 400))}</span></pre>` : ""}
        </div>`).join("")
      : '<div class="muted small" style="padding:10px">No commands executed yet.</div>';
  }
  const canExport = !!st.scan_id && ["done", "stopped", "error"].includes(st.status);
  document.querySelectorAll("[data-export]").forEach((button) => {
    button.disabled = !canExport;
    button.onclick = () => {
      if (canExport) location.href = `/api/scans/${st.scan_id}/${button.dataset.export}`;
    };
  });

  renderOverview(st);
}

// Command-center Overview: the live run-level intelligence digest.
const OV_SEVS = ["critical", "high", "medium", "low", "info"];
function renderOverview(st) {
  if (!$("#ov-risk")) return;
  const r = (st.results || {}).intel_summary || {};
  const risk = String(r.overall_risk || "unknown");
  const box = $("#ov-risk");
  box.className = "ov-risk risk-" + risk;
  if ($("#ov-risk-val")) $("#ov-risk-val").textContent = risk === "unknown" ? "—" : risk.toUpperCase();
  if ($("#ov-risk-sub")) {
    $("#ov-risk-sub").textContent = (r.findings_total || r.attack_chains_total)
      ? `${r.findings_total || 0} finding(s) · ${r.attack_chains_total || 0} attack chain(s)`
      : "The digest builds as the assessment discovers surface and confirms findings.";
  }
  const surf = r.surface || {};
  const sc = r.severity_counts || {};
  const tiles = [
    ["URLs", surf.urls], ["Hosts", surf.hosts], ["API endpoints", surf.api_endpoints],
    ["Parameters", surf.params], ["Forms", surf.forms], ["JS files", surf.js_files],
  ];
  const te = $("#ov-tiles");
  if (te) {
    const hasAny = tiles.some(([, v]) => v) || (r.surface && Object.keys(r.surface).length);
    te.innerHTML = hasAny
      ? tiles.map(([l, v]) => `<div class="ov-tile"><div class="ov-tile-v">${Number(v || 0).toLocaleString()}</div><div class="ov-tile-l">${l}</div></div>`).join("")
        + `<div class="ov-tile ov-tile-exp"><div class="ov-tile-v">${Number(surf.interesting || 0).toLocaleString()}</div><div class="ov-tile-l">Exposed</div></div>`
        + `<div class="ov-tile ov-sev-tile"><div class="ov-sev-row">${OV_SEVS.map((s) => `<span class="ov-sev s-${s}" title="${s}">${sc[s] || 0}</span>`).join("")}</div><div class="ov-tile-l">Findings by severity</div></div>`
      : '<div class="muted small">Attack-surface metrics appear once the crawl starts.</div>';
  }
  const tf = $("#ov-findings");
  if (tf) {
    const items = r.top_findings || [];
    tf.innerHTML = items.length
      ? items.map((f) => `<div class="ov-row">${sevChip(f.severity || "info")}<b>${esc(f.title || "")}</b><span class="muted small ov-ep">${esc(f.endpoint || "")}</span></div>`).join("")
      : '<div class="muted small">No confirmed findings yet.</div>';
  }
  if ($("#ov-find-meta")) $("#ov-find-meta").textContent = r.findings_total ? `(${r.findings_total})` : "";
  const tc = $("#ov-chains");
  if (tc) {
    const items = r.top_chains || [];
    tc.innerHTML = items.length
      ? items.map((c) => `<div class="ov-row">${sevChip(c.severity || "info")}<b>${esc(c.name || "")}</b><span class="tag">${esc(c.confidence || "")}</span>${c.length ? `<span class="muted small">${c.length} steps</span>` : ""}</div>`).join("")
      : '<div class="muted small">Multi-step kill chains appear as findings correlate.</div>';
  }
  if ($("#ov-chain-meta")) $("#ov-chain-meta").textContent = r.attack_chains_total ? `(${r.attack_chains_total})` : "";
  const ex = $("#ov-exposures");
  const exs = r.exposures || [];
  if (ex) {
    ex.innerHTML = exs.length
      ? exs.map((e) => `<div class="ov-row ov-exp"><span class="ov-exp-status">${esc(String(e.status || "—"))}</span><code>${esc(e.url || "")}</code><span class="muted small">${esc(e.why || "")}</span></div>`).join("")
      : '<div class="muted small">No exposed or sensitive endpoints found yet.</div>';
  }
  if ($("#ov-exp-count")) $("#ov-exp-count").textContent = exs.length ? `${exs.length} hit(s)` : "";
  const nx = $("#ov-next");
  const ns = r.next_steps || [];
  if (nx) {
    nx.innerHTML = ns.length
      ? `<ol class="ov-next-list">${ns.map((s) => `<li>${esc(s)}</li>`).join("")}</ol>`
      : '<div class="muted small">Recommendations appear as the run discovers surface and findings.</div>';
  }
}

function renderAttackGraph(graph) {
  const allNodes = graph.nodes || [];
  if (!allNodes.length) return '<div class="muted small">Graph builds as workers discover the surface.</div>';
  const nodes = allNodes.slice(0, 100);
  const layers = [
    ["domain"], ["subdomain"], ["ip", "cidr"], ["port", "service", "technology"],
    ["url", "api_endpoint", "js_file"], ["parameter"], ["vuln_candidate", "validated_finding"],
  ];
  const lane = (kind) => Math.max(0, layers.findIndex((items) => items.includes(kind)));
  const grouped = layers.map((_, i) => nodes.filter((n) => lane(n.kind) === i));
  const maxRows = Math.max(...grouped.map((group) => group.length), 1);
  const height = Math.max(300, 48 * maxRows + 36), width = 1280;
  const positions = new Map();
  grouped.forEach((group, col) => group.forEach((node, row) => {
    positions.set(node.id, { x: 46 + col * 170, y: 28 + ((row + 0.5) * (height - 50) / Math.max(group.length, 1)) });
  }));
  const ids = new Set(positions.keys());
  const edges = (graph.edges || []).filter((edge) => ids.has(edge.src) && ids.has(edge.dst)).slice(0, 240);
  const links = edges.map((edge) => {
    const a = positions.get(edge.src), b = positions.get(edge.dst);
    return `<g class="ag-edge"><title>${esc(edge.rel)} · ${esc(edge.evidence || "")}</title><line x1="${a.x + 8}" y1="${a.y}" x2="${b.x - 8}" y2="${b.y}"/><text x="${(a.x + b.x) / 2}" y="${(a.y + b.y) / 2 - 3}">${esc(edge.rel)}</text></g>`;
  }).join("");
  const marks = nodes.map((node) => {
    const p = positions.get(node.id), label = String(node.label || node.key || node.id).slice(0, 22);
    return `<g class="ag-node k-${esc(node.kind)}" transform="translate(${p.x},${p.y})"><title>${esc(node.label || node.key)} · ${esc((node.evidence || []).join(", "))}</title><circle r="7"/><text x="12" y="4">${esc(label)}</text></g>`;
  }).join("");
  return `<div class="auto-graph-scroll"><svg class="auto-graph-svg" viewBox="0 0 ${width} ${height}" role="img" aria-label="Evidence-backed attack surface graph">${links}${marks}</svg></div>${allNodes.length > nodes.length ? `<small class="muted small">Showing ${nodes.length} of ${allNodes.length} entities; full graph is in the ZIP export.</small>` : ""}`;
}

// ------------------------------------------------------------ AI Browser tab
let BROWSER_POLL = null, BROWSER_LAST = null;
function stopBrowserPoll() { if (BROWSER_POLL) { clearInterval(BROWSER_POLL); BROWSER_POLL = null; } }
function randomBrowserPassword() {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%";
  const a = new Uint32Array(20);
  if (window.crypto?.getRandomValues) crypto.getRandomValues(a);
  else for (let i = 0; i < a.length; i++) a[i] = Math.floor(Math.random() * 1e6);
  return "Btx!" + Array.from(a, (n) => alphabet[n % alphabet.length]).join("");
}
function browserShellMarkup() {
  return `<div class="auto-shell" id="browser-shell">
    <header class="auto-min-head"><div><h2>AI Browser</h2><div class="muted small">Playwright Chromium · unrestricted offensive mode · auto signup + disposable inbox + OTP · confirmed findings only</div></div><span id="br-state" class="auto-state">IDLE</span></header>
    <div class="br-layout">
      <section class="card br-form-card">
        <h3>Target</h3>
        <label for="br-target">Target URL</label>
        <input id="br-target" type="url" placeholder="https://app.example.com" autocomplete="off" spellcheck="false">
        <div class="br-grid3">
          <label>Max pages<input id="br-pages" type="number" min="1" max="60" value="35"></label>
          <label>Depth<input id="br-depth" type="number" min="0" max="3" value="2"></label>
          <label>Requests / sec<input id="br-rate" type="number" min="1" max="10" value="3"></label>
        </div>
        <details class="auto-ident" open>
          <summary class="auto-ident-summary">Create a test account <span class="muted">(optional)</span></summary>
          <p class="auto-ident-help">The agent creates its own account with a default email of <b>mrshan@bugcrowdninja.com</b>, fills the signup form with a generated identity and strong password, submits it, then reads OTPs from a disposable inbox or follows verification links automatically. Clear the email field to auto-provision a disposable inbox instead. The password is used once and never stored.</p>
          <label class="chk"><input id="br-signup" type="checkbox"> Auto-create an account and crawl authenticated</label>
          <div class="br-signup-fields">
            <label>Signup URL <span class="muted">(blank = target root)</span><input id="br-signup-url" type="url" placeholder="https://app.example.com/signup" autocomplete="off"></label>
            <label>Email <span class="muted">(clear = auto disposable inbox)</span><input id="br-email" type="email" value="mrshan@bugcrowdninja.com" placeholder="mrshan@bugcrowdninja.com" autocomplete="off"></label>
            <label>Disposable inbox provider
              <select id="br-inbox-provider">
                <option value="auto">auto (mail.tm → mail.gw → guerrilla)</option>
                <option value="mail.tm">mail.tm</option>
                <option value="mail.gw">mail.gw</option>
                <option value="guerrilla">guerrilla</option>
              </select>
            </label>
            <label>Password <button class="mini" id="br-genpass" type="button">Generate</button><input id="br-password" type="text" autocomplete="off" spellcheck="false"></label>
            <label>Username <span class="muted">(optional)</span><input id="br-username" type="text" placeholder="auto from email" autocomplete="off"></label>
            <label>Display name <span class="muted">(optional)</span><input id="br-name" type="text" placeholder="auto-generated" autocomplete="off"></label>
          </div>
        </details>
        <details class="auto-ident">
          <summary class="auto-ident-summary">Use existing login <span class="muted">(optional)</span></summary>
          <div class="br-signup-fields">
            <label>Login URL<input id="br-login-url" type="url" placeholder="https://app.example.com/login" autocomplete="off"></label>
            <label>Username / email<input id="br-login-user" type="text" autocomplete="off"></label>
            <label>Password<input id="br-login-pass" type="password" autocomplete="off"></label>
          </div>
        </details>
        <details class="auto-ident">
          <summary class="auto-ident-summary">Existing session <span class="muted">(optional)</span></summary>
          <div class="br-signup-fields">
            <label>Bearer token<input id="br-token" type="password" autocomplete="off"></label>
            <label>Cookie header<input id="br-cookie" type="text" placeholder="SESSION=abc; csrftoken=…" autocomplete="off"></label>
          </div>
        </details>
        <div class="br-actions"><button class="btn primary" id="br-start" type="button">Start AI browser assessment</button><button class="btn stop small" id="br-stop" type="button" disabled>Stop</button><button class="btn ghost small" id="br-preflight" type="button">Check browser</button><button class="btn ghost small" id="br-settings" type="button">AI settings</button></div>
        <div id="br-preflight-status" class="br-preflight" role="status"><span class="br-pf-dot" aria-hidden="true"></span><span id="br-preflight-text">Checking the browser engine…</span></div>
        <div id="br-msg" class="muted small" role="status">Unrestricted offensive mode: signup, OTP/verification, logic/replay/IDOR and injection probes run automatically. Findings are only reported after a differential probe confirms them.</div>
      </section>

      <section class="card br-live-card">
        <div class="br-live-head"><div><h3>Live agent</h3><div id="br-activity" class="muted small">Idle. Configure a target and start.</div></div><span id="br-elapsed" class="muted small"></span></div>
        <div class="br-progress"><i id="br-progress" style="transform:scaleX(0)"></i></div>
        <div id="br-stats" class="br-stats"></div>
        <div id="br-ai-note" class="br-ai-note muted small"></div>
        <div id="br-verify-box" class="br-verify hidden">
          <b>Email verification required</b>
          <p id="br-verify-hint" class="muted small">The agent is auto-reading the disposable inbox. You can also paste an OTP or verification link here.</p>
          <div class="br-verify-row"><input id="br-verify-input" type="text" placeholder="123456 or https://…/verify?token=…" aria-label="Verification code or link" autocomplete="one-time-code"><button class="btn primary small" id="br-verify-send" type="button">Submit verification</button></div>
        </div>
        <div class="br-actions br-live-actions"><button class="btn ghost small" id="br-copy-report" type="button" disabled>Copy report</button><button class="btn ghost small" id="br-download-report" type="button" disabled>Download Markdown</button><button class="btn ghost small" id="br-copy-findings" type="button" disabled>Copy findings JSON</button><button class="btn ghost small" id="br-reset" type="button">New run</button></div>
        <section class="br-section"><h3>Confirmed findings <span id="br-f-count" class="muted small"></span></h3><div id="br-findings" class="br-findings"><div class="muted small">No confirmed findings yet. Unconfirmed signals are withheld.</div></div></section>
        <details class="br-section br-discovery"><summary><h3 style="display:inline;font-size:14px">Discovered surface</h3> <span id="br-surface-meta" class="muted small"></span></summary><div id="br-pages" class="br-pages muted small">No crawl yet.</div></details>
        <details class="br-section br-discovery"><summary><h3 style="display:inline;font-size:14px">Agent log</h3></summary><div id="br-logs" class="auto-logs muted small">No activity yet.</div></details>
      </section>
    </div>
  </div>`;
}
async function loadBrowserTab() {
  const el = $("#tab-browser");
  if (!el) return;
  if (!$("#browser-shell")) {
    el.innerHTML = browserShellMarkup();
    $("#br-start").onclick = startBrowserAgent;
    $("#br-stop").onclick = stopBrowserAgent;
    $("#br-reset").onclick = resetBrowserAgent;
    $("#br-verify-send").onclick = submitBrowserVerification;
    $("#br-verify-input").addEventListener("keydown", (e) => { if (e.key === "Enter") submitBrowserVerification(); });
    $("#br-settings").onclick = () => { if (typeof openSettings === "function") openSettings("ai"); };
    $("#br-preflight").onclick = () => preflightBrowser(true);
    $("#br-genpass").onclick = () => { $("#br-password").value = randomBrowserPassword(); };
    $("#br-signup").onchange = () => {
      document.querySelectorAll(".br-signup-fields").forEach((f) => f.classList.toggle("muted", !$("#br-signup").checked));
    };
    $("#br-copy-report").onclick = () => {
      const job = BROWSER_LAST || {};
      if (job.report_markdown) copyText(job.report_markdown, "Report copied.");
    };
    $("#br-download-report").onclick = () => {
      const job = BROWSER_LAST || {};
      if (!job.report_markdown) return;
      downloadText(`ai-browser-${job.id || "report"}.md`, job.report_markdown, "text/markdown");
    };
    $("#br-copy-findings").onclick = () => {
      const job = BROWSER_LAST || {};
      copyText(JSON.stringify(job.findings || [], null, 2), "Findings JSON copied.");
    };
    if (!$("#br-password").value) $("#br-password").value = randomBrowserPassword();
    preflightBrowser(false);
  }
  await pollBrowserOnce();
  stopBrowserPoll();
  BROWSER_POLL = setInterval(pollBrowserOnce, 1600);
}
// Browser engine preflight — tells the operator the truth about whether a
// browser can launch, and exactly how to fix it if not (fixes the old
// hardcoded "Chromium is installed" lie).
async function preflightBrowser(manual) {
  const box = $("#br-preflight-status"), txt = $("#br-preflight-text");
  if (!box || !txt) return;
  box.className = "br-preflight is-checking";
  txt.textContent = "Checking the browser engine…";
  try {
    const r = await fetch("/api/browser/preflight");
    const j = await r.json();
    if (j.ok) {
      box.className = "br-preflight is-ok";
      txt.textContent = `Browser ready — ${j.how || "launched"}.`;
    } else {
      box.className = "br-preflight is-bad";
      txt.textContent = j.hint || "No browser could be launched.";
    }
  } catch {
    box.className = "br-preflight is-bad";
    txt.textContent = "Could not reach the preflight endpoint.";
  }
  if (manual) toast($("#br-preflight-status").classList.contains("is-ok") ? "Browser engine is ready." : "Browser engine needs attention.");
}
async function pollBrowserOnce() {
  let st;
  try { st = await (await fetch("/api/browser/status")).json(); } catch { return; }
  const job = st && st.id ? st : null;
  BROWSER_LAST = job;
  renderBrowser(job);
  if (job && ["done", "stopped", "error"].includes(job.status)) stopBrowserPoll();
}
function renderBrowser(job) {
  const state = job ? (job.status || "idle") : "idle";
  const pill = $("#br-state");
  if (pill) { pill.textContent = state.replace(/_/g, " ").toUpperCase(); pill.className = `auto-state st-${esc(state)}`; }
  if ($("#br-activity")) $("#br-activity").textContent = job ? (job.activity || state) : "Idle. Configure a target and start.";
  const pct = job ? Math.max(0, Math.min(100, Number(job.progress) || 0)) : 0;
  if ($("#br-progress")) $("#br-progress").style.transform = `scaleX(${pct / 100})`;
  if ($("#br-elapsed")) $("#br-elapsed").textContent = job ? agentElapsed(job.elapsed) : "";
  const stats = job?.stats || {};
  if ($("#br-stats")) {
    $("#br-stats").innerHTML = job ? [
      ["Pages", stats.pages || 0], ["Requests", stats.requests || 0], ["Forms", stats.forms || 0],
      ["Checks", stats.checks || 0], ["Confirmed", stats.confirmed || 0],
      ["Withheld", stats.signals || 0],
    ].map(([k, v]) => `<span><b>${Number(v).toLocaleString()}</b>${k}</span>`).join("") : "";
  }
  const ai = job?.ai || {};
  if ($("#br-ai-note")) {
    const notes = (ai.notes || []).map((n) => `<span>${esc(n)}</span>`).join("");
    $("#br-ai-note").innerHTML = ai.assessment
      ? `<b>AI test lead:</b> ${esc(ai.assessment)}${notes ? `<div class="br-ai-notes">${notes}</div>` : ""}`
      : ai.error ? `<b>AI test lead unavailable:</b> ${esc(ai.error)}. Deterministic checks were used.` : "";
  }
  const verifying = job && job.status === "awaiting_verification";  $("#br-verify-box")?.classList.toggle("hidden", !verifying);
  if (verifying && $("#br-verify-hint")) {
    const v = job.verification || {};
    const inbox = job.inbox || {};
    const email = inbox.address ? ` Disposable inbox: ${inbox.address} (${inbox.provider || "auto"}).` : (job.signup?.email ? ` Verification email: ${job.signup.email}.` : "");
    const where = v.page_url ? ` Waiting on ${v.page_url}.` : "";
    const auto = inbox.auto || v.auto ? " Auto-read is active; the agent will submit the code/link itself." : "";
    $("#br-verify-hint").textContent = (v.hint || "Enter the OTP or paste the verification link.") + email + where + auto;
  }
  if ($("#br-stop")) $("#br-stop").disabled = !job || ["done", "stopped", "error", "idle"].includes(job.status);
  if ($("#br-start")) $("#br-start").disabled = !!job && !["done", "stopped", "error"].includes(job.status);
  const findings = (job?.findings || []).filter((f) => f.confirmed !== false);
  if ($("#br-f-count")) $("#br-f-count").textContent = job ? `(${findings.length})` : "";
  if ($("#br-findings")) {
    $("#br-findings").innerHTML = findings.length ? findings.map((f) => `
      <div class="br-finding">
        <div class="br-finding-head">${sevChip(f.severity || "info")}<b>${esc(f.title)}</b><span class="tag">confirmed</span><span class="tag">${esc(f.category || "")}</span></div>
        <div class="br-finding-meta">${esc(f.method || "GET")} <code>${esc(f.endpoint || "")}</code>${f.parameter ? ` · param <code>${esc(f.parameter)}</code>` : ""}</div>
        <div class="br-finding-evidence">${esc(f.evidence || "")}</div>
        <details class="br-finding-more"><summary>Request, response &amp; reproduction</summary>
          ${f.request ? `<div class="repro-lbl">Request</div><pre>${esc(f.request)}</pre>` : ""}
          ${f.response ? `<div class="repro-lbl">Response</div><pre>${esc(f.response)}</pre>` : ""}
          ${f.baseline ? `<div class="repro-lbl">Baseline</div><div class="repro-baseline">${esc(f.baseline)}</div>` : ""}
          ${f.reproduction_steps?.length ? `<div class="repro-lbl">Reproduction</div><ol>${f.reproduction_steps.map((s) => `<li>${esc(s)}</li>`).join("")}</ol>` : ""}
          ${f.impact ? `<div class="repro-lbl">Impact</div><p class="muted small">${esc(f.impact)}</p>` : ""}
          ${f.remediation ? `<div class="repro-lbl">Remediation</div><p class="muted small">${esc(f.remediation)}</p>` : ""}
        </details>
      </div>`).join("") : '<div class="muted small">No confirmed findings yet. Unconfirmed signals are withheld.</div>';
  }
  const pages = job?.pages || [];
  const endpoints = job?.endpoints || [];
  if ($("#br-surface-meta")) $("#br-surface-meta").textContent = job ? `${pages.length} page(s) · ${endpoints.length} request(s)` : "";
  if ($("#br-pages")) {
    $("#br-pages").innerHTML = pages.length || endpoints.length ? `
      ${pages.length ? `<div class="br-subhead">Pages</div>${pages.slice(0, 40).map((p) => `<div class="br-row"><b>${esc(p.title || "(untitled)")}</b><span>${esc(p.url)}</span></div>`).join("")}` : ""}
      ${endpoints.length ? `<div class="br-subhead">Network</div>${endpoints.slice(0, 60).map((e) => `<div class="br-row"><code>${esc(e.method || "GET")}</code><span>${esc(e.url)}</span><em>${esc(e.status || "")}</em></div>`).join("")}` : ""}` : "No crawl yet.";
  }
  if ($("#br-logs")) {
    const logs = job?.logs || [];
    $("#br-logs").innerHTML = logs.length ? [...logs].reverse().slice(0, 200).map((l) => `<div class="auto-log"><time>${esc(l.t || "")}</time><span>${esc(l.msg || "")}</span></div>`).join("") : "No activity yet.";
  }
  const ready = !!(job && job.report_markdown);
  ["#br-copy-report", "#br-download-report"].forEach((sel) => { const b = $(sel); if (b) b.disabled = !ready; });
  const cf = $("#br-copy-findings"); if (cf) cf.disabled = !(job && findings.length);
}
async function startBrowserAgent() {
  const msg = $("#br-msg");
  const target = $("#br-target").value.trim();
  if (!target) { msg.textContent = "Enter the target URL."; return; }
  const body = {
    target, project_id: PROJECT || null,
    allow_private: true,
    max_pages: +$("#br-pages").value || 35,
    max_depth: +$("#br-depth").value || 2,
    rate_limit: +$("#br-rate").value || 3,
    token: $("#br-token").value.trim(),
    cookie: $("#br-cookie").value.trim(),
    inbox_provider: $("#br-inbox-provider")?.value || "auto",
  };
  if ($("#br-signup").checked) {
    body.signup = {
      signup_url: $("#br-signup-url").value.trim(),
      email: $("#br-email").value.trim(),
      password: $("#br-password").value,
      username: $("#br-username").value.trim(),
      name: $("#br-name").value.trim(),
      auto_inbox: !$("#br-email").value.trim(),
      inbox_provider: $("#br-inbox-provider")?.value || "auto",
      auto_verify: true,
    };
    if (!body.signup.email) body.auto_inbox = true;
  }
  if ($("#br-login-url").value.trim()) {
    body.login = { login_url: $("#br-login-url").value.trim(), username: $("#br-login-user").value.trim(), password: $("#br-login-pass").value };
  }
  $("#br-start").disabled = true;
  msg.textContent = "Starting Chromium and opening the target in unrestricted offensive mode…";
  try {
    const r = await fetch("/api/browser/start", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const j = await r.json();
    if (!r.ok) { msg.textContent = j.error || "Could not start the browser agent."; $("#br-start").disabled = false; return; }
    msg.textContent = "Agent started. Follow the live activity panel.";
    BROWSER_LAST = j.job || null;
    renderBrowser(BROWSER_LAST);
    stopBrowserPoll();
    BROWSER_POLL = setInterval(pollBrowserOnce, 1600);
  } catch (e) {
    msg.textContent = "Failed to reach the app: " + e;
    $("#br-start").disabled = false;
  }
}
async function submitBrowserVerification() {
  const value = $("#br-verify-input").value.trim();
  if (!value) return;
  const r = await fetch("/api/browser/verify", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ value }) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) { $("#br-msg").textContent = j.error || "Could not submit verification."; return; }
  $("#br-verify-input").value = "";
  $("#br-verify-box").classList.add("hidden");
  $("#br-msg").textContent = "Verification submitted — the agent is resuming.";
  await pollBrowserOnce();
}
async function stopBrowserAgent() {
  await fetch("/api/browser/stop", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
  await pollBrowserOnce();
}
function resetBrowserAgent() {
  stopBrowserPoll();
  BROWSER_LAST = null;
  renderBrowser(null);
  $("#br-msg").textContent = "Ready for a new run.";
  $("#br-start").disabled = false;
}

$("#auth-form")?.addEventListener("submit", submitAuth);
boot();
