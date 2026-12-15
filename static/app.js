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
  const tables = root.querySelectorAll("table.lst, table.findtable, table.assets-tbl");
  tables.forEach((table) => {
    if (table.closest(".table-wrap")) return;
    const wrap = document.createElement("div");
    wrap.className = "table-wrap";
    if (table.classList.contains("assets-tbl")) wrap.classList.add("sticky");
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

// ------------------------------------------------------------ command palette
const CMDK = { items: [], index: 0, data: null, loading: false, toolsLoaded: false };
let TOOLS_CACHE = null;
const TAB_ICONS = {
  scan: "scan", overview: "grid", assets: "assets", vulns: "shield", network: "network",
  checklist: "check", urls: "link", dorks: "search", traffic: "traffic", proxy: "network",
  spider: "globe", exec: "terminal",
  logs: "log", ai: "spark", tools: "wrench", export: "archive",
};
async function loadPaletteData() {
  const data = { projects: [], scans: [], assets: [], tools: [] };
  const jobs = [];
  jobs.push(fetch("/api/projects").then((r) => r.json()).then((d) => { data.projects = d || []; }).catch(() => { }));
  if (PROJECT) jobs.push(fetch(`/api/projects/${PROJECT}/scans`).then((r) => r.json()).then((d) => { data.scans = d || []; }).catch(() => { }));
  if (SCAN_ID) jobs.push(fetch(`/api/scans/${SCAN_ID}/assets`).then((r) => r.json()).then((d) => { data.assets = (d && d.assets) || []; }).catch(() => { }));
  await Promise.allSettled(jobs);
  CMDK.data = data;
  if (TOOLS_CACHE && TOOLS_CACHE.tools) data.tools = TOOLS_CACHE.tools;
  else {
    CMDK.loading = true;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 2500);
    fetch("/api/tools/health?t=" + Date.now(), { cache: "no-store", signal: ctrl.signal })
      .then((r) => r.json())
      .then((h) => { TOOLS_CACHE = h; data.tools = h.tools || []; CMDK.loading = false; if (CMDK_OPEN()) renderPalette(); })
      .catch(() => { CMDK.loading = false; })
      .finally(() => clearTimeout(timer));
  }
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
  const d = CMDK.data || { projects: [], scans: [], assets: [], tools: [] };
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
  $("#newproj-form").addEventListener("submit", submitNewProject);
  $("#newproj-cancel").onclick = () => $("#newproj-dialog").close();
  $("#newproj-dialog").addEventListener("click", (e) => { if (e.target.id === "newproj-dialog") e.target.close(); });
  $("#dlhtml").onclick = () => SCAN_ID && (location.href = `/api/scans/${SCAN_ID}/report.html`);
  $("#dljson").onclick = () => SCAN_ID && (location.href = `/api/scans/${SCAN_ID}/report.json`);
  await loadProjects();
  initSidebar();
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
  const ul = $("#scanlist");
  if (!ss.length) { ul.innerHTML = '<li class="muted small">No assessments yet. Configure one in the Autonomous Pentester.</li>'; return; }
  ul.innerHTML = ss.map((s) => `<li data-sid="${s.id}" class="${s.id === SCAN_ID ? "sel" : ""}" tabindex="0" data-name="${esc(s.target || "")}">
      <span><b>${esc(s.target)}</b> <span class="st ${esc(s.status)}">${esc(s.status)}</span></span>
      <span class="ssum">${esc(s.summary || s.workflow || "")}</span>
      <span class="sdate">${esc(s.started || "")}</span></li>`).join("");
  ul.querySelectorAll("li[data-sid]").forEach((li) => {
    const open = () => go(`#scan/${li.dataset.sid}`);
    li.addEventListener("click", open);
    li.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
  });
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
const TAB_LABELS = { autonomous: "Autonomous Pentester" };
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
  else if (SCAN_ID) go(`#scan/${SCAN_ID}/${tab}`);
  else showTab(tab);
}
// A URL-driven navigation: #new, #scan/<id>/<tab>, #scan/<id>/asset/<name>.
function go(hash) {
  if (location.hash === hash) route();   // same hash fires no event — re-run
  else location.hash = hash;
}
async function route() {
  const parts = location.hash.replace(/^#\/?/, "").split("/").filter(Boolean).map(decodeURIComponent);
  if (!parts.length || parts[0] === "new") { showTab("autonomous"); return; }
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
function stopAutoPoll() { if (AUTO_POLL) { clearInterval(AUTO_POLL); AUTO_POLL = null; } }

// Map a stored scan's results onto the shape renderAutonomous() expects, so a
// finished assessment opened from history renders read-only in the console.
function autoStatusFromResults(cur) {
  const r = (cur && cur.results) || {};
  const findings = (r.assessment || {}).findings || [];
  const cands = (r.candidates && r.candidates.length) ? r.candidates
    : findings.map((f, i) => ({
        id: f.id || ("f" + i), title: f.title, severity: f.severity,
        state: f.confidence || "reported",
        endpoint: f.url || f.parameter || f.asset || "",
        evidence: f.evidence || "",
      }));
  return {
    state: cur.status || "done", status: cur.status || "done", phase: "",
    completed_phases: (r.autonomous_plan || {}).phases || [],
    plan: r.autonomous_plan || {}, graph: r.attack_graph || {},
    events: r.agent_events || [], candidates: cands,
    pending_tasks: [], pending_approval: {},
    results: { tool_runs: r.tool_runs || [] },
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
    if (stored) {
      el.innerHTML = `<div class="auto-shell" id="auto-shell">
        <header class="auto-min-head"><div><h2>Assessment #${esc(CUR.scan_id)}</h2><div class="muted small">${esc((CUR.results || {}).target || "")} · stored result</div></div>
          <div style="display:flex;gap:8px;align-items:center"><span id="auto-state-pill" class="auto-state">${esc((CUR.status || "done").toUpperCase())}</span><button class="btn ghost small" id="auto-new" type="button">New assessment</button></div></header>
        <div class="auto-grid auto-grid-simple">
          <section class="card"><h3>Activity <span class="muted small" id="auto-ev-count"></span></h3><div id="auto-feed" class="auto-feed"><div class="muted small">No agent events recorded.</div></div></section>
          <section class="card"><h3>Findings <span class="muted small" id="auto-f-count"></span></h3><div id="auto-findings"><div class="muted small">No findings.</div></div></section>
        </div></div>`;
      $("#auto-new").onclick = () => {
        VIEW = "live"; CUR = null; SCAN_ID = null; el.dataset.mode = "";
        $("#curtarget").textContent = ""; render(); loadAutonomousTab();
      };
      renderAutonomous(autoStatusFromResults(CUR));
      return;
    }
    el.innerHTML = `<div class="auto-shell" id="auto-shell">
      <header class="auto-min-head"><div><h2>Autonomous assessment</h2><div class="muted small">${esc(projName(PROJECT))}</div></div><span id="auto-state-pill" class="auto-state">IDLE</span></header>
      <section class="card auto-scope-form">
        <label for="auto-engagement-url">HackerOne or Bugcrowd engagement URL</label>
        <div class="auto-url-row"><input id="auto-engagement-url" placeholder="https://hackerone.com/program or https://bugcrowd.com/engagements/program" autocomplete="url">
          <button class="btn primary" id="auto-scope-load" type="button">Load scope</button></div>
        <div id="auto-msg" class="muted small" role="status">Scope is fetched from the platform before any assessment can start.</div>
      </section>
      <section class="card auto-scope-review hidden" id="auto-scope-review">
        <div class="auto-scope-title"><div><h3 id="auto-scope-name"></h3><div class="muted small" id="auto-scope-meta"></div></div><button class="btn run" id="auto-start" type="button" disabled>Start assessment</button></div>
        <div class="auto-scope-columns"><div><h4>In scope</h4><div id="auto-scope-in"></div></div><div><h4>Out of scope / excluded</h4><div id="auto-scope-out"></div></div></div>
        <div id="auto-scope-rules" class="auto-scope-rules hidden"></div>
      </section>
      <div id="auto-approval-box"></div>
      <div class="auto-controls"><button class="btn ghost" id="auto-pause" type="button" disabled>Pause</button><button class="btn ghost" id="auto-resume" type="button" disabled>Resume</button><button class="btn stop" id="auto-stop" type="button" disabled>Cancel</button></div>
      <div class="auto-grid auto-grid-simple"><section class="card"><h3>Activity <span class="muted small" id="auto-ev-count"></span></h3><div id="auto-feed" class="auto-feed"><div class="muted small">Assessment decisions and evidence will appear here.</div></div></section>
      <section class="card"><h3>Findings <span class="muted small" id="auto-f-count"></span></h3><div id="auto-findings"><div class="muted small">No findings yet.</div></div></section></div>
    </div>`;
    $("#auto-scope-load").onclick = previewAutonomousScope;
    $("#auto-engagement-url").oninput = () => {
      AUTO_SCOPE_PREVIEW = null;
      $("#auto-scope-review").classList.add("hidden");
      $("#auto-msg").textContent = "Load the new URL to fetch its published scope.";
    };
    $("#auto-start").onclick = startAutonomous;
    $("#auto-pause").onclick = pauseAutonomous;
    $("#auto-resume").onclick = resumeAutonomous;
    $("#auto-stop").onclick = stopAutonomous;
  }
  if (!stored) await pollAutonomousOnce();
}

async function loadAutonomousHistory() {
  if (!PROJECT) return;
  let d = { assessments: [] };
  try { d = await (await fetch(`/api/projects/${PROJECT}/autonomous`)).json(); } catch { }
  const sel = $("#auto-history");
  if (!sel) return;
  const rows = d.assessments || [];
  sel.innerHTML = '<option value="">Previous assessments…</option>' + rows.map((a) =>
    `<option value="${a.id}">#${a.id} · ${esc(a.target)} (${esc(a.profile)} · ${esc(a.state)})</option>`).join("");
  const rb = $("#auto-resume-db");
  if (rb) rb.disabled = !sel.value;
}

function scopeAssetMarkup(items) {
  return items?.length ? items.map((a) => `<div class="auto-scope-asset"><b>${esc(a.asset)}</b>${a.type ? `<span>${esc(a.type)}</span>` : ""}${a.instruction ? `<p>${esc(a.instruction)}</p>` : ""}${a.supported === false && a.eligible ? `<small>Displayed for scope review; this asset type is not scanned automatically.</small>` : ""}</div>`).join("") : '<div class="muted small">None listed by the platform.</div>';
}

async function previewAutonomousScope() {
  const url = $("#auto-engagement-url").value.trim();
  if (!url) { $("#auto-msg").textContent = "Enter the engagement URL first."; return; }
  AUTO_SCOPE_PREVIEW = null;
  $("#auto-scope-review").classList.add("hidden");
  $("#auto-scope-load").disabled = true;
  $("#auto-msg").textContent = "Fetching published program scope…";
  try {
    const r = await fetch("/api/autonomous/scope", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ engagement_url: url }) });
    const j = await r.json();
    if ($("#auto-engagement-url").value.trim() !== url) return;
    if (!r.ok) { $("#auto-msg").textContent = j.error || "Could not load scope."; return; }
    AUTO_SCOPE_PREVIEW = j.scope;
    $("#auto-scope-name").textContent = `${j.scope.platform.replace("_", " ")} · ${j.scope.name}`;
    $("#auto-scope-meta").textContent = `Scope updated: ${j.scope.updated_at || "date not provided"} · ${j.scope.scan_targets.length} scan target(s)`;
    $("#auto-scope-in").innerHTML = scopeAssetMarkup(j.scope.in_scope);
    $("#auto-scope-out").innerHTML = scopeAssetMarkup(j.scope.out_of_scope);
    const rules = $("#auto-scope-rules");
    rules.innerHTML = j.scope.rules?.length ? `<b>Program exclusions / rules</b>${j.scope.rules.map((x) => `<p>${esc(x)}</p>`).join("")}` : "";
    rules.classList.toggle("hidden", !j.scope.rules?.length);
    $("#auto-scope-review").classList.remove("hidden");
    $("#auto-start").disabled = !j.scope.scan_targets.length;
    $("#auto-msg").textContent = "Review the published scope below. The assessment re-fetches it when it starts.";
  } catch { $("#auto-msg").textContent = "Scope lookup failed. Check the app connection and try again."; }
  finally { $("#auto-scope-load").disabled = false; }
}

async function startAutonomous() {
  if (!AUTO_SCOPE_PREVIEW) { $("#auto-msg").textContent = "Load and review program scope first."; return; }
  $("#auto-msg").textContent = "Starting autonomous assessment…";
  const body = {
    project_id: PROJECT,
    engagement_url: AUTO_SCOPE_PREVIEW.url,
    profile: "active_controlled",
    require_approval: true,
  };
  const r = await fetch("/api/autonomous/start", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const j = await r.json();
  if (!r.ok) { $("#auto-msg").textContent = j.error || "Could not start assessment."; return; }
  SCAN_ID = j.scan_id; VIEW = "live";
  $("#curtarget").textContent = j.target || "";
  $("#auto-msg").textContent = `Running scoped assessment #${j.assessment_id}…`;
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
async function resumeSavedAutonomous() {
  const aid = $("#auto-history")?.value;
  if (!aid) return;
  const r = await fetch(`/api/autonomous/resume/${aid}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
  const j = await r.json();
  if (!r.ok) { toast(j.error || "Could not resume.", "err"); return; }
  SCAN_ID = j.scan_id; VIEW = "live";
  startAutoPoll();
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
    adopt(st); render(); loadScans(); loadAutonomousHistory();
    stopAutoPoll();
  }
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
  const gsum = ((st.graph || {}).summary || {});
  if ($("#auto-graph")) {
    const ec = gsum.entity_counts || {};
    const keys = Object.keys(ec);
    $("#auto-graph").innerHTML = keys.length
      ? keys.map((k) => `<span class="tag">${esc(k)} <b>${ec[k]}</b></span>`).join("")
      : '<span class="muted small">No graph nodes yet.</span>';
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

  // Right: Findings & candidates
  const cands = st.candidates || [];
  if ($("#auto-f-count")) $("#auto-f-count").textContent = `(${cands.length})`;
  if ($("#auto-findings")) {
    $("#auto-findings").innerHTML = cands.length
      ? cands.slice(0, 40).map((c) => `<div class="auto-fcard">
          <div class="auto-fcard-head">${sevChip(c.severity || "info")}<b>${esc(c.title)}</b><span class="tag">${esc(c.state)}</span></div>
          <div class="auto-fcard-meta">${esc(c.endpoint || c.asset || "")}</div>
          ${c.evidence ? `<div class="auto-fcard-meta">${esc(c.evidence.slice(0, 140))}</div>` : ""}
          <div class="auto-fcard-acts">
            ${c.state !== "confirmed" && c.evidence ? `<button class="mini" type="button" data-cand-id="${esc(c.id)}" data-cand-st="confirmed">Confirm</button>` : ""}
            ${c.state !== "false_positive" ? `<button class="mini" type="button" data-cand-id="${esc(c.id)}" data-cand-st="false_positive">False positive</button>` : ""}
          </div>
        </div>`).join("")
      : '<div class="muted small">No candidates or findings yet.</div>';
    $("#auto-findings").querySelectorAll("[data-cand-id]").forEach((b) => {
      b.onclick = () => triageCandidate(b.dataset.candId, b.dataset.candSt);
    });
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
}

boot();
