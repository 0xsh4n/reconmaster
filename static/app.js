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
  checklist: "check", urls: "link", dorks: "search", traffic: "traffic", exec: "terminal",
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
  items.push({ group: "Actions", label: "New scan", meta: "Open the target and workflow form", icon: "scan", run: () => go("#new") });
  items.push({ group: "Actions", label: "Open terminal", meta: SCAN_ID ? `Scan ${SCAN_ID}` : "No scan open", icon: "terminal", run: () => { if (SCAN_ID) go(`#scan/${SCAN_ID}/exec`); else showTab("exec"); } });
  items.push({ group: "Actions", label: "Open toolbox", meta: "Docker tools, health and methodology", icon: "wrench", run: () => { if (SCAN_ID) go(`#scan/${SCAN_ID}/tools`); else showTab("tools"); } });
  items.push({ group: "Actions", label: "Open settings", meta: "Appearance, AI, scan defaults, accounts", icon: "settings", run: () => openSettings("appearance") });
  items.push({ group: "Actions", label: "Switch theme", meta: `Current: ${THEME_NAMES[document.documentElement.dataset.theme] || "BackTrack"}`, icon: "moon", run: () => $("#themebtn").click() });
  if (SCAN_ID && CUR && CUR.status !== "running" && CUR.status !== "queued") {
    items.push({ group: "Actions", label: "Download HTML report", meta: `Scan ${SCAN_ID}`, icon: "file", run: () => { location.href = `/api/scans/${SCAN_ID}/report.html`; } });
    items.push({ group: "Actions", label: "Download JSON report", meta: `Scan ${SCAN_ID}`, icon: "download", run: () => { location.href = `/api/scans/${SCAN_ID}/report.json`; } });
  }
  Object.entries(TAB_LABELS).forEach(([tab, label]) => {
    items.push({ group: "Pages", label, meta: tab === "scan" ? "Target and workflow form" : "Workspace section", icon: TAB_ICONS[tab] || "grid", run: () => openTab(tab) });
  });
  [["appearance", "Appearance"], ["ai", "AI provider"], ["scan", "Scan defaults"], ["integrations", "Integrations"], ["account", "Account and security"], ["users", "Users"], ["about", "About and shortcuts"]].forEach(([key, label]) => {
    items.push({ group: "Settings", label, meta: "Open settings section", icon: "settings", run: () => openSettings(key) });
  });
  const d = CMDK.data || { projects: [], scans: [], assets: [], tools: [] };
  d.projects.forEach((p) => items.push({ group: "Projects", label: p.name, meta: `${p.scan_count || 0} scan${p.scan_count === 1 ? "" : "s"}`, icon: "folder", run: () => { selectProject(p.id, p.name); toast(`Project selected: ${p.name}`, "ok"); } }));
  d.scans.forEach((s) => items.push({ group: "Scans", label: s.target || `Scan ${s.id}`, meta: `${s.status || ""}${s.started ? " · " + s.started : ""}`, icon: "clock", run: () => go(`#scan/${s.id}`) }));
  d.assets.forEach((a) => items.push({ group: "Assets", label: a.name, meta: (a.type || "asset") + ((a.ips || []).length ? " · " + a.ips.slice(0, 2).join(", ") : ""), icon: "assets", run: () => { if (SCAN_ID) go(`#scan/${SCAN_ID}/asset/${encodeURIComponent(a.name)}`); } }));
  if (CUR && CUR.results) {
    const r = CUR.results;
    const findings = (r.assessment && r.assessment.findings) || [];
    findings.forEach((f) => items.push({ group: "Findings", label: f.title, meta: `${f.severity || "info"} · ${f.category || f.source || ""}`, icon: "shield", run: () => { VULN_FILTER.sev = SEV_ORDER.includes(f.severity) ? f.severity : "all"; VULN_FILTER.conf = "all"; if (SCAN_ID) go(`#scan/${SCAN_ID}/vulns`); else showTab("vulns"); toast(`Filtered to ${f.severity || "info"} findings.`, "info"); } }));
    const pm = (r.params && r.params.endpoints) || [];
    pm.slice(0, 120).forEach((e) => items.push({ group: "Endpoints", label: e.path || e.url, meta: `${(e.method || "GET")} · ${(e.params || []).join(", ") || "no parameters"}`, icon: "link", run: () => { if (e.url) window.open(e.url, "_blank", "noopener"); } }));
    const urls = (r.url_intel && r.url_intel.alive) || [];
    urls.slice(0, 80).forEach((u) => items.push({ group: "Endpoints", label: u.url, meta: `HTTP ${u.status || ""}`, icon: "link", run: () => window.open(u.url, "_blank", "noopener") }));
  }
  d.tools.forEach((t) => items.push({ group: "Tools", label: t.name, meta: [t.category, t.status, t.version].filter(Boolean).join(" · "), icon: "wrench", run: () => { if (SCAN_ID) go(`#scan/${SCAN_ID}/tools`); else showTab("tools"); } }));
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
      if ($(".terminal.is-expanded")) { setTerminalExpanded(false); return; }
      closeNav();
    }
  });
  window.addEventListener("resize", () => {
    if (window.matchMedia("(min-width: 981px)").matches) closeNav();
  }, { passive: true });
  enhanceTables(document);
}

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
  buildWorkflow(); buildModules(); buildProviders();
  bindTabs();
  bindWorkspace();
  $("#runbtn").onclick = startScan;
  $("#stopbtn").onclick = stopScan;
  $("#newproj").onclick = newProject;
  $("#newproj-form").addEventListener("submit", submitNewProject);
  $("#newproj-cancel").onclick = () => $("#newproj-dialog").close();
  $("#newproj-dialog").addEventListener("click", (e) => { if (e.target.id === "newproj-dialog") e.target.close(); });
  $("#dlhtml").onclick = () => SCAN_ID && (location.href = `/api/scans/${SCAN_ID}/report.html`);
  $("#dljson").onclick = () => SCAN_ID && (location.href = `/api/scans/${SCAN_ID}/report.json`);
  await loadProjects();
  initSidebar();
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
async function selectProject(id, name) {
  PROJECT = id;
  CMDK.data = null;
  $("#curproj").textContent = name || "Project " + id;
  document.querySelectorAll("#projlist li").forEach((li) => li.classList.toggle("sel", +li.dataset.pid === id));
  await loadScans();
  if (window.matchMedia("(max-width: 980px)").matches) closeNav();
}
async function loadScans() {
  if (!PROJECT) return;
  const ss = await (await fetch(`/api/projects/${PROJECT}/scans`)).json();
  $("#scanhint").textContent = ss.length ? String(ss.length) : "";
  const ul = $("#scanlist");
  if (!ss.length) { ul.innerHTML = '<li class="muted small">No scans yet. Start one from New scan.</li>'; return; }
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
  stopPoll();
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
const TAB_LABELS = {
  scan: "New scan", autonomous: "Autonomous Pentester", overview: "Overview", assets: "Assets", vulns: "Vulnerabilities",
  network: "Network", checklist: "Checklist", urls: "URLs", dorks: "Dorks",
  traffic: "Traffic", exec: "Terminal", logs: "Logs", ai: "AI analysis",
  tools: "Toolbox", export: "Reports",
};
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
  if (!parts.length || parts[0] === "new") { showTab("scan"); return; }
  if (parts[0] === "scan" && parts[1]) {
    const sid = +parts[1];
    if (sid && sid !== SCAN_ID) await openScan(sid, { noTab: true });
    if (!SCAN_ID) return;                 // openScan bailed (404)
    if (parts[2] === "asset" && parts[3]) { showTab("assets", { noLoad: true }); showAsset(parts[3]); }
    else showTab(parts[2] || "overview");
    return;
  }
  showTab("scan");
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
  if (!TAB_LABELS[name]) name = "scan";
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
  if (name !== "exec" && typeof EXEC_UI !== "undefined" && EXEC_UI.expanded) setTerminalExpanded(false);
  setBreadcrumb(name);
  requestAnimationFrame(updateTabShadow);
  if (name === "assets" && !opts.noLoad) { if (SCAN_ID) loadAssetsTab(); else ASSET_VIEW = null; }
  if (name === "tools") loadToolsTab();
  if (name === "network") loadNetworkTab();
  if (name === "autonomous") loadAutonomousTab();
  renderTab(name);
}
function renderTab(name) {
  if (!CUR || !CUR.results) return;
  const r = CUR.results;
  switch (name) {
    case "overview": renderOverview(r); break;
    case "vulns": renderVulns(r); break;
    case "exec": renderExec(r); break;
    case "checklist": renderChecklist(r); break;
    case "urls": renderURLs(r); break;
    case "dorks": renderDorks(r); break;
    case "traffic": renderTraffic(CUR.traffic || []); break;
    case "logs": renderLogs(CUR.log || [], CUR.steps || []); break;
    case "ai": renderAI(r); break;
    case "export": renderExport(r); break;
    case "tools": renderScanTools(r); break;
  }
}

// ----------------------------------------------------------- asset pages
let ASSET_VIEW = null;   // null = index; otherwise the asset name being shown
async function loadAssetsTab() {
  const fromDetail = ASSET_VIEW !== null;
  ASSET_VIEW = null;
  const el = $("#tab-assets");
  if (!SCAN_ID) { el.innerHTML = `<div class="empty">${svgIcon("assets")}<strong>No scan open</strong><p>Open a scan to browse its assets.</p></div>`; return; }
  el.innerHTML = '<div class="empty">Loading assets...</div>';
  let data = { assets: [] };
  try { data = await (await fetch(`/api/scans/${SCAN_ID}/assets`)).json(); } catch { }
  const list = data.assets || [];
  const ab = $("#b-assets");
  if (ab) ab.textContent = String(list.length);
  if (!list.length) { el.innerHTML = `<div class="empty">${svgIcon("assets")}<strong>No assets discovered</strong><p>Assets appear after a scan resolves hosts, discovers subdomains or fingerprints HTTP services.</p></div>`; return; }
  const types = Array.from(new Set(list.map((a) => a.type).filter(Boolean))).sort();
  const typeTag = (t) => `<span class="atype at-${esc(t)}">${esc(t)}</span>`;
  el.innerHTML = `<div class="card"><h2>Assets <span class="muted small">${list.length} recorded</span></h2>
    <div class="table-tools">
      <label class="table-search">${svgIcon("search")}<input id="asset-filter" type="search" placeholder="Filter by name, address or service" autocomplete="off" aria-label="Filter assets"></label>
      <select id="asset-type" aria-label="Filter by asset type"><option value="">All types</option>${types.map((t) => `<option value="${esc(t)}">${esc(t)} (${list.filter((a) => a.type === t).length})</option>`).join("")}</select>
      <span id="asset-shown" class="muted small">${list.length} shown</span>
    </div>
    <table class="lst assets-tbl"><thead><tr><th>Asset</th><th>Type</th><th>IP(s)</th>
    <th>HTTP</th><th>Ports</th><th>Findings</th></tr></thead><tbody>` +
    list.map((a) => `<tr class="arow" data-name="${esc(a.name)}" data-type="${esc(a.type || "")}">
      <td><b>${esc(a.name)}</b></td><td>${typeTag(a.type)}</td>
      <td class="muted small">${esc((a.ips || []).slice(0, 3).join(", ")) || "—"}</td>
      <td>${a.http ? `${a.status ? esc(String(a.status)) : "—"}${a.http > 1 ? ` <span class="muted small">(${a.http} probes)</span>` : ""}` : "—"}</td>
      <td>${a.ports ? `${esc(a.ports)} open` : "—"}</td>
      <td>${a.findings ? `<span class="acount">${a.findings}</span>` : "—"}</td></tr>`).join("") +
    `</tbody></table></div>`;
  if (fromDetail) $("#panels").scrollTop = 0;
  el.querySelectorAll(".arow").forEach((tr) => {
    tr.tabIndex = 0;
    const open = () => go(`#scan/${SCAN_ID}/asset/${encodeURIComponent(tr.dataset.name)}`);
    tr.addEventListener("click", open);
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
  });
  const filter = $("#asset-filter"), typeFilter = $("#asset-type"), shown = $("#asset-shown");
  const applyAssetFilter = () => {
    const q = (filter.value || "").trim().toLowerCase();
    const type = typeFilter.value;
    let n = 0;
    el.querySelectorAll(".arow").forEach((tr) => {
      const hit = (!type || tr.dataset.type === type) &&
        (!q || tr.textContent.toLowerCase().includes(q));
      tr.classList.toggle("hidden", !hit);
      if (hit) n++;
    });
    shown.textContent = `${n} shown`;
  };
  filter.oninput = applyAssetFilter;
  typeFilter.onchange = applyAssetFilter;
}

async function showAsset(name) {
  ASSET_VIEW = name;
  const el = $("#tab-assets");
  el.innerHTML = '<div class="empty">Loading asset...</div>';
  let p = null;
  try { p = await (await fetch(`/api/scans/${SCAN_ID}/asset/${encodeURIComponent(name)}`)).json(); } catch { }
  if (!p) { el.innerHTML = `<div class="empty">${svgIcon("assets")}<strong>Asset unavailable</strong><p>Could not load ${esc(name)} from this scan.</p></div>`; return; }
  el.innerHTML = renderAssetDetail(p);
  $("#panels").scrollTop = 0;
  const back = $("#asset-back");
  if (back) back.onclick = () => go(`#scan/${SCAN_ID}/assets`);
}
function renderAssetDetail(p) {
  const sev = ["critical", "high", "medium", "low", "info"];
  const chips = sev.filter((s) => p.severity_counts[s])
    .map((s) => `<span class="sevchip ${s}">${p.severity_counts[s]} ${s}</span>`).join("");
  let h = `<div class="asset-top">
    <button class="btn ghost small" id="asset-back">${svgIcon("arrow-left")} All assets</button>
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
    h += `<div class="card"><h2>Findings (${p.findings.length})</h2><div class="vulnlist">` +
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
  $("#b-traffic").textContent = (CUR.traffic || []).length;
  const ui = r.url_intel || {};
  $("#b-urls").textContent = ui.total || 0;
  $("#b-checklist").textContent = ((r.checklist || {}).counts || {}).covered || 0;
  $("#b-vulns").textContent = (r.assessment || {}).total || 0;
  const truns = r.tool_runs || [];
  const running = truns.filter((x) => x.status === "running").length;
  const eb = $("#b-exec");
  if (eb) {
    eb.textContent = running ? `${running} live` : String(truns.length);
    eb.classList.toggle("live", !!running);
  }
  $("#b-assets").textContent = assetCount(r);

  renderTab(CUR_TAB);
}

function card(title, inner) { return `<div class="card"><h2>${esc(title)}</h2>${inner}</div>`; }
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
    table = '<div class="card"><h2>All findings (' + total + ')</h2><table class="findtable findings-tbl"><thead><tr><th>Severity</th><th>Finding</th><th>Source</th><th>Location</th><th></th></tr></thead><tbody>' +
      fs.slice(0, 150).map((f) => `<tr><td>${sevChip(f.severity)}</td><td>${esc(f.name)}${f.note ? `<div class="muted small">${esc(f.note)}</div>` : ""}</td><td class="muted">${esc(f.source)}</td><td class="muted"><span class="loc" title="${esc(f.location)}">${esc(f.location)}</span></td><td>${f.lhf ? '<span class="lhf">LHF</span>' : ""}</td></tr>`).join("") +
      "</tbody></table></div>";
  }
  return `<div class="card"><h2>Findings by severity ${lhf}</h2>
    <div class="sevsummary"><div class="donutwrap">${donutSVG(c)}</div>
      <div><div class="sevtiles">${tiles}</div>${bar}</div></div></div>` + table;
}
// A stored scan can predate the assessment phase, leaving severity_summary empty.
// The consolidated assessment is the authority; present it in the same shape.
function overviewSeverity(r) {
  const ss = r.severity_summary;
  if (ss && ss.total) return ss;
  const a = r.assessment;
  if (!a || !a.total) return ss || null;
  return {
    counts: a.counts || {},
    total: a.total,
    findings: (a.findings || []).map((f) => ({
      severity: f.severity, name: f.title, source: f.source,
      location: f.endpoint || f.asset || "", lhf: f.low_hanging_fruit || false,
      note: f.evidence || "",
    })),
  };
}

// ------------------------------------------------- correlation / checklist
function prioritiesHTML(r) {
  const pr = (r.inventory && r.inventory.priorities) || [];
  if (!pr.length) return "";
  return `<div class="card"><h2>Priority follow-ups <span class="muted small">ranked from everything found</span></h2>
    <ul class="prio">` +
    pr.map((p) => `<li><span class="p ${esc(p.priority)}">${esc(p.priority)}</span><span><span class="s">${esc(p.surface)}</span> <span class="w">${esc(p.why)}</span></span></li>`).join("") +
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
    <button class="vuln-head" type="button" aria-expanded="false">
      ${sevChip(x.severity)}
      <span class="vuln-title">${esc(x.title)}</span>
      <span class="confchip c-${esc(x.confidence)}">${esc(x.confidence)}</span>
      ${statusBadge(x.status)}
      ${x.cve && x.cve !== "multiple" ? `<span class="cvechip">${esc(x.cve)}</span>` : ""}
    </button>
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
  let html = `<div class="card severitycard"><h2>Findings by severity <span class="muted small">${a.total || 0} total</span></h2>
    <div class="sevsummary"><div class="donutwrap">${donutSVG(c)}</div>
      <div><div class="sevtiles">` +
    ["critical", "high", "medium", "low", "info"].map((s) => `<div class="sevtile ${c[s] ? s : "zero"}"><b>${c[s] || 0}</b><small>${s}</small></div>`).join("") +
    `</div>${a.total ? '<div class="sevbar">' + SEV_ORDER.map((k) => (c[k] ? `<i class="${k}" style="flex:${c[k]}"></i>` : "")).join("") + "</div>" : ""}</div></div></div>`;
  html += `<div class="statbar">
    <div class="stat"><b>${a.total || 0}</b><small>findings</small></div>
    <div class="stat"><b>${cc.confirmed || 0}</b><small>confirmed</small></div>
    <div class="stat"><b>${cc["needs-validation"] || 0}</b><small>needs validation</small></div>
    <div class="stat"><b>${sc.new || 0}</b><small>new</small></div>
    <div class="stat"><b>${sc.recurring || 0}</b><small>recurring</small></div>
    <div class="stat"><b>${sc.resolved || 0}</b><small>resolved</small></div></div>`;
  html += `<div class="card"><div class="vulnbar">
    <div class="vfilters">
      <label>Severity <select id="vf-sev" aria-label="Filter by severity">${filtOpts(["all", "critical", "high", "medium", "low", "info"], VULN_FILTER.sev)
        .replace('>all<', '>All severities<')}</select></label>
      <label>Confidence <select id="vf-conf" aria-label="Filter by confidence">${filtOpts(["all", "confirmed", "high", "needs-validation", "informational"], VULN_FILTER.conf)
        .replace('>all<', '>All confidence levels<')}</select></label>
    </div>
    <div class="vdl">${SCAN_ID ? `<a class="btn ghost small" href="/api/scans/${SCAN_ID}/findings.csv">${svgIcon("download")} CSV</a>
      <a class="btn ghost small" href="/api/scans/${SCAN_ID}/findings.json">${svgIcon("download")} JSON</a>` : ""}</div></div>`;
  const shown = f.filter((x) => (VULN_FILTER.sev === "all" || x.severity === VULN_FILTER.sev) &&
    (VULN_FILTER.conf === "all" || x.confidence === VULN_FILTER.conf));
  html += shown.length ? '<div class="vulnlist">' + shown.map(vulnRow).join("") + "</div>"
    : '<p class="muted small">No findings match the filter.</p>';
  html += "</div>";
  if ((a.resolved || []).length) {
    html += `<div class="card"><h2>Resolved since a previous scan (${a.resolved.length})</h2>
      <table class="lst"><thead><tr><th>Severity</th><th>Title</th><th>Endpoint</th></tr></thead><tbody>` +
      a.resolved.map((x) => `<tr><td>${sevChip(x.severity)}</td><td>${esc(x.title)}</td><td class="muted small" style="word-break:break-all">${esc(x.endpoint || "")}</td></tr>`).join("") +
      "</tbody></table></div>";
  }
  el.innerHTML = html;
  $("#vf-sev").onchange = (e) => { VULN_FILTER.sev = e.target.value; renderVulns(r); };
  $("#vf-conf").onchange = (e) => { VULN_FILTER.conf = e.target.value; renderVulns(r); };
  el.querySelectorAll(".vuln .vuln-head").forEach((h) => h.onclick = () => {
    const open = h.parentElement.classList.toggle("open");
    h.setAttribute("aria-expanded", open ? "true" : "false");
  });
}

// ---------------------------------------------------------------- live exec
function execChip(s) {
  const m = { running: "run", done: "ok", error: "bad", cancelled: "warn" };
  return `<span class="exec-st st-${m[s] || "muted"}">${esc(s)}</span>`;
}
const EXEC_UI = { scan: null, q: "", tool: "all", session: "all", paused: false, expanded: false, sig: "" };
function setTerminalExpanded(on) {
  const term = $("#term-shell");
  if (!term) return;
  EXEC_UI.expanded = !!on;
  term.classList.toggle("is-expanded", EXEC_UI.expanded);
  const btn = $("#term-expand");
  if (btn) {
    btn.innerHTML = svgIcon(EXEC_UI.expanded ? "collapse" : "expand");
    btn.setAttribute("aria-label", EXEC_UI.expanded ? "Exit full screen terminal" : "Expand terminal");
    btn.title = EXEC_UI.expanded ? "Exit full screen" : "Expand";
    btn.setAttribute("aria-pressed", EXEC_UI.expanded ? "true" : "false");
  }
}
function termRuns() {
  return (CUR && CUR.results && CUR.results.tool_runs) || [];
}
function termRunById(id) {
  return termRuns().find((x) => String(x.id) === String(id)) || null;
}
function highlightLine(text, q) {
  if (!q) return esc(text);
  const re = new RegExp(`(${q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")})`, "ig");
  return esc(text).replace(re, "<mark>$1</mark>");
}
function termOutputLines(t, q) {
  const raw = (t.stdout || "").replace(/\r\n/g, "\n").split("\n");
  if (raw.length && raw[raw.length - 1] === "") raw.pop();
  let lines = raw;
  if (q) lines = lines.filter((ln) => ln.toLowerCase().includes(q));
  const cap = q ? 600 : 2500;
  const truncated = lines.length > cap;
  if (truncated) lines = lines.slice(-cap);
  return { lines, truncated, total: raw.length };
}
function termRunMatches(t, q) {
  if (!q) return true;
  return [t.tool, t.cmd, t.status, t.stdout, t.stderr].join("\n").toLowerCase().includes(q);
}
function termVisibleRuns() {
  const runs = [...termRuns()].reverse();   // newest first
  return runs.filter((t) => {
    if (EXEC_UI.session !== "all" && String(t.id) !== EXEC_UI.session) return false;
    if (EXEC_UI.tool !== "all" && t.tool !== EXEC_UI.tool) return false;
    if (!termRunMatches(t, EXEC_UI.q)) return false;
    return true;
  });
}
function termRunText(t, q) {
  const lines = termOutputLines(t, q);
  const meta = [t.started, t.duration != null ? `${t.duration}s` : null,
    t.lines ? `${t.lines} line(s)` : null,
    (t.rc != null && t.status !== "running") ? `exit ${t.rc}` : null].filter(Boolean).join(" · ");
  const out = lines.lines.join("\n");
  const err = (t.stderr || "").trim();
  return [
    `# ${t.tool} (run ${t.id}) — ${t.status}`,
    meta ? `# ${meta}` : "",
    `$ ${t.cmd}`,
    "",
    out,
    err ? "\n[stderr]\n" + err : "",
  ].filter((x) => x !== "").join("\n");
}
function renderTerminalBody() {
  const body = $("#term-body"), view = $("#term-view");
  if (!body) return;
  const q = EXEC_UI.q.toLowerCase();
  const visible = termVisibleRuns();
  const idx = visible.findIndex((t) => String(t.id) === EXEC_UI.session);
  if (EXEC_UI.session !== "all" && idx === -1) {
    EXEC_UI.session = "all";
    return renderTerminalBody();
  }
  const prevTop = view ? view.scrollTop : 0;
  const atBottom = view ? (view.scrollHeight - view.scrollTop - view.clientHeight < 48) : true;
  if (!visible.length) {
    body.innerHTML = `<div class="term-empty">No command output matches ${q ? `“${esc(EXEC_UI.q)}”` : "the selected filter"}.</div>`;
  } else {
    body.innerHTML = visible.map((t) => {
      const filtered = termOutputLines(t, q);
      const all = termOutputLines(t, "");
      const cmdHit = q && (t.tool + " " + t.cmd + " " + t.status).toLowerCase().includes(q);
      const used = (q && !cmdHit) ? filtered : all;
      const shown = used.lines;
      const lineHtml = shown.map((ln) => `<span class="line">${highlightLine(ln, q)}</span>`).join("");
      const truncNote = used.truncated
        ? `<div class="term-note">Showing ${shown.length} recorded lines. Open the run download for the full captured text.</div>` : "";
      const err = (t.stderr || "").trim();
      const meta = [t.started, t.duration != null ? `${t.duration}s` : null,
        t.lines ? `${t.lines} line(s)` : null,
        (t.rc != null && t.status !== "running") ? `exit ${t.rc}` : null].filter(Boolean).join(" · ");
      return `<div class="term-run ${t.status === "running" ? "is-live" : ""}" data-run="${t.id}">
        <div class="term-run-head">${execChip(t.status)}<b>${esc(t.tool)}</b><span class="term-meta">${esc(meta)}</span>
          <div class="term-run-actions">
            <button class="icon-btn" type="button" data-copy-cmd="${t.id}" title="Copy command" aria-label="Copy command for ${esc(t.tool)}">${svgIcon("copy")}</button>
            <button class="icon-btn" type="button" data-copy-out="${t.id}" title="Copy output" aria-label="Copy output for ${esc(t.tool)}">${svgIcon("log")}</button>
            <button class="icon-btn" type="button" data-dl-run="${t.id}" title="Download this run" aria-label="Download output for ${esc(t.tool)}">${svgIcon("download")}</button>
          </div></div>
        <pre class="term-cmd"><span class="prompt">$</span> ${esc(t.cmd)}</pre>
        ${shown.length ? `<pre class="term-out">${lineHtml}</pre>` : `<pre class="term-out"><span class="line meta">${t.status === "running" ? "Waiting for output." : "No output recorded."}</span></pre>`}
        ${truncNote}
        ${err && t.status !== "done" ? `<pre class="term-out">${err.split("\n").map((ln) => `<span class="line err">${highlightLine(ln, q)}</span>`).join("")}</pre>` : ""}
      </div>`;
    }).join("");
  }
  const count = $("#term-count");
  if (count) count.textContent = `${visible.length} of ${termRuns().length} runs`;
  if (view) {
    if (!EXEC_UI.paused && atBottom) view.scrollTop = view.scrollHeight;
    else view.scrollTop = prevTop;
  }
}
function renderExec(r) {
  const el = $("#tab-exec");
  const runs = r.tool_runs || [];
  if (!runs.length) {
    EXEC_UI.scan = null;
    EXEC_UI.sig = "";
    el.innerHTML = `<div class="empty">${svgIcon("terminal")}<strong>No commands recorded</strong><p>External tool runs appear here while a scan executes. Docker toolbox tools (subfinder, httpx, katana, nuclei, dalfox) are recorded when their modules run.</p></div>`;
    return;
  }
  const scanKey = String(SCAN_ID || (CUR && CUR.scan_id) || "");
  let shell = $("#term-shell");
  if (!shell || EXEC_UI.scan !== scanKey) {
    EXEC_UI.scan = scanKey;
    EXEC_UI.sig = "";
    EXEC_UI.session = "all";
    EXEC_UI.tool = "all";
    el.innerHTML = `<div class="terminal" id="term-shell">
      <div class="term-top">
        <div class="term-title">${svgIcon("terminal")} Terminal <small>recorded tool runs for scan ${esc(scanKey)}</small></div>
        <div class="term-controls">
          <label class="term-search">${svgIcon("search")}<input id="term-q" type="search" placeholder="Search command or output" autocomplete="off" aria-label="Search terminal"></label>
          <button class="icon-btn" id="term-copy-all" type="button" title="Copy visible runs" aria-label="Copy visible runs">${svgIcon("copy")}</button>
          <button class="icon-btn" id="term-dl-all" type="button" title="Download visible runs" aria-label="Download visible runs">${svgIcon("download")}</button>
          <label class="term-autoscroll"><input type="checkbox" id="term-follow" checked> Follow</label>
          <button class="icon-btn" id="term-expand" type="button" title="Expand" aria-label="Expand terminal" aria-pressed="false">${svgIcon("expand")}</button>
        </div>
      </div>
      <div class="term-filterbar">
        <div class="term-sessions" id="term-sessions" aria-label="Command sessions"></div>
        <label class="term-toolfilter">tool <select id="term-tool" aria-label="Filter by tool"><option value="all">All tools</option></select></label>
        <span class="term-meta" id="term-count"></span>
      </div>
      <div class="term-view" id="term-view" tabindex="0"><div id="term-body"></div></div>
      <div class="term-note" id="term-foot">Output is captured from real tool runs. Long output is truncated by the recorder.</div>
    </div>`;
    shell = $("#term-shell");
    $("#term-q").addEventListener("input", (e) => { EXEC_UI.q = e.target.value.trim(); EXEC_UI.sig = ""; renderTerminalSessions(); renderTerminalBody(); });
    $("#term-tool").addEventListener("change", (e) => {
      EXEC_UI.tool = e.target.value;
      EXEC_UI.session = "all";
      EXEC_UI.sig = "";
      renderTerminalSessions();
      renderTerminalBody();
    });
    $("#term-follow").addEventListener("change", (e) => {
      EXEC_UI.paused = !e.target.checked;
      if (!EXEC_UI.paused) { const v = $("#term-view"); if (v) v.scrollTop = v.scrollHeight; }
    });
    $("#term-expand").addEventListener("click", () => setTerminalExpanded(!EXEC_UI.expanded));
    $("#term-sessions").addEventListener("click", (e) => {
      const b = e.target.closest("[data-run]");
      if (!b) return;
      EXEC_UI.session = b.dataset.run || "all";
      EXEC_UI.sig = "";
      renderTerminalSessions();
      renderTerminalBody();
    });
    el.addEventListener("click", (e) => {
      const cmd = e.target.closest("[data-copy-cmd]");
      const out = e.target.closest("[data-copy-out]");
      const dl = e.target.closest("[data-dl-run]");
      if (cmd) { const t = termRunById(cmd.dataset.copyCmd); if (t) copyText(t.cmd); }
      if (out) { const t = termRunById(out.dataset.copyOut); if (t) copyText(termRunText(t, EXEC_UI.q)); }
      if (dl) { const t = termRunById(dl.dataset.dlRun); if (t) downloadText(`run-${t.id}-${t.tool}.log`, termRunText(t, "")); }
    });
    $("#term-copy-all").addEventListener("click", () => {
      const text = termVisibleRuns().map((t) => termRunText(t, EXEC_UI.q)).join("\n\n");
      if (text) copyText(text, "Visible terminal output copied.");
      else toast("Nothing to copy with the current filters.", "info");
    });
    $("#term-dl-all").addEventListener("click", () => {
      const visible = termVisibleRuns();
      if (!visible.length) { toast("Nothing to download with the current filters.", "info"); return; }
      const text = `# Bountrex terminal — scan ${scanKey}\n\n` + visible.map((t) => termRunText(t, "")).join("\n\n");
      downloadText(`scan-${scanKey}-terminal.log`, text);
    });
  }
  const tools = Array.from(new Set(runs.map((t) => t.tool))).sort();
  const sel = $("#term-tool");
  if (sel) {
    const wanted = ["all", ...tools];
    sel.innerHTML = wanted.map((name) => `<option value="${esc(name)}">${name === "all" ? "All tools" : esc(name) + " (" + runs.filter((t) => t.tool === name).length + ")"}</option>`).join("");
    if (!wanted.includes(EXEC_UI.tool)) EXEC_UI.tool = "all";
    sel.value = EXEC_UI.tool;
  }
  if (EXEC_UI.session !== "all" && !termRunById(EXEC_UI.session)) EXEC_UI.session = "all";
  const sig = JSON.stringify([scanKey, runs.map((t) => [t.id, t.status, (t.stdout || "").length, (t.stderr || "").length, t.rc]), EXEC_UI.q, EXEC_UI.tool, EXEC_UI.session, EXEC_UI.paused]);
  if (sig === EXEC_UI.sig) return;
  EXEC_UI.sig = sig;
  renderTerminalSessions();
  renderTerminalBody();
}
function renderTerminalSessions() {
  const box = $("#term-sessions");
  if (!box) return;
  const runs = [...termRuns()].reverse();
  const visibleTools = EXEC_UI.tool;
  const visible = runs.filter((t) => visibleTools === "all" || t.tool === visibleTools);
  const tabs = [`<button class="term-tab ${EXEC_UI.session === "all" ? "is-active" : ""}" type="button" data-run="all" aria-pressed="${EXEC_UI.session === "all"}">
    <span class="dot"></span>All runs <span class="term-meta">${visible.length}</span></button>`];
  visible.forEach((t) => {
    const dot = t.status === "running" ? "run" : t.status === "done" ? "done" : t.status === "error" ? "bad" : "";
    tabs.push(`<button class="term-tab ${EXEC_UI.session === String(t.id) ? "is-active" : ""}" type="button" data-run="${t.id}" title="${esc(t.cmd)}" aria-pressed="${EXEC_UI.session === String(t.id)}">
      <span class="dot ${dot}"></span>#${t.id} ${esc(t.tool)}</button>`);
  });
  box.innerHTML = tabs.join("");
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
    <div><h2>Full bundle</h2><p class="muted small" style="margin:4px 0 0">Every report plus all findings &amp; inventory files, zipped.</p></div>
    <a class="btn big" href="${base}/bundle.zip">${svgIcon("download")} Download ZIP</a></div>`;

  html += `<div class="card"><h2>Report</h2><div class="expgrid">`
    + exp("report.pdf", "PDF report", "consultancy deliverable")
    + exp("report.html", "HTML report", "white-page, print-ready")
    + `<a class="exp" href="${base}/report.html?inline=1" target="_blank" rel="noopener"><b>Print / PDF</b><small>opens report → Ctrl/⌘+P → Save as PDF</small></a>`
    + exp("report.md", "Markdown", "evidence-driven text")
    + exp("report.json", "JSON", "full raw results")
    + `</div></div>`;

  if (a.total) {
    html += `<div class="card"><h2>Vulnerabilities <span class="muted">(${a.total})</span></h2><div class="expgrid">`
      + exp("findings.csv", "findings.csv", "severity · confidence · evidence")
      + exp("findings.json", "findings.json", "normalized + history")
      + `</div></div>`;
  }

  const invNames = [["asset", "Assets"], ["subdomain", "Subdomains"],
                    ["technology", "Technologies"], ["endpoint", "Endpoints"],
                    ["exposure", "Exposures"]];
  html += `<div class="card"><h2>Inventories</h2><div class="expgrid">`
    + invNames.map(([n, lab]) =>
        exp(`inventory/${n}.csv`, `${lab}.csv`, inv[n] != null ? `${inv[n]} row(s)` : "")).join("")
    + `</div></div>`;

  html += `<div class="card"><h2>Methodology</h2><div class="expgrid">`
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
  let html = `<div class="card"><h2>Recon checklist coverage <span class="muted small">${cl.covered_pct}% auto-covered of ${cl.total} items</span></h2>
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
    html += `<div class="card"><h2>${esc(phase.replace(/^\d+\s+/, ""))} <span class="muted small">${items.length} item${items.length === 1 ? "" : "s"}</span></h2><table class="findtable checktable"><thead><tr><th>#</th><th>Status</th><th>Task</th><th>Type</th><th>Evidence</th></tr></thead><tbody>` +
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
  let html = sevSummaryHTML(overviewSeverity(r)) + prioritiesHTML(r) + `<div class="statbar">
    <div class="stat"><b>${ips.length}</b><small>IP addresses</small></div>
    <div class="stat"><b>${subs.length}</b><small>subdomains</small></div>
    <div class="stat"><b>${ports}</b><small>open ports</small></div>
    <div class="stat"><b>${(r.http || []).length}</b><small>HTTP endpoints</small></div>
    <div class="stat"><b>${miss}</b><small>missing headers</small></div>
    <div class="stat"><b>${(r.duration || 0)}s</b><small>duration</small></div></div>`;

  html += card("Target overview", kv([["Target", r.target], ["Type", r.kind], ["Registered domain", r.registered_domain], ["Resolved IPs", ips], ["Workflow", r.workflow], ["Mode", r.active ? "Passive + Active" : "Passive only"], ["Started", r.started], ["Finished", r.finished]]));

  if (r.dns || r.whois) {
    let inner = "";
    if (r.dns && r.dns.records) inner += "<h2>DNS records</h2>" + kv(Object.entries(r.dns.records));
    if (r.dns && r.dns.email_security) { const e = r.dns.email_security; inner += "<h2>Email security</h2>" + kv([["SPF", e.spf || (e.has_spf ? "present" : "MISSING")], ["DMARC", e.dmarc || "MISSING"]]); }
    if (r.whois && r.whois.data) inner += "<h2>WHOIS</h2>" + kv(Object.entries(r.whois.data));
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
      inner += "<h2>" + esc(ip) + "</h2>" + kv([["Reverse DNS", info.reverse_dns || info.reverse], ["ASN", info.asn], ["Org", info.org], ["ISP", info.isp], ["Location", [info.city, info.region, info.country].filter(Boolean).join(", ")], ["Hosting", String(info.hosting)]]);
      const pl = (r.ports && r.ports[ip]) || [];
      if (pl.length) inner += '<table class="lst"><thead><tr><th>Port</th><th>Service</th><th>Banner</th></tr></thead><tbody>' +
        pl.map((p) => `<tr><td>${p.port}</td><td class="good">${esc(p.service)}</td><td class="muted">${esc(p.banner)}</td></tr>`).join("") + "</tbody></table>";
    }
    html += card("Network / hosting", inner);
  }
  if ((r.http || []).length) {
    let inner = "";
    for (const h of r.http) {
      if (h.error) { inner += "<h2>" + esc(h.url) + "</h2><p class='bad'>" + esc(h.error) + "</p>"; continue; }
      inner += "<h2>" + esc(h.url) + " → " + esc(h.status) + "</h2>";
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
      `<tr><td>${esc(d.label)}</td><td><code>${esc(d.query)}</code></td><td><a href="${esc(d.url)}" target="_blank" rel="noopener">search ${svgIcon("external")}</a></td></tr>`).join("") + "</tbody></table>")).join("");
}

function renderTraffic(tr) {
  const el = $("#tab-traffic");
  if (!tr.length) { el.innerHTML = '<div class="empty">No HTTP traffic captured yet.</div>'; return; }
  el.innerHTML = `<div class="card"><h2>HTTP history (${tr.length})</h2>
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
    html += `<div class="card"><h2>Phases</h2><div class="table-scroll"><table class="lst phases"><tbody>` +
      steps.map((s) => `<tr><td class="phase-status ${s.status === "error" ? "bad" : s.status === "done" ? "good" : s.status === "running" ? "warn" : "muted"}">${esc(s.status)}</td><td class="phase-name">${esc(s.name)}</td><td class="phase-detail muted">${esc(s.detail || "")}</td></tr>`).join("") + "</tbody></table></div></div>";
  }
  html += `<div class="card"><h2>Event log</h2><div class="logbox">` +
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
  const note = u.cost_note ? ` <span class="muted small">${esc(u.cost_note)}</span>` : "";
  return `<div class="usagebar">${bits}${note}</div>`;
}
function renderAI(r) {
  const el = $("#tab-ai");
  const ai = r.ai;
  if (!ai) { el.innerHTML = '<div class="empty">AI analysis not run for this scan.</div>'; return; }
  const pl = (CFG.providers[ai.provider] && CFG.providers[ai.provider].label) || ai.provider || "AI";
  const hdr = "AI analyst · " + esc(pl) + (ai.model ? " · " + esc(ai.model) : "");
  el.innerHTML = ai.markdown
    ? `<div class="card"><h2>${hdr}</h2>${usageBar(ai)}<div class="md">${md(ai.markdown)}</div></div>`
    : `<div class="card"><h2>${hdr}</h2>${usageBar(ai)}<p class="warn">${esc(ai.error || "not run")}</p></div>`;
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
    return `<li><a href="${esc(url)}" target="_blank" rel="noopener" title="${esc(url)}">${esc(url)}</a>${extra}</li>`;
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
      html += '<div class="card"><h2>Vulnerability test buckets</h2><p class="muted small">URLs grouped by likely bug class from their parameters (gf-style). Test only what you are authorized to.</p>';
      html += '<div class="buckets">';
      for (const k of keys) {
        html += `<details class="bucket"><summary>${esc(BUCKET_LABELS[k] || k)} <span class="badge">${cats[k].length}</span></summary>${urlList(cats[k])}</details>`;
      }
      html += "</div></div>";
    }
    if ((ui.admin_login || []).length)
      html += card("Admin / login pages (" + ui.admin_login.length + ")", urlList(ui.admin_login));
    if ((ui.js_files || []).length)
      html += card("JavaScript files (" + ui.js_files.length + ")", urlList(ui.js_files));
    const byExt = ui.by_extension || {};
    if (Object.keys(byExt).length) {
      let inner = "";
      for (const [ext, list] of Object.entries(byExt)) inner += `<details class="bucket"><summary>${esc(ext)} <span class="badge">${list.length}</span></summary>${urlList(list)}</details>`;
      html += '<div class="card"><h2>Interesting extensions</h2><div class="buckets">' + inner + "</div></div>";
    }
    if ((ui.alive || []).length) {
      html += '<div class="card"><h2>Alive URLs (' + ui.alive.length + ')</h2><table class="lst"><thead><tr><th>Status</th><th>URL</th><th>Type</th></tr></thead><tbody>' +
        ui.alive.slice(0, 300).map((a) => `<tr><td class="scode-${String(a.status)[0]}">${a.status}</td><td><a href="${esc(a.url)}" target="_blank" rel="noopener">${esc(a.url)}</a></td><td class="muted">${esc(a.content_type || "")}</td></tr>`).join("") +
        "</tbody></table></div>";
    }
  }

  if (hasContent) {
    const f = co.findings || [], sm = co.source_maps || [];
    html += `<div class="card"><h2>Content discovery <span class="muted small">${co.checked || 0} paths checked, curated and rate-limited</span></h2>`;
    if (f.length) {
      html += '<table class="findtable"><thead><tr><th>Severity</th><th>Category</th><th>Path</th><th>Confidence</th><th>Evidence</th></tr></thead><tbody>' +
        f.map((x) => `<tr><td>${sevChip(x.severity)}</td><td>${esc(x.category)}</td><td style="word-break:break-all"><a href="${esc(x.url)}" target="_blank" rel="noopener"><code>${esc(x.path)}</code></a></td><td class="muted small">${esc(x.confidence)}</td><td class="muted small">${esc(x.evidence)}</td></tr>`).join("") +
        "</tbody></table>";
    } else html += '<p class="muted small">No sensitive files matched the curated path set.</p>';
    if (sm.length) {
      html += `<h2>Exposed source maps (${sm.length})</h2>`;
      html += '<table class="findtable"><thead><tr><th>Severity</th><th>Source map</th><th>From JS</th></tr></thead><tbody>' +
        sm.map((x) => `<tr><td>${sevChip(x.severity || "medium")}</td><td style="word-break:break-all"><a href="${esc(x.map)}" target="_blank" rel="noopener"><code>${esc(x.map)}</code></a></td><td class="muted small" style="word-break:break-all">${esc(x.js)}</td></tr>`).join("") +
        "</tbody></table>";
    }
    html += "</div>";
  }

  if (hasParams) {
    const c = pm.counts || {};
    html += `<div class="card"><h2>Parameters <span class="muted small">${c.unique_params || 0} unique across ${c.endpoints || 0} endpoints</span></h2>`;
    html += '<p class="muted small">Aggregated from HTML forms, parameterised URLs and JS endpoints. No extra requests were sent.</p>';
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
    html += `<div class="card"><h2>JS analyzer <span class="muted small">${ja.files_scanned} files scanned${ja.ai_triaged ? " · AI-triaged" : ""}</span></h2>`;
    if (vlibs.length) {
      html += `<h2>Outdated libraries with known CVEs (${vlibs.length})</h2>`;
      html += '<table class="findtable"><thead><tr><th>Severity</th><th>Library</th><th>Version</th><th>Fixed in</th><th>Issue</th></tr></thead><tbody>' +
        vlibs.map((l) => `<tr><td>${sevChip(l.severity)}</td><td>${esc(l.library)}</td><td><code>${esc(l.version)}</code></td><td class="muted">&ge; ${esc(l.fixed_in)}</td><td class="muted small">${esc(l.note)}</td></tr>`).join("") +
        "</tbody></table>";
    }
    if (secrets.length) {
      const hi = secrets.filter((s) => s.severity === "critical" || s.severity === "high").length;
      html += `<h2>Potential secrets (${secrets.length}${hi ? ` · ${hi} high/critical` : ""}) <span class="muted small">verify before relying on them</span></h2>`;
      html += '<table class="findtable"><thead><tr><th>Severity</th><th>Type</th><th>Match</th><th>Source</th><th></th></tr></thead><tbody>' +
        secrets.map((s) => `<tr><td>${sevChip(s.severity || "medium")}</td><td>${esc(s.type)}${s.ai_note ? `<div class="muted small">${esc(s.ai_note)}</div>` : ""}</td><td><code>${esc((s.match || "").slice(0, 70))}</code></td><td class="muted"><a href="${esc(s.url)}" target="_blank" rel="noopener">source ${svgIcon("external")}</a></td><td>${s.lhf ? '<span class="lhf">LHF</span>' : ""}</td></tr>`).join("") +
        "</tbody></table>";
    } else html += '<p class="muted small">No secrets matched the high-signal patterns.</p>';
    if (tpls.length) {
      html += `<h2>nuclei re-validation templates (${tpls.length})</h2>`;
      html += `<p class="muted small">One template per JS file with secrets. Re-confirm each exposure; the template matches by type pattern and never stores the secret. Run: <code>nuclei -u &lt;source-url&gt; -t template.yaml</code></p>`;
      html += '<table class="findtable"><thead><tr><th>Severity</th><th>Template</th><th>Checks</th><th>Target</th><th></th></tr></thead><tbody>' +
        tpls.map((t) => `<tr><td>${sevChip(t.severity)}</td><td><code>${esc(t.id)}</code></td><td class="muted">${esc((t.types || []).join(", "))}</td><td class="muted" style="word-break:break-all">${esc(t.target)}</td><td><a class="btn small" download="${esc(t.id)}.yaml" href="data:text/yaml;charset=utf-8,${encodeURIComponent(t.yaml)}">download</a></td></tr>`).join("") +
        "</tbody></table>";
    }
    if (eps.length) html += `<details class="bucket" style="margin-top:12px"><summary>Extracted endpoints / paths <span class="badge">${eps.length}</span></summary>${urlList(eps)}</details>`;
    if ((ja.per_file || []).length)
      html += '<h2>Per file</h2><table class="lst"><thead><tr><th>JS file</th><th>Secrets</th><th>Endpoints</th></tr></thead><tbody>' +
        ja.per_file.slice(0, 60).map((f) => `<tr><td>${esc(f.url)}</td><td>${f.secret_count}</td><td>${f.endpoint_count}</td></tr>`).join("") + "</tbody></table>";
    html += "</div>";
  }

  if (r.oob && (r.oob.probes_sent != null)) {
    const o = r.oob, hits = o.interactions || [];
    html += `<div class="card"><h2>Out-of-band (OOB) testing</h2>` +
      kv([["Payload domain", o.payload_domain], ["Probes sent", o.probes_sent], ["Injection points", o.targets]]);
    if (hits.length) {
      html += `<h2 class="bad">${hits.length} OOB interactions <span class="muted small">the target called back</span></h2>` +
        '<table class="lst"><thead><tr><th>Vector</th><th>Where</th><th>Protocol</th><th>Remote</th><th>Origin URL</th></tr></thead><tbody>' +
        hits.map((h) => `<tr><td class="bad">${esc(h.vector)}</td><td>${esc(h.where || "")}</td><td>${esc(h.protocol || "")}</td><td class="muted">${esc(h.remote_address || "")}</td><td class="muted">${esc(h.origin_url || "")}</td></tr>`).join("") +
        "</tbody></table>";
    } else html += '<p class="muted small">No callbacks received in the wait window. Blind SSRF or SQLi is not confirmed, and not necessarily absent.</p>';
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
    html += `<div class="card"><h2>Search-engine OSINT <span class="muted small">${esc(sr.engine || "search")} · ${sr.total_results || 0} results</span></h2><div class="buckets">${inner}</div></div>`;
  }
  el.innerHTML = html || '<div class="empty">No URL intel.</div>';
}

// --------------------------------------------------- per-scan Docker tool output
let SCAN_TOOLS_HTML = "";
function renderScanTools(r) {
  const t = r.tools || {};
  let html = "";
  if ((t.httpx || []).length) {
    html += '<div class="card"><h2>httpx <span class="muted small">live hosts (' + t.httpx.length + ')</span></h2><table class="lst"><thead><tr><th>Status</th><th>URL</th><th>Title</th><th>Tech</th></tr></thead><tbody>' +
      t.httpx.slice(0, 300).map((h) => `<tr><td class="scode-${String(h.status_code || h.status || "x")[0]}">${esc(h.status_code || h.status || "")}</td><td>${esc(h.url || h.input || "")}</td><td class="muted">${esc(h.title || "")}</td><td class="muted">${esc((h.tech || h.technologies || []).join(", "))}</td></tr>`).join("") +
      "</tbody></table></div>";
  }
  if ((t.nuclei || []).length) {
    html += '<div class="card"><h2>nuclei <span class="muted small">findings (' + t.nuclei.length + ')</span></h2><table class="lst"><thead><tr><th>Severity</th><th>Template</th><th>Matched</th></tr></thead><tbody>' +
      t.nuclei.slice(0, 300).map((n) => { const info = n.info || {}; const sev = info.severity || "info"; return `<tr><td class="sev-${esc(sev)}">${esc(sev)}</td><td>${esc(info.name || n["template-id"] || n.templateID || "")}</td><td class="muted">${esc(n["matched-at"] || n.host || "")}</td></tr>`; }).join("") +
      "</tbody></table></div>";
  }
  if ((t.dalfox || []).length) {
    html += '<div class="card"><h2>dalfox <span class="muted small">XSS findings (' + t.dalfox.length + ')</span></h2><table class="lst"><thead><tr><th>Type</th><th>Severity</th><th>Param</th><th>URL / PoC</th></tr></thead><tbody>' +
      t.dalfox.slice(0, 200).map((d) => `<tr><td>${esc(d.type || "")}</td><td class="sev-${esc((d.severity || "medium").toLowerCase())}">${esc(d.severity || "")}</td><td>${esc(d.param || "")}</td><td class="muted" style="word-break:break-all">${esc(d.data || d.poc || d.evidence || "")}</td></tr>`).join("") +
      "</tbody></table></div>";
  }
  if (t.katana && (t.katana.urls || []).length)
    html += card("katana · crawled URLs (" + t.katana.urls.length + ")", urlList(t.katana.urls));
  if (t.subcracker)
    html += card("subcracker · exit " + (t.subcracker.rc == null ? "?" : t.subcracker.rc),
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
  let html = `<div class="card"><h2>${svgIcon("database")} Docker toolbox</h2><table class="kv">` +
    strow("Docker available", yn(st.docker)) + strow("Image built", yn(st.image)) +
    strow("Container running", yn(st.container)) +
    strow("Compose file", `<code>${esc(st.compose_file || "")}</code>`) +
    strow("Last action", esc((st.last && st.last.reason) || "none")) + "</table>";
  if (!st.docker) html += '<p class="warn small">Docker is not available on this host. Native modules still run; the Docker tools (subfinder, httpx, katana, nuclei, subcracker) skip until Docker is installed and running.</p>';
  else if (!st.image) html += '<p class="warn small">Image not built yet. Build it once (takes a few minutes): <code>docker compose -f docker/docker-compose.yml build</code></p>';
  else if (!st.container) html += '<p class="muted small">Image is built. Start the toolbox below, or it auto-starts with the app.</p>';
  html += `<div class="runbar"><button class="btn ghost small" id="tools-up">${svgIcon("play")} Start toolbox</button> <button class="btn ghost small" id="tools-build">${svgIcon("refresh")} Build and start (slow)</button> <span id="tools-msg" class="muted small"></span></div></div>`;

  // toolchain registry + health-check
  html += `<div class="card"><h2>${svgIcon("wrench")} Toolchain registry and health</h2>`
    + '<p class="muted small">The toolbox ships a fixed set of recon CLIs. A health-check probes each one inside the container for its installed version.</p>'
    + `<div class="runbar"><button class="btn ghost small" id="tools-health-btn">${svgIcon("scan")} Run health-check</button> <span id="tools-health-msg" class="muted small"></span></div>`
    + '<div id="tools-health"></div></div>';

  // learned methodology
  const pb = me.playbook || [];
  const runCount = me.runs || 0;
  html += `<div class="card"><h2>${svgIcon("spark")} Learned methodology <span class="muted small">trained over ${runCount} scan${runCount === 1 ? "" : "s"}</span></h2>`;
  if (!pb.length) html += '<p class="muted">No methodology yet. After a few scans the tool ranks which modules produce results and replays them first.</p>';
  else {
    html += '<table class="lst"><thead><tr><th>#</th><th>Module</th><th>Yield</th><th>Hits/Runs</th><th>Note</th></tr></thead><tbody>' +
      pb.map((p) => `<tr><td>${p.step}</td><td><b>${esc(p.module)}</b></td><td>${Math.round((p.yield_rate || 0) * 100)}%</td><td class="muted">${p.hits}/${p.runs}</td><td class="muted">${esc(p.note || "")}</td></tr>`).join("") +
      "</tbody></table>";
  }
  const sig = me.signals || {};
  const sigCard = (title, obj) => {
    const keys = Object.keys(obj || {});
    if (!keys.length) return "";
    return `<h3>${esc(title)}</h3><div>` + keys.map((k) => `<span class="tag">${esc(k)} <b>${obj[k]}</b></span>`).join("") + "</div>";
  };
  const sc = sigCard("Common open ports", sig.common_ports) + sigCard("Common technologies", sig.common_tech) + sigCard("Vuln-param classes seen", sig.vuln_param_classes);
  if (sc) html += "<hr>" + sc;
  html += "</div>";

  // per-scan Docker tool output (from the scan currently shown)
  if (SCAN_TOOLS_HTML) html += '<h3 class="card-sep">Docker tool output · current scan</h3>' + SCAN_TOOLS_HTML;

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
    installed: ["good", "installed"], missing: ["bad", "missing"],
    error: ["warn", "error"], unknown: ["muted", "unknown"],
  };
  const [cls, lbl] = m[s] || ["muted", s];
  return `<span class="${cls}" style="font-weight:600">${esc(lbl)}</span>`;
}
async function runToolHealth() {
  const box = $("#tools-health"), msg = $("#tools-health-msg");
  if (!box) return;
  msg.textContent = "checking..."; box.innerHTML = "";
  let h;
  // Live probe. Never serve a stale result from the browser cache.
  try { h = await (await fetch("/api/tools/health?t=" + Date.now(), { cache: "no-store" })).json(); }
  catch { msg.textContent = "request failed"; return; }
  TOOLS_CACHE = h;
  const c = h.counts || {};
  if (!h.container) {
    msg.textContent = "toolbox not running. Start it above, then re-check.";
  } else {
    const parts = [`${c.installed || 0}/${c.total || 0} installed`];
    if (c.missing) parts.push(`${c.missing} missing`);
    if (c.error) parts.push(`${c.error} error`);
    msg.textContent = parts.join(" · ");
  }
  const rows = (h.tools || []).map((t) => `<tr>
    <td><b>${esc(t.name)}</b>${t.docs ? ` <a href="${esc(t.docs)}" target="_blank" rel="noopener" class="muted small" title="Documentation">${svgIcon("external")}</a>` : ""}</td>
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
  if (!PROJECT) { el.innerHTML = `<div class="empty">${svgIcon("network")}<strong>No project selected</strong><p>Choose a project to run network scans.</p></div>`; return; }
  const profs = CFG.nmap_profiles || [];
  const opts = profs.map((p) => `<option value="${esc(p.id)}"${p.id === "standard" ? " selected" : ""}>${esc(p.label)}${p.intrusive ? " (intrusive)" : ""}</option>`).join("");
  el.innerHTML = `
    <div id="net-viz"></div>
    <div class="card"><h2>${svgIcon("globe")} Network scan <span class="muted small">nmap</span></h2>
      <div class="netform">
        <label>Target <span class="muted">IP, IPv6, CIDR or hostname</span>
          <input id="net-target" placeholder="192.0.2.10   ·   192.0.2.0/24   ·   host.example.com"></label>
        <div class="netrow">
          <label>Profile <select id="net-profile">${opts}</select></label>
          <label>Ports <input id="net-ports" placeholder="80,443,8000-8100"></label>
        </div>
        <label id="net-custom-wrap" class="hidden">Custom nmap arguments <input id="net-custom" placeholder="-sV -T2 --script http-title"></label>
        <div class="netrow">
          <label class="chk"><input type="checkbox" id="net-allowpriv"> Include private and internal ranges</label>
          <label class="chk"><input type="checkbox" id="net-skipping"> Skip host discovery (-Pn)</label>
        </div>
        <p class="muted small" style="margin:0">Only include private ranges you are authorized to test.</p>
        <div id="net-profdesc" class="muted small"></div>
        <div class="runbar">
          <button class="btn primary" id="net-run">${svgIcon("play")} Run network scan</button>
          <button class="btn stop" id="net-stop" disabled>${svgIcon("stop")} Stop</button>
          <span id="net-msg" class="muted small"></span>
        </div>
        <p class="warn small">Active network scanning sends packets to the target. Only scan systems you are explicitly authorized to test. Profiles marked intrusive can disrupt some services.</p>
      </div>
    </div>
    <div class="card" id="net-nse-card">
      <h2>NSE scripts <span class="muted small">Nmap Scripting Engine, optional</span>
        <button class="btn ghost small" id="net-nse-toggle" type="button">Browse scripts</button></h2>
      <div id="net-nse-sel" class="nse-sel"></div>
      <div id="net-nse-body" class="hidden"></div>
      <div id="net-nse-confirm"></div>
    </div>
    <div id="net-arp"></div>
    <div id="net-live"></div>
    <div id="net-results"></div>
    <div class="card"><h2>Network inventory <span class="muted small" id="net-invcount"></span>
      <a class="btn ghost small" id="net-export" href="/api/projects/${PROJECT}/network.csv">${svgIcon("download")} CSV</a></h2>
      <input id="net-filter" class="netfilter" placeholder="Filter by IP, host, service or OS" aria-label="Filter network inventory">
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
  let html = '<div class="card"><h2>Live command</h2>';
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
  if (res.error && !hosts.length) { el.innerHTML = `<div class="card"><h2>Scan result</h2><p class="bad">${esc(res.error)}</p></div>`; return; }
  const hasScripts = nseScriptsOf(res).length > 0;
  let html = `<div class="card"><h2>Scan result <span class="muted small">${esc(res.command || "")}</span>` +
    (hasScripts ? ` <button class="btn ghost small" id="net-nse-export" type="button">${svgIcon("download")} NSE results</button>` : "") + "</h2>";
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
  if (fs.length) html += '<h3>Findings</h3><div class="vulnlist">' + fs.map(vulnRow).join("") + "</div>";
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
  if (!rows.length) { el.innerHTML = `<div class="empty">${svgIcon("network")}<strong>No network assets</strong><p>Run a scan above to populate the inventory.</p></div>`; return; }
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

  el.innerHTML = `<div class="card"><h2>Network overview <span class="muted small">— ${assets.length} host${assets.length != 1 ? "s" : ""} across ${subnets.length} subnet${subnets.length != 1 ? "s" : ""}</span></h2>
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
    `<button type="button" class="nse-cat${NET_SEL.has(c.name) ? " on" : ""}${c.aggressive ? " aggr" : ""}" data-tok="${esc(c.name)}">${esc(c.name)} <span class="muted">${c.count}</span>${c.aggressive ? " intrusive" : ""}</button>`).join("");
  body.innerHTML = `<p class="muted small">${inv.total} scripts installed. Pick whole categories, or search for specific scripts. Categories and scripts marked intrusive require explicit confirmation before they run.</p>
    <div class="nse-cats">${cats}</div>
    <input id="nse-search" class="netfilter" placeholder="Search scripts by name or service (http-title, smb, ssl)" aria-label="Search NSE scripts">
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
      <button type="button" class="nse-pick" data-tok="${esc(s.name)}">${NET_SEL.has(s.name) ? svgIcon("check") + " " : "+ "}${esc(s.name)}</button>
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
    el.innerHTML = '<span class="muted small">No scripts selected. The scan runs without NSE.</span>';
    if (cf) cf.innerHTML = ""; return;
  }
  el.innerHTML = '<span class="muted small">Selected:</span> ' + toks.map((t) =>
    `<span class="nse-chip${nseTokenAggressive(t) ? " aggr" : ""}">${esc(t)}${nseTokenAggressive(t) ? " · intrusive" : ""} <button type="button" data-rm="${esc(t)}" aria-label="Remove ${esc(t)}">${svgIcon("x")}</button></span>`).join("");
  el.querySelectorAll("[data-rm]").forEach((b) => { b.onclick = () => toggleNseToken(b.dataset.rm); });
  const aggr = toks.some(nseTokenAggressive);
  if (cf) cf.innerHTML = aggr
    ? '<label class="chk aggr-confirm"><input type="checkbox" id="net-nse-ok"> I am authorized to run <b>intrusive</b> NSE scripts against this target.</label>'
    : "";
}

// ---- local network / ARP discovery ----
async function loadLocalNet() {
  const el = $("#net-arp"); if (!el) return;
  el.innerHTML = '<div class="card"><h2>Local network <span class="muted small">— ARP discovery</span></h2><div class="muted small">Checking toolbox network capabilities…</div></div>';
  let caps = {}; try { caps = await (await fetch("/api/network/localnet")).json(); } catch { }
  NET_CAPS = caps;
  renderLocalNet(caps);
}
function renderLocalNet(caps) {
  const el = $("#net-arp"); if (!el) return;
  if (!caps.available) {
    el.innerHTML = `<div class="card"><h2>Local network <span class="muted small">— ARP discovery</span></h2><p class="muted">${esc(caps.note || caps.error || "Toolbox not available.")}</p></div>`;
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
  el.innerHTML = `<div class="card"><h2>Local network <span class="muted small">— ARP discovery (layer 2)</span></h2>
    <table class="kvtbl cap-tbl"><tbody>${rows.map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(v)}</td></tr>`).join("")}</tbody></table>
    ${limits ? `<div class="limit ${scopeClass}"><b>Scope &amp; limitations</b><ul>${limits}</ul></div>` : ""}
    <div class="netrow">
      <label>Subnet <span class="muted">(ARP sweep)</span><input id="net-arp-subnet" value="${def}" placeholder="${def || "172.18.0.0/24"}"></label>
      <div class="runbar" style="align-self:end">
        <button class="btn primary" id="net-arp-run"${caps.can_arp ? "" : " disabled"}>${svgIcon("play")} ARP discovery</button>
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
  if (res.error && !hosts.length) { el.innerHTML = `<div class="card"><h2>ARP discovery</h2><p class="bad">${esc(res.error)}</p></div>`; return; }
  let html = `<div class="card"><h2>ARP discovery <span class="muted small">${esc(res.command || "")}</span></h2>
    <p class="warn small"><b>Scope:</b> ${esc(res.scope_label || "")} — ${esc(res.note || "")}</p>`;
  if ((res.limitations || []).length) html += `<div class="limit warn"><ul>${res.limitations.map((l) => `<li>${esc(l)}</li>`).join("")}</ul></div>`;
  if (!hosts.length) html += '<p class="muted">No hosts responded to ARP on this network.</p>';
  else html += '<table class="lst"><thead><tr><th>IP</th><th>MAC</th><th>Vendor</th><th>Hostname</th></tr></thead><tbody>' +
    hosts.map((h) => `<tr><td><b>${esc(h.ip || h.ipv6)}</b></td><td class="small">${esc(h.mac || "")}</td><td class="small">${esc(h.vendor || "")}</td><td class="small">${esc((h.hostnames || []).map((n) => n.name).join(", "))}</td></tr>`).join("") + '</tbody></table>';
  if (res.inventory) html += `<p class="muted small">Inventory updated: ${res.inventory.added} new, ${res.inventory.updated} updated.</p>`;
  el.innerHTML = html + "</div>";
}

$("#auth-form").addEventListener("submit", submitAuth);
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

async function loadAutonomousTab() {
  const el = $("#tab-autonomous");
  if (!el) return;
  if (!PROJECT) {
    el.innerHTML = `<div class="empty">${svgIcon("spark")}<strong>No project selected</strong><p>Select or create a project in the sidebar to run an autonomous assessment.</p></div>`;
    return;
  }
  if (!$("#auto-shell")) {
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
  await pollAutonomousOnce();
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
