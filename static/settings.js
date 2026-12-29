/* Bountrex — Settings panel.
   Loaded after app.js; reuses its globals ($, esc, applyTheme, applyAccent, CSRF
   via the wrapped fetch). Defines the global openSettings(). */
"use strict";

let SETT = null;          // last-loaded {settings, integrations, is_admin, themes}
let SETT_SECTION = "appearance";

async function sapi(method, url, body) {
  const o = { method };
  if (body !== undefined) { o.headers = { "Content-Type": "application/json" }; o.body = JSON.stringify(body); }
  const r = await fetch(url, o);
  let d = {}; try { d = await r.json(); } catch {}
  return { ok: r.ok, status: r.status, data: d };
}

async function openSettings(section) {
  const res = await sapi("GET", "/api/settings");
  if (!res.ok) return;
  SETT = res.data;
  if (section) SETT_SECTION = section;
  const admin = SETT.is_admin;
  const navs = [
    ["appearance", "Appearance", "moon"],
    ["ai", "AI provider", "spark"],
    ["scan", "Scan defaults", "scan"],
    ["integrations", "Integrations", "database", admin],
    ["account", "Account and security", "lock"],
    ["users", "Users", "user", admin],
    ["about", "About and shortcuts", "info"],
  ].filter(([, , , show]) => show !== false);
  const w = $("#settingswrap");
  w.innerHTML = `
    <div class="settings-card" role="dialog" aria-modal="true" aria-labelledby="set-title">
      <div class="settings-head">
        <h2 id="set-title">Settings</h2>
        <button class="icon-btn" id="set-close" type="button" title="Close settings" aria-label="Close settings">${svgIcon("x")}</button>
      </div>
      <div class="settings-body">
        <nav class="settings-nav" aria-label="Settings sections">${navs.map(([k, l, icon]) =>
          `<button type="button" data-sec="${k}">${svgIcon(icon)}<span>${esc(l)}</span></button>`).join("")}</nav>
        <div class="settings-pane" id="set-pane"></div>
      </div>
    </div>`;
  w.classList.remove("hidden");
  Settings.lastFocus = document.activeElement;
  $("#set-close").onclick = closeSettings;
  w.onclick = (e) => { if (e.target === w) closeSettings(); };
  w.querySelectorAll(".settings-nav button").forEach((b) =>
    b.onclick = () => { SETT_SECTION = b.dataset.sec; renderSection(); });
  if (!navs.find(([k]) => k === SETT_SECTION)) SETT_SECTION = "appearance";
  renderSection();
  const active = w.querySelector(".settings-nav button.active") || $("#set-close");
  if (active) active.focus();
}

const Settings = { lastFocus: null };
function closeSettings() {
  $("#settingswrap").classList.add("hidden");
  if (Settings.lastFocus && document.contains(Settings.lastFocus)) Settings.lastFocus.focus();
  Settings.lastFocus = null;
}
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !$("#settingswrap").classList.contains("hidden")) closeSettings();
});

function renderSection() {
  $all(".settings-nav button").forEach((b) => {
    const on = b.dataset.sec === SETT_SECTION;
    b.classList.toggle("active", on);
    if (on) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  });
  const fns = { appearance: secAppearance, ai: secAI, scan: secScan,
                integrations: secIntegrations, account: secAccount, users: secUsers, about: secAbout };
  (fns[SETT_SECTION] || secAppearance)();
}
function $all(s) { return Array.from(document.querySelectorAll(s)); }
function pane(html) {
  $("#set-pane").innerHTML = html;
  if (typeof scheduleTableEnhance === "function") scheduleTableEnhance();
}
function note(id, msg, bad) { const e = $(id); if (e) { e.textContent = msg; e.className = "set-note small " + (bad ? "warn" : "ok"); } }

// ------------------------------------------------------------- Appearance
function secAppearance() {
  const cur = document.documentElement.dataset.theme || "backtrack";
  const names = (typeof THEME_NAMES !== "undefined") ? THEME_NAMES : {};
  const accent = localStorage.getItem("rm-accent") ||
    getComputedStyle(document.documentElement).getPropertyValue("--accent").trim() || "#cf353d";
  const order = ["backtrack", "dark", "light"];
  const themes = (SETT.themes || order).slice().sort((a, b) => order.indexOf(a) - order.indexOf(b));
  pane(`<h2>Appearance</h2>
    <p class="muted small">The interface uses three themes. BackTrack is the default: charcoal surfaces with a restrained red accent.</p>
    <label>Theme</label>
    <div class="themebtns" role="group" aria-label="Theme">${themes.map((t) =>
      `<button type="button" class="themeopt${t === cur ? " active" : ""}" data-t="${t}" aria-pressed="${t === cur}">${esc(names[t] || t)}</button>`).join("")}</div>
    <label style="margin-top:14px">Accent color <span class="muted small">overrides the theme accent</span></label>
    <div class="row">
      <input type="color" id="set-accent" value="${esc(accent)}" aria-label="Accent color">
      <button class="btn ghost small" id="set-accent-reset" type="button">Reset</button>
    </div>
    <p class="muted small" style="margin-top:12px">Theme and accent are saved in this browser and as the server default for new sessions.</p>
    <div id="set-appearance-note" class="set-note small" role="status"></div>`);
  $all(".themeopt").forEach((b) => b.onclick = async () => {
    applyTheme(b.dataset.t); secAppearance(); await saveSettings({ theme: b.dataset.t });
    note("#set-appearance-note", "Theme saved.");
  });
  $("#set-accent").oninput = async (e) => { applyAccent(e.target.value); await saveSettings({ accent: e.target.value }); note("#set-appearance-note", "Accent saved."); };
  $("#set-accent-reset").onclick = async () => { applyAccent(""); await saveSettings({ accent: "" }); secAppearance(); note("#set-appearance-note", "Accent reset."); };
}

// --------------------------------------------------------------------- AI
function secAI() {
  const s = SETT.settings, provs = (CFG && CFG.providers) || {};
  const opt = (val) => ([k, p]) =>
    `<option value="${k}" ${k === val ? "selected" : ""}>${esc(p.label || k)}</option>`;
  const provOpts = (val, allowInherit) => {
    const entries = Object.entries(provs);
    const cli = entries.filter(([, p]) => p.transport === "cli");
    const api = entries.filter(([, p]) => p.transport !== "cli");
    let out = allowInherit ? `<option value="" ${!val ? "selected" : ""}>Inherit default provider</option>` : "";
    if (api.length) out += `<optgroup label="API providers (key required)">${api.map(opt(val)).join("")}</optgroup>`;
    if (cli.length) out += `<optgroup label="Coding-agent CLIs · no API key">${cli.map(opt(val)).join("")}</optgroup>`;
    return out;
  };
  pane(`<h2>AI Configuration</h2>
    <label class="chk"><input type="checkbox" id="set-ai-enabled" ${s.ai_enabled ? "checked" : ""}> Enable AI analysis</label>
    <label style="margin-top:12px">Default provider</label>
    <select id="set-ai-provider">${provOpts(s.default_provider, false)}</select>
    <p class="muted small" style="margin-top:6px">Coding-agent CLIs (Claude Code, Codex, OpenCode) run as the reasoning brain through the local CLI's own sign-in — no API key needed. For Claude Code set the model to <code>sonnet</code>, <code>opus</code> or <code>haiku</code>.</p>
    <label style="margin-top:12px">Default model <span class="muted small">? blank uses the provider default</span></label>
    <input id="set-ai-model" value="${esc(s.default_model || "")}" placeholder="provider default">
    <h3 style="margin-top:18px">Autonomous Agent Model Roles</h3>
    <p class="muted small">Optional role overrides. Leave blank to reuse the default provider and model.</p>
    <div class="row" style="margin-top:8px">
      <div><label>Planner provider</label><select id="set-plan-prov">${provOpts(s.planner_provider || "", true)}</select></div>
      <div><label>Planner model</label><input id="set-plan-model" value="${esc(s.planner_model || "")}" placeholder="inherit default"></div>
    </div>
    <div class="row" style="margin-top:8px">
      <div><label>Analysis provider</label><select id="set-an-prov">${provOpts(s.analysis_provider || "", true)}</select></div>
      <div><label>Analysis model</label><input id="set-an-model" value="${esc(s.analysis_model || "")}" placeholder="inherit default"></div>
    </div>
    <div class="row" style="margin-top:8px">
      <div><label>Classifier provider</label><select id="set-cl-prov">${provOpts(s.classifier_provider || "", true)}</select></div>
      <div><label>Classifier model</label><input id="set-cl-model" value="${esc(s.classifier_model || "")}" placeholder="inherit default"></div>
    </div>
    <label class="chk" style="margin-top:12px"><input type="checkbox" id="set-auto-approve" ${s.autonomous_approval_required !== false ? "checked" : ""}> Require operator approval before intrusive autonomous validation</label>
    <button class="btn primary small" id="set-ai-save" style="margin-top:14px">Save</button>
    <div id="set-ai-note" class="set-note small"></div>
    <p class="muted small" style="margin-top:10px">Provider API keys are configured under <b>API Integrations</b>.</p>`);
  $("#set-ai-save").onclick = async () => {
    await saveSettings({
      ai_enabled: $("#set-ai-enabled").checked,
      default_provider: $("#set-ai-provider").value,
      default_model: $("#set-ai-model").value.trim(),
      planner_provider: $("#set-plan-prov").value,
      planner_model: $("#set-plan-model").value.trim(),
      analysis_provider: $("#set-an-prov").value,
      analysis_model: $("#set-an-model").value.trim(),
      classifier_provider: $("#set-cl-prov").value,
      classifier_model: $("#set-cl-model").value.trim(),
      autonomous_approval_required: $("#set-auto-approve").checked,
    });
    note("#set-ai-note", "AI & autonomous role settings saved.");
  };
}

// ------------------------------------------------------------------- Scan
function secScan() {
  const s = SETT.settings;
  pane(`<h2>Scan Configuration</h2>
    <div class="row">
      <div><label>Default request rate (/s)</label><input type="number" id="set-rate" min="1" max="20" value="${esc(s.default_rate || 2)}"></div>
      <div><label>Default timeout (s)</label><input type="number" id="set-timeout" min="2" max="60" value="${esc(s.default_timeout || 8)}"></div>
    </div>
    <button class="btn primary small" id="set-scan-save" style="margin-top:14px">Save</button>
    <div id="set-scan-note" class="set-note small"></div>
    <p class="muted small" style="margin-top:10px">Applied to new scans after reload.</p>`);
  $("#set-scan-save").onclick = async () => {
    await saveSettings({ default_rate: parseInt($("#set-rate").value) || 2,
      default_timeout: parseInt($("#set-timeout").value) || 8 });
    note("#set-scan-note", "Scan defaults saved.");
  };
}

// ----------------------------------------------------------- Integrations
function secIntegrations() {
  const items = SETT.integrations || [];
  pane(`<h2>API Integrations</h2>
    <p class="muted small">Keys are encrypted at rest. Add a HackerOne API username and token, or a Bugcrowd Hacker API token, to import engagement scope. Only a masked hint is shown.</p>
    <div class="intg-list">${items.map(intgRow).join("")}</div>`);
  items.forEach((it) => bindIntg(it.name));
}
function intgRow(it) {
  return `<div class="intg" data-name="${it.name}">
    <div class="intg-top">
      <div><b>${esc(it.label)}</b> <span class="muted small">${esc(it.kind)}</span>
        ${it.has_key ? `<span class="pill ok">key ${esc(it.key_hint)}</span>` : `<span class="pill">no key</span>`}
        ${it.last_status ? `<span class="muted small">· ${esc(it.last_status)}</span>` : ""}</div>
      <label class="chk"><input type="checkbox" class="intg-en" ${it.enabled ? "checked" : ""}> enabled</label>
    </div>
    <div class="intg-fields">
      <input type="password" class="intg-key" aria-label="${esc(it.name || "Integration")} API key" placeholder="${it.has_key ? "replace key…" : esc(it.key_label || "API key")}" autocomplete="off">
      ${it.needs_secret ? `<input type="password" class="intg-secret" aria-label="${esc(it.name || "Integration")} API secret" placeholder="${esc(it.secret_label || "API secret")}" autocomplete="off">` : ""}
      <input class="intg-base" aria-label="${esc(it.name || "Integration")} base URL" placeholder="base URL" value="${esc(it.base_url || "")}">
    </div>
    <div class="intg-actions">
      <button class="btn primary small intg-save">Save</button>
      <button class="btn ghost small intg-test">Test</button>
      ${it.has_key ? `<button class="btn ghost small intg-clear">Clear key</button>` : ""}
      <span class="set-note small intg-note"></span>
    </div>
  </div>`;
}
function bindIntg(name) {
  const root = document.querySelector(`.intg[data-name="${name}"]`);
  if (!root) return;
  const n = (msg, bad) => { const e = root.querySelector(".intg-note"); e.textContent = msg; e.className = "set-note small intg-note " + (bad ? "warn" : "ok"); };
  root.querySelector(".intg-save").onclick = async () => {
    const body = { base_url: root.querySelector(".intg-base").value.trim(),
                   enabled: root.querySelector(".intg-en").checked };
    const k = root.querySelector(".intg-key").value;
    if (k) body.key = k;
    const sec = root.querySelector(".intg-secret");
    if (sec && sec.value) body.secret = sec.value;
    const r = await sapi("POST", `/api/integrations/${name}`, body);
    if (!r.ok) return n(r.data.error || "Save failed.", true);
    SETT.integrations = r.data.integrations; n("Saved."); secIntegrations();
  };
  root.querySelector(".intg-test").onclick = async () => {
    n("Testing…");
    const r = await sapi("POST", `/api/integrations/${name}/test`);
    n((r.data.ok ? "OK: " : "Failed: ") + (r.data.detail || ""), !r.data.ok);
  };
  const clr = root.querySelector(".intg-clear");
  if (clr) clr.onclick = async () => {
    const r = await sapi("POST", `/api/integrations/${name}`, { key: "" });
    if (r.ok) { SETT.integrations = r.data.integrations; secIntegrations(); }
  };
  root.querySelector(".intg-en").onchange = async () => {
    await sapi("POST", `/api/integrations/${name}`, { enabled: root.querySelector(".intg-en").checked });
  };
}

// -------------------------------------------------------- Account & Security
function secAccount() {
  pane(`<h2>Account &amp; Security</h2>
    <h2>Change password</h2>
    <label>Current password</label><input type="password" id="set-cur" autocomplete="current-password">
    <label>New password</label><input type="password" id="set-new" autocomplete="new-password">
    <label>Confirm new password</label><input type="password" id="set-new2" autocomplete="new-password">
    <button class="btn primary small" id="set-pw-save" style="margin-top:12px">Update password</button>
    <div id="set-pw-note" class="set-note small" role="status"></div>
    <h2 style="margin-top:20px">Active sessions</h2>
    <div id="set-sessions" class="muted small">Loading sessions.</div>
    <button class="btn ghost small" id="set-logout-others" style="margin-top:10px">Sign out all other sessions</button>
    <div id="set-sess-note" class="set-note small" role="status"></div>`);
  $("#set-pw-save").onclick = async () => {
    const cur = $("#set-cur").value, nw = $("#set-new").value, nw2 = $("#set-new2").value;
    if (nw !== nw2) return note("#set-pw-note", "New passwords do not match.", true);
    const r = await sapi("POST", "/api/auth/change-password", { current: cur, new: nw });
    if (!r.ok) return note("#set-pw-note", r.data.error || "Failed.", true);
    note("#set-pw-note", "Password updated. Other sessions were signed out.");
    $("#set-cur").value = $("#set-new").value = $("#set-new2").value = "";
  };
  $("#set-logout-others").onclick = async () => {
    const r = await sapi("POST", "/api/auth/logout-others");
    note("#set-sess-note", r.ok ? `Signed out ${r.data.revoked} other session(s).` : "Failed.", !r.ok);
    loadSessions();
  };
  loadSessions();
}
async function loadSessions() {
  const r = await sapi("GET", "/api/auth/sessions");
  const el = $("#set-sessions"); if (!el) return;
  if (!r.ok) { el.textContent = "Could not load sessions."; return; }
  el.innerHTML = '<table class="lst"><thead><tr><th>Last seen</th><th>IP</th><th>Client</th><th></th></tr></thead><tbody>' +
    r.data.map((s) => `<tr><td>${esc(s.last_seen)}</td><td>${esc(s.ip || "")}</td><td class="muted">${esc((s.user_agent || "").slice(0, 40))}</td><td>${s.current ? '<span class="pill ok">this device</span>' : ""}</td></tr>`).join("") +
    "</tbody></table>";
  if (typeof scheduleTableEnhance === "function") scheduleTableEnhance();
}

// ------------------------------------------------------------------ Users
function secUsers() {
  pane(`<h2>Users</h2>
    <div id="set-users" class="muted small">loading…</div>
    <h2 style="margin-top:18px">Add user</h2>
    <div class="row">
      <div><label>Username</label><input id="set-nu-user" autocomplete="off"></div>
      <div><label>Role</label><select id="set-nu-role"><option value="user">user</option><option value="admin">admin</option></select></div>
    </div>
    <label>Password</label><input type="password" id="set-nu-pass" autocomplete="new-password">
    <button class="btn primary small" id="set-nu-save" style="margin-top:12px">Create user</button>
    <div id="set-users-note" class="set-note small"></div>`);
  $("#set-nu-save").onclick = async () => {
    const r = await sapi("POST", "/api/users", { username: $("#set-nu-user").value.trim(),
      password: $("#set-nu-pass").value, role: $("#set-nu-role").value });
    if (!r.ok) return note("#set-users-note", r.data.error || "Failed.", true);
    note("#set-users-note", "User created.");
    $("#set-nu-user").value = ""; $("#set-nu-pass").value = ""; loadUsers();
  };
  loadUsers();
}
async function loadUsers() {
  const r = await sapi("GET", "/api/users");
  const el = $("#set-users"); if (!el) return;
  if (!r.ok) { el.textContent = "Could not load users."; return; }
  el.innerHTML = '<table class="lst"><thead><tr><th>ID</th><th>Username</th><th>Role</th><th>Created</th><th></th></tr></thead><tbody>' +
    r.data.map((u) => `<tr><td>${u.id}</td><td>${esc(u.username)}</td><td>${esc(u.role)}</td><td class="muted">${esc(u.created)}</td>
      <td>${(ME && u.id === ME.id) ? '<span class="muted small">you</span>' : `<button class="btn ghost small del-user" data-id="${u.id}">delete</button>`}</td></tr>`).join("") +
    "</tbody></table>";
  el.querySelectorAll(".del-user").forEach((b) => b.onclick = async () => {
    if (!confirm("Delete this user and all their sessions?")) return;
    const r = await sapi("DELETE", `/api/users/${b.dataset.id}`);
    if (!r.ok) return note("#set-users-note", r.data.error || "Failed.", true);
    loadUsers();
  });
  if (typeof scheduleTableEnhance === "function") scheduleTableEnhance();
}

// ------------------------------------------------------------------ About
function secAbout() {
  const version = window.RM_VERSION || ($(".brand-ver") && $(".brand-ver").textContent.replace(/^v/, "")) || "unknown";
  const shortcuts = [
    ["Ctrl K", "Open the command palette"],
    ["/", "Focus the sidebar filter"],
    ["Esc", "Close a dialog, exit full-screen terminal or close the sidebar"],
    ["Arrow keys", "Move between tabs or palette results"],
    ["Enter", "Open the selected palette result"],
  ];
  pane(`<h2>About Bountrex</h2>
    <table class="kvtbl"><tbody>
      <tr><th>Version</th><td>${esc(version)}</td></tr>
      <tr><th>Theme</th><td>${esc((typeof THEME_NAMES !== "undefined" && THEME_NAMES[document.documentElement.dataset.theme]) || document.documentElement.dataset.theme || "BackTrack")}</td></tr>
      <tr><th>Signed in as</th><td>${esc(ME ? ME.username : "unknown")} (${esc(ME ? ME.role : "")})</td></tr>
      <tr><th>Server</th><td><code>${esc(location.origin)}</code></td></tr>
    </tbody></table>
    <h3>Keyboard shortcuts</h3>
    <table class="kvtbl"><tbody>${shortcuts.map(([k, v]) =>
      `<tr><th><kbd>${esc(k)}</kbd></th><td>${esc(v)}</td></tr>`).join("")}</tbody></table>
    <h3>Authorization</h3>
    <p class="warn small">Bountrex sends real traffic to authorized targets. Only scan systems you own or have written permission to test. Findings are evidence for manual review, not proof of exploitability.</p>`);
}

async function saveSettings(partial) {
  const r = await sapi("POST", "/api/settings", { settings: partial });
  if (r.ok && r.data.settings) SETT.settings = r.data.settings;
  return r.ok;
}
