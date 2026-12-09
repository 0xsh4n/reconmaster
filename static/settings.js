/* ReconMaster — Settings panel (PROMPT 02).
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

async function openSettings() {
  const res = await sapi("GET", "/api/settings");
  if (!res.ok) return;
  SETT = res.data;
  const admin = SETT.is_admin;
  const navs = [["appearance", "Appearance"], ["ai", "AI"], ["scan", "Scan"]]
    .concat(admin ? [["integrations", "API Integrations"]] : [])
    .concat([["account", "Account & Security"]])
    .concat(admin ? [["users", "Users"]] : []);
  const w = $("#settingswrap");
  w.innerHTML = `
    <div class="settings-card">
      <div class="settings-head">
        <h2>Settings</h2>
        <button class="btn ghost small" id="set-close">✕ Close</button>
      </div>
      <div class="settings-body">
        <nav class="settings-nav">${navs.map(([k, l]) =>
          `<button data-sec="${k}">${esc(l)}</button>`).join("")}</nav>
        <div class="settings-pane" id="set-pane"></div>
      </div>
    </div>`;
  w.classList.remove("hidden");
  $("#set-close").onclick = closeSettings;
  w.onclick = (e) => { if (e.target === w) closeSettings(); };
  w.querySelectorAll(".settings-nav button").forEach((b) =>
    b.onclick = () => { SETT_SECTION = b.dataset.sec; renderSection(); });
  if (!navs.find(([k]) => k === SETT_SECTION)) SETT_SECTION = "appearance";
  renderSection();
}

function closeSettings() { $("#settingswrap").classList.add("hidden"); }

function renderSection() {
  $all(".settings-nav button").forEach((b) => b.classList.toggle("active", b.dataset.sec === SETT_SECTION));
  const fns = { appearance: secAppearance, ai: secAI, scan: secScan,
                integrations: secIntegrations, account: secAccount, users: secUsers };
  (fns[SETT_SECTION] || secAppearance)();
}
function $all(s) { return Array.from(document.querySelectorAll(s)); }
function pane(html) { $("#set-pane").innerHTML = html; }
function note(id, msg, bad) { const e = $(id); if (e) { e.textContent = msg; e.className = "set-note small " + (bad ? "warn" : "ok"); } }

// ------------------------------------------------------------- Appearance
function secAppearance() {
  const cur = document.documentElement.dataset.theme || "light";
  const accent = localStorage.getItem("rm-accent") || "";
  pane(`<h3>Appearance</h3>
    <label>Theme</label>
    <div class="themebtns">${(SETT.themes || ["light", "dark", "backtrack"]).map((t) =>
      `<button class="themeopt${t === cur ? " active" : ""}" data-t="${t}">${esc(t)}</button>`).join("")}</div>
    <label style="margin-top:14px">Accent colour <span class="muted small">— overrides the theme accent</span></label>
    <div class="row">
      <input type="color" id="set-accent" value="${esc(accent || "#2f6fed")}">
      <button class="btn ghost small" id="set-accent-reset">Reset</button>
    </div>
    <p class="muted small" style="margin-top:12px">Theme + accent are saved to your browser and as the server default.</p>
    <div id="set-appearance-note" class="set-note small"></div>`);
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
  pane(`<h3>AI Configuration</h3>
    <label class="chk"><input type="checkbox" id="set-ai-enabled" ${s.ai_enabled ? "checked" : ""}> Enable AI analysis</label>
    <label style="margin-top:12px">Default provider</label>
    <select id="set-ai-provider">${Object.entries(provs).map(([k, p]) =>
      `<option value="${k}" ${k === s.default_provider ? "selected" : ""}>${esc(p.label || k)}</option>`).join("")}</select>
    <label style="margin-top:12px">Default model <span class="muted small">— blank uses the provider default</span></label>
    <input id="set-ai-model" value="${esc(s.default_model || "")}" placeholder="provider default">
    <button class="btn primary small" id="set-ai-save" style="margin-top:14px">Save</button>
    <div id="set-ai-note" class="set-note small"></div>
    <p class="muted small" style="margin-top:10px">Provider API keys are configured under <b>API Integrations</b>.</p>`);
  $("#set-ai-save").onclick = async () => {
    await saveSettings({ ai_enabled: $("#set-ai-enabled").checked,
      default_provider: $("#set-ai-provider").value, default_model: $("#set-ai-model").value.trim() });
    note("#set-ai-note", "AI settings saved.");
  };
}

// ------------------------------------------------------------------- Scan
function secScan() {
  const s = SETT.settings, wfs = (CFG && CFG.workflows) || {};
  pane(`<h3>Scan Configuration</h3>
    <label>Default workflow</label>
    <select id="set-wf">${Object.entries(wfs).map(([k, w]) =>
      `<option value="${k}" ${k === s.default_workflow ? "selected" : ""}>${esc(w.label || k)}</option>`).join("")}</select>
    <div class="row" style="margin-top:12px">
      <div><label>Default request rate (/s)</label><input type="number" id="set-rate" min="1" max="20" value="${esc(s.default_rate || 2)}"></div>
      <div><label>Default timeout (s)</label><input type="number" id="set-timeout" min="2" max="60" value="${esc(s.default_timeout || 8)}"></div>
    </div>
    <button class="btn primary small" id="set-scan-save" style="margin-top:14px">Save</button>
    <div id="set-scan-note" class="set-note small"></div>
    <p class="muted small" style="margin-top:10px">Applied to new scans after reload.</p>`);
  $("#set-scan-save").onclick = async () => {
    await saveSettings({ default_workflow: $("#set-wf").value,
      default_rate: parseInt($("#set-rate").value) || 2,
      default_timeout: parseInt($("#set-timeout").value) || 8 });
    note("#set-scan-note", "Scan defaults saved.");
  };
}

// ----------------------------------------------------------- Integrations
function secIntegrations() {
  const items = SETT.integrations || [];
  pane(`<h3>API Integrations</h3>
    <p class="muted small">Keys are encrypted at rest (key stored outside the database). Only a masked hint is ever shown.</p>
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
      <input type="password" class="intg-key" placeholder="${it.has_key ? "replace key…" : "API key"}" autocomplete="off">
      ${it.needs_secret ? `<input type="password" class="intg-secret" placeholder="API secret" autocomplete="off">` : ""}
      <input class="intg-base" placeholder="base URL" value="${esc(it.base_url || "")}">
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
  pane(`<h3>Account &amp; Security</h3>
    <h4>Change password</h4>
    <label>Current password</label><input type="password" id="set-cur" autocomplete="current-password">
    <label>New password</label><input type="password" id="set-new" autocomplete="new-password">
    <label>Confirm new password</label><input type="password" id="set-new2" autocomplete="new-password">
    <button class="btn primary small" id="set-pw-save" style="margin-top:12px">Update password</button>
    <div id="set-pw-note" class="set-note small"></div>
    <h4 style="margin-top:20px">Active sessions</h4>
    <div id="set-sessions" class="muted small">loading…</div>
    <button class="btn ghost small" id="set-logout-others" style="margin-top:10px">Sign out all other sessions</button>
    <div id="set-sess-note" class="set-note small"></div>`);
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
  if (!r.ok) { el.textContent = "could not load"; return; }
  el.innerHTML = '<table class="lst"><thead><tr><th>Last seen</th><th>IP</th><th>Client</th><th></th></tr></thead><tbody>' +
    r.data.map((s) => `<tr><td>${esc(s.last_seen)}</td><td>${esc(s.ip || "")}</td><td class="muted">${esc((s.user_agent || "").slice(0, 40))}</td><td>${s.current ? '<span class="pill ok">this</span>' : ""}</td></tr>`).join("") +
    "</tbody></table>";
}

// ------------------------------------------------------------------ Users
function secUsers() {
  pane(`<h3>Users</h3>
    <div id="set-users" class="muted small">loading…</div>
    <h4 style="margin-top:18px">Add user</h4>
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
  if (!r.ok) { el.textContent = "could not load"; return; }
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
}

async function saveSettings(partial) {
  const r = await sapi("POST", "/api/settings", { settings: partial });
  if (r.ok && r.data.settings) SETT.settings = r.data.settings;
  return r.ok;
}
