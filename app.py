"""ReconMaster — AI-assisted reconnaissance with a web console.

Enter a domain or IP, pick passive-only or passive+active, optionally supply a
DeepSeek API key, and get a structured recon report with an AI analysis and
recommended next steps. For AUTHORIZED security testing only.

    python app.py                 # http://127.0.0.1:7878
    python app.py --port 8000 --host 127.0.0.1

The DeepSeek key may be supplied in the web form, via the DEEPSEEK_API_KEY
environment variable, or in a local .env file. It is held in memory for the
running scan only — never logged or written to disk.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import threading
from pathlib import Path

# Trust the OS certificate store (fixes HTTPS interception by AV/proxy such as
# Kaspersky) for every outbound request this app makes. Must run before requests
# opens any TLS connection. Safe no-op if truststore isn't installed.
try:
    import truststore

    truststore.inject_into_ssl()
except Exception:  # pragma: no cover
    pass

from flask import Flask, abort, jsonify, render_template_string, request, send_file

from recon import __version__
from recon.ai import DEFAULT_PROVIDER, PROVIDERS, provider_meta
from recon.engine import ReconEngine
from recon.report import build_html_report
from recon.utils import parse_target


def _load_dotenv():
    env_path = Path(__file__).with_name(".env")
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        os.environ.setdefault(key.strip(), val.strip().strip('"').strip("'"))


_load_dotenv()


def create_app():
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024

    state = {"engine": None, "thread": None, "cancel": None}
    lock = threading.RLock()

    @app.get("/")
    def index():
        meta = provider_meta()
        env_keys = {
            name: bool(os.environ.get(p["key_env"])) if p["key_env"] else False
            for name, p in meta.items()
        }
        return render_template_string(
            PAGE,
            version=__version__,
            providers=json.dumps(meta),
            env_keys=json.dumps(env_keys),
            default_provider=DEFAULT_PROVIDER,
        )

    @app.post("/scan")
    def scan():
        raw = (request.form.get("target") or "").strip()
        target = parse_target(raw)
        if not target.ok:
            return jsonify(error="; ".join(target.errors)), 400

        do_active = request.form.get("active") == "on"
        verify_ssl = request.form.get("verify_ssl") == "on"

        provider = request.form.get("ai_provider") or DEFAULT_PROVIDER
        if provider not in PROVIDERS:
            provider = DEFAULT_PROVIDER
        pcfg = PROVIDERS[provider]
        model = (request.form.get("model") or "").strip() or pcfg["default_model"]
        base_url = (request.form.get("ai_base_url") or "").strip() or None
        ai_verify_tls = request.form.get("ai_insecure") != "on"
        key = (request.form.get("ai_key") or "").strip()
        if not key and pcfg["key_env"]:
            key = os.environ.get(pcfg["key_env"], "")

        ports = None
        ports_raw = re.sub(r"[^0-9,]", "", request.form.get("ports", "")) if do_active else ""
        if ports_raw:
            ports = sorted({int(p) for p in ports_raw.split(",") if p and 0 < int(p) < 65536})

        with lock:
            eng = state["engine"]
            if eng and eng.status == "running":
                return jsonify(error="A scan is already running."), 409

            cancel = threading.Event()
            engine = ReconEngine(
                target,
                do_active=do_active,
                ai_provider=provider,
                ai_key=key or None,
                ai_model=model,
                ai_base_url=base_url,
                ai_verify_tls=ai_verify_tls,
                verify_ssl=verify_ssl,
                ports=ports,
            )
            thread = threading.Thread(
                target=engine.run, kwargs={"cancel": cancel.is_set}, daemon=True
            )
            state.update({"engine": engine, "thread": thread, "cancel": cancel})
            thread.start()
        return jsonify(ok=True, target=target.value, kind=target.kind,
                       warnings=target.warnings)

    @app.post("/stop")
    def stop():
        with lock:
            cancel = state.get("cancel")
            eng = state.get("engine")
            if not eng or eng.status != "running" or cancel is None:
                return jsonify(error="Nothing is running."), 400
            cancel.set()
        return jsonify(ok=True)

    @app.get("/api/status")
    def status():
        with lock:
            eng = state.get("engine")
        if not eng:
            return jsonify(status="idle", progress="Ready", steps=[], results={})
        return jsonify(eng.snapshot())

    @app.get("/report.html")
    def report_html():
        with lock:
            eng = state.get("engine")
        if not eng:
            abort(404, "No scan results yet.")
        html_doc = build_html_report(eng.results)
        name = f"reconmaster_{_safe(eng.results.get('target','target'))}.html"
        return send_file(io.BytesIO(html_doc.encode("utf-8")), mimetype="text/html",
                         as_attachment=True, download_name=name)

    @app.get("/report.json")
    def report_json():
        with lock:
            eng = state.get("engine")
        if not eng:
            abort(404, "No scan results yet.")
        body = json.dumps(eng.results, indent=2, default=str)
        name = f"reconmaster_{_safe(eng.results.get('target','target'))}.json"
        return send_file(io.BytesIO(body.encode("utf-8")), mimetype="application/json",
                         as_attachment=True, download_name=name)

    return app


def _safe(s: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]", "_", str(s))[:60]


def main():
    ap = argparse.ArgumentParser(description="ReconMaster web console")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=7878)
    args = ap.parse_args()
    app = create_app()
    print(f"\n  ReconMaster v{__version__}  →  http://{args.host}:{args.port}\n")
    print("  For AUTHORIZED security testing only.\n")
    app.run(host=args.host, port=args.port, threaded=True, debug=False)


# --------------------------------------------------------------------------- #
# Front-end (single page)
# --------------------------------------------------------------------------- #
PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ReconMaster // AI recon console</title><style>
:root{color-scheme:dark;--bg:#080c14;--panel:#111a28;--panel2:#0c1420;--line:#213347;--cyan:#4fd1e5;--green:#5ef0a8;--amber:#f4c15d;--red:#ff6b6b;--muted:#8ba0b8;--text:#e6f0fb}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 85% -10%,#15354a 0,transparent 42%),var(--bg);color:var(--text);font:15px/1.55 ui-sans-serif,system-ui,Segoe UI,sans-serif}
main{max-width:1280px;margin:auto;padding:28px 20px 60px}
header{display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--line);padding-bottom:18px;margin-bottom:22px;gap:14px;flex-wrap:wrap}
.brand{font:800 22px ui-monospace,monospace;letter-spacing:.12em}.brand span{color:var(--cyan)}.brand small{font-size:11px;color:var(--muted);letter-spacing:.08em}
.pill{border:1px solid var(--line);border-radius:999px;padding:6px 12px;font:12px ui-monospace,monospace;color:var(--green);background:#0b1420}
h1{font-size:25px;margin:0 0 4px}.lead{color:var(--muted);margin:0 0 20px;max-width:760px}
.grid{display:grid;grid-template-columns:400px 1fr;gap:18px;align-items:start}
.panel{background:linear-gradient(150deg,#121d2c,#0b1420);border:1px solid var(--line);border-radius:14px;padding:18px;margin-bottom:18px;box-shadow:0 18px 50px #0004}
.panel h2{font-size:13px;text-transform:uppercase;letter-spacing:.12em;color:var(--cyan);margin:0 0 14px}
label{display:block;color:var(--muted);font-size:12px;margin:12px 0 5px}
input,select{width:100%;background:#070d15;border:1px solid var(--line);border-radius:8px;color:var(--text);padding:10px;font:inherit}
input:focus,select:focus{outline:none;border-color:var(--cyan)}
.row{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.chk{display:flex;gap:9px;align-items:flex-start;margin:11px 0;font-size:13px}.chk input{width:auto;margin-top:3px}.chk small{color:var(--muted);display:block}
.btn{cursor:pointer;border:1px solid #216273;border-radius:9px;padding:11px 14px;background:#0f2d3a;color:var(--cyan);font-weight:700;font:inherit}
.btn:hover{background:#15404f}.btn:disabled{opacity:.45;cursor:wait}
.btn.stop{background:#331218;border-color:#6b2530;color:var(--red)}.btn.ghost{background:#0c1622;color:var(--text);border-color:var(--line);font-weight:600}
.notice{color:var(--amber);font-size:12px;margin-top:12px;line-height:1.5}
.steps{list-style:none;margin:0;padding:0;font:13px ui-monospace,monospace}
.steps li{display:flex;align-items:center;gap:10px;padding:7px 0;border-bottom:1px solid #16212f;color:var(--muted)}
.dot{width:9px;height:9px;border-radius:50%;background:#2a3b50;flex:none}
.dot.running{background:var(--amber);animation:pulse 1s infinite}.dot.done{background:var(--green)}.dot.error{background:var(--red)}.dot.skipped{background:#415571}
@keyframes pulse{0%,100%{opacity:.4}50%{opacity:1}}
.steps li b{color:var(--text);font-weight:600}.steps li .d{margin-left:auto;color:var(--muted);font-size:11px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:13px;padding:18px 20px;margin-bottom:16px}
.card h3{margin:0 0 12px;font-size:14px;color:var(--cyan);text-transform:uppercase;letter-spacing:.08em}
.card h4{margin:16px 0 7px;font-size:12.5px;color:var(--green);letter-spacing:.04em}
.kv{width:100%;border-collapse:collapse;font-size:13.5px}.kv th{text-align:left;color:var(--muted);font-weight:600;width:190px;vertical-align:top;padding:4px 10px 4px 0}.kv td{padding:4px 0;vertical-align:top;word-break:break-word}
.lst{width:100%;border-collapse:collapse;font:12.5px ui-monospace,monospace}.lst th{text-align:left;color:var(--muted);border-bottom:1px solid var(--line);padding:6px 8px}.lst td{padding:6px 8px;border-bottom:1px solid #18232f;vertical-align:top;word-break:break-word}
code{background:#0a1220;border:1px solid var(--line);border-radius:5px;padding:1px 6px;font-size:12px;color:var(--amber)}
a{color:var(--cyan)}.muted{color:var(--muted)}.bad{color:var(--red)}.warn{color:var(--amber)}.good{color:var(--green)}
.tag{display:inline-block;background:#0e2633;border:1px solid #1d4a5c;color:var(--cyan);border-radius:6px;padding:2px 8px;margin:2px 4px 2px 0;font:12px ui-monospace,monospace}
.statbar{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:16px}
.stat{background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:10px 14px;min-width:92px}.stat b{display:block;font-size:20px;color:var(--green)}.stat small{color:var(--muted);font-size:11px}
.md h2{color:var(--green);font-size:17px;border-top:1px solid var(--line);padding-top:14px;margin:18px 0 8px}.md h2:first-child{border:0;padding:0;margin-top:0}
.md ul,.md ol{margin:6px 0 10px;padding-left:22px}.md li{margin:4px 0}.md p{margin:8px 0}.md code{color:var(--cyan)}.md strong{color:var(--text)}
.empty{color:var(--muted);text-align:center;padding:48px 16px}
.disc{color:var(--amber);font-size:12px;margin-top:10px}
@media(max-width:920px){.grid{grid-template-columns:1fr}}
</style></head><body><main>
<header>
<div class="brand">RECON<span>MASTER</span> <small>/ AI RECON CONSOLE v{{version}}</small></div>
<span class="pill">● LOCAL SESSION</span>
</header>
<h1>Point it at a domain or IP. Get recon + an AI playbook.</h1>
<p class="lead">Passive OSINT (DNS, WHOIS, certificate transparency, ASN/GeoIP), optional light active probing (ports, HTTP, TLS, security headers), a categorised Google-dork catalogue, and a DeepSeek analyst that summarises the attack surface and tells you what to do next.</p>

<div class="grid">
<div>
  <section class="panel"><h2>New scan</h2>
  <form id="scan">
    <label>Authorized domain or IP</label>
    <input name="target" id="target" placeholder="example.com  ·  192.0.2.10" required autocomplete="off">

    <div class="chk"><input type="checkbox" name="active" id="active" checked>
      <label for="active" style="margin:0">Active probing <small>Port scan, HTTP/TLS fingerprint, robots.txt. Touches the target — authorized assets only.</small></label></div>

    <label>Ports (active)</label>
    <input name="ports" id="ports" placeholder="default: top ~45 common ports" autocomplete="off">

    <div class="chk"><input type="checkbox" name="verify_ssl" id="verify_ssl">
      <label for="verify_ssl" style="margin:0">Verify TLS certs <small>Off = also fingerprint hosts with broken/self-signed certs (recommended for recon).</small></label></div>

    <label>DeepSeek API key {{ '· using env var by default' if has_env_key else '' }}</label>
    <input type="password" name="deepseek_key" id="deepseek_key" placeholder="{{ 'leave blank to use DEEPSEEK_API_KEY' if has_env_key else 'sk-...  (optional, enables AI analysis)' }}" autocomplete="off">
    <label>DeepSeek model</label>
    <select name="model"><option value="deepseek-chat">deepseek-chat (V3)</option><option value="deepseek-reasoner">deepseek-reasoner (R1)</option></select>

    <div class="row" style="margin-top:16px">
      <button class="btn" id="start" type="submit">▶ Run recon</button>
      <button class="btn stop" id="stop" type="button" disabled>■ Stop</button>
    </div>
  </form>
  <div class="notice">⚠ Only scan systems you own or are explicitly authorized to test (e.g. an in-scope bug-bounty program). You are responsible for your use of this tool.</div>
  </section>

  <section class="panel"><h2>Progress</h2>
    <div id="phase" class="muted" style="font:13px ui-monospace,monospace;margin-bottom:10px">Ready</div>
    <ul class="steps" id="steps"><li><span class="dot"></span>Waiting to start…</li></ul>
    <div class="row" style="margin-top:16px">
      <button class="btn ghost" id="dlhtml" type="button" disabled>⬇ HTML report</button>
      <button class="btn ghost" id="dljson" type="button" disabled>⬇ JSON</button>
    </div>
  </section>
</div>

<div>
  <div id="results"><div class="card"><div class="empty">Run a scan to see results here.</div></div></div>
</div>
</div>
<p class="disc">ReconMaster is a passive-first recon aid. It does not exploit anything; the AI recommends next steps for a human to perform against authorized targets.</p>
</main>
<script>
const $=s=>document.querySelector(s);
const form=$('#scan'),start=$('#start'),stop=$('#stop');
let timer=null, ever=false;
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}

// --- tiny markdown renderer (escapes first) ---
function md(src){if(!src)return'';let o=[],ul=false,ol=false,code=false;
 const inl=t=>esc(t).replace(/`([^`]+)`/g,'<code>$1</code>').replace(/\*\*([^*]+)\*\*/g,'<strong>$1</strong>').replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g,'<a href="$2" target="_blank" rel="noopener">$1</a>');
 const cl=()=>{if(ul){o.push('</ul>');ul=false}if(ol){o.push('</ol>');ol=false}};
 src.replace(/\r\n/g,'\n').split('\n').forEach(line=>{
  if(line.trim().startsWith('```')){if(code){o.push('</code></pre>');code=false}else{cl();o.push('<pre><code>');code=true}return}
  if(code){o.push(esc(line));return}
  const s=line.trim();if(!s){cl();return}
  let m;
  if(m=s.match(/^(#{1,6})\s+(.*)$/)){cl();let l=m[1].length;o.push('<h'+l+'>'+inl(m[2])+'</h'+l+'>');return}
  if(m=s.match(/^\d+[.)]\s+(.*)$/)){if(!ol){cl();o.push('<ol>');ol=true}o.push('<li>'+inl(m[1])+'</li>');return}
  if(m=s.match(/^[-*+]\s+(.*)$/)){if(!ul){cl();o.push('<ul>');ul=true}o.push('<li>'+inl(m[1])+'</li>');return}
  cl();o.push('<p>'+inl(s)+'</p>');
 });if(code)o.push('</code></pre>');cl();return o.join('');}

form.onsubmit=async e=>{e.preventDefault();start.disabled=true;$('#phase').textContent='Starting…';
 try{let r=await fetch('/scan',{method:'POST',body:new FormData(form)}),j=await r.json();
  if(!r.ok)throw Error(j.error||'Could not start');
  ever=true;if(j.warnings&&j.warnings.length)$('#phase').textContent=j.warnings.join(' ');
 }catch(x){$('#phase').textContent=x.message;start.disabled=false;return}
 if(!timer)timer=setInterval(poll,1500);poll();};
stop.onclick=async()=>{stop.disabled=true;await fetch('/stop',{method:'POST'});};
$('#dlhtml').onclick=()=>location.href='/report.html';
$('#dljson').onclick=()=>location.href='/report.json';

async function poll(){let r,d;try{r=await fetch('/api/status');d=await r.json();}catch(x){return;}
 const running=d.status==='running';
 start.disabled=running;stop.disabled=!running;
 $('#phase').innerHTML='<b>'+esc(d.progress||d.status)+'</b>'+(running?' <span class="warn">· running</span>':'');
 // steps
 const steps=d.steps||[];
 $('#steps').innerHTML = steps.length? steps.map(s=>`<li><span class="dot ${esc(s.status)}"></span><b>${esc(s.name)}</b><span class="d">${esc(s.detail||s.status)}</span></li>`).join('')
   : '<li><span class="dot"></span>Waiting…</li>';
 const haveResults = d.results && Object.keys(d.results).length>3;
 $('#dlhtml').disabled=!haveResults;$('#dljson').disabled=!haveResults;
 if(haveResults) renderResults(d.results);
 if(!running && d.status!=='queued' && ever){clearInterval(timer);timer=null;}
}

function card(title,inner){return `<div class="card"><h3>${esc(title)}</h3>${inner}</div>`;}
function kv(pairs){let rows=pairs.filter(([k,v])=>v!=null&&v!==''&&!(Array.isArray(v)&&!v.length)).map(([k,v])=>`<tr><th>${esc(k)}</th><td>${fmt(v)}</td></tr>`).join('');return rows?`<table class="kv">${rows}</table>`:'<p class="muted">No data.</p>';}
function fmt(v){if(Array.isArray(v))return v.map(x=>esc(x)).join('<br>');if(v&&typeof v==='object')return Object.entries(v).map(([k,x])=>esc(k)+': '+esc(x)).join('<br>');return esc(v);}

function renderResults(r){
 let html='';
 // stat bar
 const ips=(r.resolution&&r.resolution.ips)||[];
 const subs=(r.subdomains&&r.subdomains.subdomains)||[];
 const ports=r.ports?Object.values(r.ports).reduce((a,b)=>a+b.length,0):0;
 const misshdr=(r.http||[]).reduce((a,h)=>a+((h.security_headers&&h.security_headers.missing)||[]).length,0);
 html+=`<div class="statbar">
  <div class="stat"><b>${ips.length}</b><small>IP addresses</small></div>
  <div class="stat"><b>${subs.length}</b><small>subdomains</small></div>
  <div class="stat"><b>${ports}</b><small>open ports</small></div>
  <div class="stat"><b>${(r.http||[]).length}</b><small>HTTP endpoints</small></div>
  <div class="stat"><b>${misshdr}</b><small>missing headers</small></div></div>`;

 // AI first — the payoff
 if(r.ai){
  if(r.ai.markdown) html+=`<div class="card"><h3>🧠 AI analyst — DeepSeek</h3><div class="md">${md(r.ai.markdown)}</div></div>`;
  else html+=`<div class="card"><h3>🧠 AI analyst — DeepSeek</h3><p class="warn">${esc(r.ai.error||'not run')}</p></div>`;
 }

 // overview
 html+=card('Target overview',kv([['Target',r.target],['Type',r.kind],['Registered domain',r.registered_domain],['Resolved IPs',ips],['Duration',(r.duration||0)+'s'],['Mode',r.active?'Passive + Active':'Passive only']]));

 // DNS + WHOIS
 if(r.dns||r.whois){
  let inner='';
  if(r.dns&&r.dns.records){inner+='<h4>DNS records</h4>'+kv(Object.entries(r.dns.records));}
  if(r.dns&&r.dns.email_security){const e=r.dns.email_security;inner+='<h4>Email security</h4>'+kv([['SPF',e.spf||(e.has_spf?'present':'MISSING')],['DMARC',e.dmarc||'MISSING']]);}
  if(r.whois&&r.whois.data){inner+='<h4>WHOIS</h4>'+kv(Object.entries(r.whois.data));}
  html+=card('DNS & WHOIS',inner||'<p class="muted">No data.</p>');
 }

 // subdomains
 if(subs.length){const prov=(r.subdomains&&r.subdomains.provenance)||{};
  html+=card('Subdomains ('+subs.length+')','<table class="lst"><thead><tr><th>Host</th><th>Source</th></tr></thead><tbody>'+subs.map(n=>`<tr><td>${esc(n)}</td><td class="muted">${esc((prov[n]||[]).join(', '))}</td></tr>`).join('')+'</tbody></table>');}

 // network / ports
 if(r.asn_geo&&Object.keys(r.asn_geo).length){let inner='';
  for(const [ip,info] of Object.entries(r.asn_geo)){
   inner+='<h4>'+esc(ip)+'</h4>'+kv([['Reverse DNS',info.reverse_dns||info.reverse],['ASN',info.asn],['Org',info.org],['ISP',info.isp],['Location',[info.city,info.region,info.country].filter(Boolean).join(', ')],['Hosting',String(info.hosting)]]);
   const pl=(r.ports&&r.ports[ip])||[];
   if(pl.length)inner+='<table class="lst"><thead><tr><th>Port</th><th>Service</th><th>Banner</th></tr></thead><tbody>'+pl.map(p=>`<tr><td>${p.port}</td><td class="good">${esc(p.service)}</td><td class="muted">${esc(p.banner)}</td></tr>`).join('')+'</tbody></table>';
  }
  html+=card('Network / hosting',inner);
 }

 // HTTP
 if((r.http||[]).length){let inner='';
  for(const h of r.http){
   if(h.error){inner+='<h4>'+esc(h.url)+'</h4><p class="bad">'+esc(h.error)+'</p>';continue;}
   inner+='<h4>'+esc(h.url)+' → '+esc(h.status)+'</h4>';
   inner+=kv([['Final URL',h.final_url],['Server',h.server],['Title',h.title],['CORS',h.interesting_headers&&h.interesting_headers['access-control-allow-origin']]]);
   if((h.technologies||[]).length)inner+='<div>'+h.technologies.map(t=>'<span class="tag">'+esc(t)+'</span>').join('')+'</div>';
   const miss=(h.security_headers&&h.security_headers.missing)||[];
   if(miss.length)inner+='<p class="bad">Missing security headers: '+esc(miss.join(', '))+'</p>';
   if((h.set_cookie_flags||[]).length)inner+='<p class="warn">Cookie issues: '+esc(h.set_cookie_flags.join('; '))+'</p>';
  }
  html+=card('HTTP fingerprint',inner);
 }

 // TLS
 if(r.tls){let t=r.tls,inner;
  if(t.error)inner='<p class="bad">'+esc(t.error)+'</p>';
  else inner=kv([['Subject',t.subject],['Issuer',t.issuer],['Valid from',t.not_before],['Valid until',t.not_after],['Days until expiry',t.days_until_expiry],['Expired',t.expired?'YES':'no'],['TLS version',t.tls_version],['Cipher',t.cipher],['SAN',t.san]]);
  html+=card('TLS certificate',inner);
 }

 // robots
 if(r.robots&&(r.robots.disallowed||[]).length){
  html+=card('robots.txt disallowed paths',kv([['Disallowed',r.robots.disallowed],['Sitemaps',r.robots.sitemaps]]));
 }

 // dorks
 if((r.dorks||[]).length){let inner='';
  for(const c of r.dorks){
   inner+='<h4>'+esc(c.category)+'</h4><table class="lst"><tbody>'+c.dorks.map(d=>`<tr><td>${esc(d.label)}</td><td><code>${esc(d.query)}</code></td><td><a href="${esc(d.url)}" target="_blank" rel="noopener">search ↗</a></td></tr>`).join('')+'</tbody></table>';
  }
  html+=card('Google dorks',inner);
 }

 $('#results').innerHTML=html;
}
</script></body></html>"""


if __name__ == "__main__":
    main()
