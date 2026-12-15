"""Orchestrator — runs the enabled recon modules with live progress + logging.

One :class:`ReconEngine` per scan. It mutates ``self.results``, ``self.steps``
and ``self.log`` under a lock as each phase runs, captures HTTP traffic through a
:class:`~recon.traffic.TrafficRecorder`, and (when given a ``scan_id``) persists
the finished result to the SQLite store.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime

from . import active as active_mod
from . import ai as ai_mod
from . import checklist as checklist_mod
from . import content as content_mod
from . import dorks as dorks_mod
from . import findings as findings_mod
from . import findings_store
from . import inventory as inventory_mod
from . import params as params_mod
from . import jsanalyzer as js_mod
from . import methodology as methodology_mod
from . import nucleigen as nucleigen_mod
from . import oob as oob_mod
from . import passive as passive_mod
from . import scope_filter as scope_filter_mod
from . import search as search_mod
from . import spider as spider_mod
from . import subagents as subagents_mod
from . import tools as tools_mod
from . import urls as urls_mod
from .traffic import TrafficRecorder
from .utils import Target, dedupe
from .workflows import MODULE_KEYS, ACTIVE_MODULES


class ReconEngine:
    def __init__(
        self,
        target: Target,
        modules: dict | None = None,
        workflow: str = "full",
        recorder: TrafficRecorder | None = None,
        ai_provider: str = ai_mod.DEFAULT_PROVIDER,
        ai_key: str | None = None,
        ai_model: str | None = None,
        ai_base_url: str | None = None,
        ai_verify_tls: bool = True,
        verify_ssl: bool = False,
        rate_limit: int = 2,
        ports: list[int] | None = None,
        timeout: float = 8.0,
        max_ips: int = 3,
        scan_id: int | None = None,
        project_id: int | None = None,
        program_scope: dict | None = None,
        excluded_assets: list[str] | None = None,
        allow_private: bool = False,
        spider_options: dict | None = None,
    ):
        self.target = target
        self.modules = {k: True for k in MODULE_KEYS}
        if modules:
            self.modules.update({k: bool(v) for k, v in modules.items() if k in self.modules})
        self.workflow = workflow
        self.recorder = recorder or TrafficRecorder()
        self.ai_provider = ai_provider
        self.ai_key = ai_key
        self.ai_model = ai_model
        self.ai_base_url = ai_base_url
        self.ai_verify_tls = ai_verify_tls
        self.verify_ssl = verify_ssl
        self.rate_limit = max(1, min(20, int(rate_limit)))
        self.ports = ports
        self.timeout = timeout
        self.max_ips = max_ips
        self.scan_id = scan_id
        self.project_id = project_id
        self.spider_options = dict(spider_options or {})
        self.scope = scope_filter_mod.ScopeFilter(
            [target], program_scope=program_scope,
            excluded_assets=excluded_assets, allow_private=allow_private,
        )
        self.scope_filtered: list[dict] = []
        self.subagents: list[dict] = []

        cfg = ai_mod.PROVIDERS.get(ai_provider, {})
        self.ai_enabled = (
            self.modules.get("ai", False)
            and bool(ai_provider)
            and (not cfg.get("needs_key", True) or bool(ai_key))
        )
        self._session = self.recorder.session(verify=True)

        self._lock = threading.RLock()
        self._start = 0.0
        self.status = "queued"
        self.progress = "Queued"
        self.steps: list[dict] = []
        self.log: list[dict] = []
        active_on = any(self.modules.get(m) for m in ACTIVE_MODULES)
        self.results: dict = {
            "target": target.value,
            "kind": target.kind,
            "registered_domain": target.registered_domain,
            "active": active_on,
            "workflow": workflow,
            "modules": dict(self.modules),
            "warnings": list(target.warnings),
            "traffic": [],
            "scope": self.scope.summary(),
            "scope_filtered": [],
            "ai_usage": {"prompt_tokens": 0, "completion_tokens": 0,
                         "total_tokens": 0, "estimated_cost_usd": 0.0},
        }
        # Live record of every external (Docker) command this scan runs.
        self._toolrec = tools_mod.ToolRunRecorder()

    # ----------------------------------------------------------- snapshot
    def snapshot(self) -> dict:
        with self._lock:
            res = dict(self.results)
            res["traffic"] = self.recorder.entries
            res["tool_runs"] = self._toolrec.export()
            res["scope_filtered"] = list(self.scope_filtered)[:300]
            res["subagents"] = self._subagent_rows()
            usage = self._usage_total()
            res["ai_usage"] = usage
            return {
                "scan_id": self.scan_id,
                "project_id": self.project_id,
                "status": self.status,
                "progress": self.progress,
                "steps": list(self.steps),
                "log": list(self.log),
                "traffic_count": self.recorder.count(),
                "results": res,
                "ai_requested": self.ai_enabled,
                "ai_usage": usage,
                "subagents": res["subagents"],
                "scope": self.scope.summary(),
                "scope_filtered": len(self.scope_filtered),
            }

    def _subagent_rows(self) -> list[dict]:
        rows = subagents_mod.MANAGER.list(scan_id=self.scan_id, limit=50) if self.scan_id else []
        if not rows and self.subagents:
            rows = list(self.subagents)
        return rows

    def _usage_total(self) -> dict:
        total = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0,
                 "estimated_cost_usd": 0.0}
        with self._lock:
            base = dict(self.results.get("ai_usage") or {})
        for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
            total[key] = int(base.get(key) or 0)
        total["estimated_cost_usd"] = round(float(base.get("estimated_cost_usd") or 0.0), 6)
        if self.scan_id:
            sub = subagents_mod.MANAGER.usage_for_scan(self.scan_id)
            for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
                total[key] += int(sub.get(key) or 0)
            total["estimated_cost_usd"] = round(
                total["estimated_cost_usd"] + float(sub.get("estimated_cost_usd") or 0.0), 6)
        if total.get("total_tokens") or total.get("estimated_cost_usd"):
            total["source"] = "scan + subagents"
        return total

    def _add_usage(self, usage: dict | None) -> None:
        if not usage:
            return
        with self._lock:
            total = self.results.setdefault(
                "ai_usage", {"prompt_tokens": 0, "completion_tokens": 0,
                             "total_tokens": 0, "estimated_cost_usd": 0.0})
            for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
                total[key] = int(total.get(key) or 0) + int(usage.get(key) or 0)
            if usage.get("estimated_cost_usd") is not None:
                total["estimated_cost_usd"] = round(
                    float(total.get("estimated_cost_usd") or 0.0)
                    + float(usage.get("estimated_cost_usd") or 0.0), 6)
        self._log(f"  AI usage: {int(usage.get('total_tokens') or 0)} tokens"
                  + (f", ${usage['estimated_cost_usd']:.6f}"
                     if usage.get("estimated_cost_usd") is not None else ""))

    def _scope_values(self, values: list[str], label: str) -> list[str]:
        kept, dropped = self.scope.filter_values(list(values or []))
        if dropped:
            with self._lock:
                self.scope_filtered.extend([{**d, "stage": label} for d in dropped[:120]])
            self._log(f"  Scope filter: dropped {len(dropped)} {label} value(s) outside the authorized scope", "warn")
        return kept

    # -------------------------------------------------------- step/log helpers
    def _log(self, msg: str, level: str = "info"):
        with self._lock:
            self.log.append({
                "t": datetime.now().strftime("%H:%M:%S"), "level": level, "msg": msg,
            })

    def _step(self, name: str):
        with self._lock:
            entry = {"name": name, "status": "running", "detail": ""}
            self.steps.append(entry)
            self.progress = name
        self._log(name + " …")
        return entry

    def _done(self, entry, status="done", detail=""):
        with self._lock:
            entry["status"] = status
            entry["detail"] = detail
        lvl = {"error": "err", "skipped": "warn"}.get(status, "info")
        self._log(f"{entry['name']} — {detail or status}", lvl)

    def _merge(self, **kw):
        with self._lock:
            self.results.update(kw)

    def _merge_subdomains(self, found: list[str], source: str):
        with self._lock:
            sub = self.results.get("subdomains") or {"subdomains": [], "provenance": {}, "source_counts": {}}
            prov = sub.get("provenance", {})
            for f in found:
                prov.setdefault(f, [])
                if source not in prov[f]:
                    prov[f].append(source)
            merged = dedupe(sub.get("subdomains", []) + list(found))
            sub.update({
                "subdomains": sorted(merged), "provenance": prov,
                "source_counts": {**sub.get("source_counts", {}), source: len(found)},
            })
            self.results["subdomains"] = sub

    def _on(self, key: str) -> bool:
        return self.modules.get(key, False)

    # ----------------------------------------------------------------- run
    def run(self, cancel=lambda: False):
        self._start = time.time()
        with self._lock:
            self.status = "running"
            self.results["started"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self._log(f"Scan started on {self.target.value} ({self.target.kind}) — workflow '{self.workflow}'")
        # Route external command execution through this scan's recorder + cancel flag.
        tools_mod.set_context(self._toolrec, cancel)
        try:
            self._run_phases(cancel)
            with self._lock:
                self.status = "stopped" if cancel() else "done"
                self.progress = "Stopped" if cancel() else "Complete"
            self._log("Scan " + self.status)
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self.status = "error"
                self.progress = f"Failed: {exc}"
                self.results["error"] = str(exc)
            self._log(f"Scan failed: {exc}", "err")
        finally:
            tools_mod.clear_context()
            with self._lock:
                self.results["duration"] = round(time.time() - self._start, 1)
                self.results["finished"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                self.results["traffic"] = self.recorder.entries
                self.results["log"] = list(self.log)
                self.results["tool_runs"] = self._toolrec.export()
                self.results["scope_filtered"] = list(self.scope_filtered)[:300]
                self.results["ai_usage"] = self._usage_total()
                self.results["subagents"] = self._subagent_rows()
            self._persist()
            try:
                methodology_mod.record(self.results)  # the tool "trains" itself
            except Exception as exc:  # noqa: BLE001
                self._log(f"methodology update failed: {exc}", "warn")

    def _persist(self):
        if self.scan_id is None:
            return
        try:
            from . import store

            store.finish_scan(self.scan_id, self.status, self.results, self._summary())
        except Exception as exc:  # noqa: BLE001
            self._log(f"Could not persist scan: {exc}", "warn")

    def _summary(self) -> str:
        r = self.results
        bits = []
        ips = r.get("resolution", {}).get("ips", [])
        if ips:
            bits.append(f"{len(ips)} IP")
        subs = r.get("subdomains", {}).get("subdomains", [])
        if subs:
            bits.append(f"{len(subs)} subs")
        ports = sum(len(v) for v in r.get("ports", {}).values())
        if ports:
            bits.append(f"{ports} ports")
        if r.get("http"):
            bits.append(f"{len(r['http'])} HTTP")
        if r.get("ai", {}).get("markdown"):
            bits.append("AI✓")
        bits.append(f"{self.recorder.count()} reqs")
        return " · ".join(bits)

    # --------------------------------------------- severity roll-up (dashboard)
    def _severity_summary(self) -> dict:
        """Roll every finding that carries a severity into one summary for the
        Overview dashboard: per-severity counts + a normalised findings list."""
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        findings: list[dict] = []

        def add(source, name, severity, location, lhf=False, note=""):
            sev = (severity or "info").lower()
            if sev not in counts:
                sev = "info"
            counts[sev] += 1
            findings.append({"source": source, "name": name or source,
                             "severity": sev, "location": location or "",
                             "lhf": bool(lhf), "note": note or ""})

        r = self.results
        for s in (r.get("jsanalyze", {}) or {}).get("secrets", []):
            add("JS secret", s.get("type"), s.get("severity"), s.get("url"),
                lhf=s.get("lhf"), note=s.get("ai_note", ""))
        for lib in (r.get("jsanalyze", {}) or {}).get("vulnerable_libs", []) or []:
            add("Vulnerable JS library", f"{lib.get('library')} {lib.get('version')}",
                lib.get("severity"), lib.get("url"), note=lib.get("note", ""))
        for h in r.get("http", []) or []:
            c = h.get("cors") or {}
            if c.get("risk") in ("high", "medium"):
                add("CORS misconfig", "Permissive CORS policy", c["risk"],
                    h.get("url"), note=c.get("note", ""))
        cont = r.get("content", {}) or {}
        for f in cont.get("findings", []) or []:
            add("Exposed file", f.get("category"), f.get("severity"), f.get("url"),
                lhf=f.get("severity") in ("critical", "high"), note=f.get("evidence", ""))
        for sm in cont.get("source_maps", []) or []:
            add("Source map", "Source map exposed", sm.get("severity", "medium"),
                sm.get("map"), note=sm.get("evidence", ""))
        tools = r.get("tools", {}) or {}
        for f in tools.get("nuclei", []) or []:
            info = f.get("info", {}) if isinstance(f, dict) else {}
            add("nuclei", f.get("template-id") or f.get("templateID") or info.get("name"),
                f.get("severity") or info.get("severity"),
                f.get("matched-at") or f.get("host") or f.get("matched"))
        for d in tools.get("dalfox", []) or []:
            loc = d.get("data") or d.get("url") if isinstance(d, dict) else str(d)
            add("dalfox XSS", "Cross-site scripting", "high", loc, lhf=True)
        for o in (r.get("oob", {}) or {}).get("interactions", []) or []:
            pt = o.get("point") or o.get("param") or o.get("url") if isinstance(o, dict) else ""
            add("OOB", "Out-of-band interaction (blind SSRF/RCE/SQLi)", "high", pt, lhf=True)

        kept, dropped = self.scope.filter_findings(findings, fields=("location",))
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in kept:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        kept.sort(key=lambda x: -order.get(x["severity"], 0))
        return {"counts": counts, "total": sum(counts.values()),
                "lhf_count": sum(1 for f in kept if f["lhf"]),
                "scope_dropped": dropped[:200],
                "findings": kept[:300]}

    # --------------------------------------------------------------- phases
    def _run_phases(self, cancel):
        t = self.target
        host = t.value
        S = self._session

        # 1. Resolution ----------------------------------------------------
        step = self._step("Resolving target")
        ips = [host] if t.is_ip else passive_mod.resolve_ips(host)
        self._merge(resolution={"ips": ips, "ptr": {}})
        self._done(step, detail=f"{len(ips)} IP(s)")
        if cancel():
            return

        if t.kind == "domain" and self._on("dns"):
            step = self._step("DNS enumeration")
            dns = passive_mod.dns_records(host, timeout=self.timeout)
            self._merge(dns=dns)
            es = dns.get("email_security", {})
            self._done(step, detail=f"{len(dns.get('records', {}))} record types; "
                                    f"SPF {'yes' if es.get('has_spf') else 'no'}, "
                                    f"DMARC {'yes' if es.get('dmarc') else 'no'}")
            if cancel():
                return

        if t.kind == "domain" and self._on("whois"):
            step = self._step("WHOIS lookup")
            whois = passive_mod.whois_lookup(t.registered_domain or host)
            self._merge(whois=whois)
            self._done(step, status="done" if whois.get("available") else "skipped",
                       detail=whois.get("error") or (whois.get("data", {}).get("registrar") or "ok"))
            if cancel():
                return

        if t.kind == "domain" and self._on("subdomains"):
            step = self._step("Subdomain OSINT (crt.sh, certspotter, OTX, anubis, HackerTarget)")
            subs = passive_mod.gather_subdomains(t.registered_domain or host,
                                                 timeout=20.0, session=S)
            found = subs.get("subdomains", []) or []
            kept = self._scope_values(found, "subdomain")
            if len(kept) != len(found):
                subs["scope_dropped"] = found
            subs["subdomains"] = kept
            self._merge(subdomains=subs)
            self._done(step, detail=f"{len(subs.get('subdomains', []))} found"
                                    f" ({len(found) - len(kept)} out-of-scope)")
            if cancel():
                return

        if t.kind == "domain" and self._on("pd_subfinder"):
            step = self._step("subfinder (Docker)")
            res = tools_mod.subfinder(t.registered_domain or host,
                                     rate_limit=self.rate_limit)
            if not res.get("available"):
                self._done(step, status="skipped", detail=res.get("error", "toolbox not ready"))
            else:
                found = self._scope_values(res.get("subdomains", []), "subfinder")
                self._merge_subdomains(found, "subfinder")
                self._done(step, detail=f"{len(found)} subdomain(s)")
            if cancel():
                return

        if t.kind == "domain" and self._on("subcracker"):
            step = self._step("subcracker (Docker)")
            res = tools_mod.subcracker(t.registered_domain or host)
            if not res.get("available"):
                self._done(step, status="skipped", detail=res.get("error", "toolbox not ready"))
            else:
                self.results.setdefault("tools", {})["subcracker"] = {
                    "rc": res.get("rc"), "lines": res.get("lines", [])[:200]}
                self._done(step, detail=f"exit {res.get('rc')}, {len(res.get('lines', []))} line(s)")
            if cancel():
                return

        if self._on("pd_httpx"):
            step = self._step("httpx probe (Docker)")
            subs = self.results.get("subdomains", {}).get("subdomains", [])
            targets = self._scope_values(subs, "httpx") or [host]
            res = tools_mod.httpx(targets, rate_limit=self.rate_limit)
            if not res.get("available"):
                self._done(step, status="skipped", detail=res.get("error", "toolbox not ready"))
            else:
                live = res.get("live", [])
                self.results.setdefault("tools", {})["httpx"] = live[:500]
                self._done(step, detail=f"{len(live)} live host(s)")
            if cancel():
                return

        if ips and self._on("geo"):
            step = self._step("ASN / GeoIP enrichment")
            geo = passive_mod.enrich_ips(ips[: self.max_ips], timeout=self.timeout, session=S)
            self._merge(asn_geo=geo)
            self._done(step, detail=f"{len(geo)} IP(s) enriched")
            if cancel():
                return

        if ips and self._on("ports"):
            step = self._step("Port scan")
            portmap = {}
            for ip in ips[: self.max_ips]:
                if cancel():
                    break
                portmap[ip] = active_mod.scan_ports(ip, ports=self.ports, timeout=1.5)
                for p in portmap[ip]:
                    self._log(f"  open {ip}:{p['port']} ({p['service']})"
                              + (f" — {p['banner']}" if p.get("banner") else ""))
            self._merge(ports=portmap)
            self._done(step, detail=f"{sum(len(v) for v in portmap.values())} open port(s)")
            if cancel():
                return

        if self._on("http"):
            step = self._step("HTTP fingerprint")
            http = active_mod.http_probe(host, timeout=self.timeout,
                                         verify_ssl=self.verify_ssl, session=S)
            self._merge(http=http)
            self._done(step, detail=f"{len(http)} endpoint(s)")
            if cancel():
                return

        if self._on("tls"):
            step = self._step("TLS certificate")
            tls = active_mod.tls_info(host, timeout=self.timeout)
            self._merge(tls=tls)
            self._done(step, status="error" if tls.get("error") else "done",
                       detail=tls.get("error") or tls.get("issuer", "ok"))
            if cancel():
                return

        if self._on("robots"):
            step = self._step("robots.txt / sitemap / security.txt")
            robots = active_mod.robots_and_sitemap(host, timeout=self.timeout,
                                                   verify_ssl=self.verify_ssl, session=S)
            wk = active_mod.wellknown_resources(host, timeout=self.timeout,
                                                verify_ssl=self.verify_ssl, session=S)
            self._merge(robots=robots, wellknown=wk)
            self._done(step, detail=f"{len(robots.get('disallowed', []))} disallowed path(s); "
                                    f"security.txt {'yes' if wk.get('security_txt') else 'no'}")
            if cancel():
                return

        if t.kind == "domain" and self._on("search"):
            step = self._step("Search-engine OSINT (DuckDuckGo)")
            sr = search_mod.run(t.registered_domain or host, session=S)
            self._merge(search=sr)
            self._done(step, detail=f"{sr.get('total_results', 0)} result(s)")
            if cancel():
                return

        spider_urls = []
        spider_js = []
        if self._on("spider"):
            step = self._step("Spider (scope-aware crawl)")
            seeds = []
            if t.url:
                seeds.append(t.url)
            for probe in self.results.get("http", []) or []:
                u = probe.get("final_url") or probe.get("url")
                if u and not probe.get("error"):
                    seeds.append(u)
                    break
            if not seeds:
                seeds = [("https://" if self.verify_ssl else "http://") + host]
            try:
                sres = spider_mod.run(
                    seeds, scope=self.scope, session=S,
                    max_pages=int(self.spider_options.get("max_pages", 80)),
                    max_depth=int(self.spider_options.get("max_depth", 3)),
                    timeout=self.timeout, verify=self.verify_ssl,
                    rate_limit=max(1, self.rate_limit),
                    respect_robots=bool(self.spider_options.get("respect_robots", True)),
                    skip_stateful=bool(self.spider_options.get("skip_stateful", True)),
                    cancel=cancel,
                )
                spider_urls = self._scope_values(sres.get("urls", []), "spider")
                spider_js = self._scope_values(sres.get("js_files", []), "spider-js")
                sres["urls"] = spider_urls
                sres["js_files"] = spider_js
                self._merge(spider=sres)
                self._done(step, detail=f"{sres.get('pages_crawled', 0)} page(s); "
                                        f"{len(spider_urls)} URL(s); "
                                        f"{len(spider_js)} JS file(s)")
            except Exception as exc:  # noqa: BLE001 - crawl failure is non-fatal
                self._done(step, status="skipped", detail=f"{type(exc).__name__}: {exc}"[:180])
            if cancel():
                return

        if self._on("url_intel"):
            step = self._step("URL intel (gau → katana → buckets → rate-limited alive)")
            domain = t.registered_domain or host
            # Historical passive sources (gau/wayback/OTX) only make sense for a
            # registered domain; IP and URL targets rely on live crawling instead.
            gau_urls = []
            if t.kind == "domain":
                gau_res = tools_mod.gau(domain, rate_limit=self.rate_limit)
                gau_urls = (gau_res.get("urls", []) if gau_res.get("available")
                            and gau_res.get("rc") == 0 else [])
                if gau_urls:
                    self.results.setdefault("tools", {})["gau"] = {"urls": gau_urls[:500]}
            katana_urls = []
            if self._on("pd_katana"):
                # Seed the crawler from the exact URL when one was given, else the
                # first live HTTP endpoint, else https://host.
                base_url = t.url or ("https://" + host)
                for probe in self.results.get("http", []):
                    if probe.get("status") and not probe.get("error"):
                        base_url = t.url or probe.get("final_url") or probe.get("url") or base_url
                        break
                kat = tools_mod.katana(base_url, rate_limit=self.rate_limit)
                if kat.get("available") and kat.get("urls"):
                    katana_urls = kat["urls"]
                    self.results.setdefault("tools", {})["katana"] = {
                        "urls": kat["urls"][:500],
                        "js_files": kat.get("js_files", [])[:200],
                        "js_endpoints": kat.get("js_endpoints", [])[:200],
                    }
            crawl_urls = dedupe(list(spider_urls) + list(katana_urls or []))
            ui = urls_mod.run(domain, do_probe=True,
                              session=S, verify=self.verify_ssl,
                              rate_limit=self.rate_limit,
                              historical_urls=gau_urls or None,
                              historical_source="gau", crawl_urls=crawl_urls,
                              scope=self.scope)
            ncat = sum(len(v) for v in ui.get("categories", {}).values())
            self._merge(url_intel=ui)
            self._done(step, detail=f"{ui.get('total', 0)} urls; "
                                    f"{ui.get('alive_count', 0)} alive; "
                                    f"{ui.get('rate_limited_count', 0)} rate-limited; "
                                    f"{ncat} param-urls")
            if cancel():
                return

        if self._on("jsanalyze"):
            step = self._step("JS analyzer (secrets + endpoints)")
            js_urls = list((self.results.get("url_intel", {}) or {}).get("js_files", []))
            kat = ((self.results.get("tools", {}) or {}).get("katana", {}) or {}).get("urls", [])
            js_urls += [u for u in kat if u.lower().split("?")[0].endswith(".js")]
            js_urls += list(spider_js)
            js_urls = self._scope_values(dedupe(js_urls), "js")
            if not js_urls:
                self._done(step, status="skipped", detail="no JS files discovered")
            else:
                ja = js_mod.analyze(js_urls, verify=self.verify_ssl, session=S)
                secrets = ja.get("secrets", [])
                # AI triage — refine severity + flag low-hanging fruit. Only the
                # REDACTED previews are sent; the real secret never leaves here.
                if secrets and self.ai_enabled:
                    tri = ai_mod.triage_js_secrets(
                        secrets, api_key=self.ai_key, model=self.ai_model,
                        provider=self.ai_provider, base_url=self.ai_base_url,
                        verify_tls=self.ai_verify_tls)
                    if tri.get("error"):
                        self._log(f"  JS secret AI triage skipped: {tri['error']}", "warn")
                    else:
                        ja["secrets"] = secrets = tri["triaged"]
                        ja["ai_triaged"] = True
                        if tri.get("usage"):
                            ja["triage_usage"] = tri["usage"]
                            self._add_usage(tri["usage"])
                        lhf = sum(1 for s in secrets if s.get("lhf"))
                        self._log(f"  AI triaged {len(secrets)} secret(s); {lhf} low-hanging fruit")
                # Generate nuclei templates to re-validate the exposed secrets.
                templates = nucleigen_mod.generate(secrets)
                if templates:
                    ja["nuclei_templates"] = templates
                    self._log(f"  built {len(templates)} nuclei template(s) for re-validation")
                self._merge(jsanalyze=ja)
                hi = sum(1 for s in secrets if s.get("severity") in ("critical", "high"))
                self._done(step, detail=f"{ja.get('files_scanned', 0)} files; "
                                        f"{len(secrets)} secret(s) ({hi} high/crit); "
                                        f"{len(ja.get('endpoints', []))} endpoint(s); "
                                        f"{len(templates)} template(s)")
            if cancel():
                return

        if self._on("content"):
            step = self._step("Content / sensitive-file discovery")
            js_files = list((self.results.get("url_intel", {}) or {}).get("js_files", []))
            cres = content_mod.discover(host, js_files=js_files, timeout=self.timeout,
                                        verify=self.verify_ssl, session=S)
            self._merge(content=cres)
            if cres.get("error"):
                self._done(step, status="skipped", detail=cres["error"])
            else:
                nf = len(cres.get("findings", [])) + len(cres.get("source_maps", []))
                self._done(step, detail=f"{cres.get('checked', 0)} path(s) checked; {nf} exposure(s)")
            if cancel():
                return

        if self._on("nuclei"):
            step = self._step("nuclei vuln scan (Docker)")
            res = tools_mod.nuclei("https://" + host)
            if not res.get("available"):
                self._done(step, status="skipped", detail=res.get("error", "toolbox not ready"))
            else:
                findings = res.get("findings", [])
                self.results.setdefault("tools", {})["nuclei"] = findings[:200]
                self._done(step, status="done" if findings else "done",
                           detail=f"{len(findings)} finding(s)")
            if cancel():
                return

        if self._on("dalfox"):
            step = self._step("dalfox XSS scan (Docker)")
            cats = (self.results.get("url_intel", {}) or {}).get("categories", {}) or {}
            xss_urls = dedupe([x.get("url") for x in cats.get("xss", []) if x.get("url")])[:60]
            if not xss_urls:
                self._done(step, status="skipped", detail="no XSS-param URLs to test")
            else:
                res = tools_mod.dalfox_pipe(xss_urls)
                if not res.get("available"):
                    self._done(step, status="skipped", detail=res.get("error", "toolbox not ready"))
                else:
                    hits = res.get("results", [])
                    self.results.setdefault("tools", {})["dalfox"] = hits[:200]
                    self._done(step, detail=f"{len(xss_urls)} tested; {len(hits)} finding(s)")
            if cancel():
                return

        if self._on("oob"):
            step = self._step("OOB testing (interactsh)")
            start = tools_mod.interactsh_start()
            if not start.get("available"):
                self._done(step, status="skipped", detail=start.get("error", "toolbox not ready"))
            else:
                domain = start["payload_domain"]
                base = "https://" + host
                targets = oob_mod.build_targets(domain, self.results.get("url_intel", {}), base_url=base)
                sent = oob_mod.fire(targets, session=S, verify=self.verify_ssl) if targets else 0
                self._log(f"  OOB: {sent} probe(s) sent via {domain}; waiting for callbacks …")
                time.sleep(12)
                ev = tools_mod.interactsh_results()
                hits = oob_mod.correlate(targets, ev.get("events", []))
                tools_mod.interactsh_stop()
                self._merge(oob={"payload_domain": domain, "probes_sent": sent,
                                 "targets": len(targets), "interactions": hits})
                self._done(step, status="done" if hits else "done",
                           detail=f"{sent} probe(s); {len(hits)} OOB interaction(s)")
            if cancel():
                return

        if self._on("dorks"):
            step = self._step("Generating Google dorks")
            scope = t.registered_domain or host if t.kind == "domain" else host
            self._merge(dorks=dorks_mod.generate(scope, is_ip=t.is_ip))
            self._done(step, detail="catalogue built")

        # Aggregate everything with a severity into one Nessus-style summary.
        self._merge(severity_summary=self._severity_summary())

        # Evidence-driven vulnerability assessment: consolidate every signal into a
        # normalised finding set (confidence levels, dedup) + cross-scan history.
        vstep = self._step("Vulnerability assessment")
        assessment = findings_mod.build(self.results)
        kept, dropped = self.scope.filter_findings(assessment["findings"])
        if dropped:
            with self._lock:
                self.scope_filtered.extend([{**d, "stage": "findings"} for d in dropped[:120]])
            self._log(f"  Scope filter: dropped {len(dropped)} out-of-scope finding(s)", "warn")
        recalc = {s: 0 for s in findings_mod.SEV_RANK}
        for f in kept:
            recalc[f["severity"]] = recalc.get(f["severity"], 0) + 1
        assessment["findings"] = kept
        assessment["total"] = len(kept)
        assessment["counts"] = recalc
        assessment["scope_dropped"] = dropped[:200]
        hist = findings_store.reconcile(self.project_id, self.scan_id, assessment["findings"])
        assessment["status_counts"] = hist["status_counts"]
        assessment["resolved"] = hist["resolved"]
        self._merge(assessment=assessment)
        # New bugs spawn background subagents (bounded; deterministic without AI).
        try:
            new_findings = [f for f in assessment["findings"] if f.get("status") == "new"]
            self.subagents = subagents_mod.MANAGER.spawn_for_findings(
                new_findings, project_id=self.project_id or 0, scan_id=self.scan_id,
                target=self.target.value,
                ai_cfg={"provider": self.ai_provider, "model": self.ai_model,
                        "api_key": self.ai_key, "base_url": self.ai_base_url,
                        "verify_tls": self.ai_verify_tls},
                max_agents=8,
            )
            if self.subagents:
                self._log(f"  Spawned {len(self.subagents)} subagent(s) for new finding(s)")
        except Exception as exc:  # noqa: BLE001
            self._log(f"  Subagent spawn skipped: {exc}", "warn")
        vc = assessment["counts"]
        self._done(vstep, detail=f"{assessment['total']} finding(s): "
                                 f"{vc['critical']}C/{vc['high']}H/{vc['medium']}M · "
                                 f"{hist['status_counts']['new']} new, "
                                 f"{hist['status_counts']['resolved']} resolved")

        # Correlation + deliverables: priority surfaces, inventory CSV row counts,
        # and 94-item checklist coverage scored against this scan's results.
        step = self._step("Correlation & deliverables")
        self._merge(params=params_mod.inventory(self.results))
        self._merge(inventory=inventory_mod.summary(self.results))
        self._merge(checklist=checklist_mod.coverage(self.results))
        cl = self.results["checklist"]["counts"]
        inv_rows = sum(self.results["inventory"]["inventory_counts"].values())
        self._done(step, detail=f"{cl['covered']} covered / {cl['partial']} partial / "
                                f"{cl['manual']} manual; {inv_rows} inventory row(s)")

        if self.ai_enabled:
            label = ai_mod.PROVIDERS.get(self.ai_provider, {}).get("label", self.ai_provider)
            step = self._step(f"AI analysis ({label})")
            ai_out = ai_mod.analyze(
                self.results, api_key=self.ai_key, model=self.ai_model,
                provider=self.ai_provider, base_url=self.ai_base_url,
                verify_tls=self.ai_verify_tls,
            )
            self._add_usage(ai_out.get("usage"))
            self._merge(ai=ai_out)
            self._done(step, status="error" if ai_out.get("error") else "done",
                       detail=ai_out.get("error") or "analysis ready")
        elif self._on("ai"):
            self._merge(ai={"markdown": "", "error": "AI enabled but no usable provider/key — skipped."})
