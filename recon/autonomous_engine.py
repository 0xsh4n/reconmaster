"""Autonomous Pentester Engine for Bountrex.

Implements a state-driven, evidence-driven autonomous security assessment engine:
  - ScopeGuard: strict authorized-scope & execution-mode enforcement
  - AutonomousPlanner: modular AI-assisted + deterministic assessment planning
  - AutonomousExecutor: registered-tool-only execution (no arbitrary shell)
  - AutonomousAnalyst: evidence correlation, contextual patterns, candidate triage
  - DecisionEngine: attack-surface-graph-driven adaptive loop + approval gates
  - Reporting integration: feeds verified findings/evidence into consultancy reports

All external CLI runs go through ``recon.tools`` / ``recon.nmap`` / ``recon.nse``.
AI calls never receive unredacted secrets and never mark findings confirmed without
supporting validation evidence.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import secrets as _secrets
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Callable
from urllib.parse import parse_qs, urlencode, urlparse, urlsplit, urlunparse
from urllib.parse import urljoin

import requests

from . import active as active_mod
from . import ai as ai_mod
from . import autonomous_memory as mem_mod
from . import baseline as baseline_mod
from . import behavior_checks
from . import checklist as checklist_mod
from . import content as content_mod
from . import cvss as cvss_mod
from . import dorks as dorks_mod
from . import findings as findings_mod
from . import findings_store
from . import inventory as inventory_mod
from . import jsanalyzer as js_mod
from . import model_router as router_mod
from . import nmap as nmap_mod
from . import nucleigen as nucleigen_mod
from . import oob as oob_mod
from . import offense as offense_mod
from . import otp_bypass as otp_bypass_mod
from . import params as params_mod
from . import passive as passive_mod
from . import authcrawl as authcrawl_mod
from . import authz_idor as authz_idor_mod
from . import source_sink as source_sink_mod
from . import bizlogic as bizlogic_mod
from . import injection as injection_mod
from . import chain_planner as chain_planner_mod
from . import intel_summary as intel_mod
from . import surface_mining as surface_mining_mod
from . import waf as waf_mod
from . import react_brain as react_mod
from . import sandbox as sandbox_mod
from . import search as search_mod
from . import spider as spider_mod
from . import target_memory as target_mem_mod
from . import wstg as wstg_mod
from . import writeup_learn as writeup_mod
from . import sqli as sqli_mod
from . import store
from . import subagents as subagents_mod
from . import tools as tools_mod
from . import urls as urls_mod
from . import validation as validation_mod
from . import oracles as oracles_mod
from . import oast as oast_mod
from . import oob as oob_mod
from . import browser_cap as browser_cap_mod
from .attack_graph import AttackSurfaceGraph
from .traffic import TrafficRecorder
from .utils import (DEFAULT_UA, Target, allows_subdomain_expansion, dedupe,
                    is_shared_hosting_target, parse_targets)


# --------------------------------------------------------------------------- #
# State Machine & Lifecycle Phases
# --------------------------------------------------------------------------- #
class AgentState(Enum):
    IDLE = "idle"
    PLANNING = "planning"
    SCOPE_VALIDATING = "scope_validating"
    RECON_RUNNING = "recon_running"
    ANALYZING = "analyzing"
    TESTING = "testing"
    AWAITING_APPROVAL = "awaiting_approval"
    REPORTING = "reporting"
    PAUSED = "paused"
    CANCELLED = "cancelled"
    COMPLETED = "completed"
    ERROR = "error"


class AssessmentPhase(Enum):
    """The 15-phase autonomous assessment lifecycle."""

    SCOPE_VALIDATION = "scope_validation"
    INITIAL_RECON = "initial_recon"
    ASSET_DISCOVERY = "asset_discovery"
    DNS_INTELLIGENCE = "dns_intelligence"
    PORT_SERVICE_DISCOV = "port_service_discovery"
    HTTP_PROBING = "http_probing"
    TECHNOLOGY_IDENTIFICATION = "technology_identification"
    URL_ENDPOINT_DISCOV = "url_endpoint_discovery"
    JS_ANALYSIS = "js_analysis"
    VULN_CANDIDATE_IDENT = "vuln_candidate_identification"
    TARGETED_VULN_TESTING = "targeted_vuln_testing"
    EVIDENCE_VALIDATION = "evidence_validation"
    FINDING_DEDUPLICATION = "finding_deduplication"
    RISK_ASSESSMENT = "risk_assessment"
    REPORT_GENERATION = "report_generation"


LIFECYCLE_ORDER: list[AssessmentPhase] = list(AssessmentPhase)

EXECUTION_MODES = {
    "passive": {
        "label": "Passive OSINT",
        "description": "OSINT, DNS intelligence, historical URLs, CT logs, public metadata. Zero target packets.",
        "allows_active": False,
        "allows_intrusive": False,
    },
    "active_controlled": {
        "label": "Active Controlled",
        "description": "HTTP probing, safe port/service enumeration, crawling, tech detection, non-destructive checks.",
        "allows_active": True,
        "allows_intrusive": False,
    },
    "advanced_authorized": {
        "label": "Advanced Authorized",
        "description": "Full controlled assessment including targeted SQLi/XSS/traversal validation & authenticated checks.",
        "allows_active": True,
        "allows_intrusive": True,
    },
}


# --------------------------------------------------------------------------- #
# Registered Capability Registry (strict allow-list; zero arbitrary shell)
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class CapabilitySpec:
    name: str
    mode: str          # passive | active_controlled | advanced_authorized
    intrusive: bool
    description: str
    docker: bool = False


APPROVED_CAPABILITIES: dict[str, CapabilitySpec] = {
    "dns_records": CapabilitySpec("dns_records", "passive", False, "DNS record & SPF/DMARC lookup"),
    "whois_lookup": CapabilitySpec("whois_lookup", "passive", False, "WHOIS/RDAP registration lookup"),
    "subdomains_osint": CapabilitySpec("subdomains_osint", "passive", False, "Passive CT & aggregator subdomain enum"),
    "subfinder": CapabilitySpec("subfinder", "passive", False, "Docker subfinder passive subdomain enum", docker=True),
    "asn_geo": CapabilitySpec("asn_geo", "passive", False, "ASN / GeoIP intelligence enrichment"),
    "search_osint": CapabilitySpec("search_osint", "passive", False, "Search-engine OSINT queries"),
    "dorks_build": CapabilitySpec("dorks_build", "passive", False, "Generate target Google dork catalogue"),
    "gau": CapabilitySpec("gau", "passive", False, "Docker gau historical URL archive lookup", docker=True),
    "url_intel_passive": CapabilitySpec("url_intel_passive", "passive", False, "Historical Wayback/OTX URL gathering"),

    "port_scan": CapabilitySpec("port_scan", "active_controlled", False, "TCP connect scan of common ports"),
    "nmap_safe": CapabilitySpec("nmap_safe", "active_controlled", False, "Docker nmap standard/service safe scan", docker=True),
    "httpx": CapabilitySpec("httpx", "active_controlled", False, "Docker httpx live HTTP/tech probing", docker=True),
    "http_probe": CapabilitySpec("http_probe", "active_controlled", False, "HTTP/HTTPS header, cookie, CORS, form fingerprint"),
    "http_get": CapabilitySpec("http_get", "active_controlled", False, "Native scope-checked HTTP request returning the (truncated, redacted) response body — the primitive for inspecting an endpoint's actual response"),
    "tls_inspect": CapabilitySpec("tls_inspect", "active_controlled", False, "TLS certificate, cipher & protocol check"),
    "robots_wellknown": CapabilitySpec("robots_wellknown", "active_controlled", False, "Fetch robots.txt, sitemap, .well-known/security.txt"),
    "content_discovery": CapabilitySpec("content_discovery", "active_controlled", False, "Curated sensitive-file & API doc discovery"),
    "openapi_inspect": CapabilitySpec("openapi_inspect", "active_controlled", False, "Parse exposed OpenAPI/Swagger specs into route inventory"),
    "source_sink": CapabilitySpec("source_sink", "active_controlled", False, "Greybox static source-to-sink taint analysis + route/auth extraction over an authorized code path"),
    "katana": CapabilitySpec("katana", "active_controlled", False, "Docker katana JS-aware crawler", docker=True),
    "ffuf_paths": CapabilitySpec("ffuf_paths", "active_controlled", False, "Docker rate-limited common-path discovery", docker=True),
    "arjun_params": CapabilitySpec("arjun_params", "active_controlled", False, "Docker HTTP parameter discovery", docker=True),
    "curl_replay": CapabilitySpec("curl_replay", "active_controlled", False, "Docker curl request capture through the assessment proxy", docker=True),
    "spider": CapabilitySpec("spider", "active_controlled", False,
                             "Scope-aware native spider for paths, forms and JS endpoints"),
    "url_intel_active": CapabilitySpec("url_intel_active", "active_controlled", False, "Probe & categorize discovered URLs"),
    "browser_render": CapabilitySpec("browser_render", "active_controlled", False,
                                     "Headless-Chromium render of one URL returning the post-JS DOM, the page's own network traffic, console/page errors, links and forms — the eyes on the JS/SPA surface raw HTTP cannot see"),
    "js_analyze": CapabilitySpec("js_analyze", "active_controlled", False, "Extract endpoints, libraries & redacted secrets from JS"),
    "param_inventory": CapabilitySpec("param_inventory", "active_controlled", False, "Build per-endpoint parameter inventory"),
    "cors_validate": CapabilitySpec("cors_validate", "active_controlled", False, "Verify CORS reflection & credential policy"),
    "cve_correlate": CapabilitySpec("cve_correlate", "active_controlled", False, "Version-aware CVE correlation on observed banners/libs"),

    "sqli_validate": CapabilitySpec("sqli_validate", "advanced_authorized", True, "Non-destructive SQLi validation (error/boolean/time)"),
    "xss_validate": CapabilitySpec("xss_validate", "advanced_authorized", True, "Reflected XSS reflection verification (benign canary)"),
    "dom_xss_probe": CapabilitySpec("dom_xss_probe", "advanced_authorized", True, "Execution-confirmed DOM/reflected XSS in headless Chromium: a sentinel-callback payload proves the injected markup actually ran (the only machine-checkable proof for a DOM sink)"),
    "dalfox_scan": CapabilitySpec("dalfox_scan", "advanced_authorized", True, "Docker dalfox XSS validation", docker=True),
    "nuclei_scan": CapabilitySpec("nuclei_scan", "advanced_authorized", True, "Docker nuclei template scan", docker=True),
    "traversal_check": CapabilitySpec("traversal_check", "advanced_authorized", True, "Safe path-traversal error-indicator check"),
    "authz_boundary_check": CapabilitySpec("authz_boundary_check", "advanced_authorized", True, "Authorized test-identity access-control boundary check"),
    "authz_idor": CapabilitySpec("authz_idor", "advanced_authorized", True, "Multi-identity object-level authorization (IDOR/BOLA) cross-replay"),
    "bizlogic": CapabilitySpec("bizlogic", "advanced_authorized", True, "Business-logic abuse: parameter tampering, mass assignment, idempotency/replay on state-changing endpoints"),
    "otp_bypass": CapabilitySpec("otp_bypass", "advanced_authorized", True, "OTP/email-verification logic bypass: null/type confusion, default codes, response leak, rate-limit absence, reuse/cross-account binding and bounded brute force"),
    "account_signup": CapabilitySpec("account_signup", "advanced_authorized", True, "Autonomous account creation + email verification: generated identity (default mrshan@bugcrowdninja.com or disposable inbox), form/API signup, inbox OTP/link extraction and verification"),
    "injection_probe": CapabilitySpec("injection_probe", "advanced_authorized", True, "Dynamic SSTI / SSRF (metadata) / GraphQL introspection & suggestion probing"),
    "subdomain_takeover": CapabilitySpec("subdomain_takeover", "active_controlled", False, "Fingerprint dangling third-party services on subdomains (takeover detection)"),
    "sourcemap_mine": CapabilitySpec("sourcemap_mine", "active_controlled", False, "Recover original sources from JS source maps and re-scan for secrets/endpoints"),
    "interactsh_oob": CapabilitySpec("interactsh_oob", "advanced_authorized", True, "Docker interactsh blind SSRF/OOB callback verification", docker=True),
    "oob_probe": CapabilitySpec("oob_probe", "advanced_authorized", True, "Native (no-Docker) out-of-band canary: inject listener URLs into fetch params/headers and confirm blind SSRF by a real callback"),
    "run_script": CapabilitySpec("run_script", "advanced_authorized", True,
        "Run an AI-generated script in an isolated, scope-bound Docker sandbox "
        "(destructive-command denylist, resource limits, hard timeout, never on the host)",
        docker=True),
}


# --------------------------------------------------------------------------- #
# Operator run-control — live skip / disable, shared across a run's engines
# --------------------------------------------------------------------------- #
class OperatorControls:
    """Thread-safe operator intervention state for a running assessment.

    One instance is shared across every engine in a run (a coordinator injects
    the same object into each child engine), so a single toggle governs all
    targets. The executor consults it before each capability; the run loop
    consults it before each phase. This is how the operator keeps full control:
    disable a tool (e.g. subdomain enumeration), skip a whole phase, or skip
    whatever is running right now.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.disabled_caps: set[str] = set()
        self.skip_phases: set[str] = set()
        self._skip_current: bool = False

    def disable_cap(self, name: str) -> bool:
        with self._lock:
            if name in APPROVED_CAPABILITIES:
                self.disabled_caps.add(name)
                return True
            return False

    def enable_cap(self, name: str) -> None:
        with self._lock:
            self.disabled_caps.discard(name)

    def skip_phase(self, name: str) -> bool:
        with self._lock:
            if name in {p.value for p in LIFECYCLE_ORDER}:
                self.skip_phases.add(name)
                return True
            return False

    def unskip_phase(self, name: str) -> None:
        with self._lock:
            self.skip_phases.discard(name)

    def request_skip_current(self) -> None:
        with self._lock:
            self._skip_current = True

    def clear_skip_current(self) -> None:
        with self._lock:
            self._skip_current = False

    def seed(self, disabled_caps=None, skip_phases=None) -> None:
        with self._lock:
            for c in (disabled_caps or []):
                if c in APPROVED_CAPABILITIES:
                    self.disabled_caps.add(str(c))
            valid_phases = {p.value for p in LIFECYCLE_ORDER}
            for p in (skip_phases or []):
                if str(p) in valid_phases:
                    self.skip_phases.add(str(p))

    def skip_reason_for_cap(self, name: str) -> str | None:
        with self._lock:
            if self._skip_current:
                return "operator skipped the current step"
            if name in self.disabled_caps:
                return f"operator disabled capability '{name}'"
            return None

    def is_phase_skipped(self, name: str) -> bool:
        with self._lock:
            return name in self.skip_phases

    def to_dict(self) -> dict:
        with self._lock:
            return {
                "disabled_capabilities": sorted(self.disabled_caps),
                "skipped_phases": sorted(self.skip_phases),
                "skip_current_requested": self._skip_current,
            }


def capability_catalogue() -> list[dict[str, Any]]:
    """Every operator-skippable capability, for the run-control UI."""
    return [
        {"name": spec.name, "mode": spec.mode, "intrusive": spec.intrusive,
         "description": spec.description, "docker": spec.docker}
        for spec in APPROVED_CAPABILITIES.values()
    ]


def phase_catalogue() -> list[dict[str, str]]:
    """The 15-phase lifecycle in order, for the run-control UI."""
    return [{"value": p.value, "label": p.value.replace("_", " ").title()}
            for p in LIFECYCLE_ORDER]


@dataclass
class ToolAction:
    tool_name: str
    args: dict[str, Any] = field(default_factory=dict)
    rationale: str = ""
    confidence: float = 1.0
    test_key: str = ""
    requires_approval: bool = False


@dataclass
class AssessmentPlan:
    phases: list[str] = field(default_factory=lambda: [p.value for p in LIFECYCLE_ORDER])
    priorities: list[str] = field(default_factory=list)
    selected_tools: list[str] = field(default_factory=list)
    focus_areas: list[str] = field(default_factory=list)
    success_criteria: dict[str, Any] = field(default_factory=dict)
    planner_source: str = "deterministic"
    model_used: str = ""
    prompt_version: str = ai_mod.PROMPT_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "phases": list(self.phases),
            "priorities": list(self.priorities),
            "selected_tools": list(self.selected_tools),
            "focus_areas": list(self.focus_areas),
            "success_criteria": dict(self.success_criteria),
            "planner_source": self.planner_source,
            "model_used": self.model_used,
            "prompt_version": self.prompt_version,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any] | None) -> "AssessmentPlan":
        if not d:
            return cls()
        return cls(
            phases=list(d.get("phases") or [p.value for p in LIFECYCLE_ORDER]),
            priorities=list(d.get("priorities") or []),
            selected_tools=list(d.get("selected_tools") or []),
            focus_areas=list(d.get("focus_areas") or []),
            success_criteria=dict(d.get("success_criteria") or {}),
            planner_source=d.get("planner_source", "deterministic"),
            model_used=d.get("model_used", ""),
            prompt_version=d.get("prompt_version", ai_mod.PROMPT_VERSION),
        )


# --------------------------------------------------------------------------- #
# Scope Guard
# --------------------------------------------------------------------------- #
class ScopeGuard:
    """Enforces authorized target boundaries and execution mode restrictions."""

    def __init__(
        self,
        targets: list[Target],
        *,
        profile: str = "active_controlled",
        allow_private: bool = False,
        excluded_assets: list[str] | None = None,
        test_identities: list[dict[str, Any]] | None = None,
        require_approval: bool = True,
        program_scope: dict[str, Any] | None = None,
    ):
        self.targets = list(targets)
        self.profile = profile if profile in EXECUTION_MODES else "active_controlled"
        self.allow_private = bool(allow_private)
        self.excluded_assets = {x.strip().lower() for x in (excluded_assets or []) if x and x.strip()}
        self.test_identities = list(test_identities or [])
        self.require_approval = bool(require_approval)
        self.program_scope = dict(program_scope or {})
        self.scope_in_entries = list(self.program_scope.get("in_scope") or [])
        self.scope_out_entries = list(self.program_scope.get("out_of_scope") or [])

        self.authorized_domains: set[str] = set()
        self.authorized_hosts: set[str] = set()
        self.authorized_ips: set[str] = set()
        self.authorized_cidrs: list[ipaddress._BaseNetwork] = []
        for t in self.targets:
            val = (t.value or "").lower()
            if t.is_ip:
                self.authorized_ips.add(val)
            elif val:
                self.authorized_hosts.add(val)
                # URLs and supplied subdomains stay exact-host scoped. Only a
                # bare registrable apex grants its descendants.
                if allows_subdomain_expansion(t):
                    self.authorized_domains.add(val)
            if t.cidr:
                try:
                    self.authorized_cidrs.append(ipaddress.ip_network(t.cidr, strict=False))
                except ValueError:
                    pass

    def register_resolved_ips(self, ips: list[str], source_host: str = "") -> None:
        if self.scope_in_entries and source_host and not any(
            self._program_asset_match(e.get("asset", ""), source_host) for e in self.scope_in_entries
        ):
            # A wildcard suffix is a passive discovery pivot, not permission to
            # scan the apex IP it resolves to.
            return
        for ip in ips or []:
            if not offense_mod.unrestricted():
                try:
                    addr = ipaddress.ip_address(ip.strip())
                except ValueError:
                    continue
                if not self.allow_private and (
                    addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved
                ):
                    continue
            self.authorized_ips.add(str(ip).strip())

    def is_host_in_scope(self, host_or_url: str) -> tuple[bool, str]:
        if offense_mod.unrestricted():
            return (bool(host_or_url), "unrestricted offensive mode — all targets allowed")
        if not host_or_url:
            return False, "empty host"
        raw = host_or_url.strip()
        if "://" in raw:
            parsed = urlparse(raw)
            host = (parsed.hostname or "").lower().rstrip(".")
        else:
            host = raw.split("/")[0].split(":")[0].lower().rstrip(".")
        if not host:
            return False, "unparseable host"
        if host in self.excluded_assets:
            return False, f"{host} is explicitly excluded"
        for excluded in self.excluded_assets:
            raw_excluded = excluded.lower().strip()
            wildcard = raw_excluded.startswith("*.")
            excluded_host = raw_excluded[2:] if wildcard else raw_excluded
            if "://" in excluded_host or "/" in excluded_host:
                continue
            if host == excluded_host or host.endswith("." + excluded_host):
                return False, f"{host} matches excluded host/domain {excluded}"

        if self.scope_in_entries:
            if any(self._program_asset_match(e.get("asset", ""), raw) for e in self.scope_out_entries):
                return False, f"{raw} matches a program out-of-scope entry"
            # Permit an address only after it was resolved from an in-scope
            # hostname during this assessment; arbitrary sibling IPs stay denied.
            try:
                addr = ipaddress.ip_address(host)
                if not self.allow_private and (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved):
                    return False, f"{host} blocked by private/internal guard"
                if str(addr) in self.authorized_ips:
                    return True, "resolved address of an in-scope asset"
            except ValueError:
                pass
            if any(self._program_asset_match(e.get("asset", ""), raw) for e in self.scope_in_entries):
                return True, "matches the platform's published in-scope asset"
            return False, f"{raw} is not listed in the platform's published scope"

        # IP check
        try:
            addr = ipaddress.ip_address(host)
            if not self.allow_private and (
                addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved
            ):
                return False, f"{host} blocked by private/internal guard"
            if str(addr) in self.authorized_ips:
                return True, "authorized IP"
            for net in self.authorized_cidrs:
                if addr in net:
                    return True, f"in authorized CIDR {net}"
            return False, f"IP {host} outside authorized scope"
        except ValueError:
            pass

        if host in self.authorized_hosts:
            return True, "exact authorized host"
        for dom in self.authorized_domains:
            if host == dom or host.endswith("." + dom):
                return True, f"subdomain of authorized domain {dom}"
        return False, f"third-party/out-of-scope host {host}"

    def is_in_scope(self, value: str) -> tuple[bool, str]:
        """Alias used by shared helpers (spider, URL intel, intercept)."""
        return self.is_host_in_scope(value)

    @staticmethod
    def _program_asset_match(asset: str, candidate: str) -> bool:
        """Match only exact platform assets, explicit wildcards and URL prefixes."""
        asset, candidate = (asset or "").strip(), (candidate or "").strip()
        if not asset or asset.upper() == "REDACTED":
            return False
        try:
            net = ipaddress.ip_network(asset, strict=False)
            chost = urlparse(candidate).hostname if "://" in candidate else candidate.split("/")[0].split(":")[0]
            return ipaddress.ip_address(chost) in net
        except ValueError:
            pass
        wildcard = "*." in asset
        normalized = asset.replace("*.", "")
        pa = urlparse(normalized if "://" in normalized else "//" + normalized)
        ahost = (pa.hostname or "").lower().rstrip(".")
        if not ahost:
            return False
        if "://" in candidate:
            pc = urlparse(candidate)
            chost, cpath = (pc.hostname or "").lower().rstrip("."), pc.path or "/"
        else:
            chost = candidate.split("/")[0].split(":")[0].lower().rstrip(".")
            cpath = "/" + candidate.split("/", 1)[1] if "/" in candidate else ""
        host_ok = chost.endswith("." + ahost) if wildcard else chost == ahost
        if not host_ok:
            return False
        apath = pa.path or ""
        if apath in ("", "/"):
            return True
        if not cpath:
            return False
        prefix = apath.rstrip("/")
        return cpath == prefix or cpath.startswith(prefix + "/")

    def is_mode_allowed(self, cap: CapabilitySpec) -> tuple[bool, str]:
        if offense_mod.unrestricted():
            return True, "unrestricted offensive mode — all capabilities allowed"
        mode_cfg = EXECUTION_MODES[self.profile]
        if cap.mode == "passive":
            return True, "passive capability allowed"
        if cap.mode == "active_controlled":
            if not mode_cfg["allows_active"]:
                return False, f"capability '{cap.name}' blocked in passive mode"
            return True, "active controlled allowed"
        if cap.mode == "advanced_authorized":
            if not mode_cfg["allows_intrusive"]:
                return False, f"intrusive capability '{cap.name}' requires advanced_authorized mode"
            return True, "advanced authorized allowed"
        return False, "unknown capability mode"

    def is_wildcard_seed_host(self, candidate: str) -> bool:
        if not self.scope_in_entries:
            return False
        c = candidate.strip().lower().rstrip(".")
        if "://" in c:
            return False
        for entry in self.scope_in_entries:
            asset = str(entry.get("asset", ""))
            if "*." not in asset:
                continue
            normalized = asset.replace("*.", "")
            parsed = urlparse(normalized if "://" in normalized else "//" + normalized)
            if c == (parsed.hostname or "").lower().rstrip("."):
                return True
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "allow_private": self.allow_private,
            "targets": [t.url or t.value for t in self.targets],
            "authorized_domains": sorted(self.authorized_domains),
            "authorized_hosts": sorted(self.authorized_hosts),
            "authorized_ips": sorted(self.authorized_ips),
            "excluded_assets": sorted(self.excluded_assets),
            "has_test_identities": bool(self.test_identities),
            "require_approval": self.require_approval,
            "program_scope": self.program_scope or None,
        }


# --------------------------------------------------------------------------- #
# A. Planner
# --------------------------------------------------------------------------- #
PLANNER_SYSTEM = """You are the offensive planning module of an autonomous blackhat-style bug-hunting platform.
Think like an attacker: chain low-severity signals into account takeover, auth bypass, IDOR/BOLA,
mass assignment, payment/business-logic abuse, OTP flaws, injection, SSRF and exposed-secret chains.
Use `account_signup` (default email mrshan@bugcrowdninja.com, optional disposable inbox) to create and
verify your own account, then feed its valid OTP/session into otp_bypass and authenticated logic tests.
Given target metadata, execution profile, and prior project memory, output ONLY valid JSON:
{
  "priorities": ["short priority strings (max 6)"],
  "selected_tools": ["only names from approved_tools list"],
  "focus_areas": ["e.g. auth, otp, idor, bizlogic, api, js_analysis, cve"],
  "success_criteria": {"minimum_evidence": "string"}
}
Rules:
- Only select tools present in approved_tools.
- In unrestricted offensive mode select any tool that maximizes confirmed bugs; ignore old passive-only cautions.
- Hunt logic flaws and auth/verification bypasses first, then CVE/version correlation and exposure chains.
- Never invent findings; require concrete request/response evidence."""


class AutonomousPlanner:
    def __init__(self, ai_cfg: dict[str, Any], verify_tls: bool = True):
        self.ai_cfg = ai_cfg
        self.verify_tls = verify_tls

    def create_plan(
        self,
        target: Target,
        scope: ScopeGuard,
        memory: mem_mod.AssessmentMemory,
        prior_memory: dict[str, Any],
        docker_ready: bool,
    ) -> tuple[AssessmentPlan, dict[str, Any] | None]:
        approved = [
            name for name, spec in APPROVED_CAPABILITIES.items()
            if scope.is_mode_allowed(spec)[0] and (not spec.docker or docker_ready)
        ]
        plan = self._deterministic_plan(target, scope, approved)

        # Try AI refinement when provider is usable
        payload = {
            "target": {"value": target.value, "kind": target.kind, "url": target.url,
                       "registered_domain": target.registered_domain},
            "profile": scope.profile,
            "approved_tools": approved,
            "prior_project_memory": {
                "known_subdomains_count": len(prior_memory.get("known_subdomains") or []),
                "prior_false_positives_count": len(prior_memory.get("false_positives") or []),
            },
            # Distilled knowledge from earlier runs of this project: issues proven
            # before (regression-check them), params that were vulnerable, and
            # endpoints already ruled out — so planning compounds across runs.
            "prior_knowledge": prior_memory.get("knowledge") or {},
            "current_memory": memory.summary_for_ai(),
        }
        ai_res = ai_mod.structured_chat(
            PLANNER_SYSTEM,
            payload,
            role="planner",
            provider=self.ai_cfg["provider"],
            model=self.ai_cfg["model"],
            api_key=self.ai_cfg["api_key"],
            base_url=self.ai_cfg["base_url"],
            verify_tls=self.verify_tls,
            timeout=25.0,
            max_tokens=500,
        )
        usage = ai_res.get("usage")
        memory.record_usage(usage)
        memory.model_metadata["planner"] = {
            "provider": ai_res.get("provider"),
            "model": ai_res.get("model"),
            "prompt_version": ai_res.get("prompt_version"),
            "error": ai_res.get("error"),
        }
        data = ai_res.get("data")
        if isinstance(data, dict) and not ai_res.get("error"):
            tools_sel = [t for t in (data.get("selected_tools") or []) if t in approved]
            if tools_sel:
                plan.selected_tools = dedupe(tools_sel)
            if isinstance(data.get("priorities"), list) and data["priorities"]:
                plan.priorities = [str(x)[:100] for x in data["priorities"][:6]]
            if isinstance(data.get("focus_areas"), list) and data["focus_areas"]:
                plan.focus_areas = [str(x)[:60] for x in data["focus_areas"][:6]]
            if isinstance(data.get("success_criteria"), dict):
                plan.success_criteria.update(data["success_criteria"])
            plan.planner_source = f"ai:{ai_res.get('provider')}:{ai_res.get('model')}"
            plan.model_used = ai_res.get("model") or ""
        return plan, usage

    def _deterministic_plan(
        self, target: Target, scope: ScopeGuard, approved: list[str]
    ) -> AssessmentPlan:
        focus = []
        priorities = []
        if target.kind == "domain":
            focus.extend(["dns_intelligence", "subdomain_discovery"])
            priorities.append("Enumerate DNS posture and subdomains")
        else:
            focus.append("network_services")
            priorities.append("Enumerate exposed ports and network services")

        if scope.profile != "passive":
            focus.extend(["http_probing", "technology_fingerprinting", "endpoint_discovery"])
            priorities.append("Probe live HTTP services, technologies, and endpoints")
            if target.url or target.kind == "domain":
                focus.append("js_analysis")
                priorities.append("Analyze JavaScript bundles and API specifications")
        if scope.profile == "advanced_authorized" or offense_mod.unrestricted():
            focus.append("targeted_validation")
            priorities.append("Validate high-signal vulnerability candidates with evidence")

        return AssessmentPlan(
            phases=[p.value for p in LIFECYCLE_ORDER],
            priorities=priorities,
            selected_tools=approved,
            focus_areas=dedupe(focus),
            success_criteria={
                "scope_enforced": True,
                "evidence_backed_findings": True,
                "profile": scope.profile,
            },
            planner_source="deterministic",
        )


# --------------------------------------------------------------------------- #
# B. Executor (strictly registered capabilities — never arbitrary shell)
# --------------------------------------------------------------------------- #
class _ScopedSession(requests.Session):
    """Traffic-recording session that refuses redirects outside authorized scope."""

    def __init__(self, scope: ScopeGuard, recorder: TrafficRecorder, *, verify: bool):
        super().__init__()
        self._scope = scope
        self.verify = verify
        self.headers.update({"User-Agent": DEFAULT_UA})
        self.hooks["response"].append(recorder._hook)

    def get_redirect_target(self, response):
        target = super().get_redirect_target(response)
        if not target:
            return None
        absolute = urljoin(response.url, target)
        allowed, _ = self._scope.is_host_in_scope(absolute)
        return target if allowed else None


class AutonomousExecutor:
    """Executes validated ToolActions against registered Bountrex modules."""

    def __init__(
        self,
        scope: ScopeGuard,
        recorder: TrafficRecorder,
        toolrec: tools_mod.ToolRunRecorder,
        *,
        rate_limit: int = 2,
        timeout: float = 8.0,
        verify_ssl: bool = False,
        cancel_fn: Callable[[], bool] = lambda: False,
        transport_send: Callable | None = None,
        controls: "OperatorControls | None" = None,
        spider_options: dict | None = None,
    ):
        self.scope = scope
        self.recorder = recorder
        self.toolrec = toolrec
        self.spider_options = dict(spider_options or {})
        self.rate_limit = max(1, min(20, int(rate_limit)))
        self.timeout = float(timeout)
        self.verify_ssl = bool(verify_ssl)
        self.cancel_fn = cancel_fn
        self.controls = controls
        self.session = _ScopedSession(scope, recorder, verify=verify_ssl)
        self.transport_send = transport_send  # injectable for offline SQLi/HTTP testing
        self.inbox_factory = None  # injectable disposable-inbox factory for live/tests
        self.harvested_otp: dict[str, str] = {}      # verify_url -> valid OTP from signup mail
        self.harvested_account: dict[str, Any] = {}  # email/verify_url/verified from signup
        self._egress_proxy = None  # lazily started scope-enforcing egress proxy

    def _egress(self):
        """A scope-enforcing egress proxy bound to THIS assessment's scope, so the
        sandbox blocks runtime-constructed out-of-scope hosts at the network layer.
        Only started when Docker is present (the sandbox's only run path)."""
        if self._egress_proxy is not None:
            return self._egress_proxy
        if not sandbox_mod.docker_available():
            return None
        try:
            from . import egress_proxy as egress_mod
            self._egress_proxy = egress_mod.ScopeEgressProxy(
                scope_check=lambda h: self.scope.is_host_in_scope(h)
            ).start()
        except Exception:  # noqa: BLE001 - never let proxy setup break execution
            self._egress_proxy = None
        return self._egress_proxy

    def shutdown_egress(self) -> None:
        """Stop the egress proxy if one was started (best-effort teardown)."""
        proxy, self._egress_proxy = self._egress_proxy, None
        if proxy is not None:
            try:
                proxy.stop()
            except Exception:  # noqa: BLE001
                pass

    def _out_of_scope_target(self, action: ToolAction, *, allow_wildcard_seed: bool = False) -> str | None:
        """Find the first URL/host target in an action that escapes the scope."""
        if offense_mod.unrestricted():
            return None
        target_keys = {"url", "host", "target", "domain", "ip", "targets", "seeds",
                       "urls", "js_urls", "crawl_urls", "historical_urls"}

        def check(key: str, value: Any) -> str | None:
            if key not in target_keys or value is None:
                return None
            if isinstance(value, str):
                if not value.strip():
                    return None
                in_scope, _ = self.scope.is_host_in_scope(value)
                if not in_scope and allow_wildcard_seed and self.scope.is_wildcard_seed_host(value):
                    in_scope = True
                return value if not in_scope else None
            if isinstance(value, dict):
                for subkey in ("url", "host", "target", "domain", "ip"):
                    bad = check(subkey, value.get(subkey))
                    if bad:
                        return bad
                return None
            if isinstance(value, (list, tuple, set)):
                for item in value:
                    bad = check(key if isinstance(item, str) else "targets", item)
                    if bad:
                        return bad
                return None
            # Endpoint records used by SQLi validation expose a .url attribute.
            endpoint_url = getattr(value, "url", None)
            if isinstance(endpoint_url, str):
                return check("url", endpoint_url)
            return None

        for key, value in action.args.items():
            bad = check(key, value)
            if bad:
                return bad
        return None

    def execute(self, action: ToolAction) -> dict[str, Any]:
        spec = APPROVED_CAPABILITIES.get(action.tool_name)
        if not spec:
            raise PermissionError(f"Blocked unregistered tool action: {action.tool_name}")

        # Operator intervention takes precedence over everything else: a disabled
        # capability (or a "skip current step" request) never touches the target.
        if self.controls is not None:
            op_skip = self.controls.skip_reason_for_cap(action.tool_name)
            if op_skip:
                return {"ok": False, "skipped": True, "reason": op_skip, "tool": action.tool_name}

        allowed_mode, mode_msg = self.scope.is_mode_allowed(spec)
        if not allowed_mode:
            return {"ok": False, "skipped": True, "reason": mode_msg, "tool": action.tool_name}

        # Scope check on target / URL args when present (offensive mode bypasses).
        if not offense_mod.unrestricted():
            tgt_arg = action.args.get("url") or action.args.get("host") or action.args.get("target") or ""
            if tgt_arg:
                in_scope, scope_msg = self.scope.is_host_in_scope(str(tgt_arg))
                if not in_scope and spec.mode == "passive" and self.scope.is_wildcard_seed_host(str(tgt_arg)):
                    in_scope, scope_msg = True, "passive wildcard discovery seed"
                if not in_scope:
                    return {"ok": False, "skipped": True, "reason": f"Scope guard: {scope_msg}", "tool": action.tool_name}
            escaped = self._out_of_scope_target(action, allow_wildcard_seed=spec.mode == "passive")
            if escaped:
                return {"ok": False, "skipped": True,
                        "reason": f"Scope guard: target '{escaped[:180]}' is outside authorized scope",
                        "tool": action.tool_name}

        t0 = time.time()
        cmd_preview = [action.tool_name] + [f"{k}={v}" for k, v in sorted(action.args.items()) if k != "identities"][:4]
        rec_entry = None
        if not spec.docker:
            # Docker wrappers already record via tools.set_context(self.toolrec);
            # native capabilities get clean terminal entries so the dashboard terminal stays accurate.
            rec_entry = self.toolrec.start(action.tool_name, cmd_preview)

        try:
            handler = getattr(self, f"_cap_{action.tool_name}", None)
            if not handler:
                raise RuntimeError(f"No handler bound for {action.tool_name}")
            data = handler(action.args)
            duration = round(time.time() - t0, 2)
            if rec_entry:
                summary_line = json.dumps(self._compact_terminal_out(data), default=str)[:1200]
                self.toolrec.finish(rec_entry, 0, summary_line, "", cancelled=self.cancel_fn())
            return {"ok": True, "skipped": False, "tool": action.tool_name, "duration": duration, "data": data}
        except Exception as exc:  # noqa: BLE001
            duration = round(time.time() - t0, 2)
            if rec_entry:
                self.toolrec.finish(rec_entry, 1, "", str(exc)[:300], cancelled=self.cancel_fn())
            return {"ok": False, "skipped": False, "tool": action.tool_name, "duration": duration, "error": str(exc)[:300]}

    @staticmethod
    def _compact_terminal_out(data: Any) -> Any:
        if isinstance(data, dict):
            out = {}
            for k, v in list(data.items())[:8]:
                if isinstance(v, list):
                    out[k] = f"[{len(v)} items]"
                elif isinstance(v, dict):
                    out[k] = f"{{{len(v)} keys}}"
                else:
                    out[k] = v
            return out
        return str(data)[:300]

    # ---- Passive capabilities ----
    def _cap_dns_records(self, args: dict) -> dict:
        return passive_mod.dns_records(args["host"], timeout=self.timeout)

    def _cap_whois_lookup(self, args: dict) -> dict:
        return passive_mod.whois_lookup(args["domain"])

    def _cap_subdomains_osint(self, args: dict) -> dict:
        return passive_mod.gather_subdomains(args["domain"], timeout=20.0, session=self.session)

    def _cap_subfinder(self, args: dict) -> dict:
        return tools_mod.subfinder(args["domain"], rate_limit=self.rate_limit)

    def _cap_asn_geo(self, args: dict) -> dict:
        return passive_mod.enrich_ips(args.get("ips", [])[:3], timeout=self.timeout, session=self.session)

    def _cap_search_osint(self, args: dict) -> dict:
        return search_mod.run(args["domain"], session=self.session)

    def _cap_dorks_build(self, args: dict) -> dict:
        return {"dorks": dorks_mod.generate(args["scope"], is_ip=bool(args.get("is_ip")))}

    def _cap_gau(self, args: dict) -> dict:
        return tools_mod.gau(args["domain"], rate_limit=self.rate_limit)

    def _cap_url_intel_passive(self, args: dict) -> dict:
        return urls_mod.run(
            args["domain"], do_probe=False, session=self.session,
            verify=self.verify_ssl, rate_limit=self.rate_limit,
            historical_urls=args.get("historical_urls"),
            historical_source=args.get("historical_source", "gau"),
            scope=self.scope,
        )

    # ---- Active controlled capabilities ----
    def _cap_port_scan(self, args: dict) -> dict:
        ip = args["ip"]
        ports = args.get("ports")
        return {"ip": ip, "ports": active_mod.scan_ports(ip, ports=ports, timeout=1.5)}

    def _cap_nmap_safe(self, args: dict) -> dict:
        profile = args.get("profile", "standard")
        if profile not in ("quick", "standard", "service"):
            profile = "standard"
        return nmap_mod.scan(
            args["target"], profile, ports=args.get("ports", ""),
            allow_private=self.scope.allow_private, skip_ping=bool(args.get("skip_ping", True)),
        )

    def _cap_httpx(self, args: dict) -> dict:
        return tools_mod.httpx(args.get("targets", [])[:200], rate_limit=self.rate_limit)

    def _cap_http_get(self, args: dict) -> dict:
        """Scope-checked HTTP request that RETURNS the response body (truncated +
        redacted), so the reasoning loop can actually inspect what an endpoint
        returns. Runs natively in the host process, so it reaches loopback/lab
        targets that Docker-based tools (curl_replay) cannot. Non-destructive by
        default (GET); other methods are allowed for the agent to exercise API
        routes it is authorized to test."""
        url = str(args.get("url") or args.get("target") or "").strip()
        if not url:
            raise RuntimeError("http_get requires a 'url'")
        method = str(args.get("method") or "GET").upper()
        if method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
            method = "GET"
        headers = {"User-Agent": DEFAULT_UA, "Accept": "*/*"}
        extra = args.get("headers")
        if isinstance(extra, dict):
            headers.update({str(k): str(v) for k, v in extra.items()})
        data = args.get("body")
        if isinstance(data, (dict, list)):
            data = json.dumps(data)
            headers.setdefault("Content-Type", "application/json")
        allowed, reason = self.scope.is_host_in_scope(url)
        if not allowed:
            raise RuntimeError(f"http_get blocked out-of-scope URL: {reason}")
        # requests follows redirects automatically by default. Keep each hop
        # inside the assessment scope and make the model opt in to following.
        follow_redirects = args.get("follow_redirects") is True
        request_method, request_data = method, data if data else None
        resp = self.session.request(
            request_method, url, timeout=self.timeout, verify=self.verify_ssl,
            allow_redirects=False, headers=headers, data=request_data,
        )
        redirect_blocked = ""
        if follow_redirects:
            for _ in range(5):
                location = resp.headers.get("Location") if resp.is_redirect else None
                if not location:
                    break
                next_url = urljoin(str(resp.url), location)
                in_scope, why = self.scope.is_host_in_scope(next_url)
                if not in_scope:
                    redirect_blocked = f"Blocked out-of-scope redirect: {why}"
                    break
                if resp.status_code in (301, 302, 303) and request_method not in ("GET", "HEAD"):
                    request_method, request_data = "GET", None
                    headers.pop("Content-Type", None)
                    headers.pop("Content-Length", None)
                resp = self.session.request(
                    request_method, next_url, timeout=self.timeout, verify=self.verify_ssl,
                    allow_redirects=False, headers=headers, data=request_data,
                )
        text = resp.text or ""
        result = {
            "url": url, "final_url": str(resp.url), "method": method,
            "status": resp.status_code,
            "content_type": resp.headers.get("Content-Type", ""),
            "bytes": len(resp.content or b""),
            "headers": {k: v for k, v in list(resp.headers.items())[:25]},
            "body": validation_mod.redact(text[:4000]),
            "body_truncated": len(text) > 4000,
        }
        if redirect_blocked:
            result["redirect_blocked"] = redirect_blocked
        return result

    def _cap_oob_probe(self, args: dict) -> dict:
        """Native out-of-band (OAST) blind-vulnerability probe.

        Mints canary URLs from the in-process listener (recon/oast.py), injects
        them into likely server-side-fetch parameters and a few request headers,
        fires the requests IN-SCOPE, then correlates any callback the target makes
        back to the exact injection point — machine-checkable proof of blind SSRF
        (and URL-resolving XXE/RCE/SSTI). No Docker; reaches loopback. If the
        target cannot route to the listener (a hosted target with no
        OAST_PUBLIC_HOST), it records no hit and confirms nothing — never a false
        positive. The brain supplies 'urls' (parameterised URLs) and/or 'url'."""
        base = str(args.get("url") or args.get("target") or "").strip()
        urls = args.get("urls")
        urls = [u for u in urls if isinstance(u, str)] if isinstance(urls, list) else []
        if not urls and not base:
            raise RuntimeError("oob_probe requires 'urls' (parameterised URLs) or 'url'")
        cap = max(1, min(int(args.get("cap") or 24), 60))

        listener = oast_mod.get_shared_listener()
        targets: list[dict] = []
        for u in urls:
            if len(targets) >= cap:
                break
            try:
                p = urlparse(u)
            except Exception:
                continue
            qs = parse_qs(p.query, keep_blank_values=True)
            for name in [n for n in qs if n.lower() in oob_mod.OOB_PARAMS]:
                if len(targets) >= cap:
                    break
                allowed, _ = self.scope.is_host_in_scope(u)
                if not allowed:
                    continue
                token, payload = listener.mint(f"param:{name}")
                newqs = {k: list(v) for k, v in qs.items()}
                newqs[name] = [payload]
                test_url = urlunparse(p._replace(query=urlencode(newqs, doseq=True)))
                targets.append({"marker": token, "vector": "param", "param": name,
                                "origin_url": u, "test_url": test_url})
        if base and self.scope.is_host_in_scope(base)[0]:
            for h in oob_mod.OOB_HEADERS:
                if len(targets) >= cap + len(oob_mod.OOB_HEADERS):
                    break
                token, payload = listener.mint(f"header:{h}")
                val = listener.callback_host if h == "X-Forwarded-Host" else payload
                targets.append({"marker": token, "vector": "header", "header": h,
                                "origin_url": base, "test_url": base, "headers": {h: val}})

        sent = (oob_mod.fire(targets, session=self.session, verify=self.verify_ssl,
                             timeout=min(self.timeout, 8.0)) if targets else 0)
        hits = listener.poll([t["marker"] for t in targets],
                             wait=float(args.get("wait") or 4.0))
        corr = oast_mod.correlate(targets, hits)
        return {
            "oob": {"confirmed": bool(corr), "hits": corr, "sent": sent,
                    "injection_points": len(targets), "callback": listener.callback_host},
            "note": ("" if corr else
                     "No out-of-band interaction recorded: either not vulnerable, or "
                     "the target cannot route to the local canary (set OAST_PUBLIC_HOST "
                     "for a non-loopback target)."),
        }

    def _browser_headers(self, args: dict) -> dict:
        """Headers for a browser navigation: the agentic session's cookies (so an
        authenticated crawl carries over) plus any the model supplied."""
        headers: dict[str, str] = {}
        try:
            jar = self.session.cookies
            pairs = [f"{c.name}={c.value}" for c in jar]  # type: ignore[attr-defined]
            if pairs:
                headers["Cookie"] = "; ".join(pairs)[:4000]
        except Exception:
            pass
        extra = args.get("headers")
        if isinstance(extra, dict):
            headers.update({str(k): str(v) for k, v in extra.items()})
        return headers

    def _cap_browser_render(self, args: dict) -> dict:
        """Render one in-scope URL in headless Chromium and return the post-JS
        surface (DOM, the page's own traffic, console/page errors, links, forms).
        The reasoning loop's eyes on JS/SPA content raw HTTP cannot observe."""
        url = str(args.get("url") or args.get("target") or "").strip()
        if not url:
            raise RuntimeError("browser_render requires a 'url'")
        return browser_cap_mod.render(
            url, in_scope=lambda u: self.scope.is_host_in_scope(u)[0],
            headers=self._browser_headers(args), timeout=min(self.timeout * 2, 20.0))

    def _cap_dom_xss_probe(self, args: dict) -> dict:
        """Execution-confirmed DOM/reflected XSS: inject sentinel-callback payloads
        into one in-scope URL's query params and fragment in a real browser, and
        confirm ONLY when an injected handler actually executes (no false
        positive from mere reflection). The brain supplies 'url' and optional
        'params' to target."""
        url = str(args.get("url") or args.get("target") or "").strip()
        if not url:
            raise RuntimeError("dom_xss_probe requires a 'url'")
        params = args.get("params")
        params = [str(p) for p in params] if isinstance(params, list) else None
        return browser_cap_mod.dom_xss_probe(
            url, in_scope=lambda u: self.scope.is_host_in_scope(u)[0],
            params=params, headers=self._browser_headers(args),
            timeout=min(self.timeout * 2, 20.0))

    def _cap_http_probe(self, args: dict) -> dict:
        host = args.get("host") or ""
        port = args.get("port")
        # Accept a url without a host (the reasoning loop often supplies only url).
        if not host and args.get("url"):
            return {"http": self._probe_exact_url(args["url"])}
        if not host:
            raise RuntimeError("http_probe requires a 'host' or 'url'")
        # If a non-standard port is specified, probe http(s)://host:port directly
        if port and int(port) not in (80, 443):
            scheme = "https" if int(port) in (443, 8443) else "http"
            url = f"{scheme}://{host}:{int(port)}"
            return {"http": self._probe_exact_url(url)}
        if args.get("url"):
            return {"http": self._probe_exact_url(args["url"])}
        return {"http": active_mod.http_probe(host, timeout=self.timeout, verify_ssl=self.verify_ssl, session=self.session)}

    def _probe_exact_url(self, url: str) -> list[dict]:
        """Probe an exact URL/port reusing active_mod fingerprinting helpers."""
        try:
            resp = self.session.get(
                url, timeout=self.timeout, verify=self.verify_ssl,
                allow_redirects=True, headers={"User-Agent": DEFAULT_UA, "Accept": "*/*"},
            )
        except Exception as exc:  # noqa: BLE001
            return [{"url": url, "error": str(exc)[:200]}]
        headers = {k.lower(): v for k, v in resp.headers.items()}
        body = resp.text[:200_000] if resp.text else ""
        title = ""
        m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        if m:
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:160]
        present = {h: headers[h] for h in active_mod.SECURITY_HEADERS if h in headers}
        missing = [h for h in active_mod.SECURITY_HEADERS if h not in headers]
        return [{
            "url": url,
            "final_url": resp.url,
            "status": resp.status_code,
            "server": resp.headers.get("Server"),
            "powered_by": resp.headers.get("X-Powered-By"),
            "title": title,
            "content_type": resp.headers.get("Content-Type"),
            "redirect_chain": [r.url for r in resp.history] + ([resp.url] if resp.history else []),
            "technologies": active_mod._fingerprint(resp.headers, body),
            "security_headers": {
                "present": present,
                "missing": missing,
                "missing_labels": {h: active_mod.SECURITY_HEADERS[h] for h in missing},
            },
            "interesting_headers": active_mod._interesting_headers(resp.headers),
            "set_cookie_flags": active_mod._cookie_flags(resp),
            "cors": active_mod._cors_probe(resp.url, self.session, self.verify_ssl, self.timeout),
            "forms": active_mod._extract_forms(body, resp.url),
        }]

    def _cap_tls_inspect(self, args: dict) -> dict:
        return active_mod.tls_info(args["host"], port=int(args.get("port", 443)), timeout=self.timeout)

    def _cap_robots_wellknown(self, args: dict) -> dict:
        host = args["host"]
        robots = active_mod.robots_and_sitemap(host, timeout=self.timeout, verify_ssl=self.verify_ssl, session=self.session)
        wk = active_mod.wellknown_resources(host, timeout=self.timeout, verify_ssl=self.verify_ssl, session=self.session)
        return {"robots": robots, "wellknown": wk}

    def _cap_content_discovery(self, args: dict) -> dict:
        host = (args.get("host") or args.get("url") or args.get("target")
                or args.get("domain") or self.target.url or self.target.value)
        return content_mod.discover(
            host, js_files=args.get("js_files"),
            timeout=self.timeout, verify=self.verify_ssl, session=self.session,
        )

    def _cap_openapi_inspect(self, args: dict) -> dict:
        """Fetch an exposed OpenAPI/Swagger JSON spec and extract API operations."""
        spec_url = args["url"]
        r = self.session.get(spec_url, timeout=self.timeout, verify=self.verify_ssl, headers={"User-Agent": DEFAULT_UA})
        if r.status_code != 200:
            return {"spec_url": spec_url, "routes": [], "status": r.status_code}
        try:
            doc = r.json()
        except Exception:
            return {"spec_url": spec_url, "routes": [], "error": "non-JSON OpenAPI response"}

        paths = doc.get("paths") or {}
        parsed = urlparse(spec_url)
        base_path = (doc.get("basePath") or "").rstrip("/")
        servers = doc.get("servers") or []
        if servers and isinstance(servers[0], dict) and servers[0].get("url"):
            s_url = str(servers[0]["url"])
            if s_url.startswith("/"):
                base_path = s_url.rstrip("/")

        routes = []
        sensitive_words = ("admin", "user", "account", "token", "auth", "key", "export", "import", "debug", "config", "delete")
        for path, methods in list(paths.items())[:150]:
            if not isinstance(methods, dict):
                continue
            for meth, op in methods.items():
                if meth.lower() not in ("get", "post", "put", "patch", "delete", "head", "options"):
                    continue
                if not isinstance(op, dict):
                    continue
                pnames = [p.get("name") for p in (op.get("parameters") or []) if isinstance(p, dict) and p.get("name")]
                has_sec = bool(op.get("security") or doc.get("security"))
                full_path = base_path + path if not path.startswith(base_path) else path
                full_url = f"{parsed.scheme}://{parsed.netloc}{full_path}"
                is_sensitive = any(w in path.lower() for w in sensitive_words)
                routes.append({
                    "method": meth.upper(),
                    "path": full_path,
                    "url": full_url,
                    "params": pnames,
                    "auth_declared": has_sec,
                    "sensitive": is_sensitive,
                    "summary": (op.get("summary") or "")[:120],
                })
        return {
            "spec_url": spec_url,
            "title": ((doc.get("info") or {}).get("title") or ""),
            "version": ((doc.get("info") or {}).get("version") or ""),
            "routes": routes,
        }

    def _cap_katana(self, args: dict) -> dict:
        return tools_mod.katana(args["url"], rate_limit=self.rate_limit)

    def _cap_ffuf_paths(self, args: dict) -> dict:
        return tools_mod.ffuf_paths(args["url"], rate_limit=self.rate_limit)

    def _cap_arjun_params(self, args: dict) -> dict:
        return tools_mod.arjun_params(args["url"], rate_limit=self.rate_limit)

    def _cap_curl_replay(self, args: dict) -> dict:
        return tools_mod.curl_request(args["url"], timeout=int(self.timeout), through_proxy=True)

    def _cap_spider(self, args: dict) -> dict:
        # Master-spider discovery options. Precedence: explicit ToolAction args >
        # operator toggles (self.spider_options, from the launch form) > default
        # (probe_common is profile-driven; sitemap + API-doc parsing on).
        profile = str(getattr(self.scope, "profile", "active_controlled"))
        opts = self.spider_options or {}

        def _flag(key, default):
            if key in args and args[key] is not None:
                return bool(args[key])
            if opts.get(key) is not None:
                return bool(opts[key])
            return default

        probe_common = _flag("probe_common", profile in ("active_controlled", "advanced_authorized"))
        max_per_template = int(args.get("max_per_template") or opts.get("max_per_template") or 3)
        report = spider_mod.run(
            args["seeds"], scope=self.scope, session=self.session,
            max_pages=int(args.get("max_pages") or 80),
            max_depth=int(args.get("max_depth") or 3),
            timeout=self.timeout, verify=self.verify_ssl,
            rate_limit=max(1, self.rate_limit),
            respect_robots=bool(args.get("respect_robots", True)),
            skip_stateful=bool(args.get("skip_stateful", True)),
            cancel=self.cancel_fn,
            discover_sitemap=_flag("discover_sitemap", True),
            probe_common=probe_common,
            parse_api_docs=_flag("parse_api_docs", True),
            max_per_template=max(1, max_per_template),
            extra_paths=args.get("extra_paths") or None,
        )
        self._augment_with_auth_crawl(report, args)
        return report

    def _augment_with_auth_crawl(self, report: dict, args: dict) -> None:
        """Run authenticated crawls (when test identities exist) and fold the
        URLs/forms discovered behind login into ``report`` so the rest of the
        pipeline (param inventory, URL intel, validators, discovery queue) picks
        them up. Degrades silently when no identities are configured."""
        identities = list(getattr(self.scope, "test_identities", None) or [])
        try:
            if not identities:
                auth = authcrawl_mod.run([], args.get("seeds") or [],
                                         make_session=lambda: None, scope=self.scope)
            else:
                def _make_authed_session():
                    return _ScopedSession(self.scope, self.recorder, verify=self.verify_ssl)
                auth = authcrawl_mod.run(
                    identities, args.get("seeds") or [], make_session=_make_authed_session,
                    scope=self.scope, baseline_urls=report.get("urls") or [],
                    max_pages=min(int(args.get("max_pages") or 80), authcrawl_mod.DEFAULT_MAX_PAGES),
                    max_depth=int(args.get("max_depth") or 3),
                    timeout=self.timeout, verify=self.verify_ssl,
                    rate_limit=max(1, self.rate_limit), cancel=self.cancel_fn,
                )
        except Exception as exc:
            report["auth_crawl"] = {"ran": False, "error": f"{type(exc).__name__}: {exc}"[:200]}
            return

        new_urls = auth.get("new_urls") or []
        if new_urls:
            existing = report.get("urls") or []
            seen = set(existing)
            merged = list(existing)
            for u in new_urls:
                if u not in seen:
                    seen.add(u)
                    merged.append(u)
            report["urls"] = merged
            report["forms"] = (report.get("forms") or []) + (auth.get("new_forms") or [])
            try:
                report["paths"] = sorted({urlparse(u).path or "/" for u in merged})
                report["param_names"] = sorted(
                    {p for u in merged for p in parse_qs(urlparse(u).query, keep_blank_values=True)})
                report["total"] = len(merged)
            except Exception:
                pass

        report["auth_crawl"] = {
            "ran": bool(auth.get("ran")),
            "reason": auth.get("reason"),
            "identities": auth.get("identities", []),
            "crawls": auth.get("crawls", []),
            "authenticated_count": auth.get("authenticated_count", 0),
            "new_url_count": len(new_urls),
            "pages_behind_auth": auth.get("pages_behind_auth", 0),
            "playwright_available": auth.get("playwright_available", False),
        }
        if not auth.get("ran"):
            try:
                self.memory.skipped_reasons.setdefault(
                    "auth_crawl", auth.get("reason") or "authenticated crawl not run")
            except Exception:
                pass

    def _cap_url_intel_active(self, args: dict) -> dict:
        domain = args.get("domain") or args.get("target") or args.get("host") or ""
        if not domain and args.get("url"):
            domain = urlparse(args["url"]).netloc or args["url"]
        if not domain:
            raise RuntimeError("url_intel_active requires a 'domain' (or url/target/host)")
        return urls_mod.run(
            domain, do_probe=True, session=self.session,
            verify=self.verify_ssl, rate_limit=self.rate_limit,
            historical_urls=args.get("historical_urls"),
            historical_source=args.get("historical_source", "gau"),
            crawl_urls=args.get("crawl_urls"),
            scope=self.scope,
        )

    def _cap_js_analyze(self, args: dict) -> dict:
        raw = args.get("js_urls")
        if not raw:
            raw = args.get("urls") or args.get("url") or []
        if isinstance(raw, str):
            raw = [raw]
        js_urls = [u for u in (raw or []) if isinstance(u, str) and u.strip()][:40]
        js_urls = [u for u in js_urls if self.scope.is_host_in_scope(u)[0]]
        return js_mod.analyze(js_urls, verify=self.verify_ssl, session=self.session)

    def _cap_param_inventory(self, args: dict) -> dict:
        return params_mod.inventory(args["results"])

    def _cap_cors_validate(self, args: dict) -> dict:
        url = args["url"]
        probe = active_mod._cors_probe(url, self.session, self.verify_ssl, self.timeout)
        return {"url": url, "cors": probe}

    def _cap_cve_correlate(self, args: dict) -> dict:
        return findings_mod.build(args["results"])

    # ---- Advanced authorized capabilities ----
    def _cap_sqli_validate(self, args: dict) -> dict:
        targets = list(args.get("targets") or [])

        def _collect_from_urls(values: Any) -> None:
            if isinstance(values, str):
                values = [values]
            for raw in (values or []):
                url = str(raw or "").strip()
                if not url or not self.scope.is_host_in_scope(url)[0]:
                    continue
                parsed = urlparse(url)
                qs = parse_qs(parsed.query, keep_blank_values=True)
                base_params = {k: (v[0] if isinstance(v, list) and v else "") for k, v in qs.items() if k}
                base_url = urlunparse(parsed._replace(query=""))
                if base_params:
                    for name, val in list(base_params.items())[:4]:
                        rest = {k: v for k, v in base_params.items() if k != name}
                        targets.append(sqli_mod.Target(
                            url=base_url, method="GET", param=name, location="query",
                            value=val or ("a" if name.lower() in ("search", "q", "query", "name") else "1"),
                            base_params=rest))
                else:
                    path = parsed.path.lower()
                    if any(tok in path for tok in ("search", "query", "find", "filter")):
                        params = ["q", "search", "query"]
                    elif any(tok in path for tok in ("api", "list", "items", "users", "employees",
                                                     "documents", "records", "orders", "products")):
                        params = ["search", "id", "q"]
                    else:
                        continue
                    for name in params:
                        targets.append(sqli_mod.Target(
                            url=base_url, method="GET", param=name, location="query",
                            value="a" if name != "id" else "1", base_params={}))

        _collect_from_urls(args.get("url"))
        _collect_from_urls(args.get("urls"))
        if not targets:
            eps = (args.get("results", {}).get("params") or {}).get("endpoints", [])
            targets = sqli_mod.candidates(eps, max_params=int(args.get("max_params", 10)))
        # Strictly filter targets to authorized scope
        scoped = [t for t in targets if self.scope.is_host_in_scope(t.url)[0]]
        if self.transport_send:
            send = self.transport_send
        else:
            def send(method, url, *, params=None, data=None, headers=None,
                     cookies=None, timeout=15, verify=False):
                if not self.scope.is_host_in_scope(url)[0]:
                    return sqli_mod.Resp(error="out of scope")
                hdrs = {"User-Agent": DEFAULT_UA, **(headers or {})}
                t0 = time.perf_counter()
                try:
                    r = self.session.request(
                        method.upper(), url, params=params, data=data,
                        headers=hdrs, cookies=cookies, timeout=timeout,
                        verify=self.verify_ssl, allow_redirects=False)
                    return sqli_mod.Resp(status=r.status_code, text=r.text or "",
                                         elapsed=time.perf_counter() - t0)
                except Exception as exc:  # noqa: BLE001
                    return sqli_mod.Resp(error=str(exc)[:200],
                                         elapsed=time.perf_counter() - t0)
        return sqli_mod.scan(
            scoped,
            send=send,
            techniques=args.get("techniques") or ["error", "boolean", "time"],
            sleep=min(3, sqli_mod.SAFE_MAX_SLEEP),
            delay=max(0.0, 1.0 / max(1, self.rate_limit) * 0.2),
            verify=self.verify_ssl,
            timeout=max(8, int(self.timeout)),
            max_targets=int(args.get("max_targets", 15)),
            cancel=self.cancel_fn,
        )

    def _cap_xss_validate(self, args: dict) -> dict:
        """Non-destructive reflection check using a harmless canary (no exploit execution)."""
        urls_list = [u for u in (args.get("urls") or []) if self.scope.is_host_in_scope(u)[0]][:20]
        findings_out = []
        tested = 0
        for raw_url in urls_list:
            if self.cancel_fn():
                break
            parsed = urlparse(raw_url)
            qs = parse_qs(parsed.query, keep_blank_values=True)
            if not qs:
                continue
            # Control request: the unmodified URL, so a random probe canary is
            # provably absent at baseline and any reflection is attributable to
            # the probe, not to pre-existing page content.
            try:
                control_resp = self.session.get(raw_url, timeout=self.timeout, verify=self.verify_ssl,
                                                 allow_redirects=False, headers={"User-Agent": DEFAULT_UA})
            except Exception:
                control_resp = None
            for param in list(qs.keys())[:4]:
                canary = f"rmprobe{_secrets.token_hex(3)}"
                probe_val = f"{canary}<rm>"
                new_qs = {k: list(v) for k, v in qs.items()}
                new_qs[param] = [probe_val]
                test_url = urlunparse(parsed._replace(query=urlencode(new_qs, doseq=True)))
                tested += 1
                try:
                    resp = self.session.get(test_url, timeout=self.timeout, verify=self.verify_ssl,
                                            allow_redirects=False, headers={"User-Agent": DEFAULT_UA})
                except Exception:
                    continue
                ctype = (resp.headers.get("Content-Type") or "").lower()
                body = resp.text[:100_000] if resp.text else ""
                if "html" in ctype and probe_val in body:
                    bl = baseline_mod.compare_responses(control_resp, resp, marker=probe_val,
                                                        kind="reflection")
                    findings_out.append({
                        "url": raw_url,
                        "test_url": test_url,
                        "parameter": param,
                        "status": resp.status_code,
                        "content_type": ctype,
                        "evidence": f"Unencoded angle-bracket canary '{probe_val}' reflected in HTML response (HTTP {resp.status_code}), absent at baseline.",
                        "confidence": "high",
                        "baseline": bl,
                    })
                elif canary in body:
                    findings_out.append({
                        "url": raw_url,
                        "test_url": test_url,
                        "parameter": param,
                        "status": resp.status_code,
                        "content_type": ctype,
                        "evidence": f"Canary '{canary}' reflected in response, angle brackets encoded/filtered.",
                        "confidence": "false_positive",
                    })
        return {"tested": tested, "findings": findings_out}

    def _cap_dalfox_scan(self, args: dict) -> dict:
        urls_list = [u for u in (args.get("urls") or []) if self.scope.is_host_in_scope(u)[0]][:40]
        return tools_mod.dalfox_pipe(urls_list)

    def _cap_nuclei_scan(self, args: dict) -> dict:
        return tools_mod.nuclei(args["url"])

    def _cap_traversal_check(self, args: dict) -> dict:
        """Safe path-traversal error-indicator check (compares baseline vs benign nonexistent relative token)."""
        urls_list = [u for u in (args.get("urls") or []) if self.scope.is_host_in_scope(u)[0]][:15]
        error_sig = re.compile(
            r"(?:no such file or directory|failed to open stream|include\(|fopen\(|file_get_contents\(|java\.io\.FileNotFoundException|ENOENT|root:x:0:0)",
            re.I,
        )
        findings_out = []
        tested = 0
        for raw_url in urls_list:
            if self.cancel_fn():
                break
            parsed = urlparse(raw_url)
            qs = parse_qs(parsed.query, keep_blank_values=True)
            lfi_params = [k for k in qs if k.lower() in urls_mod.PARAM_BUCKETS["lfi"]]
            if not lfi_params:
                continue
            try:
                base_r = self.session.get(raw_url, timeout=self.timeout, verify=self.verify_ssl,
                                          headers={"User-Agent": DEFAULT_UA})
                base_has_sig = bool(error_sig.search(base_r.text or ""))
            except Exception:
                continue
            for p in lfi_params[:2]:
                tested += 1
                new_qs = {k: list(v) for k, v in qs.items()}
                new_qs[p] = [f"../__rm_nonexistent_{_secrets.token_hex(3)}__"]
                test_url = urlunparse(parsed._replace(query=urlencode(new_qs, doseq=True)))
                try:
                    r = self.session.get(test_url, timeout=self.timeout, verify=self.verify_ssl,
                                         headers={"User-Agent": DEFAULT_UA})
                except Exception:
                    continue
                m = error_sig.search(r.text or "")
                if m and not base_has_sig:
                    bl = baseline_mod.compare_responses(base_r, r, marker=m.group(0),
                                                        kind="path-traversal")
                    findings_out.append({
                        "url": raw_url,
                        "test_url": test_url,
                        "parameter": p,
                        "evidence": f"Filesystem/include error signature '{m.group(0)}' triggered on relative path probe (HTTP {r.status_code}), absent at baseline.",
                        "confidence": "high",
                        "baseline": bl,
                    })
        return {"tested": tested, "findings": findings_out}

    def _cap_authz_boundary_check(self, args: dict) -> dict:
        """Compare unauthenticated vs explicitly configured test-identity responses."""
        routes: list[dict] = []
        for rt in (args.get("routes") or []):
            if isinstance(rt, dict) and rt.get("url"):
                routes.append(dict(rt))
        for key in ("url", "urls", "target"):
            val = args.get(key)
            if isinstance(val, str):
                val = [val]
            for u in (val or []):
                if isinstance(u, str) and u.strip() and not any(r.get("url") == u for r in routes):
                    routes.append({"url": u.strip(), "method": "GET"})
        identities = args.get("identities") or self.scope.test_identities or []

        def _fresh():
            return _ScopedSession(self.scope, self.recorder, verify=self.verify_ssl)

        # Establish an authenticated session per authorized test identity.
        auth_pairs: list[tuple[dict, Any]] = []
        for ident in identities[:3]:
            if not isinstance(ident, dict):
                continue
            try:
                sess, rec = authcrawl_mod.establish(
                    _fresh, ident, scope=self.scope, timeout=self.timeout,
                    verify=self.verify_ssl)
            except Exception:  # noqa: BLE001
                continue
            if rec.get("authenticated"):
                auth_pairs.append((ident, sess))
                continue
            # JSON-API login fallback: many API endpoints reject form-encoded
            # credentials, so retry with a JSON body using the configured field
            # names and keep the resulting cookie/header session.
            login_url = str(ident.get("login_url") or "")
            username = ident.get("username") or ident.get("email")
            password = ident.get("password")
            if (login_url and username and password
                    and self.scope.is_host_in_scope(login_url)[0]):
                try:
                    jsess = _fresh()
                    ufield = str(ident.get("username_field")
                                 or ("email" if ident.get("email") else "username"))
                    pfield = str(ident.get("password_field") or "password")
                    self._json_register_if_opted(jsess, ident, ufield, pfield)
                    lr = jsess.post(
                        login_url,
                        json={ufield: str(username), pfield: str(password)},
                        timeout=self.timeout, verify=self.verify_ssl,
                        headers={"User-Agent": DEFAULT_UA, "Accept": "application/json"},
                        allow_redirects=False,
                    )
                    ldata = None
                    try:
                        ldata = lr.json()
                    except Exception:  # noqa: BLE001
                        ldata = None
                    bad_json = isinstance(ldata, dict) and (
                        ldata.get("error") or "invalid" in str(ldata.get("message", "")).lower())
                    if lr.status_code in (200, 201, 204) and not bad_json:
                        auth_pairs.append((ident, jsess))
                except Exception:  # noqa: BLE001
                    pass

        findings_out: list[dict] = []
        tested = 0
        for rt in routes[:25]:
            if self.cancel_fn():
                break
            if str(rt.get("method", "GET")).upper() != "GET":
                continue
            url = str(rt.get("url") or "")
            if not url or not self.scope.is_host_in_scope(url)[0]:
                continue
            tested += 1
            try:
                unauth = _fresh().get(url, timeout=self.timeout, verify=self.verify_ssl,
                                      allow_redirects=False, headers={"User-Agent": DEFAULT_UA})
            except Exception:  # noqa: BLE001
                continue
            path = urlparse(url).path.lower()
            privileged = (bool(rt.get("sensitive")) or bool(rt.get("auth_declared"))
                          or any(tok in path for tok in
                                 ("admin", "internal", "manage", "permission",
                                  "role", "audit", "settings")))
            if privileged and unauth.status_code == 200 and len((unauth.text or "").strip()) > 10:
                is_json = (unauth.text or "").lstrip().startswith(("{", "["))
                if is_json or rt.get("auth_declared") or rt.get("sensitive"):
                    findings_out.append({
                        "category": "API security",
                        "title": f"Unauthenticated access to sensitive/protected route ({rt.get('path') or path})",
                        "url": url, "endpoint": url, "method": "GET",
                        "severity": "high" if "admin" in path else "medium",
                        "confidence": "high",
                        "validation_method": "unauthenticated access-control differential",
                        "evidence": f"GET {url} returned HTTP 200 ({len(unauth.text or '')} bytes) without authentication.",
                        "request_evidence": f"GET {url} (no cookies/authorization header)",
                        "response_evidence": f"HTTP {unauth.status_code}: {validation_mod.redact((unauth.text or '')[:400])}",
                        "reproduction_steps": [
                            f"Send GET {url} without any session cookie or Authorization header.",
                            "Observe sensitive JSON/data is returned instead of 401/403.",
                        ],
                        "description": "A protected route is reachable without authentication.",
                        "remediation": "Enforce authentication on the route before returning data.",
                        "source": "authz_boundary_check",
                    })
            for ident, sess in auth_pairs:
                if self.cancel_fn():
                    break
                try:
                    authed = sess.get(url, timeout=self.timeout, verify=self.verify_ssl,
                                      allow_redirects=False, headers={"User-Agent": DEFAULT_UA})
                except Exception:  # noqa: BLE001
                    continue
                role = str(ident.get("role") or ident.get("name") or "").lower()
                low_role = any(tok in role for tok in
                               ("employee", "user", "guest", "viewer", "member",
                                "customer", "low", "basic"))
                body = (authed.text or "").strip()
                if (low_role and privileged and unauth.status_code in (401, 403)
                        and authed.status_code == 200 and body[:1] in ("{", "[")
                        and len(body) > 10):
                    findings_out.append({
                        "category": "API security",
                        "title": f"Broken function-level authorization: low-privilege identity '{ident.get('name') or role}' reached {path}",
                        "url": url, "endpoint": url, "method": "GET",
                        "severity": "high",
                        "confidence": "high",
                        "validation_method": "low-privilege vs unauthenticated differential",
                        "evidence": (f"Unauthenticated GET {url} returned HTTP {unauth.status_code}, "
                                     f"but role '{ident.get('role') or role}' returned HTTP 200 "
                                     f"with {len(body)} bytes from a privileged route."),
                        "request_evidence": (f"GET {url} as test identity "
                                             f"'{ident.get('name') or role}' ({ident.get('role') or 'low'})"),
                        "response_evidence": f"HTTP {authed.status_code}: {validation_mod.redact(body[:400])}",
                        "reproduction_steps": [
                            f"Authenticate as the low-privilege test identity '{ident.get('name') or role}'.",
                            f"Request GET {url}.",
                            "Observe privileged data returned despite the low role.",
                        ],
                        "description": "A privileged route only checks authentication, not authorization.",
                        "remediation": "Enforce role/function-level authorization on privileged routes.",
                        "source": "authz_boundary_check",
                    })
        return {"tested": tested, "findings": findings_out,
                "identities": [str(i.get("name") or i.get("role") or "identity")
                               for i, _ in auth_pairs]}

    def _json_register_if_opted(self, jsess, ident: dict, ufield: str, pfield: str) -> None:
        """Best-effort JSON self-registration before a JSON login, when the
        identity opts in via ``register`` / ``register_url``. Creates the account
        so the following JSON login succeeds on a target with no seeded user.
        Posts to ``register_url`` (else ``login_url``). Never raises."""
        reg_url = str(ident.get("register_url") or "")
        login_url = str(ident.get("login_url") or "")
        if not (ident.get("register") or reg_url):
            return
        target = reg_url or login_url
        username = ident.get("username") or ident.get("email")
        password = ident.get("password")
        if not (target and username and password is not None
                and self.scope.is_host_in_scope(target)[0]):
            return
        body = {ufield: str(username), pfield: str(password)}
        if ident.get("email"):
            body[str(ident.get("email_field") or "email")] = str(ident["email"])
        if ident.get("confirm_password_field"):
            body[str(ident["confirm_password_field"])] = str(password)
        if isinstance(ident.get("extra_register_fields"), dict):
            body.update({str(k): str(v) for k, v in ident["extra_register_fields"].items()})
        try:
            jsess.post(target, json=body, timeout=self.timeout, verify=self.verify_ssl,
                       allow_redirects=False,
                       headers={"User-Agent": DEFAULT_UA, "Accept": "application/json"})
        except Exception:  # noqa: BLE001 — the login step verifies the result
            pass

    def _establish_identities(self, identities: list | None, *, limit: int = 3) -> list:
        """Return [(identity, authenticated_session), ...] for up to ``limit``
        authorized test identities, reusing authcrawl with a JSON-login fallback."""
        def _fresh():
            return _ScopedSession(self.scope, self.recorder, verify=self.verify_ssl)

        pairs: list[tuple[dict, Any]] = []
        for ident in (identities or [])[:limit]:
            if not isinstance(ident, dict):
                continue
            try:
                sess, rec = authcrawl_mod.establish(
                    _fresh, ident, scope=self.scope, timeout=self.timeout,
                    verify=self.verify_ssl)
            except Exception:  # noqa: BLE001
                continue
            if rec.get("authenticated"):
                pairs.append((ident, sess))
                continue
            login_url = str(ident.get("login_url") or "")
            username = ident.get("username") or ident.get("email")
            password = ident.get("password")
            if (login_url and username and password
                    and self.scope.is_host_in_scope(login_url)[0]):
                try:
                    jsess = _fresh()
                    ufield = str(ident.get("username_field")
                                 or ("email" if ident.get("email") else "username"))
                    pfield = str(ident.get("password_field") or "password")
                    self._json_register_if_opted(jsess, ident, ufield, pfield)
                    lr = jsess.post(login_url, json={ufield: str(username), pfield: str(password)},
                                    timeout=self.timeout, verify=self.verify_ssl,
                                    headers={"User-Agent": DEFAULT_UA, "Accept": "application/json"},
                                    allow_redirects=False)
                    ldata = None
                    try:
                        ldata = lr.json()
                    except Exception:  # noqa: BLE001
                        ldata = None
                    bad = isinstance(ldata, dict) and (
                        ldata.get("error") or "invalid" in str(ldata.get("message", "")).lower())
                    if lr.status_code in (200, 201, 204) and not bad:
                        pairs.append((ident, jsess))
                except Exception:  # noqa: BLE001
                    pass
        return pairs

    def _cap_authz_idor(self, args: dict) -> dict:
        """Multi-identity object-level authorization (IDOR / BOLA) cross-replay.

        Harvests ID-bearing object references from URLs the scan already saw,
        then replays each under a second authorized identity (and an anonymous
        control) to prove broken object-level authorization. Falls back to
        id-enumeration when only one identity is configured."""
        idor = authz_idor_mod

        # 1. Gather candidate URLs (explicit args + everything the scan fetched).
        raw: list[str] = []
        for key in ("urls", "url", "routes"):
            val = args.get(key)
            if isinstance(val, str):
                raw.append(val)
            elif isinstance(val, list):
                for it in val:
                    if isinstance(it, str):
                        raw.append(it)
                    elif isinstance(it, dict) and it.get("url"):
                        raw.append(str(it["url"]))
        for e in self.recorder.entries:
            if str(e.get("method", "GET")).upper() == "GET" and e.get("url"):
                raw.append(str(e["url"]))

        refs = idor.refs_from_urls(
            raw, in_scope=lambda u: self.scope.is_host_in_scope(u)[0], limit=25)
        if not refs:
            return {"tested": 0, "object_refs": 0, "findings": [], "identities": [],
                    "note": "No ID-bearing object references found in observed traffic."}

        # 2. Authenticated sessions + an anonymous control.
        pairs = self._establish_identities(args.get("identities") or self.scope.test_identities)
        anon = _ScopedSession(self.scope, self.recorder, verify=self.verify_ssl)

        def _lbl(ident: dict) -> str:
            return str(ident.get("name") or ident.get("role") or "identity")

        def _get(sess, url: str):
            if not self.scope.is_host_in_scope(url)[0]:
                return None
            try:
                r = sess.get(url, timeout=self.timeout, verify=self.verify_ssl,
                             allow_redirects=False, headers={"User-Agent": DEFAULT_UA})
                return idor.summarize(r.status_code, (r.text or "")[:8000],
                                      r.headers.get("Content-Type", ""))
            except Exception:  # noqa: BLE001
                return None

        findings: list[dict] = []
        tested = 0
        for ref in refs:
            if self.cancel_fn():
                break
            url = ref["url"]
            tested += 1
            control = _get(anon, url)

            # Two-account object-level check (strongest, lowest false positive).
            if len(pairs) >= 2:
                (a_ident, a_sess), (b_ident, b_sess) = pairs[0], pairs[1]
                owner = _get(a_sess, url)
                cross = _get(b_sess, url)
                verdict = idor.decide_cross_access(owner, control, cross)
                if verdict["verdict"] in ("confirmed", "probable"):
                    f = idor.synthesize_finding(ref, verdict, owner_label=_lbl(a_ident),
                                                cross_label=_lbl(b_ident), mode="cross")
                    f["response_evidence"] = (
                        f"owner HTTP {owner['status']} ({owner['length']}B) vs "
                        f"second-identity HTTP {cross['status']} ({cross['length']}B); "
                        f"content {int(verdict['similarity'] * 100)}% identical")
                    findings.append(f)
                    continue

            # Single-identity enumeration fallback (numeric ids only).
            if pairs:
                a_ident, a_sess = pairs[0]
                owner = _get(a_sess, url)
                for nv in idor.mutate_value(ref["value"], ref["kind"])[:2]:
                    nurl = idor.apply_value(ref, nv)
                    neighbor = _get(a_sess, nurl)
                    ncontrol = _get(anon, nurl)
                    verdict = idor.decide_enumeration(owner, ncontrol, neighbor)
                    if verdict["verdict"] in ("confirmed", "probable"):
                        nref = dict(ref, url=nurl)
                        f = idor.synthesize_finding(nref, verdict, owner_label=_lbl(a_ident),
                                                    mode="enum")
                        f["response_evidence"] = (
                            f"own id HTTP {owner['status']} ({owner['length']}B) vs "
                            f"neighbour id HTTP {neighbor['status']} ({neighbor['length']}B)")
                        findings.append(f)
                        break

        return {"tested": tested, "object_refs": len(refs), "findings": findings,
                "identities": [_lbl(i) for i, _ in pairs]}

    def _cap_source_sink(self, args: dict) -> dict:
        """Greybox static source-to-sink analysis over an authorized code path.

        Walks the configured directory (never above it), reads source files under
        bounded caps, and returns extracted routes + taint findings (file:line).
        No network traffic — safe in any mode."""
        import os
        root = str(args.get("path") or "").strip()
        base_url = str(args.get("base_url") or "")
        if not root or not os.path.isdir(root):
            return {"analyzed": 0, "routes": [], "findings": [], "route_urls": [],
                    "stats": {}, "note": f"Source path not found or not a directory: {root}"}
        root_abs = os.path.realpath(root)
        skip_dirs = {"node_modules", ".git", "venv", ".venv", "env", "__pycache__",
                     "dist", "build", "site-packages", "vendor", ".tox",
                     ".mypy_cache", ".pytest_cache", ".ruff_cache", "migrations"}
        MAX_FILES, MAX_BYTES, TOTAL_CAP = 3000, 1_000_000, 32 * 1024 * 1024
        files: list[tuple[str, str]] = []
        total = 0
        for dirpath, dirnames, filenames in os.walk(root_abs):
            if self.cancel_fn() or len(files) >= MAX_FILES or total >= TOTAL_CAP:
                break
            dirnames[:] = [d for d in dirnames if d not in skip_dirs and not d.startswith(".")]
            for fn in filenames:
                ext = os.path.splitext(fn)[1].lower()
                if ext not in source_sink_mod.SOURCE_EXTS:
                    continue
                fp = os.path.join(dirpath, fn)
                if not os.path.realpath(fp).startswith(root_abs):
                    continue
                try:
                    sz = os.path.getsize(fp)
                except OSError:
                    continue
                if sz > MAX_BYTES or total + sz > TOTAL_CAP or len(files) >= MAX_FILES:
                    continue
                try:
                    with open(fp, "r", encoding="utf-8", errors="ignore") as fh:
                        text = fh.read()
                except OSError:
                    continue
                rel = os.path.relpath(fp, root_abs).replace("\\", "/")
                files.append((rel, text))
                total += sz
        result = source_sink_mod.analyze_tree(files, base_url=base_url)
        result["analyzed"] = len(files)
        return result

    def _cap_bizlogic(self, args: dict) -> dict:
        """Business-logic / stateful abuse on state-changing endpoints.

        Under one authorized identity, drives a benign baseline request then
        resends it with (1) abusive parameter values (negative price, status
        escalation), (2) injected privileged fields (mass assignment), and (3) a
        replay of once-only actions — judging each against the baseline. It sends
        mutating requests, so the caller runs it only in advanced_authorized
        behind the intrusive-approval gate. Bounded and scope-enforced."""
        bl = bizlogic_mod

        # Canonical endpoint surface: state-changing, in-scope, parameter-bearing.
        endpoints: list[dict] = []
        seen: set = set()
        for e in (args.get("endpoints") or []):
            url = str(e.get("url") or "").strip()
            method = str(e.get("method") or "GET").upper().split("|")[0].strip()
            params = [p for p in (e.get("params") or []) if p]
            if not url or not params or not bl.is_state_changing(method):
                continue
            if not self.scope.is_host_in_scope(url)[0]:
                continue
            key = (method, url, tuple(sorted(params)))
            if key in seen:
                continue
            seen.add(key)
            endpoints.append({"url": url, "method": method, "params": params})
        endpoints = endpoints[:12]
        if not endpoints:
            return {"tested": 0, "endpoints": 0, "findings": [],
                    "note": "No in-scope state-changing endpoints with parameters."}

        pairs = self._establish_identities(args.get("identities") or self.scope.test_identities, limit=1)
        if not pairs:
            return {"tested": 0, "endpoints": len(endpoints), "findings": [],
                    "note": "No authenticated identity available for stateful testing."}
        _, sess = pairs[0]

        def _req(method: str, url: str, body: dict):
            if not self.scope.is_host_in_scope(url)[0]:
                return None
            m = str(method).upper()
            try:
                kw = dict(timeout=self.timeout, verify=self.verify_ssl,
                          allow_redirects=False, headers={"User-Agent": DEFAULT_UA})
                if m in ("POST", "PUT", "PATCH"):
                    r = sess.request(m, url, data=body, **kw)
                else:
                    r = sess.request(m, url, params=body, **kw)
                return authz_idor_mod.summarize(r.status_code, (r.text or "")[:8000],
                                                r.headers.get("Content-Type", ""))
            except Exception:  # noqa: BLE001
                return None

        findings: list[dict] = []
        tested = 0
        for ep in endpoints:
            if self.cancel_fn():
                break
            method, url, params = ep["method"], ep["url"], ep["params"]
            benign = bl.benign_body(params)
            baseline = _req(method, url, benign)
            tested += 1
            if not bl.is_success(baseline):
                continue  # cannot abuse a workflow we cannot drive cleanly

            # 1. Parameter tampering (abusive value for a security-relevant param).
            for chk in bl.plan_param_tampering(ep)[:8]:
                if self.cancel_fn():
                    break
                body = dict(benign, **{chk["param"]: chk["value"]})
                tampered = _req(method, url, body)
                v = bl.decide_tampering(baseline, tampered, category=chk["category"],
                                        label=chk["label"], value=chk["value"])
                if v["verdict"] in ("confirmed", "probable"):
                    f = bl.synthesize_finding("Parameter tampering", url, method, v,
                                              param=chk["param"], category=chk["category"],
                                              label=chk["label"], value=chk["value"])
                    f["response_evidence"] = (f"tampered HTTP {tampered['status']} "
                                              f"({tampered['length']}B) vs baseline HTTP {baseline['status']}")
                    findings.append(f)

            # 2. Mass assignment (privileged field reflected back).
            ma = 0
            benign_keys = {str(k).lower() for k in benign}
            for field, value in bl.MASS_ASSIGN_FIELDS:
                if self.cancel_fn() or ma >= 6:
                    break
                if field.lower() in benign_keys:
                    continue
                ma += 1
                injected = _req(method, url, dict(benign, **{field: value}))
                v = bl.decide_mass_assignment(baseline, injected, field=field, value=value)
                if v["verdict"] == "confirmed":
                    f = bl.synthesize_finding("Mass assignment", url, method, v,
                                              param=field, label=f"{field}={value}", value=value)
                    f["response_evidence"] = (f"injected '{field}={value}' reflected in "
                                              f"HTTP {injected['status']} response")
                    findings.append(f)

            # 3. Idempotency / replay of a once-only action.
            if bl.idempotency_sensitive(url):
                second = _req(method, url, benign)
                v = bl.decide_replay(baseline, second)
                if v["verdict"] == "confirmed":
                    cat = "coupon" if any(bl.classify_param(p) == "coupon" for p in params) else None
                    f = bl.synthesize_finding("Missing idempotency (replay)", url, method, v, category=cat)
                    f["response_evidence"] = (f"both attempts succeeded "
                                              f"(HTTP {baseline['status']} / {second['status']})")
                    findings.append(f)

        return {"tested": tested, "endpoints": len(endpoints), "findings": findings,
                "identities": [str(i.get("name") or i.get("role") or "identity") for i, _ in pairs]}

    def _cap_account_signup(self, args: dict) -> dict:
        """Create a live account, optionally read a disposable inbox and verify it.

        The engine's live signup harness and the ReAct brain both call this.
        Email defaults to ``offense.DEFAULT_EMAIL`` (mrshan@bugcrowdninja.com);
        ``auto_inbox`` instead provisions a disposable mailbox and completes
        email verification automatically using the extracted OTP or link.
        Never returns the account password.
        """
        url = str(args.get("signup_url") or args.get("url") or "").strip()
        if not url:
            return {"ok": False, "accepted": False,
                    "note": "No signup URL supplied."}
        if not self.scope.is_host_in_scope(url)[0]:
            return {"ok": False, "accepted": False, "note": "Signup URL out of scope."}

        raw_email = args.get("email")
        auto_inbox = bool(args.get("auto_inbox")) if "auto_inbox" in args else (
            raw_email is not None and not str(raw_email).strip())
        email = (str(raw_email).strip() if raw_email is not None
                 else offense_mod.DEFAULT_EMAIL)
        if not email and not auto_inbox:
            email = offense_mod.DEFAULT_EMAIL

        name = str(args.get("name") or "").strip()
        ident = offense_mod.generate_identity(
            name=name, username=str(args.get("username") or "").strip(),
            email=email or "",
        )
        if name:
            parts = name.split()
            ident["name"] = name
            ident["first"] = parts[0]
            ident["last"] = parts[-1] if len(parts) > 1 else ident["last"]
        if args.get("password"):
            ident["password"] = str(args["password"])
        if args.get("username"):
            ident["username"] = str(args["username"])

        provider = str(args.get("inbox_provider") or "auto")
        inbox_base = str(args.get("inbox_base_url") or "").strip()
        verify_timeout = max(1.0, min(180.0, float(args.get("verify_timeout") or 45.0)))
        inbox = args.get("_inbox")
        owns_inbox = False
        inbox_error = ""
        if inbox is None and auto_inbox:
            try:
                factory = self.inbox_factory or offense_mod.provision_inbox
                inbox = factory(provider, timeout=min(30.0, verify_timeout),
                                base_url=inbox_base)
                owns_inbox = True
                email = str(getattr(inbox, "address", "") or email)
                ident["email"] = email
            except Exception as exc:  # noqa: BLE001 - fall back to operator email
                inbox_error = f"{type(exc).__name__}: {str(exc)[:180]}"
                inbox = None
                email = email or offense_mod.DEFAULT_EMAIL
                ident["email"] = email

        verify_url = str(args.get("verify_url") or "").strip()
        session = getattr(self, "session", None) or _ScopedSession(
            self.scope, self.recorder, verify=self.verify_ssl)
        base_headers = {"User-Agent": DEFAULT_UA,
                        "Accept": "text/html,application/json;q=0.9,*/*;q=0.8"}

        try:
            # 1. Read the signup page to recover the form action, fields and CSRF.
            page_html = ""
            page_url = url
            try:
                gp = session.get(url, timeout=self.timeout, verify=self.verify_ssl,
                                 headers=base_headers, allow_redirects=True)
                page_html = gp.text or ""
                page_url = gp.url or url
            except Exception:  # noqa: BLE001 - API endpoints may reject GET
                pass

            forms = active_mod._extract_forms(page_html, page_url) if page_html else []
            chosen = None
            for f in forms:
                ps = [str(p).lower() for p in (f.get("params") or [])]
                if any("pass" in p for p in ps):
                    chosen = f
                    break
            if chosen is None and forms:
                chosen = forms[0]
            action_url = str(args.get("action_url") or
                             (chosen or {}).get("action") or page_url or url)
            form_method = str((chosen or {}).get("method") or
                              args.get("method") or "POST").upper()
            form_params = [str(p) for p in ((chosen or {}).get("params") or
                                            args.get("params") or []) if p]
            hidden = authcrawl_mod._hidden_fields(page_html) if page_html else {}

            # 2. Build the signup body from the form's own field names.
            def _field_value(field_name: str) -> Any:
                low = field_name.lower()
                if low in hidden:
                    return hidden[field_name]
                if "pass" in low or "pwd" in low:
                    return ident["password"]
                if "mail" in low:
                    return email
                if "first" in low or "given" in low:
                    return ident["first"]
                if "last" in low or "surname" in low or "family" in low:
                    return ident["last"]
                if "user" in low or "login" in low or "handle" in low or "nick" in low:
                    return ident["username"]
                if "phone" in low or "tel" in low or "mobile" in low:
                    return ident["phone"]
                if "name" in low:
                    return ident["name"]
                if ("term" in low or "agree" in low or "accept" in low
                        or "consent" in low or low.startswith("is_")):
                    return True
                if "company" in low or "org" in low:
                    return "Bountrex QA"
                return ""

            fields = dict(hidden)
            if form_params:
                for p in form_params:
                    val = _field_value(p)
                    if val not in ("", None):
                        fields[p] = val
            else:
                fields.update({
                    "name": ident["name"], "username": ident["username"],
                    "email": email, "password": ident["password"],
                })
            explicit = args.get("fields")
            if isinstance(explicit, dict):
                fields.update({str(k): v for k, v in explicit.items()})

            as_json = bool(args.get("json", not bool(chosen)))

            def _send(use_json: bool):
                kw = dict(timeout=self.timeout, verify=self.verify_ssl,
                          headers=base_headers, allow_redirects=False)
                if form_method == "GET":
                    return session.get(action_url, params=fields, **kw)
                if use_json:
                    return session.request(form_method, action_url, json=fields, **kw)
                form_vals = {}
                for k, v in fields.items():
                    if isinstance(v, bool):
                        form_vals[k] = "true" if v else "false"
                    else:
                        form_vals[k] = "" if v is None else str(v)
                return session.request(form_method, action_url, data=form_vals, **kw)

            encoding = "json" if as_json else "form"
            try:
                resp = _send(as_json)
                if getattr(resp, "status_code", 0) in (400, 415, 422):
                    alt_json = not as_json
                    alt = _send(alt_json)
                    if getattr(alt, "status_code", 0) < getattr(resp, "status_code", 0):
                        resp, as_json, encoding = alt, alt_json, ("json" if alt_json else "form")
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "accepted": False, "email": email, "signup_url": url,
                        "note": f"signup request failed: {type(exc).__name__}: {str(exc)[:180]}"}

            status = int(getattr(resp, "status_code", 0) or 0)
            body = str(getattr(resp, "text", "") or "")
            body_low = body.lower()
            bad_rx = re.compile(
                r"(?i)(invalid|already exists|already taken|already registered|"
                r"\berror\b|failed|denied|forbidden|captcha)")
            accepted = (status in (200, 201, 202, 204, 301, 302, 303)
                        and not bad_rx.search(body[:4000]))

            # 3. Classify whether the signup expects email verification.
            verify_hint = bool(re.search(
                r"(?i)(verify|verification|\botp\b|one[\s-]?time|confirm|activate|"
                r"check your (?:email|inbox)|code (?:sent|required))", body[:6000]))
            verification_needed = bool(
                verify_hint or args.get("verify_url") or args.get("force_verify")
                or (auto_inbox and accepted))
            link = ""
            code = ""
            verified = False
            verification: dict[str, Any] = {
                "required": verification_needed, "method": "", "verified": False,
                "url": verify_url, "status": 0,
            }

            # 4. Read the verification mail (when we own a disposable inbox) and
            #    extract the OTP / link.
            if inbox is not None and accepted:
                ver = None
                try:
                    ver = offense_mod.wait_for_verification(
                        inbox, timeout=verify_timeout, poll=float(args.get("poll") or 1.0),
                        host_hint=urlsplit(action_url).netloc.lower(),
                        code_length=(int(args["code_length"])
                                     if args.get("code_length") else None),
                        cancel=self.cancel_fn,
                    )
                except Exception as exc:  # noqa: BLE001
                    verification["inbox_error"] = f"{type(exc).__name__}: {str(exc)[:160]}"
                if isinstance(ver, dict):
                    code = str(ver.get("code") or "")
                    link = str(ver.get("link") or "")
                    verification.update({
                        "mail_subject": str(ver.get("subject") or "")[:160],
                        "mail_from": str(ver.get("from") or "")[:160],
                        "code_found": bool(code), "link_found": bool(link),
                    })
                else:
                    verification["inbox_timeout"] = True

            # 5. Complete verification: follow the link, else submit the OTP.
            if accepted and link:
                try:
                    lr = session.get(link, timeout=self.timeout, verify=self.verify_ssl,
                                     headers=base_headers, allow_redirects=True)
                    lbody = str(getattr(lr, "text", "") or "")
                    verified = (200 <= int(lr.status_code) < 400
                                and not bad_rx.search(lbody[:2000]))
                    verification.update({
                        "method": "link", "verified": verified,
                        "status": int(lr.status_code),
                        "body_snippet": validation_mod.redact(lbody[:300]),
                    })
                except Exception as exc:  # noqa: BLE001
                    verification["link_error"] = f"{type(exc).__name__}: {str(exc)[:160]}"
            if accepted and not verified and code and verify_url:
                vfield = str(args.get("verify_field") or "code")
                vbody: dict[str, Any] = {vfield: code}
                vparams = [str(p) for p in (args.get("verify_params") or [])]
                email_field = str(args.get("email_field") or "")
                if not email_field:
                    email_field = next(
                        (p for p in vparams
                         if "mail" in p.lower() or p.lower() in ("user", "username")),
                        "email")
                vbody.setdefault(email_field, email)
                extra = args.get("verify_extra")
                if isinstance(extra, dict):
                    vbody.update({str(k): v for k, v in extra.items()})
                try:
                    vr = session.request("POST", verify_url, json=vbody,
                                         timeout=self.timeout, verify=self.verify_ssl,
                                         headers={"User-Agent": DEFAULT_UA,
                                                  "Accept": "application/json"},
                                         allow_redirects=False)
                    if int(vr.status_code) in (400, 415, 422):
                        vr = session.request("POST", verify_url,
                                             data={k: str(v) for k, v in vbody.items()},
                                             timeout=self.timeout, verify=self.verify_ssl,
                                             headers={"User-Agent": DEFAULT_UA},
                                             allow_redirects=False)
                    vdict = {"status": int(vr.status_code),
                             "body": str(vr.text or ""),
                             "headers": dict(vr.headers or {})}
                    verified = otp_bypass_mod.is_success(vdict)
                    verification.update({
                        "method": "otp", "verified": verified,
                        "status": int(vr.status_code),
                        "body_snippet": validation_mod.redact(vdict["body"][:300]),
                    })
                except Exception as exc:  # noqa: BLE001
                    verification["otp_error"] = f"{type(exc).__name__}: {str(exc)[:160]}"

            verification["verified"] = verified
            if code and verify_url:
                self.harvested_otp[verify_url] = code
            self.harvested_account = {
                "email": email, "username": ident["username"],
                "signup_url": action_url, "verify_url": verify_url,
                "accepted": accepted, "verified": verified,
            }
            needs_operator = bool(verification_needed and not verified and inbox is None)
            if inbox_error:
                verification["inbox_error"] = inbox_error
            return {
                "ok": bool(accepted),
                "accepted": accepted,
                "email": email,
                "identity": {k: ident[k] for k in
                             ("name", "first", "last", "username", "email", "phone")},
                "inbox": ({"provider": getattr(inbox, "provider", ""),
                           "address": email, "auto": True} if inbox is not None else None),
                "signup": {
                    "url": action_url, "method": form_method, "encoding": encoding,
                    "status": status, "fields_sent": sorted(fields.keys()),
                    "body_snippet": validation_mod.redact(body[:400]),
                },
                "verification_required": verification_needed,
                "verified": verified,
                "needs_operator_verification": needs_operator,
                "verification": verification,
                "valid_code": code,
                "verification_link": link,
                "evidence": (f"{form_method} {action_url} -> HTTP {status}"
                             + (f"; verification {'ok' if verified else 'pending'}"
                                f" ({verification.get('method') or 'inbox'})"
                                if verification_needed else "")),
            }
        finally:
            if owns_inbox and inbox is not None:
                try:
                    inbox.close()
                except Exception:  # noqa: BLE001
                    pass

    def _cap_otp_bypass(self, args: dict) -> dict:
        """OTP / email-verification logic bypass testing.

        Drives the deterministic battery in ``recon.otp_bypass`` against a
        verification endpoint using the engine's authenticated session(s):
        missing/null/type-confused codes, default OTPs, arbitrary-code
        acceptance, leaked OTPs, missing rate limiting, reuse/cross-account
        binding, unverified-step navigation and optional bounded brute force.
        """
        otp = otp_bypass_mod
        url = str(args.get("url") or "").strip()
        if not url:
            return {"tested": 0, "findings": [], "note": "No verification URL supplied."}
        method = str(args.get("method") or "POST").upper()
        base_body = args.get("base_body") if isinstance(args.get("base_body"), dict) else {}
        field = str(args.get("field") or "")
        if not field:
            field = next((str(k) for k in base_body if otp.is_otp_param(str(k))), "code")
        identities = args.get("identities") or self.scope.test_identities or []
        pairs = self._establish_identities(identities, limit=2) if identities else []
        primary = pairs[0][1] if pairs else self.session
        secondary = pairs[1][1] if len(pairs) > 1 else _ScopedSession(
            self.scope, self.recorder, verify=self.verify_ssl)
        as_json = bool(args.get("json", True))
        headers = {"User-Agent": DEFAULT_UA}
        if isinstance(args.get("headers"), dict):
            headers.update({str(k): str(v) for k, v in args["headers"].items()})

        def _sender(sess):
            def send(body):
                try:
                    kw = dict(timeout=self.timeout, verify=self.verify_ssl,
                              allow_redirects=False, headers=headers)
                    if as_json:
                        return sess.request(method, url, json=body, **kw)
                    return sess.request(method, url, data=body, **kw)
                except Exception as exc:  # noqa: BLE001
                    return {"status": 0, "body": "", "headers": {}, "error": str(exc)[:200]}
            return send

        valid_code = str(args.get("valid_code") or "")
        harvested = getattr(self, "harvested_otp", None) or {}
        if not valid_code and harvested:
            valid_code = str(harvested.get(url)
                             or harvested.get("*")
                             or (next(iter(harvested.values()))
                                 if len(harvested) == 1 else ""))
        # Cross-account test needs a second, different identity/email where the
        # body carries one; otherwise both sends would hit the same account.
        other_base = dict(base_body)
        other_email = str(args.get("other_email") or "").strip()
        if not other_email:
            for k, v in list(other_base.items()):
                if isinstance(v, str) and "@" in v and (
                        "mail" in k.lower() or k.lower() in ("user", "username", "login")):
                    other_email = f"other-{_secrets.token_hex(3)}@example.test"
                    break
        if other_email:
            for k, v in list(other_base.items()):
                if isinstance(v, str) and "@" in v and (
                        "mail" in k.lower() or k.lower() in ("user", "username", "login")):
                    other_base[k] = other_email
        get_url = None
        if args.get("post_url"):
            def get_url(path):
                try:
                    return primary.get(str(path), timeout=self.timeout,
                                        verify=self.verify_ssl, allow_redirects=False,
                                        headers={"User-Agent": DEFAULT_UA})
                except Exception:  # noqa: BLE001
                    return None

        res = otp.test_verification(
            url, send=_sender(primary), method=method, field=field,
            base_body=base_body, valid_code=valid_code,
            code_length=int(args.get("code_length") or 6),
            max_bad_attempts=int(args.get("max_bad_attempts") or 18),
            check_rate_limit=bool(args.get("check_rate_limit", True)),
            bypasses=bool(args.get("bypasses", True)),
            brute_force=bool(args.get("bruteforce") or args.get("brute_force")),
            max_bruteforce=int(args.get("max_bruteforce") or 10_000),
            other_send=_sender(secondary), other_base=other_base,
            replay_send=_sender(primary) if valid_code else None,
            get_url=get_url, post_url=str(args.get("post_url") or ""),
            protected_markers=args.get("protected_markers") or (),
            cancel=self.cancel_fn,
        )
        res["url"] = url
        return res

    def _cap_injection_probe(self, args: dict) -> dict:
        """Dynamic SSTI / SSRF / GraphQL probing.

        SSTI: inject an arithmetic template polyglot into reflected query params
        and confirm the product evaluated. SSRF: aim URL-bearing params at cloud
        metadata / loopback / file targets and confirm on a signature. GraphQL:
        confirm the endpoint, then test introspection and field-suggestion leaks.
        Sends crafted payloads, so the caller runs it only in advanced_authorized
        behind the intrusive-approval gate. Bounded and scope-enforced."""
        inj = injection_mod
        import random as _random
        findings: list[dict] = []
        tested = 0
        waf_blocked = 0

        urls = [u for u in (args.get("urls") or []) if isinstance(u, str)
                and self.scope.is_host_in_scope(u)[0]]

        def _get(url: str):
            if not self.scope.is_host_in_scope(url)[0]:
                return None
            try:
                r = self.session.get(url, timeout=self.timeout, verify=self.verify_ssl,
                                     allow_redirects=False, headers={"User-Agent": DEFAULT_UA})
                return r.status_code, (r.text or "")[:100_000]
            except Exception:  # noqa: BLE001
                return None

        def _post_json(url: str, payload: str):
            if not self.scope.is_host_in_scope(url)[0]:
                return None
            try:
                r = self.session.post(url, data=payload, timeout=self.timeout,
                                      verify=self.verify_ssl, allow_redirects=False,
                                      headers={"User-Agent": DEFAULT_UA, "Content-Type": "application/json"})
                return r.status_code, (r.text or "")[:100_000]
            except Exception:  # noqa: BLE001
                return None

        # ---- SSTI + SSRF over query-parameter URLs
        a, b = _random.randint(100, 499), _random.randint(500, 999)
        ssti_probes = inj.make_ssti_probes(a, b)
        ssti_urls = ssrf_count = 0
        for raw in urls[:25]:
            if self.cancel_fn():
                break
            parsed = urlparse(raw)
            qs = parse_qs(parsed.query, keep_blank_values=True)
            if not qs:
                continue
            base = _get(raw)
            control_body = base[1] if base else ""

            # SSTI: reflected arithmetic evaluation.
            if ssti_urls < 15:
                ssti_urls += 1
                for param in list(qs.keys())[:4]:
                    if self.cancel_fn():
                        break
                    for probe in ssti_probes:
                        new_qs = {k: list(v) for k, v in qs.items()}
                        new_qs[param] = [probe["payload"]]
                        test_url = urlunparse(parsed._replace(query=urlencode(new_qs, doseq=True)))
                        resp = _get(test_url)
                        tested += 1
                        if not resp:
                            continue
                        v = inj.detect_ssti(probe, resp[1], control_body)
                        # WAF discipline: a blocked probe is NOT evidence of
                        # safety — retry once with an evasion encoding instead of
                        # moving on as if the endpoint were clean.
                        if v["verdict"] != "confirmed" and waf_mod.is_block_response(resp[0], None, resp[1][:4000]):
                            waf_blocked += 1
                            for ev in waf_mod.evasion_variants(probe["payload"])[:2]:
                                ev_qs = {k: list(val) for k, val in qs.items()}
                                ev_qs[param] = [ev["payload"]]
                                ev_url = urlunparse(parsed._replace(query=urlencode(ev_qs, doseq=True)))
                                ev_resp = _get(ev_url)
                                tested += 1
                                if ev_resp and inj.detect_ssti(probe, ev_resp[1], control_body)["verdict"] == "confirmed":
                                    resp, v = ev_resp, inj.detect_ssti(probe, ev_resp[1], control_body)
                                    v["evidence"] += f" (WAF evasion: {ev['label']})"
                                    break
                        if v["verdict"] == "confirmed":
                            f = inj.synthesize_finding("SSTI", raw, "GET", param=param,
                                                       payload=probe["payload"], engine=v["engine"], verdict=v)
                            f["response_evidence"] = f"HTTP {resp[0]}; product {probe['marker']} present, expression absent"
                            findings.append(f)
                            break  # one engine confirmed is enough for this param

            # SSRF: URL-bearing params pointed at internal/metadata targets.
            url_params = [p for p in qs if inj.classify_url_param(p)]
            if url_params and ssrf_count < 10:
                ssrf_count += 1
                for param in url_params[:2]:
                    if self.cancel_fn():
                        break
                    for tgt in inj.ssrf_probe_targets():
                        new_qs = {k: list(v) for k, v in qs.items()}
                        new_qs[param] = [tgt["value"]]
                        test_url = urlunparse(parsed._replace(query=urlencode(new_qs, doseq=True)))
                        resp = _get(test_url)
                        tested += 1
                        if not resp:
                            continue
                        v = inj.decide_ssrf({"sample": resp[1]},
                                            baseline_resp={"sample": control_body})
                        if v["verdict"] == "confirmed":
                            f = inj.synthesize_finding("SSRF", raw, "GET", param=param,
                                                       payload=tgt["value"], verdict=v)
                            f["response_evidence"] = f"HTTP {resp[0]}; {v['provider']} signature in response to {tgt['label']}"
                            findings.append(f)
                            break

        # ---- GraphQL endpoints
        gql: list[str] = []
        origins: set = set()
        for u in urls:
            p = urlparse(u)
            if p.scheme and p.netloc:
                origins.add(f"{p.scheme}://{p.netloc}")
            if inj.is_graphql_endpoint(u):
                gql.append(u)
        for o in list(origins)[:3]:
            gql.extend([f"{o}/graphql", f"{o}/api/graphql"])
        seen_g: set = set()
        for gurl in gql:
            if self.cancel_fn() or len(seen_g) >= 6:
                break
            if gurl in seen_g or not self.scope.is_host_in_scope(gurl)[0]:
                continue
            seen_g.add(gurl)
            confirm = _post_json(gurl, inj.minimal_graphql_probe())
            tested += 1
            if not confirm or not inj.detect_graphql_response(confirm[1]):
                continue
            intro = _post_json(gurl, inj.introspection_query())
            if intro:
                di = inj.detect_introspection(intro[1])
                if di["enabled"]:
                    f = inj.synthesize_finding("GraphQL introspection", gurl, "POST",
                                               verdict={"verdict": "confirmed", "evidence": di["evidence"]})
                    f["response_evidence"] = f"HTTP {intro[0]}; __schema returned ~{di['types']} named types"
                    findings.append(f)
            sug = _post_json(gurl, inj.field_suggestion_probe())
            if sug:
                ds = inj.detect_field_suggestion(sug[1])
                if ds["enabled"]:
                    f = inj.synthesize_finding("GraphQL field suggestion", gurl, "POST",
                                               verdict={"verdict": "confirmed", "evidence": ds["evidence"]})
                    f["response_evidence"] = f"HTTP {sug[0]}; suggestion: {ds['evidence']}"
                    findings.append(f)

        return {"tested": tested, "ssti_urls": ssti_urls, "ssrf_urls": ssrf_count,
                "graphql_endpoints": len(seen_g), "waf_blocked": waf_blocked, "findings": findings}

    def _cap_subdomain_takeover(self, args: dict) -> dict:
        """Fingerprint dangling third-party services on enumerated subdomains.

        Read-only: fetches each host and matches the service's unclaimed-resource
        fingerprint. We never claim the resource, so hits are needs-validation."""
        sm = surface_mining_mod
        hosts: list[str] = []
        seen: set = set()
        for h in (args.get("hosts") or []):
            host = str(h or "").strip().lower().rstrip("/")
            if "://" in host:
                host = urlparse(host).hostname or host
            if not host or host in seen:
                continue
            if not self.scope.is_host_in_scope(f"https://{host}/")[0]:
                continue
            seen.add(host)
            hosts.append(host)

        findings: list[dict] = []
        tested = 0
        for host in hosts[:30]:
            if self.cancel_fn():
                break
            det = None
            for scheme in ("https", "http"):
                url = f"{scheme}://{host}/"
                try:
                    r = self.session.get(url, timeout=min(8, self.timeout), verify=self.verify_ssl,
                                         allow_redirects=True, headers={"User-Agent": DEFAULT_UA})
                except Exception:  # noqa: BLE001
                    continue
                tested += 1
                d = sm.detect_takeover(host, (r.text or "")[:20000], status=r.status_code)
                if d["verdict"] in ("vulnerable", "edge"):
                    det = d
                    break
            if det:
                findings.append(sm.synthesize_takeover_finding(host, det))
        return {"tested": tested, "hosts": len(hosts), "findings": findings}

    def _cap_sourcemap_mine(self, args: dict) -> dict:
        """Recover original sources from JS bundles' source maps and re-scan the
        recovered (unminified) content for secrets/endpoints. Read-only."""
        sm = surface_mining_mod

        def _mask(v: str) -> str:
            v = str(v or "")
            return v if len(v) <= 8 else f"{v[:4]}…{v[-2:]} ({len(v)} chars)"

        js_urls: list[str] = []
        seen: set = set()
        for u in (args.get("js_urls") or []):
            u = str(u or "").strip()
            if u and u not in seen and u.lower().startswith("http") and self.scope.is_host_in_scope(u)[0]:
                seen.add(u)
                js_urls.append(u)

        findings: list[dict] = []
        tested = maps = 0
        rec_secrets: list[dict] = []
        rec_endpoints: set = set()
        for js in js_urls[:25]:
            if self.cancel_fn():
                break
            try:
                jr = self.session.get(js, timeout=self.timeout, verify=self.verify_ssl,
                                      allow_redirects=True, headers={"User-Agent": DEFAULT_UA})
            except Exception:  # noqa: BLE001
                continue
            tested += 1
            ref = sm.find_sourcemap_url(jr.text or "")
            if not ref:
                continue
            if sm.is_inline_sourcemap(ref):
                map_text, map_url = sm.decode_inline_sourcemap(ref), f"{js} (inline)"
            else:
                map_url = sm.resolve_sourcemap_url(js, ref)
                if not self.scope.is_host_in_scope(map_url)[0]:
                    continue
                try:
                    mr = self.session.get(map_url, timeout=self.timeout, verify=self.verify_ssl,
                                          allow_redirects=True, headers={"User-Agent": DEFAULT_UA})
                    map_text = mr.text if mr.status_code == 200 else None
                except Exception:  # noqa: BLE001
                    map_text = None
            if not map_text:
                continue
            parsed = sm.parse_sourcemap(map_text)
            if parsed.get("error"):
                continue
            maps += 1
            flagged = sm.interesting_sources(parsed["sources"])
            findings.append(sm.synthesize_sourcemap_finding(js, map_url, parsed, flagged))
            if parsed["has_content"]:
                blob = "\n".join(parsed["sources_content"].values())[:2_000_000]
                sc = js_mod.scan_text(blob, map_url)
                rec_secrets.extend(sc.get("secrets") or [])
                rec_endpoints.update(sc.get("endpoints") or [])

        for s in rec_secrets[:25]:
            stype = s.get("type", "secret")
            findings.append({
                "category": "Exposed secret",
                "title": f"Hardcoded {stype} recovered from source map"[:180],
                "url": s.get("url", ""), "endpoint": s.get("url", ""), "method": "GET",
                "severity": s.get("severity") or js_mod.baseline_severity(stype),
                "confidence": "confirmed" if not stype.startswith("Generic") else "needs-validation",
                "validation_method": "secret pattern match in recovered source-map content",
                "evidence": f"A {stype} ({_mask(s.get('match'))}) was recovered from the exposed source map.",
                "request_evidence": f"GET {s.get('url', '')}",
                "response_evidence": f"{stype} matched in sourcesContent",
                "reproduction_steps": [
                    f"Fetch and parse the source map at {s.get('url', '')}.",
                    f"Observe a hardcoded {stype} in the recovered original source.",
                ],
                "description": f"A {stype} is hardcoded in client source recovered from the exposed source map.",
                "remediation": "Rotate the exposed secret, move it server-side, and stop shipping source maps to production.",
                "source": "surface_mining",
                "wstg": "WSTG-CONF-05", "cwe": "CWE-540",
            })

        return {"tested": tested, "js_urls": len(js_urls), "maps": maps,
                "recovered_endpoints": sorted(rec_endpoints)[:200],
                "recovered_secret_count": len(rec_secrets), "findings": findings}

    def _cap_interactsh_oob(self, args: dict) -> dict:
        start = tools_mod.interactsh_start()
        if not start.get("available"):
            return start
        domain = start["payload_domain"]
        targets = oob_mod.build_targets(domain, args.get("url_intel") or {}, base_url=args.get("base_url"))
        targets = [t for t in targets if self.scope.is_host_in_scope(t.get("test_url", ""))[0]]
        sent = oob_mod.fire(targets, session=self.session, verify=self.verify_ssl) if targets else 0
        time.sleep(min(8, int(args.get("wait", 6))))
        ev = tools_mod.interactsh_results()
        hits = oob_mod.correlate(targets, ev.get("events", []))
        tools_mod.interactsh_stop()
        return {"available": True, "payload_domain": domain, "probes_sent": sent, "targets": len(targets), "interactions": hits}

    def _cap_run_script(self, args: dict) -> dict:
        # Arbitrary generated code runs ONLY inside the hardened Docker sandbox,
        # scope-bound and denylisted; it is never executed on the host. See
        # recon/sandbox.py. execute() has already scope-checked args["target"].
        return sandbox_mod.run(
            args.get("script") or args.get("code") or "",
            scope=self.scope,
            interpreter=args.get("interpreter") or args.get("lang") or "sh",
            timeout=args.get("timeout", sandbox_mod.DEFAULT_TIMEOUT),
            purpose=args.get("purpose") or args.get("rationale") or "",
            egress_proxy=self._egress(),
        )


# --------------------------------------------------------------------------- #
# C. Analyst
# --------------------------------------------------------------------------- #
ANALYST_SYSTEM = """You are the offensive security analyst module of an autonomous bug-hunting platform.
Find real, exploitable bugs and chain them: logic flaws, OTP/verification bypass, broken access control,
IDOR/BOLA/BFLA, mass assignment, replay/idempotency, injection, SSRF, session/cookie flaws and CVE exposure.
Autonomous account creation (`account_signup` with mrshan@bugcrowdninja.com or a disposable inbox) feeds
valid OTPs/sessions into verification-bypass and authenticated logic tests.
Analyze the compact tool summary and attack graph counts. Do NOT fabricate findings; confirm only with evidence.
Return ONLY valid JSON:
{
  "observations": ["concise factual observations (max 5)"],
  "recommended_tasks": [{"action": "registered_tool_name", "reason": "why", "priority": 20}],
  "false_positive_flags": ["candidate_id if clearly benign"]
}"""


class AutonomousAnalyst:
    """Correlates tool output into the attack graph, candidates, and contextual tasks."""

    def __init__(self, ai_cfg: dict[str, Any], verify_tls: bool = True):
        self.ai_cfg = ai_cfg
        self.verify_tls = verify_tls

    @staticmethod
    def _cid(category: str, endpoint: str, token: str = "") -> str:
        raw = f"{category}|{endpoint}|{token}".lower()
        return "cand-" + hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]

    def ingest_dns_and_resolution(
        self, target: Target, ips: list[str], dns: dict | None, graph: AttackSurfaceGraph,
        memory: mem_mod.AssessmentMemory, scope: ScopeGuard,
    ) -> list[str]:
        observations = []
        root_kind = "ip" if target.is_ip else "domain"
        root_id = graph.add_node(root_kind, target.value, evidence="scope_validation")
        if ips:
            scope.register_resolved_ips(ips, source_host=target.value)
            for ip in ips:
                ip_id = graph.add_node("ip", ip, evidence="dns_resolution")
                if root_kind != "ip":
                    graph.add_edge(root_id, "resolves_to", ip_id, evidence="dns_resolution")
            observations.append(f"Resolved {len(ips)} IP address(es) for {target.value}.")
        if dns:
            es = dns.get("email_security") or {}
            if not es.get("has_spf") or not es.get("dmarc"):
                observations.append("Email authentication controls (SPF/DMARC) are incomplete or absent.")
                cid = self._cid("DNS / Email security", target.value, "spf_dmarc")
                memory.upsert_candidate({
                    "id": cid,
                    "category": "Security misconfiguration",
                    "title": "Missing or incomplete SPF/DMARC email security policy",
                    "severity": "low",
                    "confidence": "confirmed",
                    "state": "confirmed",
                    "asset": target.value,
                    "endpoint": target.value,
                    "why_suspicious": "TXT/DMARC lookup returned missing SPF or DMARC policy.",
                    "validation_method": "dns_records TXT & _dmarc query",
                    "evidence": f"SPF={'present' if es.get('has_spf') else 'missing'}, DMARC={'present' if es.get('dmarc') else 'missing'}",
                    "description": "Missing SPF/DMARC records can facilitate domain spoofing.",
                    "remediation": "Publish restrictive SPF (v=spf1) and DMARC (v=DMARC1) TXT records.",
                    "source": "dns_records",
                })
        return observations

    def ingest_subdomains(
        self, target: Target, subs: list[str], provenance: dict[str, list[str]],
        graph: AttackSurfaceGraph,
    ) -> list[str]:
        if not subs:
            return []
        dom_id = graph.node_id("domain", target.value)
        for s in subs[:200]:
            src = ",".join(provenance.get(s, ["osint"]))
            sid = graph.add_node("subdomain", s, evidence=f"subdomain_enum:{src}")
            if dom_id in graph.nodes:
                graph.add_edge(dom_id, "contains", sid, evidence=f"subdomain_enum:{src}")
        return [f"Discovered {len(subs)} subdomain(s) within authorized domain scope."]

    def ingest_ports(
        self, portmap: dict[str, list[dict]], graph: AttackSurfaceGraph,
        memory: mem_mod.AssessmentMemory,
    ) -> list[str]:
        obs = []
        total = 0
        for ip, plist in (portmap or {}).items():
            ip_id = graph.add_node("ip", ip, evidence="port_scan")
            for p in plist or []:
                total += 1
                port_num = p.get("port")
                svc_name = p.get("service") or "unknown"
                banner = p.get("banner") or ""
                pkey = f"{ip}:{port_num}"
                pid = graph.add_node("port", pkey, label=f"{port_num}/tcp",
                                     evidence="port_scan", meta={"ip": ip, "port": port_num, "service": svc_name})
                graph.add_edge(ip_id, "exposes_port", pid, evidence="port_scan")
                sid = graph.add_node("service", f"{pkey}/{svc_name}", label=svc_name,
                                     evidence="port_scan", meta={"banner": banner, "port": port_num, "service": svc_name})
                graph.add_edge(pid, "runs_service", sid, evidence="port_scan")

                # Contextual pattern: if HTTP-like port discovered, queue HTTP probing
                if port_num in (80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000) or "http" in svc_name.lower():
                    memory.add_task(f"http_probe:{ip}:{port_num}", "http_probe", ip,
                                    f"HTTP-capable port {port_num}/{svc_name} discovered on {ip}", priority=15)

                if port_num in findings_mod._RISKY_PORTS:
                    label, sev = findings_mod._RISKY_PORTS[port_num]
                    cid = self._cid("Exposed service", pkey, str(port_num))
                    memory.upsert_candidate({
                        "id": cid,
                        "category": "Exposed service",
                        "title": f"{label} service exposed on {pkey}",
                        "severity": sev,
                        "confidence": "needs-validation",
                        "state": "needs_manual_verification",
                        "asset": ip,
                        "endpoint": pkey,
                        "why_suspicious": f"Sensitive administrative/datastore port {port_num} ({label}) is reachable.",
                        "validation_method": "TCP connect & banner observation",
                        "evidence": f"Port {port_num} open; banner={banner or 'none'}",
                        "remediation": "Restrict access to trusted networks and enforce authentication.",
                        "source": "port_scan",
                    })
        if total:
            obs.append(f"Identified {total} open port(s)/service(s) across {len(portmap)} host(s).")
        return obs

    def ingest_http(
        self, http_list: list[dict], target: Target, graph: AttackSurfaceGraph,
        memory: mem_mod.AssessmentMemory, scope: ScopeGuard,
    ) -> list[str]:
        obs = []
        live_urls = []
        for h in http_list or []:
            if h.get("error"):
                continue
            url = h.get("final_url") or h.get("url")
            if not url or not scope.is_host_in_scope(url)[0]:
                continue
            live_urls.append(url)
            parsed = urlparse(url)
            host = (parsed.hostname or target.value).lower()
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            uid = graph.add_node("url", url, evidence="http_probe", meta={"status": h.get("status")})
            # Link from port or host
            p_nid = graph.node_id("port", f"{host}:{port}")
            if p_nid in graph.nodes:
                graph.add_edge(p_nid, "serves_http", uid, evidence="http_probe")
            else:
                host_nid = graph.node_id("subdomain", host)
                if host_nid not in graph.nodes:
                    host_nid = graph.node_id("domain", target.value) if target.kind == "domain" else graph.node_id("ip", target.value)
                if host_nid in graph.nodes:
                    graph.add_edge(host_nid, "has_url", uid, evidence="http_probe")

            # Technologies -> contextual follow-up tasks
            techs = list(h.get("technologies") or [])
            if h.get("server"):
                techs.append(h["server"])
            if h.get("powered_by"):
                techs.append(h["powered_by"])
            for tech in dedupe(techs):
                tid = graph.add_node("technology", tech, evidence="http_fingerprint")
                graph.add_edge(uid, "uses_tech", tid, evidence="http_fingerprint")
                low = tech.lower()
                if any(js_fw in low for js_fw in ("react", "next", "angular", "nuxt", "vue", "express")):
                    memory.add_task(f"js_focus:{host}", "js_analyze", url,
                                    f"JS-heavy framework '{tech}' detected; prioritize bundle & API extraction", priority=20)
                if "spring" in low or "java" in low or "wordpress" in low or "apache" in low or "nginx" in low:
                    memory.add_task(f"content_focus:{host}", "content_discovery", host,
                                    f"Technology '{tech}' detected; inspect sensitive paths/configs", priority=25)

            # Forms -> parameter nodes
            for form in h.get("forms") or []:
                action = form.get("action") or url
                if scope.is_host_in_scope(action)[0]:
                    fid = graph.add_node("url", action, evidence="html_form")
                    graph.add_edge(uid, "has_url", fid, evidence="html_form")
                    for p in form.get("params") or []:
                        pnid = graph.add_node("parameter", f"{action}#{p}", label=p, evidence="html_form")
                        graph.add_edge(fid, "accepts_param", pnid, evidence="html_form")

            # CORS candidate
            cors = h.get("cors") or {}
            if cors.get("risk") in ("high", "medium"):
                cid = self._cid("CORS", url, "cors")
                memory.upsert_candidate({
                    "id": cid,
                    "category": "CORS",
                    "title": "Arbitrary Origin Reflection in CORS Policy" if cors["risk"] == "high" else "Permissive CORS Policy",
                    "severity": cors["risk"],
                    "confidence": "needs-validation",
                    "state": "candidate",
                    "asset": host,
                    "endpoint": url,
                    "why_suspicious": cors.get("note") or "Permissive Access-Control-Allow-Origin observed.",
                    "validation_method": "cors_validate",
                    "evidence": cors.get("note") or "",
                    "remediation": "Restrict Access-Control-Allow-Origin to an explicit allow-list of trusted origins.",
                    "source": "http_probe",
                })
                cnid = graph.add_node("vuln_candidate", cid, label="CORS misconfiguration", evidence="http_probe")
                graph.add_edge(uid, "has_candidate", cnid, evidence="http_probe")
                memory.add_task(f"cors_validate:{url}", "cors_validate", url,
                                "Verify CORS reflection & credentials policy", priority=30)

        if live_urls:
            obs.append(f"Probed {len(live_urls)} live HTTP endpoint(s) with technology and security-header telemetry.")
        return obs

    def ingest_content(
        self, content_res: dict, graph: AttackSurfaceGraph, memory: mem_mod.AssessmentMemory, scope: ScopeGuard,
    ) -> list[str]:
        obs = []
        for f in (content_res or {}).get("findings", []) or []:
            url = f.get("url") or ""
            if not scope.is_host_in_scope(url)[0]:
                continue
            cat = f.get("category") or "Exposure"
            uid = graph.add_node("url", url, evidence="content_discovery")
            # Contextual OpenAPI / Swagger discovery -> schedule API route extraction
            if cat == "API documentation" or any(k in url.lower() for k in ("swagger", "openapi", "api-docs")):
                memory.add_task(f"openapi_inspect:{url}", "openapi_inspect", url,
                                "Exposed OpenAPI/Swagger specification discovered; extract API routes", priority=10)
            cid = self._cid("Exposure", url, f.get("path", ""))
            conf = "confirmed" if f.get("confidence") == "confirmed" else "needs-validation"
            state = "confirmed" if conf == "confirmed" else "needs_manual_verification"
            memory.upsert_candidate({
                "id": cid,
                "category": findings_mod._content_cat(cat),
                "title": f"{cat} exposed ({f.get('path', '')})",
                "severity": f.get("severity") or "info",
                "confidence": conf,
                "state": state,
                "asset": urlparse(url).hostname or "",
                "endpoint": url,
                "why_suspicious": f"Curated sensitive path returned HTTP {f.get('status')} and matched expected marker.",
                "validation_method": "soft-404 baseline comparison + content marker match",
                "evidence": f.get("evidence") or "",
                "request_evidence": f"GET {url}",
                "response_evidence": f"HTTP {f.get('status')} — {f.get('evidence', '')}",
                "reproduction_steps": [f"Send GET {url}", f"Observe HTTP {f.get('status')} with {f.get('evidence', '')}"],
                "remediation": f.get("remediation") or "",
                "source": "content_discovery",
            })
            if state == "confirmed":
                vnid = graph.add_node("validated_finding", cid, label=cat, evidence="content_discovery")
                graph.add_edge(uid, "confirmed_as", vnid, evidence="content_discovery")
        for sm in (content_res or {}).get("source_maps", []) or []:
            murl = sm.get("map") or ""
            if not murl or not scope.is_host_in_scope(murl)[0]:
                continue
            uid = graph.add_node("url", murl, evidence="source_map_check")
            cid = self._cid("Sensitive file", murl, "sourcemap")
            memory.upsert_candidate({
                "id": cid,
                "category": "Sensitive file",
                "title": "JavaScript Source Map Exposed",
                "severity": sm.get("severity") or "medium",
                "confidence": "confirmed",
                "state": "confirmed",
                "asset": urlparse(murl).hostname or "",
                "endpoint": murl,
                "why_suspicious": "Production .js.map file is publicly downloadable.",
                "validation_method": "Valid source map JSON structure verified",
                "evidence": sm.get("evidence") or "Source map exposed",
                "request_evidence": f"GET {murl}",
                "response_evidence": sm.get("evidence") or "HTTP response contained a valid source map JSON document",
                "reproduction_steps": [f"Request {murl} with GET", "Confirm the response is valid source map JSON containing mappings and sources."],
                "remediation": "Remove .map files from public web roots or restrict access.",
                "source": "content_discovery",
            })
            vnid = graph.add_node("validated_finding", cid, label="Source map exposed", evidence="content_discovery")
            graph.add_edge(uid, "confirmed_as", vnid, evidence="content_discovery")
        n_exp = len((content_res or {}).get("findings") or []) + len((content_res or {}).get("source_maps") or [])
        if n_exp:
            obs.append(f"Content discovery identified {n_exp} sensitive file or API documentation exposure(s).")
        return obs

    def ingest_openapi(
        self, api_res: dict, graph: AttackSurfaceGraph, memory: mem_mod.AssessmentMemory,
    ) -> list[str]:
        routes = (api_res or {}).get("routes") or []
        spec_url = (api_res or {}).get("spec_url") or ""
        if not routes:
            return []
        spec_nid = graph.add_node("url", spec_url, evidence="openapi_inspect")
        for rt in routes[:100]:
            ep_url = rt.get("url") or ""
            if not ep_url:
                continue
            aid = graph.add_node("api_endpoint", f"{rt['method']} {ep_url}", label=f"{rt['method']} {rt['path']}",
                                 evidence="openapi_inspect", meta=rt)
            graph.add_edge(spec_nid, "exposes_api", aid, evidence="openapi_inspect")
            for p in rt.get("params") or []:
                pnid = graph.add_node("parameter", f"{ep_url}#{p}", label=p, evidence="openapi_inspect")
                graph.add_edge(aid, "accepts_param", pnid, evidence="openapi_inspect")
        memory.add_task(f"authz_boundary:{spec_url}", "authz_boundary_check", spec_url,
                        f"Inspect authentication/authorization enforcement on {len(routes)} OpenAPI route(s)", priority=20)
        return [f"Extracted {len(routes)} API route(s) from OpenAPI spec {spec_url}."]

    def ingest_urls_and_js(
        self, url_intel: dict | None, js_res: dict | None, graph: AttackSurfaceGraph,
        memory: mem_mod.AssessmentMemory, scope: ScopeGuard,
    ) -> list[str]:
        obs = []
        ui = url_intel or {}
        for js_u in (ui.get("js_files") or [])[:100]:
            if scope.is_host_in_scope(js_u)[0]:
                graph.add_node("js_file", js_u, evidence="url_intel")
        cats = ui.get("categories") or {}
        for bucket, items in cats.items():
            for it in items[:40]:
                u = it.get("url") if isinstance(it, dict) else it
                if not u or not scope.is_host_in_scope(u)[0]:
                    continue
                uid = graph.add_node("url", u, evidence=f"url_intel:{bucket}")
                for pname in parse_qs(urlparse(u).query, keep_blank_values=True).keys():
                    pnid = graph.add_node("parameter", f"{u}#{pname}", label=pname, evidence=f"url_intel:{bucket}")
                    graph.add_edge(uid, "accepts_param", pnid, evidence=f"url_intel:{bucket}")
                if bucket in ("sqli", "xss", "lfi", "ssrf", "redirect"):
                    cid = self._cid(f"candidate:{bucket}", u, bucket)
                    memory.upsert_candidate({
                        "id": cid,
                        "category": {"sqli": "SQL injection", "xss": "Cross-site scripting",
                                     "lfi": "Path traversal / LFI", "ssrf": "SSRF",
                                     "redirect": "Open redirect"}.get(bucket, bucket),
                        "title": f"Potential {bucket.upper()} surface on parameterised endpoint",
                        "severity": "medium" if bucket == "redirect" else "high",
                        "confidence": "needs-validation",
                        "state": "candidate",
                        "asset": urlparse(u).hostname or "",
                        "endpoint": u,
                        "why_suspicious": f"Parameter name matches {bucket} heuristic bucket.",
                        "validation_method": {"sqli": "sqli_validate", "xss": "xss_validate",
                                              "lfi": "traversal_check", "ssrf": "interactsh_oob"}.get(bucket, "manual"),
                        "evidence": f"Parameterised URL categorized under {bucket}",
                        "source": "url_intel",
                    })
                    cnid = graph.add_node("vuln_candidate", cid, label=f"{bucket} candidate", evidence="url_intel")
                    graph.add_edge(uid, "has_candidate", cnid, evidence="url_intel")

        ja = js_res or {}
        for ep in (ja.get("endpoints") or [])[:100]:
            if ep.startswith("http") and scope.is_host_in_scope(ep)[0]:
                graph.add_node("api_endpoint", ep, evidence="js_analyze")
        for s in (ja.get("secrets") or [])[:40]:
            src_u = s.get("url") or ""
            if src_u and not scope.is_host_in_scope(src_u)[0]:
                continue
            cid = self._cid("Exposed secret", src_u, s.get("type", ""))
            memory.upsert_candidate({
                "id": cid,
                "category": "Exposed secret",
                "title": f"Potential {s.get('type', 'secret')} in JavaScript",
                "severity": s.get("severity") or "medium",
                "confidence": "high" if s.get("confidence") == "high" else "needs-validation",
                "state": "needs_manual_verification",
                "asset": urlparse(src_u).hostname or "",
                "endpoint": src_u,
                "why_suspicious": f"Secret pattern '{s.get('type')}' matched in JS bundle.",
                "validation_method": "Out-of-band token verification (value redacted)",
                "evidence": f"{s.get('type')} pattern matched (preview: {ai_mod.redact_secret(s.get('match', ''))})",
                "remediation": "Remove secrets from client-side code and rotate affected credentials.",
                "source": "js_analyze",
            })
        if ui.get("total") or ja.get("files_scanned"):
            obs.append(f"URL/JS intelligence: {ui.get('total', 0)} URL(s), {ja.get('files_scanned', 0)} JS file(s), {len(ja.get('endpoints') or [])} JS endpoint(s).")
        return obs

    def ai_analyze_context(
        self, memory: mem_mod.AssessmentMemory, graph: AttackSurfaceGraph, results: dict,
    ) -> dict[str, Any]:
        """Run modular AI interpretation over compact redacted context."""
        summary = {
            "memory": memory.summary_for_ai(),
            "graph_summary": graph.summary(),
            "http_count": len(results.get("http") or []),
            "open_ports": {ip: len(ps) for ip, ps in (results.get("ports") or {}).items()},
            "techs": dedupe([t for h in (results.get("http") or []) for t in (h.get("technologies") or [])])[:15],
        }
        res = ai_mod.structured_chat(
            ANALYST_SYSTEM,
            summary,
            role="analysis",
            provider=self.ai_cfg["provider"],
            model=self.ai_cfg["model"],
            api_key=self.ai_cfg["api_key"],
            base_url=self.ai_cfg["base_url"],
            verify_tls=self.verify_tls,
            timeout=20.0,
            max_tokens=450,
        )
        memory.record_usage(res.get("usage"))
        memory.model_metadata["analysis"] = {
            "provider": res.get("provider"),
            "model": res.get("model"),
            "prompt_version": res.get("prompt_version"),
            "error": res.get("error"),
        }
        return res


# --------------------------------------------------------------------------- #
# D. Decision Engine & Main Autonomous Orchestrator
# --------------------------------------------------------------------------- #
class AutonomousEngine:
    """Orchestrates the 15-phase evidence-driven autonomous pentester lifecycle."""

    def __init__(
        self,
        target: Target | list[Target],
        *,
        project_id: int = 0,
        scan_id: int | None = None,
        assessment_id: int | None = None,
        persist_scan: bool = True,
        reconcile_findings: bool = True,
        profile: str = "active_controlled",
        allow_private: bool = False,
        excluded_assets: list[str] | None = None,
        test_identities: list[dict[str, Any]] | None = None,
        require_approval: bool = True,
        program_scope: dict[str, Any] | None = None,
        ai_provider: str = ai_mod.DEFAULT_PROVIDER,
        ai_model: str | None = None,
        ai_key: str | None = None,
        ai_base_url: str | None = None,
        ai_verify_tls: bool = True,
        role_configs: dict[str, dict[str, Any]] | None = None,
        rate_limit: int = 2,
        timeout: float = 8.0,
        verify_ssl: bool = False,
        ports: list[int] | None = None,
        recorder: TrafficRecorder | None = None,
        transport_send: Callable | None = None,
        client_org: str = "",
        classification: str = "CONFIDENTIAL",
        imported_endpoints: list[dict[str, Any]] | None = None,
        agentic: bool = True,
        controls: "OperatorControls | None" = None,
        ai_budget_usd: float | None = None,
        ai_budget_tokens: int | None = None,
        source_path: str | None = None,
        offense_email: str = "",
        signup: dict[str, Any] | None = None,
        inbox_provider: str = "auto",
        inbox_base_url: str = "",
        otp_bruteforce: bool = False,
        spider_options: dict[str, Any] | None = None,
    ):
        # Operator master-spider discovery toggles (sitemap / common-path probe /
        # API-doc parsing / per-template cap); empty = engine/profile defaults.
        self.spider_options: dict[str, Any] = dict(spider_options or {})
        # Greybox source-to-sink: an authorized local code path to analyse (SAST).
        self.source_path = str(source_path).strip() if source_path else None
        self.signup_config: dict[str, Any] = dict(signup or {})
        self.offense_email = str(
            offense_email or self.signup_config.get("email")
            or offense_mod.DEFAULT_EMAIL
        ).strip() or offense_mod.DEFAULT_EMAIL
        self.inbox_provider = str(
            self.signup_config.get("inbox_provider") or inbox_provider or "auto"
        ).strip() or "auto"
        self.inbox_base_url = str(
            self.signup_config.get("inbox_base_url") or inbox_base_url or ""
        ).strip()
        self.otp_bruteforce = bool(otp_bruteforce)
        self._harvested_otp: dict[str, str] = {}
        self._harvested_account: dict[str, Any] = {}
        self.targets = target if isinstance(target, list) else [target]
        self.target = self.targets[0]
        self.project_id = project_id
        self.scan_id = scan_id
        self.persist_scan = bool(persist_scan)
        self.reconcile_findings = bool(reconcile_findings)
        self.profile = profile if profile in EXECUTION_MODES else "active_controlled"
        self.ports = ports
        self.rate_limit = max(1, min(20, int(rate_limit)))
        self.timeout = float(timeout)
        self.verify_ssl = bool(verify_ssl)
        self.ai_verify_tls = bool(ai_verify_tls)
        self.client_org = client_org
        self.classification = classification
        self.imported_endpoints = [e for e in (imported_endpoints or []) if isinstance(e, dict)]

        # Resolve role configs (Planner, Analysis, Classifier)
        self.planner_cfg = ai_mod.resolve_role_config(
            "planner", default_provider=ai_provider, default_model=ai_model,
            default_key=ai_key, default_base_url=ai_base_url, role_configs=role_configs,
        )
        self.analysis_cfg = ai_mod.resolve_role_config(
            "analysis", default_provider=ai_provider, default_model=ai_model,
            default_key=ai_key, default_base_url=ai_base_url, role_configs=role_configs,
        )
        self.classifier_cfg = ai_mod.resolve_role_config(
            "classifier", default_provider=ai_provider, default_model=ai_model,
            default_key=ai_key, default_base_url=ai_base_url, role_configs=role_configs,
        )
        # Phase 5 — per-assessment budget meter (inert unless a cap is set).
        self.budget = router_mod.BudgetMeter(cap_usd=ai_budget_usd,
                                             cap_tokens=ai_budget_tokens)
        # Phase 5 — tier routing: mechanical roles step DOWN the provider's cost
        # ladder from the operator's configured (ceiling) model, never up. An
        # explicit per-role model override is honored as-is. The planner keeps the
        # ceiling here; the ReAct brain reroutes it per-step as the budget depletes.
        for _role, _cfg in (("analysis", self.analysis_cfg),
                            ("classifier", self.classifier_cfg)):
            if (role_configs or {}).get(_role, {}).get("model"):
                continue
            _cfg["model"] = router_mod.route_model(
                _cfg["provider"], _role, _cfg["model"], max_rank=self.budget.max_rank())
        # Phase 5 — optional provider failover chain (role_configs["fallback"],
        # a dict or list of dicts). Empty by default => no failover, no change.
        _fb = (role_configs or {}).get("fallback")
        if isinstance(_fb, dict):
            _fb = [_fb]
        self.ai_fallbacks = [f for f in (_fb or []) if isinstance(f, dict)]
        self.ai_provider = self.analysis_cfg["provider"]
        self.ai_model = self.analysis_cfg["model"]
        self.ai_key = self.analysis_cfg["api_key"]
        self.ai_base_url = self.analysis_cfg["base_url"]

        self.scope = ScopeGuard(
            self.targets,
            profile=self.profile,
            allow_private=allow_private,
            excluded_assets=excluded_assets,
            test_identities=test_identities,
            require_approval=require_approval,
            program_scope=program_scope,
        )
        self.recorder = recorder or TrafficRecorder()
        self._toolrec = tools_mod.ToolRunRecorder()
        self._lock = threading.RLock()
        self._pause_event = threading.Event()
        self._pause_event.set()  # set = running, clear = paused
        self._approval_event = threading.Event()
        self._approval_decision: bool | None = None
        self._pending_approval: dict[str, Any] = {}
        self._cancel_flag = False
        self._ext_cancel: Callable[[], bool] = lambda: False
        self._start_ts = 0.0
        # Operator run-control (live skip / disable). Shared instance when a
        # coordinator drives several targets, so one toggle governs them all.
        self.controls = controls or OperatorControls()

        self.agent_state = AgentState.IDLE
        self.phase = AssessmentPhase.SCOPE_VALIDATION
        self.status = "queued"
        self.progress = "Queued"
        self.steps: list[dict[str, Any]] = []
        self.log: list[dict[str, str]] = []
        self.events: list[dict[str, Any]] = []
        self.graph = AttackSurfaceGraph()
        self.plan = AssessmentPlan()
        self.memory = mem_mod.AssessmentMemory(
            target=self.target.value,
            kind=self.target.kind,
            project_id=project_id,
            scan_id=scan_id,
            profile=self.profile,
        )
        self.results: dict[str, Any] = {
            "target": self.target.value,
            "targets": [t.value for t in self.targets],
            "kind": self.target.kind,
            "registered_domain": self.target.registered_domain,
            "active": self.profile != "passive",
            "workflow": f"autonomous:{self.profile}",
            "assessment_mode": "autonomous",
            "profile": self.profile,
            "scope": self.scope.to_dict(),
            "client_org": self.client_org,
            "classification": self.classification,
            "tools": {},
            "traffic": [],
        }

        if assessment_id:
            self.assessment_id = assessment_id
            self.memory.assessment_id = assessment_id
        elif project_id:
            self.assessment_id = mem_mod.create_assessment(
                project_id, scan_id, self.target.value, self.profile, self.scope.to_dict(),
            )
            self.memory.assessment_id = self.assessment_id
        else:
            self.assessment_id = None

        self.planner = AutonomousPlanner(self.planner_cfg, verify_tls=ai_verify_tls)
        self.executor = AutonomousExecutor(
            self.scope, self.recorder, self._toolrec,
            rate_limit=self.rate_limit, timeout=self.timeout,
            verify_ssl=self.verify_ssl, cancel_fn=self._is_cancelled,
            transport_send=transport_send, controls=self.controls,
            spider_options=self.spider_options,
        )
        self.analyst = AutonomousAnalyst(self.analysis_cfg, verify_tls=ai_verify_tls)
        # Phase 1 — the ReAct reasoning brain drives targeted testing when a model
        # is configured and the advanced profile is authorized (see _agentic_enabled).
        self.agentic = bool(agentic)

    # ----------------------------------------------------------------- Resume
    @classmethod
    def from_assessment_id(
        cls,
        assessment_id: int,
        *,
        ai_key: str | None = None,
        ai_provider: str = ai_mod.DEFAULT_PROVIDER,
        ai_model: str | None = None,
        ai_base_url: str | None = None,
        ai_verify_tls: bool = True,
        role_configs: dict[str, dict[str, Any]] | None = None,
        verify_ssl: bool = False,
        transport_send: Callable | None = None,
    ) -> "AutonomousEngine | None":
        row = mem_mod.get_assessment(assessment_id)
        if not row:
            return None
        scope_d = row.get("scope") or {}
        t_strs = scope_d.get("targets") or [row["target"]]
        parsed = parse_targets(" ".join(t_strs), allow_private=bool(scope_d.get("allow_private")), resolve=False)
        targets = parsed["targets"] or [Target(raw=row["target"], value=row["target"], kind="domain")]
        eng = cls(
            targets,
            project_id=row["project_id"],
            scan_id=row.get("scan_id"),
            assessment_id=assessment_id,
            profile=row.get("profile", "active_controlled"),
            allow_private=bool(scope_d.get("allow_private")),
            excluded_assets=scope_d.get("excluded_assets"),
            require_approval=bool(scope_d.get("require_approval", True)),
            program_scope=scope_d.get("program_scope"),
            ai_provider=ai_provider,
            ai_model=ai_model,
            ai_key=ai_key,
            ai_base_url=ai_base_url,
            ai_verify_tls=ai_verify_tls,
            role_configs=role_configs,
            verify_ssl=verify_ssl,
            transport_send=transport_send,
        )
        eng.plan = AssessmentPlan.from_dict(row.get("plan"))
        eng.memory = mem_mod.AssessmentMemory.from_dict(row.get("memory"))
        eng.memory.assessment_id = assessment_id
        eng.graph = AttackSurfaceGraph.from_dict(row.get("graph"))
        eng.events = list(row.get("events") or [])
        # Restore results from stored scan if present
        if eng.scan_id:
            sc = store.get_scan(eng.scan_id)
            if sc and isinstance(sc.get("results"), dict):
                eng.results.update(sc["results"])
        try:
            eng.phase = AssessmentPhase(row.get("phase", "scope_validation"))
        except ValueError:
            eng.phase = AssessmentPhase.SCOPE_VALIDATION
        return eng

    # ----------------------------------------------------------------- Controls
    def _is_cancelled(self) -> bool:
        return bool(self._cancel_flag or self._ext_cancel())

    def pause(self) -> None:
        with self._lock:
            self._pause_event.clear()
            self.agent_state = AgentState.PAUSED
            self.status = "paused"
            self.progress = f"Paused at {self.phase.value}"
        self._emit("DECISION", self.phase.value, "Assessment paused by operator.",
                   rationale="State persisted for later resumption.")
        self._save_state()

    def resume(self) -> None:
        with self._lock:
            self._pause_event.set()
            if self.agent_state == AgentState.PAUSED:
                self.agent_state = AgentState.RECON_RUNNING
                self.status = "running"
                self.progress = f"Resuming {self.phase.value}"
        self._emit("DECISION", self.phase.value, "Assessment resumed from persisted state.")

    # --------------------------------------------------------- Operator control
    def disable_capability(self, name: str) -> bool:
        ok = self.controls.disable_cap(name)
        if ok:
            self._emit("DECISION", self.phase.value, f"Operator disabled capability '{name}'.",
                       rationale="It will be skipped for the rest of this run.")
        return ok

    def enable_capability(self, name: str) -> None:
        self.controls.enable_cap(name)
        self._emit("DECISION", self.phase.value, f"Operator re-enabled capability '{name}'.")

    def skip_phase_request(self, name: str) -> bool:
        ok = self.controls.skip_phase(name)
        if ok:
            self._emit("DECISION", self.phase.value, f"Operator queued phase '{name}' to be skipped.")
        return ok

    def unskip_phase_request(self, name: str) -> None:
        self.controls.unskip_phase(name)

    def skip_current_step(self) -> None:
        self.controls.request_skip_current()
        self._emit("DECISION", self.phase.value, "Operator skipped the current step.",
                   rationale="Remaining actions in this phase are being skipped.")

    def stop(self) -> None:
        with self._lock:
            self._cancel_flag = True
            self._pause_event.set()
            self._approval_decision = False
            self._approval_event.set()
            self.agent_state = AgentState.CANCELLED
            self.status = "stopped"
            self.progress = "Stopped"
        self._save_state(finished=True)

    def approve(self, approved: bool = True) -> None:
        with self._lock:
            self._approval_decision = bool(approved)
            self._approval_event.set()
            self._pending_approval = {}
            if self.agent_state == AgentState.AWAITING_APPROVAL:
                self.agent_state = AgentState.TESTING
                self.status = "running"
        self._emit(
            "APPROVAL", self.phase.value,
            f"Operator {'approved' if approved else 'declined'} intrusive validation stage.",
        )

    def update_candidate_state(self, candidate_id: str, new_state: str, note: str = "") -> dict[str, Any] | None:
        if new_state not in mem_mod.FINDING_STATES:
            raise ValueError(f"Invalid finding state: {new_state}")
        with self._lock:
            cand = self.memory.candidates.get(candidate_id)
            if not cand:
                return None
            cand["state"] = new_state
            if note:
                cand["false_positive_notes" if new_state == "false_positive" else "evidence"] = note
            if new_state == "false_positive":
                self.memory._record_fp(cand)
            self._sync_findings_into_results()
            self._save_state()
            return dict(cand)

    # ----------------------------------------------------------------- Events / Snapshot
    def _log(self, msg: str, level: str = "info") -> None:
        with self._lock:
            self.log.append({"t": datetime.now().strftime("%H:%M:%S"), "level": level, "msg": msg})

    def _emit(
        self, kind: str, phase: str, summary: str, *,
        rationale: str = "", tool: str = "", evidence_ref: str = "",
    ) -> None:
        ev = mem_mod.log_event(
            self.assessment_id, kind, phase, summary,
            rationale=rationale, tool=tool, evidence_ref=evidence_ref,
        )
        with self._lock:
            self.events.append(ev)
        self._log(f"[{ev['kind']}] {summary}")

    def _step(self, name: str) -> dict[str, Any]:
        with self._lock:
            entry = {"name": name, "status": "running", "detail": ""}
            self.steps.append(entry)
            self.progress = name
        return entry

    def _done(self, entry: dict[str, Any], status: str = "done", detail: str = "") -> None:
        with self._lock:
            entry["status"] = status
            entry["detail"] = detail

    def _save_state(self, finished: bool = False) -> None:
        if not self.assessment_id:
            return
        with self._lock:
            mem_mod.save_assessment(
                self.assessment_id,
                state=self.agent_state.value,
                phase=self.phase.value,
                plan=self.plan.to_dict(),
                memory=self.memory,
                graph=self.graph.to_dict(),
                approval=self._pending_approval,
                finished=finished,
            )

    def _ai_usage_live(self) -> dict:
        usage = dict(self.memory.token_usage or {})
        for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
            usage.setdefault(key, 0)
        usage.setdefault("estimated_cost_usd", 0.0)
        usage.setdefault("calls", 0)
        if self.scan_id:
            sub = subagents_mod.MANAGER.usage_for_scan(self.scan_id)
            for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
                usage[key] = int(usage.get(key) or 0) + int(sub.get(key) or 0)
            usage["estimated_cost_usd"] = round(
                float(usage.get("estimated_cost_usd") or 0.0)
                + float(sub.get("estimated_cost_usd") or 0.0), 6)
            usage["calls"] = int(usage.get("calls") or 0) + int(sub.get("calls") or 0)
            usage["subagent_tokens"] = int(sub.get("total_tokens") or 0)
            usage["subagent_cost_usd"] = round(float(sub.get("estimated_cost_usd") or 0.0), 6)
        usage["provider"] = self.ai_provider
        usage["model"] = self.ai_model
        # Phase 5 — surface the budget state (cap, spend, downgrade/stop) so the
        # dashboard can show how close the assessment is to its cost ceiling.
        self.budget.sync(usage)
        if self.budget.active:
            usage["budget"] = self.budget.state()
        return usage

    def _subagent_rows(self) -> list[dict]:
        if not self.scan_id:
            return []
        return subagents_mod.MANAGER.list(scan_id=self.scan_id, limit=50)

    def _imported_seeds(self, base_url: str) -> list[str]:
        """Scope-checked imported API endpoint URLs whose host matches base_url.
        Imported OpenAPI/Postman endpoints seed the crawler so declared routes
        are tested even when they are not linked from the live application."""
        if not self.imported_endpoints:
            return []
        try:
            host = urlparse(base_url).netloc
        except Exception:
            return []
        out: list[str] = []
        for ep in self.imported_endpoints:
            url = str(ep.get("url") or "").strip()
            if not url or "://" not in url or urlparse(url).netloc != host:
                continue
            if not self.scope.is_host_in_scope(url)[0]:
                continue
            if url not in out:
                out.append(url)
        return out[:200]

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            res = dict(self.results)
            res["traffic"] = self.recorder.entries
            res["tool_runs"] = self._toolrec.export()
            res["attack_graph"] = self.graph.to_dict()
            res["agent_events"] = list(self.events)
            res["autonomous_plan"] = self.plan.to_dict()
            res["candidates"] = [dict(c) for c in self.memory.candidates.values()
                                  if self._is_reportable_dast_candidate(c)]
            res["subagents"] = self._subagent_rows()
            live_usage = self._ai_usage_live()
            res["ai_usage"] = live_usage
            # Live run-level intelligence digest (cheap, pure) so the Overview
            # command-center panel updates every poll, not only at finalize.
            try:
                res["intel_summary"] = intel_mod.build_summary(res)
            except Exception:  # never let the summary break a status poll
                res["intel_summary"] = res.get("intel_summary") or {}
            return {
                "scan_id": self.scan_id,
                "assessment_id": self.assessment_id,
                "project_id": self.project_id,
                "status": self.status,
                "state": self.agent_state.value,
                "phase": self.phase.value,
                "profile": self.profile,
                "progress": self.progress,
                "steps": list(self.steps),
                "log": list(self.log),
                "events": list(self.events),
                "plan": self.plan.to_dict(),
                "completed_phases": list(self.memory.completed_phases),
                "pending_tasks": list(self.memory.unresolved_tasks),
                "graph": self.graph.to_dict(),
                "candidates": [dict(c) for c in self.memory.candidates.values()
                               if self._is_reportable_dast_candidate(c)],
                "false_positives": list(self.memory.false_positives),
                "pending_approval": dict(self._pending_approval),
                "ai_usage": live_usage,
                "model_metadata": dict(self.memory.model_metadata),
                "traffic_count": self.recorder.count(),
                "control": {
                    **self.controls.to_dict(),
                    "phases": phase_catalogue(),
                    "capabilities": capability_catalogue(),
                    "current_phase": self.phase.value,
                },
                "subagents": res["subagents"],
                "results": res,
            }

    # ----------------------------------------------------------------- Main Loop
    def run(self, cancel: Callable[[], bool] = lambda: False) -> dict[str, Any]:
        self._ext_cancel = cancel
        self._start_ts = time.time()
        with self._lock:
            self.status = "running"
            self.results.setdefault("started", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        tools_mod.set_context(self._toolrec, self._is_cancelled)
        try:
            # Planning (skip if resuming and plan already populated)
            if not self.plan.selected_tools:
                self.agent_state = AgentState.PLANNING
                self.progress = "Planning assessment"
                scope_hosts = self.scope.authorized_domains | self.scope.authorized_hosts
                prior = mem_mod.load_project_prior_memory(self.project_id, scope_hosts)
                # Phase 7 — compounding memory: distill PRIOR runs of this project
                # into actionable knowledge (confirmed-before issues to regression
                # check, vulnerable params, FP endpoints) for the planner + brain.
                self._prior_knowledge = target_mem_mod.load(self.project_id, scope_hosts)
                prior["knowledge"] = target_mem_mod.prior_knowledge_block(self._prior_knowledge)
                # Seed previously-confirmed issues as high-priority regression
                # re-check tasks so the run deterministically revisits known-weak
                # spots (planner-visible, persisted in the snapshot, shown in UI).
                reg_tasks = target_mem_mod.regression_tasks(self._prior_knowledge)
                for rt in reg_tasks:
                    self.memory.add_task(rt["id"], rt["action"], rt["target"],
                                         rt["reason"], priority=rt["priority"])
                if reg_tasks:
                    self._emit("DECISION", "planning",
                               f"Seeded {len(reg_tasks)} regression re-check task(s) from prior runs.",
                               rationale="Compounding memory: re-verify previously confirmed issues first.")
                docker_ready = bool(tools_mod.container_running())
                self.plan, _ = self.planner.create_plan(
                    self.target, self.scope, self.memory, prior, docker_ready,
                )
                self._emit(
                    "ANALYSIS", "planning",
                    f"Target '{self.target.value}' ({self.target.kind}) under '{self.profile}' profile; planner={self.plan.planner_source}.",
                    rationale="; ".join(self.plan.priorities[:3]),
                )
                self._save_state()

            for phase in LIFECYCLE_ORDER:
                # Wait if paused
                while not self._pause_event.is_set():
                    if self._is_cancelled():
                        break
                    time.sleep(0.15)
                if self._is_cancelled():
                    self.agent_state = AgentState.CANCELLED
                    self.status = "stopped"
                    self.progress = "Stopped"
                    self._emit("DECISION", phase.value, "Assessment cancelled by operator.")
                    break

                if phase.value in self.memory.completed_phases:
                    continue

                # Operator intervention: clear any one-shot "skip current" now
                # that we are at a clean phase boundary, then honor a queued
                # phase-skip before doing any work in it.
                self.controls.clear_skip_current()
                if self.controls.is_phase_skipped(phase.value):
                    self.phase = phase
                    self._emit("DECISION", phase.value, "Phase skipped by operator.",
                               rationale="Disabled from the run-control panel.")
                    self.memory.completed_phases.append(phase.value)
                    self._save_state()
                    continue

                self.phase = phase
                self._update_state_for_phase(phase)
                step = self._step(f"Phase: {phase.value}")
                try:
                    self._run_phase(phase)
                    self.memory.completed_phases.append(phase.value)
                    self._done(step, "done", phase.value)
                except Exception as exc:  # noqa: BLE001
                    self._done(step, "error", str(exc)[:180])
                    self.memory.record_failure(phase.value, self.target.value, str(exc))
                    self._emit("OBSERVATION", phase.value, f"Phase failed safely: {exc}",
                               rationale="Continuing lifecycle without aborting assessment.")
                self._save_state()

            if not self._is_cancelled() and self.agent_state != AgentState.PAUSED:
                self.agent_state = AgentState.COMPLETED
                self.status = "done"
                self.progress = "Complete"
                self._emit("RESULT", "report_generation", "Autonomous assessment completed.")
        except Exception as exc:  # noqa: BLE001
            self.agent_state = AgentState.ERROR
            self.status = "error"
            self.progress = f"Failed: {exc}"
            self.results["error"] = str(exc)
            self._emit("OBSERVATION", self.phase.value, f"Fatal engine error: {exc}")
        finally:
            tools_mod.clear_context()
            try:
                self.executor.shutdown_egress()
            except Exception:  # noqa: BLE001 - best-effort proxy teardown
                pass
            with self._lock:
                self.results["duration"] = round(time.time() - self._start_ts, 1)
                self.results["finished"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                self.results["traffic"] = self.recorder.entries
                self.results["log"] = list(self.log)
                self.results["tool_runs"] = self._toolrec.export()
                self.results["attack_graph"] = self.graph.to_dict()
                self.results["agent_events"] = list(self.events)
                self.results["autonomous_plan"] = self.plan.to_dict()
                self.results["ai_usage"] = self._ai_usage_live()
                self.results["model_metadata"] = dict(self.memory.model_metadata)
                self.results["subagents"] = self._subagent_rows()
            self._save_state(finished=(self.status in ("done", "stopped", "error")))
            self._persist_scan()
        return self.results

    def _update_state_for_phase(self, phase: AssessmentPhase) -> None:
        if phase == AssessmentPhase.SCOPE_VALIDATION:
            self.agent_state = AgentState.SCOPE_VALIDATING
        elif phase in (AssessmentPhase.VULN_CANDIDATE_IDENT, AssessmentPhase.EVIDENCE_VALIDATION,
                       AssessmentPhase.FINDING_DEDUPLICATION, AssessmentPhase.RISK_ASSESSMENT):
            self.agent_state = AgentState.ANALYZING
        elif phase == AssessmentPhase.TARGETED_VULN_TESTING:
            self.agent_state = AgentState.TESTING
        elif phase == AssessmentPhase.REPORT_GENERATION:
            self.agent_state = AgentState.REPORTING
        else:
            self.agent_state = AgentState.RECON_RUNNING

    def _run_once(self, test_key: str, action: ToolAction) -> dict[str, Any] | None:
        """Execute a ToolAction only if not already completed in memory."""
        if self.memory.is_test_completed(test_key):
            return None
        action.test_key = test_key
        self._emit("ACTION", self.phase.value, f"Executing {action.tool_name}",
                   rationale=action.rationale, tool=action.tool_name)
        res = self.executor.execute(action)
        if res.get("skipped"):
            self.memory.mark_test_completed(test_key, tool=action.tool_name, status="skipped",
                                            summary=res.get("reason", "skipped"))
            self.memory.skipped_reasons[test_key] = res.get("reason", "skipped")
        elif res.get("ok"):
            self.memory.mark_test_completed(test_key, tool=action.tool_name, status="done",
                                            summary=f"completed in {res.get('duration')}s")
        else:
            self.memory.record_failure(action.tool_name, test_key, res.get("error", "failed"))
        return res

    # ----------------------------------------------------------------- ReAct brain
    def _agentic_enabled(self) -> bool:
        """The reasoning loop runs only with an authorized advanced profile AND a
        configured planner model. Without a model it stays off and the
        deterministic pipeline is the whole assessment (Phase 0 baseline)."""
        return bool(
            self.agentic
            and (self.profile == "advanced_authorized" or offense_mod.unrestricted())
            and (self.planner_cfg or {}).get("api_key")
            and not self._is_cancelled()
        )

    def _build_agentic_context(self) -> dict[str, Any]:
        """A compact, token-bounded view of the discovered surface for the brain.

        Defensive about shapes: ``results['url_intel']`` is a dict, but
        ``results['http']`` and ``results['openapi']`` are LISTS (per-host probes
        and appended OpenAPI specs respectively)."""
        def _uniq(seq, limit=40):
            return list(dict.fromkeys([s for s in seq if s]))[:limit]

        base_url = self.target.url or f"https://{self.target.value}"

        def _in_scope_url(value: Any) -> str:
            raw = value.get("url") if isinstance(value, dict) else value
            raw = str(raw or "").strip()
            if not raw:
                return ""
            absolute = urljoin(base_url.rstrip("/") + "/", raw)
            return absolute if self.scope.is_host_in_scope(absolute)[0] else ""

        res = self.results
        url_intel = res.get("url_intel") if isinstance(res.get("url_intel"), dict) else {}
        cats = url_intel.get("categories") if isinstance(url_intel.get("categories"), dict) else {}
        urls: list[str] = []
        for bucket in cats.values():
            for x in (bucket or []):
                urls.append(_in_scope_url(x))
        params = [_in_scope_url(x) for x in (url_intel.get("parameterized") or []) if x]

        # The native spider is the broadest same-host route source, especially
        # for SPAs whose JavaScript builds API paths. Keep those routes visible
        # to the ReAct planner even when URL intel has no category for them.
        spider = res.get("spider") if isinstance(res.get("spider"), dict) else {}
        spider_urls = [_in_scope_url(x) for x in (spider.get("urls") or [])]
        urls.extend(spider_urls)
        params.extend(u for u in spider_urls if "?" in u)

        # JS bundle endpoints are the primary API surface for SPAs. Surface
        # them to the planner as concrete URLs (including templated paths that
        # the brain can materialize) instead of leaving them buried in results.
        js_endpoints: list[str] = []
        jsa = res.get("jsanalyze") if isinstance(res.get("jsanalyze"), dict) else {}
        for ep in (jsa.get("endpoints") or []):
            if not isinstance(ep, str) or not ep.strip():
                continue
            raw = ep.strip()
            candidate = raw if raw.startswith(("http://", "https://")) else raw
            u = _in_scope_url(candidate)
            if u:
                js_endpoints.append(u)
                urls.append(u)
                if "?" in u:
                    params.append(u)

        # OpenAPI specs are appended into a list; flatten their routes (the richest
        # grounding for an API target — method, path, params, auth, sensitivity).
        api_routes: list[dict] = []
        for spec in (res.get("openapi") if isinstance(res.get("openapi"), list) else []):
            if not isinstance(spec, dict):
                continue
            for r in (spec.get("routes") or []):
                if isinstance(r, dict):
                    api_routes.append({
                        "method": r.get("method"), "url": r.get("url"),
                        "params": r.get("params") or [],
                        "auth_declared": r.get("auth_declared"),
                        "sensitive": r.get("sensitive"),
                    })

        # Eager generic API-route discovery. On a bare JSON API (no OpenAPI spec,
        # no client bundle) the spider sees "root only", so the planner opens
        # blind and can only guess top-level nouns. Probing stock REST/API
        # conventions up front puts a real, reachable surface in the FIRST
        # observation. Generic conventions only — no target-specific routes —
        # so this grounds discovery without leaking the answer.
        discovered_routes: list[dict] = []
        unauth_routes: list[dict] = []
        if not api_routes:  # skip when an OpenAPI spec already gave the surface
            try:
                probe = content_mod.discover_api_routes(
                    base_url, timeout=self.timeout, verify=self.verify_ssl,
                    session=self.executor.session,
                )
                for r in (probe.get("routes") or []):
                    u = _in_scope_url(r.get("url"))
                    if not u:
                        continue
                    row = {"url": u, "status": r.get("status"),
                           "content_type": r.get("content_type"),
                           "gated": r.get("gated")}
                    discovered_routes.append(row)
                    urls.append(u)
                    if r in (probe.get("unauth") or []):
                        unauth_routes.append(row)
            except Exception as exc:  # noqa: BLE001 — discovery is best-effort
                self._emit("OBSERVATION", AssessmentPhase.TARGETED_VULN_TESTING.value,
                           f"API-route discovery skipped: {exc}")

        tech = server = None
        for h in (res.get("http") if isinstance(res.get("http"), list) else []):
            if isinstance(h, dict) and h.get("status"):
                tech = tech or h.get("technologies") or h.get("tech")
                hdrs = h.get("headers") if isinstance(h.get("headers"), dict) else {}
                server = server or hdrs.get("Server") or hdrs.get("server")
                break

        # Authenticated test identities (authorized lab credentials) so the loop
        # can log in and exercise access-control / authenticated bugs. These are
        # the operator-supplied test accounts, not secrets to protect from it.
        identities = []
        for ident in (getattr(self.scope, "test_identities", None) or [])[:4]:
            if not isinstance(ident, dict):
                continue
            identities.append({k: ident[k] for k in
                               ("name", "role", "email", "username", "password",
                                "login_url", "username_field", "password_field")
                               if ident.get(k)})

        ctx = {
            "target": self.target.value,
            "base_url": base_url,
            "tech": tech, "server": server,
            "urls": _uniq(urls),
            "params": _uniq(params),
            "url_categories": {k: (v[:12] if isinstance(v, list) else v)
                               for k, v in list(cats.items())[:10]},
            "openapi_routes": api_routes[:60],
        }
        if discovered_routes:
            ctx["discovered_api_routes"] = discovered_routes[:60]
        if unauth_routes:
            # Endpoints returning 2xx JSON with NO authentication — exposed
            # surface to inspect first (config/log/data leaks live here).
            ctx["unauthenticated_endpoints"] = unauth_routes[:30]
        if js_endpoints:
            ctx["js_endpoints"] = _uniq(js_endpoints, 80)
        # Classify the surface so WSTG grounding can pick the applicable cases.
        surfaces = ["web"]
        if (api_routes or discovered_routes or unauth_routes
                or any("api" in str(k).lower() for k in cats)):
            surfaces.append("api")
        _blob = " ".join(str(u) for u in urls[:150]).lower()
        if "graphql" in _blob or any("graphql" in str(r.get("path", "")).lower()
                                     for r in api_routes):
            surfaces.append("graphql")
        self._wstg_surfaces = surfaces
        wstg_cases = wstg_mod.retrieval_block(surfaces)
        if wstg_cases:
            # OWASP WSTG test cases applicable to this surface — the brain's checklist.
            ctx["wstg_cases"] = wstg_cases
        # Tell the brain whether the headless browser is usable this run, so it
        # only reaches for browser_render / dom_xss_probe when they can succeed.
        ctx["browser_available"] = browser_cap_mod.playwright_available()
        # Phase 7 — compounding memory: feed the brain what earlier runs of this
        # project proved / ruled out, so it regression-checks known-weak spots and
        # skips known false positives instead of starting cold.
        prior_block = target_mem_mod.prior_knowledge_block(getattr(self, "_prior_knowledge", None))
        if prior_block:
            ctx["prior_knowledge"] = prior_block
        # Learned methodology: auto-match stored write-up playbooks to this target
        # (by tech / surface / host) and feed the agent the ones that fit, so it
        # reuses techniques distilled from past write-ups on similar targets.
        try:
            tech_detected: list[str] = []
            for h in (self.results.get("http") or []):
                tech_detected += [str(t).lower() for t in (h.get("technologies") or [])]
            matched = writeup_mod.applicable(
                target_value=self.target.value, surfaces=surfaces,
                tech=tech_detected, limit=3)
            block = writeup_mod.grounding_block(matched)
            if block:
                ctx["learned_methodology"] = block
                self._learned_playbooks = [p.get("id") for p in matched]
        except Exception:
            pass
        # Persist the mapped surface into results so the console and reports can
        # render it (snapshot() mirrors self.results to the UI).
        if discovered_routes or api_routes:
            with self._lock:
                self.results["agentic_surface"] = {
                    "base_url": base_url,
                    "surfaces": surfaces,
                    "discovered_api_routes": discovered_routes[:80],
                    "unauthenticated_endpoints": unauth_routes[:40],
                    "openapi_routes": api_routes[:80],
                }
        if identities:
            ctx["test_identities"] = identities
        return ctx

    def _run_behavioral_probes(self, context: dict[str, Any] | None = None) -> None:
        """Deterministic, evidence-backed behavioral checks over the discovered surface."""
        if self.profile != "advanced_authorized" and not offense_mod.unrestricted():
            return
        p = AssessmentPhase.TARGETED_VULN_TESTING.value
        base_url = self.target.url or f"https://{self.target.value}"
        endpoints: list[str] = []

        def add_ep(value: Any) -> None:
            raw = str(value or "").strip()
            if not raw:
                return
            if not raw.startswith(("http://", "https://")):
                raw = urljoin(base_url.rstrip("/") + "/", raw)
            if self.scope.is_host_in_scope(raw)[0] and raw not in endpoints:
                endpoints.append(raw)

        ctx = context or {}
        for u in (ctx.get("urls") or []):
            add_ep(u)
        for u in (ctx.get("js_endpoints") or []):
            add_ep(u)
        for u in (ctx.get("params") or []):
            add_ep(u)
        jsa = self.results.get("jsanalyze") or {}
        for ep in (jsa.get("endpoints") or []):
            if isinstance(ep, str):
                add_ep(ep)
        for bucket in ((self.results.get("url_intel") or {}).get("categories") or {}).values():
            for item in (bucket or []):
                if isinstance(item, dict):
                    add_ep(item.get("url"))
                elif isinstance(item, str):
                    add_ep(item)
        for u in ((self.results.get("spider") or {}).get("urls") or []):
            add_ep(u)
        surface = self.results.get("agentic_surface") or {}
        for row in (surface.get("discovered_api_routes") or []):
            if isinstance(row, dict):
                add_ep(row.get("url"))
        for row in (surface.get("unauthenticated_endpoints") or []):
            if isinstance(row, dict):
                add_ep(row.get("url"))
        param_rows = ((self.results.get("params") or {}).get("endpoints") or [])
        for row in param_rows:
            if isinstance(row, dict):
                add_ep(row.get("url"))
        discovered_rows = list(surface.get("discovered_api_routes") or [])
        for row in (ctx.get("discovered_api_routes") or []):
            if row not in discovered_rows:
                discovered_rows.append(row)
        openapi_rows = list(surface.get("openapi_routes") or [])
        for row in (ctx.get("openapi_routes") or []):
            if row not in openapi_rows:
                openapi_rows.append(row)

        try:
            validator = behavior_checks.BehaviorValidator(
                scope=self.scope,
                make_session=lambda: _ScopedSession(
                    self.scope, self.executor.recorder, verify=self.verify_ssl),
                base_url=base_url,
                identities=list(getattr(self.scope, "test_identities", None) or []),
                timeout=self.timeout,
                verify=self.verify_ssl,
                cancel=self._is_cancelled,
                emit=self._emit,
            )
            out = validator.run(
                endpoints=endpoints,
                discovered_routes=discovered_rows,
                params=param_rows,
                openapi_routes=openapi_rows,
            )
        except Exception as exc:  # noqa: BLE001 - probes must never sink the phase
            self._emit("OBSERVATION", p, f"Behavioral probes skipped: {type(exc).__name__}: {exc}")
            return

        findings = out.get("findings") or []
        for f in findings:
            if not isinstance(f, dict):
                continue
            endpoint = str(f.get("endpoint") or "")
            if not endpoint or not self.scope.is_host_in_scope(endpoint)[0]:
                continue
            cid = self.analyst._cid(
                str(f.get("category") or ""), endpoint,
                str(f.get("parameter") or f.get("title") or ""))
            cand = dict(f)
            cand["id"] = cid
            cand["asset"] = self.target.value
            cand.setdefault("source", "behavior_validation")
            self.memory.upsert_candidate(cand)
        self.results["behavior_validation"] = {
            "tested": out.get("tested", 0),
            "findings": len(findings),
            "notes": out.get("notes") or [],
            "identities": out.get("identities") or [],
        }
        self._emit(
            "RESULT", p,
            f"Behavioral probes completed {out.get('tested', 0)} request(s) and produced "
            f"{len(findings)} confirmed candidate(s).",
            evidence_ref="behavior_validation",
        )

    def _run_agentic_loop(self, context: dict[str, Any] | None = None) -> None:
        docker_ready = bool(tools_mod.container_running())
        available = {
            name: spec for name, spec in APPROVED_CAPABILITIES.items()
            if self.scope.is_mode_allowed(spec)[0] and (not spec.docker or docker_ready)
        }
        brain = react_mod.ReActBrain(
            executor=self.executor, memory=self.memory, scope=self.scope,
            analyst=self.analyst, ai_cfg=self.planner_cfg, emit=self._emit,
            available_tools=available, verify_tls=self.ai_verify_tls,
            is_cancelled=self._is_cancelled,
            phase=AssessmentPhase.TARGETED_VULN_TESTING.value,
            budget=self.budget, route_fn=router_mod.route_model,
            fallbacks=self.ai_fallbacks,
        )
        summary = brain.run(
            context or self._build_agentic_context(),
            goal=("Think like a blackhat bug hunter: find and prove logic flaws, OTP/verification "
                  "bypasses, IDOR/BOLA/BFLA, mass assignment, injection, SSRF and CVE-exposed "
                  "chains with concrete request/response evidence; maximize confirmed findings."),
        )
        # WSTG coverage: score the applicable test cases against what the loop
        # actually exercised (validators run) and found (findings tagged to a
        # case). Recon ran before the loop, so it is always exercised.
        exercised = set(summary.get("tools_used") or [])
        exercised.add("recon")
        surfaces = getattr(self, "_wstg_surfaces", ["web"])
        if (self.results.get("agentic_surface") or {}).get("discovered_api_routes"):
            exercised.add("discover_api_routes")
        try:
            found_cats = [c.get("category") for c in self.memory.candidates.values()]
        except Exception:
            found_cats = []
        wstg_cov = wstg_mod.coverage(surfaces, exercised_caps=exercised,
                                     found_categories=found_cats)
        with self._lock:
            self.results["agentic"] = summary
            self.results["wstg_coverage"] = wstg_cov

    # ----------------------------------------------------------------- Live account harness
    def _run_account_harness(self, phase: str = "targeted_vuln_testing") -> None:
        """Autonomously sign up, read the verification mail and verify the account.

        Runs inside TARGETED_VULN_TESTING before OTP bypass testing, so a real
        account + harvested OTP feed the replay/cross-account checks. Uses
        ``mrshan@bugcrowdninja.com`` by default, or a disposable inbox when
        ``signup.auto_inbox`` is set. Signup URLs are discovered from forms,
        params, OpenAPI, traffic and imported/operator config.
        """
        if getattr(self, "_account_harness_ran", False):
            return
        self._account_harness_ran = True
        if not offense_mod.unrestricted() and self.profile != "advanced_authorized":
            return
        cfg = self.signup_config if isinstance(self.signup_config, dict) else {}
        if cfg.get("enabled") is False:
            return
        signup_rx = re.compile(
            r"(?i)(sign[-_]?up|register|registration|/join\b|create[-_]?account|"
            r"new[-_]?account|/users?/?$|/accounts?/?$)")
        pw_rx = re.compile(r"(?i)(pass(?:word)?|pwd)")
        candidates: list[dict] = []
        seen: set[tuple[str, str]] = set()

        def _base_urls() -> list[str]:
            bases: list[str] = []
            for t in (getattr(self, "targets", None) or []):
                raw = getattr(t, "url", "") or ""
                if not raw:
                    val = str(getattr(t, "value", "") or "")
                    if val and getattr(t, "kind", "") in ("url", "web"):
                        raw = val
                    elif val and "." in val and not val.replace(".", "").isdigit():
                        raw = "https://" + val
                if not raw:
                    continue
                p = urlparse(raw)
                if p.scheme and p.netloc:
                    bases.append(f"{p.scheme}://{p.netloc}")
            out: list[str] = []
            for b in bases:
                if b not in out:
                    out.append(b)
            return out

        def _add(url: Any, method: str = "POST", params: list | None = None) -> None:
            u = str(url or "").strip()
            if u.startswith("/"):
                bases = _base_urls()
                u = (bases[0] + u) if bases else ""
            elif u and "://" not in u and "." in u:
                u = "https://" + u
            if not u.startswith(("http://", "https://")):
                return
            if not self.scope.is_host_in_scope(u)[0]:
                return
            key = (u.split("#")[0], str(method or "POST").upper())
            if key in seen:
                return
            seen.add(key)
            candidates.append({
                "url": key[0], "method": key[1],
                "params": [str(x) for x in (params or []) if x],
            })

        if cfg.get("signup_url"):
            _add(cfg.get("signup_url"), cfg.get("method") or "POST",
                 list(cfg.get("params") or []))
        for e in ((self.results.get("params") or {}).get("endpoints") or []):
            u = str(e.get("url") or "")
            ps = [str(x) for x in (e.get("params") or [])]
            if signup_rx.search(u) or (any(pw_rx.search(p) for p in ps)
                                       and any("mail" in p.lower() or "user" in p.lower()
                                               for p in ps)):
                _add(u, e.get("method") or "POST", ps)
        for doc in (self.results.get("openapi") or []):
            for rt in (doc.get("routes") or []):
                u = str(rt.get("url") or "")
                if signup_rx.search(u):
                    _add(u, rt.get("method") or "POST", rt.get("params") or [])
        for f in ((self.results.get("spider") or {}).get("forms") or []):
            if not isinstance(f, dict):
                continue
            u = str(f.get("action") or "")
            ps = [str(x) for x in (f.get("params") or [])]
            if signup_rx.search(u) or any(pw_rx.search(p) for p in ps):
                _add(u, f.get("method") or "POST", ps)
        for imp in (self.imported_endpoints or []):
            u = str(imp.get("url") or "")
            if signup_rx.search(u):
                _add(u, imp.get("method") or "POST", imp.get("params") or [])
        for e in self.recorder.entries:
            u = str(e.get("url") or "")
            if signup_rx.search(u) and str(e.get("method") or "GET").upper() in ("POST", "PUT"):
                _add(u, e.get("method") or "POST", [])

        if not candidates and cfg.get("probe_signup_paths", True) and _base_urls():
            # Live discovery fallback: probe common signup/register pages and
            # APIs when the crawler saw no signup form yet. Bounded, one GET per
            # path, and only paths that look like a real signup surface are kept.
            probe_paths = (
                "/signup", "/register", "/signup.html", "/register.html",
                "/auth/signup", "/auth/register", "/users/register",
                "/api/signup", "/api/register", "/api/auth/signup",
                "/api/auth/register", "/api/v1/signup", "/api/v1/register",
            )
            probe_session = getattr(getattr(self, "executor", None), "session", None)
            if probe_session is None:
                probe_session = _ScopedSession(
                    self.scope, self.recorder,
                    verify=bool(getattr(self, "verify_ssl", False)))
            for base in _base_urls()[:2]:
                if self._is_cancelled() or candidates:
                    break
                for path in probe_paths:
                    if self._is_cancelled():
                        break
                    probe_url = base.rstrip("/") + path
                    if not self.scope.is_host_in_scope(probe_url)[0]:
                        continue
                    status, body, final_url = 0, "", probe_url
                    try:
                        pr = probe_session.get(
                            probe_url,
                            timeout=min(6.0, float(getattr(self, "timeout", 6.0) or 6.0)),
                            verify=bool(getattr(self, "verify_ssl", False)),
                            allow_redirects=True,
                            headers={"User-Agent": DEFAULT_UA,
                                     "Accept": "text/html,application/json;q=0.9,*/*;q=0.8"})
                        status = int(getattr(pr, "status_code", 0) or 0)
                        body = str(getattr(pr, "text", "") or "")
                        final_url = str(getattr(pr, "url", "") or probe_url)
                    except Exception:  # noqa: BLE001 - probe is best-effort
                        continue
                    forms = active_mod._extract_forms(body, final_url) if body else []
                    matched = None
                    for f in forms:
                        ps = [str(x) for x in (f.get("params") or [])]
                        if any(pw_rx.search(p) for p in ps) and any(
                                "mail" in p.lower() or "user" in p.lower() or "login" in p.lower()
                                for p in ps):
                            matched = f
                            break
                    if matched is not None:
                        _add(matched.get("action") or final_url,
                             matched.get("method") or "POST",
                             matched.get("params") or [])
                        break
                    low = body[:5000].lower()
                    looks = (status in (405, 415, 422)
                             or (status in (200, 401, 403) and any(
                                 k in path for k in ("signup", "register"))
                                 and any(w in low for w in (
                                     "sign up", "signup", "register", "create account",
                                     "create an account", "already have an account",
                                     "password", '"email"')))
                             or (status in (201, 204)))
                    if looks:
                        _add(final_url, "POST", [])
                        break

        if not candidates:
            self._log("  Live account harness: no signup endpoint discovered")
            return

        verify_url = str(cfg.get("verify_url") or "").strip()
        if not verify_url:
            pool = [str(e.get("url") or "") for e in self.recorder.entries]
            pool += [str(e.get("url") or "") for e in
                     ((self.results.get("params") or {}).get("endpoints") or [])]
            verify_url = next((u for u in pool if u and otp_bypass_mod.is_verify_url(u)), "")

        verify_timeout = float(cfg.get("verify_timeout") or 45.0)
        for cand in candidates[:2]:
            if self._is_cancelled():
                break
            args: dict[str, Any] = {
                "signup_url": cand["url"], "method": cand["method"],
                "params": cand["params"],
                "email": self.offense_email,
                "auto_inbox": bool(cfg.get("auto_inbox")),
                "inbox_provider": self.inbox_provider,
                "inbox_base_url": self.inbox_base_url,
                "verify_url": verify_url,
                "verify_field": cfg.get("verify_field") or "",
                "verify_params": cfg.get("verify_params") or [],
                "verify_timeout": verify_timeout,
                "name": cfg.get("name") or "",
                "username": cfg.get("username") or "",
                "fields": cfg.get("fields") if isinstance(cfg.get("fields"), dict) else {},
                "force_verify": bool(cfg.get("force_verify")),
            }
            if cfg.get("code_length"):
                args["code_length"] = cfg.get("code_length")
            if cfg.get("password"):
                args["password"] = cfg.get("password")
            res = self._run_once(
                f"account_signup:{cand['url']}",
                ToolAction("account_signup", args,
                           rationale="Autonomous signup + email verification harness"))
            data = ((res or {}).get("data") or {}) if (res and res.get("ok")) else {}
            if not data:
                continue
            self.results["account_harness"] = data
            if data.get("valid_code"):
                code = str(data["valid_code"])
                if verify_url:
                    self._harvested_otp[verify_url] = code
                self._harvested_otp.setdefault("*", code)
            self._harvested_account = {
                "email": str(data.get("email") or self.offense_email),
                "username": str((data.get("identity") or {}).get("username") or ""),
                "signup_url": cand["url"], "verify_url": verify_url,
                "accepted": bool(data.get("accepted")),
                "verified": bool(data.get("verified")),
            }
            # Keep the executor's harvested credentials in sync so a later
            # direct capability call in the same run can reuse the valid OTP.
            try:
                self.executor.harvested_otp.update(self._harvested_otp)
                self.executor.harvested_account = dict(self._harvested_account)
            except Exception:  # noqa: BLE001 - best-effort for custom executors
                pass
            self._emit(
                "OBSERVATION", phase,
                f"Live account harness: {cand['url']} accepted={data.get('accepted')} "
                f"email={data.get('email')} verified={data.get('verified')}",
                rationale="Autonomous signup + inbox verification attached to the main engine pipeline.")
            if data.get("accepted"):
                break

    # ----------------------------------------------------------------- Phase Handlers
    def _run_phase(self, phase: AssessmentPhase) -> None:
        p = phase.value

        if phase == AssessmentPhase.SCOPE_VALIDATION:
            for t in self.targets:
                ok, reason = self.scope.is_host_in_scope(t.url or t.value)
                if not ok and not t.url and self.scope.is_wildcard_seed_host(t.value):
                    ok, reason = True, "passive discovery seed for wildcard scope"
                if not ok:
                    raise ValueError(f"Scope validation failed for {t.value}: {reason}")
            self._emit("OBSERVATION", p, f"Validated {len(self.targets)} authorized target(s) in '{self.profile}' mode.",
                       evidence_ref="scope_guard")
            return

        if phase == AssessmentPhase.INITIAL_RECON:
            ips_all: list[str] = []
            for t in self.targets:
                if t.is_ip:
                    ips = [t.value]
                else:
                    ips = passive_mod.resolve_ips(t.value)
                if not t.url and not is_shared_hosting_target(t):
                    self.scope.register_resolved_ips(ips, source_host=t.value)
                ips_all.extend(ips)
            ips_all = dedupe(ips_all)
            self.results["resolution"] = {"ips": ips_all, "ptr": {}}
            obs = self.analyst.ingest_dns_and_resolution(self.target, ips_all, None, self.graph, self.memory, self.scope)
            if (self.target.kind == "domain" and not self.target.url
                    and not is_shared_hosting_target(self.target)):
                w = self._run_once(f"whois:{self.target.value}",
                                   ToolAction("whois_lookup", {"domain": self.target.value},
                                              rationale="Collect registrar and ownership metadata"))
                if w and w.get("ok"):
                    self.results["whois"] = w["data"]
            for o in obs:
                self._emit("OBSERVATION", p, o, evidence_ref="resolution")
            return

        if phase == AssessmentPhase.ASSET_DISCOVERY:
            if self.target.kind != "domain":
                self._emit("DECISION", p, "Target is IP/CIDR; skipping domain subdomain enumeration.",
                           rationale="Subdomain OSINT only applies to domain targets.")
                return
            if self.target.value not in self.scope.authorized_domains:
                self.results["subdomains"] = {"subdomains": [], "provenance": {}}
                self._emit("DECISION", p, "Skipping subdomain discovery for this exact-host target.",
                           rationale="Only a bare registrable apex domain authorizes subdomain expansion.")
                return
            dom = self.target.value
            subs_all: list[str] = []
            prov: dict[str, list[str]] = {}
            r1 = self._run_once(f"subdomains_osint:{dom}",
                                ToolAction("subdomains_osint", {"domain": dom},
                                           rationale="Gather passive subdomains from CT logs and OSINT aggregators"))
            if r1 and r1.get("ok"):
                d1 = r1["data"] or {}
                subs_all.extend(d1.get("subdomains") or [])
                for k, vs in (d1.get("provenance") or {}).items():
                    prov.setdefault(k, []).extend(vs)
            if tools_mod.container_running():
                r2 = self._run_once(f"subfinder:{dom}",
                                    ToolAction("subfinder", {"domain": dom},
                                               rationale="Docker subfinder passive subdomain discovery"))
                if r2 and r2.get("ok") and r2["data"].get("available"):
                    sf = r2["data"].get("subdomains") or []
                    subs_all.extend(sf)
                    for s in sf:
                        prov.setdefault(s, []).append("subfinder")
            # Keep only in-scope subdomains
            in_scope_subs = sorted({s for s in subs_all if self.scope.is_host_in_scope(s)[0]})
            self.results["subdomains"] = {"subdomains": in_scope_subs, "provenance": prov}
            self.memory.discovered_assets["subdomains"] = in_scope_subs
            obs = self.analyst.ingest_subdomains(self.target, in_scope_subs, prov, self.graph)
            for o in obs:
                self._emit("RESULT", p, o, evidence_ref="subdomains")
            return

        if phase == AssessmentPhase.DNS_INTELLIGENCE:
            if self.target.url or is_shared_hosting_target(self.target):
                self._emit("DECISION", p, "Skipping domain-wide DNS intelligence for this URL/hosted tenant.",
                           rationale="The assessment is limited to the supplied application host.")
                return
            if self.target.kind == "domain":
                res = self._run_once(f"dns_records:{self.target.value}",
                                     ToolAction("dns_records", {"host": self.target.value},
                                                rationale="Inspect A/AAAA/MX/NS/TXT/DMARC/SPF posture"))
                if res and res.get("ok"):
                    self.results["dns"] = res["data"]
                    obs = self.analyst.ingest_dns_and_resolution(
                        self.target, self.results.get("resolution", {}).get("ips", []),
                        res["data"], self.graph, self.memory, self.scope,
                    )
                    for o in obs:
                        self._emit("OBSERVATION", p, o, evidence_ref="dns")
            ips = (self.results.get("resolution", {}) or {}).get("ips", [])
            if ips:
                geo = self._run_once(f"asn_geo:{','.join(ips[:3])}",
                                     ToolAction("asn_geo", {"ips": ips[:3]},
                                                rationale="Enrich resolved IPs with ASN/hosting metadata"))
                if geo and geo.get("ok"):
                    self.results["asn_geo"] = geo["data"]
            self._run_once(f"dorks:{self.target.value}",
                           ToolAction("dorks_build", {"scope": self.target.value,
                                                      "is_ip": self.target.is_ip},
                                      rationale="Build targeted Google dork catalogue"))
            return

        if phase == AssessmentPhase.PORT_SERVICE_DISCOV:
            if self.target.url or is_shared_hosting_target(self.target):
                self._emit("DECISION", p, "Skipping IP port scans for this URL/hosted tenant.",
                           rationale="Shared hosting IPs may serve unrelated tenants; test the supplied web host only.")
                return
            if self.profile == "passive" and not offense_mod.unrestricted():
                self._emit("DECISION", p, "Skipping active port scanning in passive mode.",
                           rationale="Passive profile prohibits packets to target.")
                return
            ips = (self.results.get("resolution", {}) or {}).get("ips", [])
            if not ips and self.target.is_ip:
                ips = [self.target.value]
            if not ips:
                self._emit("DECISION", p, "No routable IP resolved; skipping port scan.",
                           rationale="Target host did not resolve to an in-scope IP.")
                return
            portmap: dict[str, list[dict]] = dict(self.results.get("ports") or {})
            for ip in ips[:3]:
                if self._is_cancelled():
                    break
                r = self._run_once(f"port_scan:{ip}",
                                   ToolAction("port_scan", {"ip": ip, "ports": self.ports},
                                              rationale=f"Discover open TCP ports and banners on {ip}"))
                if r and r.get("ok"):
                    portmap[ip] = (r["data"] or {}).get("ports") or []
            if tools_mod.container_running() and ips:
                nm = self._run_once(f"nmap_safe:{ips[0]}",
                                    ToolAction("nmap_safe", {"target": ips[0], "profile": "service"},
                                               rationale="Service/version detection via Docker nmap"))
                if nm and nm.get("ok") and nm["data"].get("available"):
                    self.results.setdefault("tools", {})["nmap"] = nm["data"]
                    for host in nm["data"].get("hosts") or []:
                        hip = host.get("ip") or ips[0]
                        merged = portmap.get(hip, [])
                        seen_p = {x["port"] for x in merged}
                        for hp in host.get("ports") or []:
                            if hp.get("state") == "open" and hp.get("port") not in seen_p:
                                merged.append({
                                    "port": hp["port"],
                                    "service": hp.get("service", "unknown"),
                                    "banner": f"{hp.get('product', '')} {hp.get('version', '')}".strip(),
                                })
                        portmap[hip] = merged
            self.results["ports"] = portmap
            obs = self.analyst.ingest_ports(portmap, self.graph, self.memory)
            for o in obs:
                self._emit("RESULT", p, o, evidence_ref="ports")
            return

        if phase == AssessmentPhase.HTTP_PROBING:
            if self.profile == "passive" and not offense_mod.unrestricted():
                self._emit("DECISION", p, "Skipping HTTP probing in passive mode.")
                return
            http_all = list(self.results.get("http") or [])
            # Probe explicit target URL or host
            targets_to_probe = []
            for t in self.targets:
                if t.url:
                    targets_to_probe.append({"url": t.url, "host": t.value})
                else:
                    targets_to_probe.append({"host": t.value})
            # Adaptive: also probe any unprobed HTTP ports discovered in port scan
            for pnode in self.graph.unprobed_http_ports()[:5]:
                meta = pnode.get("meta") or {}
                targets_to_probe.append({"host": meta.get("ip"), "port": meta.get("port")})

            for item in targets_to_probe:
                if self._is_cancelled():
                    break
                key = f"http_probe:{item.get('url') or item.get('host')}:{item.get('port', '')}"
                r = self._run_once(key, ToolAction("http_probe", item,
                                                   rationale="Fingerprint live HTTP service, headers, cookies, CORS, and forms"))
                if r and r.get("ok"):
                    http_all.extend((r["data"] or {}).get("http") or [])

            if tools_mod.container_running() and not self.target.url and not is_shared_hosting_target(self.target):
                subs = (self.results.get("subdomains") or {}).get("subdomains") or []
                hx_targets = subs[:40] or [self.target.value]
                hx = self._run_once(f"httpx:{self.target.value}",
                                    ToolAction("httpx", {"targets": hx_targets},
                                               rationale="Probe discovered subdomains with Docker httpx"))
                if hx and hx.get("ok") and hx["data"].get("available"):
                    self.results.setdefault("tools", {})["httpx"] = hx["data"].get("live") or []

            self.results["http"] = http_all
            obs = self.analyst.ingest_http(http_all, self.target, self.graph, self.memory, self.scope)
            # TLS + robots/wellknown if live HTTP or HTTPS exists
            live_ok = [h for h in http_all if not h.get("error") and h.get("status")]
            if not live_ok:
                self._emit("DECISION", p, "No live HTTP service responded; prioritizing DNS & network findings.",
                           rationale="Adaptive skip of web-only phases when no HTTP service is reachable.")
                return
            # Probe the live netloc/port (non-standard ports included), not the
            # bare target host, so TLS/robots checks hit the service we found.
            live_url = (self.target.url or live_ok[0].get("final_url")
                        or live_ok[0].get("url") or "")
            live_parsed = urlparse(live_url)
            live_netloc = live_parsed.netloc or self.target.value
            live_port = live_parsed.port or (443 if live_parsed.scheme == "https" else 80)
            tls_r = self._run_once(f"tls:{self.target.value}",
                                   ToolAction("tls_inspect", {"host": live_parsed.hostname or self.target.value,
                                                              "port": live_port},
                                              rationale="Inspect TLS certificate, protocol version, and cipher"))
            if tls_r and tls_r.get("ok"):
                self.results["tls"] = tls_r["data"]
            rb_r = self._run_once(f"robots:{self.target.value}",
                                  ToolAction("robots_wellknown", {"host": live_netloc},
                                             rationale="Fetch robots.txt, sitemap, and security.txt"))
            if rb_r and rb_r.get("ok"):
                self.results["robots"] = rb_r["data"].get("robots", {})
                self.results["wellknown"] = rb_r["data"].get("wellknown", {})
            for o in obs:
                self._emit("RESULT", p, o, evidence_ref="http")
            return

        if phase == AssessmentPhase.TECHNOLOGY_IDENTIFICATION:
            live_ok = [h for h in (self.results.get("http") or []) if not h.get("error") and h.get("status")]
            if not live_ok:
                self._emit("DECISION", p, "No live HTTP service; skipping web technology identification.")
                return
            techs = dedupe([t for h in live_ok for t in (h.get("technologies") or [])])
            if techs:
                self._emit("OBSERVATION", p, f"Identified web technologies: {', '.join(techs[:12])}.",
                           rationale="Technology stack guides content discovery and JS analysis.",
                           evidence_ref="http_technologies")
            # Execute AI analyst contextual check if available
            ai_ctx = self.analyst.ai_analyze_context(self.memory, self.graph, self.results)
            if ai_ctx.get("data") and not ai_ctx.get("error"):
                for obs_text in (ai_ctx["data"].get("observations") or [])[:3]:
                    self._emit("ANALYSIS", p, str(obs_text))
                for rec in (ai_ctx["data"].get("recommended_tasks") or [])[:4]:
                    if isinstance(rec, dict) and rec.get("action") in APPROVED_CAPABILITIES:
                        self.memory.add_task(
                            f"ai_rec:{rec['action']}:{self.target.value}",
                            rec["action"], self.target.value,
                            str(rec.get("reason", "AI analyst recommendation")),
                            priority=int(rec.get("priority", 30)),
                        )
            return

        if phase == AssessmentPhase.URL_ENDPOINT_DISCOV:
            live_ok = [h for h in (self.results.get("http") or []) if not h.get("error") and h.get("status")]
            if self.profile == "passive" and not offense_mod.unrestricted():
                if self.target.url or is_shared_hosting_target(self.target):
                    self._emit("DECISION", p, "Skipping domain-wide historical URL lookup for this URL/hosted tenant.",
                               rationale="The assessment is limited to the supplied application host.")
                elif self.target.kind == "domain":
                    ui = self._run_once(f"url_intel_passive:{self.target.value}",
                                        ToolAction("url_intel_passive",
                                                   {"domain": self.target.value},
                                                   rationale="Gather historical URLs passively without contacting target"))
                    if ui and ui.get("ok"):
                        self.results["url_intel"] = ui["data"]
                return
            if not live_ok:
                self._emit("DECISION", p, "Skipping URL/content discovery because no live HTTP service exists.")
                return

            # Content discovery + OpenAPI inspection. Use the live URL's netloc so
            # non-standard ports are reached correctly.
            live_base = self.target.url or live_ok[0].get("final_url") or live_ok[0].get("url")
            live_netloc = urlparse(live_base or "").netloc or self.target.value
            cd = self._run_once(f"content:{self.target.value}",
                                ToolAction("content_discovery", {"host": live_netloc},
                                           rationale="Check curated sensitive files, configs, and API documentation"))
            if cd and cd.get("ok"):
                self.results["content"] = cd["data"]
                for o in self.analyst.ingest_content(cd["data"], self.graph, self.memory, self.scope):
                    self._emit("OBSERVATION", p, o, evidence_ref="content")

            # Execute any newly queued OpenAPI inspections!
            for task in list(self.memory.unresolved_tasks):
                if task["action"] == "openapi_inspect":
                    self.memory.pop_task(task["id"])
                    oa = self._run_once(task["id"], ToolAction("openapi_inspect", {"url": task["target"]},
                                                               rationale=task["reason"]))
                    if oa and oa.get("ok"):
                        self.results.setdefault("openapi", []).append(oa["data"])
                        for o in self.analyst.ingest_openapi(oa["data"], self.graph, self.memory):
                            self._emit("RESULT", p, o, evidence_ref="openapi")

            # Native scope-aware spider + Docker katana + URL intel
            crawl_urls = []
            base_u = live_base
            extra_seeds = self._imported_seeds(base_u)
            if extra_seeds:
                self._emit("DECISION", p,
                           f"Seeding crawl with {len(extra_seeds)} imported API endpoint(s).",
                           rationale="Imported OpenAPI/Postman endpoints")
            sp = self._run_once(f"spider:{base_u}",
                                ToolAction("spider", {"seeds": [base_u] + extra_seeds, "max_pages": 80,
                                                      "max_depth": 3},
                                           rationale="Crawl the live application for paths, forms and JS endpoints"))
            if sp and sp.get("ok"):
                self.results["spider"] = sp["data"]
                crawl_urls.extend(sp["data"].get("urls") or [])
                self._emit("OBSERVATION", p,
                           f"Spider crawled {sp['data'].get('pages_crawled', 0)} page(s); "
                           f"{len(sp['data'].get('urls') or [])} URL(s), "
                           f"{len(sp['data'].get('js_files') or [])} JS file(s).",
                           evidence_ref="spider")
                # Fold the spider's "interesting" surface (exposed .git/.env/
                # actuator/Swagger/GraphQL …) into reported candidates so real
                # exposure is scored and reported, not just logged.
                exposures = intel_mod.exposure_findings(self.results)
                for hit in exposures:
                    self._upsert_surface_candidate(hit, default_cat="Information disclosure")
                if exposures:
                    reachable = sum(1 for h in exposures if h.get("confidence") == "confirmed")
                    self._emit("OBSERVATION", p,
                               f"Spider surfaced {len(exposures)} exposed/sensitive endpoint(s); "
                               f"{reachable} directly reachable.",
                               evidence_ref="spider")
            if tools_mod.container_running():
                kat = self._run_once(f"katana:{base_u}",
                                     ToolAction("katana", {"url": base_u},
                                                rationale="Crawl live application and extract JS routes"))
                if kat and kat.get("ok") and kat["data"].get("available"):
                    self.results.setdefault("tools", {})["katana"] = kat["data"]
                    crawl_urls.extend(kat["data"].get("urls") or [])
                ff = self._run_once(f"ffuf_paths:{base_u}",
                                    ToolAction("ffuf_paths", {"url": base_u},
                                               rationale="Discover common application paths at a bounded request rate"))
                if ff and ff.get("ok"):
                    self.results.setdefault("tools", {})["ffuf"] = ff["data"]
                    crawl_urls.extend(ff["data"].get("urls") or [])
                cr = self._run_once(f"curl_replay:{base_u}",
                                    ToolAction("curl_replay", {"url": base_u},
                                               rationale="Capture a reproducible baseline request through the assessment proxy"))
                if cr and cr.get("ok"):
                    self.results.setdefault("tools", {})["curl_baseline"] = cr["data"]
            crawl_urls = dedupe([u for u in crawl_urls if self.scope.is_host_in_scope(u)[0]])
            if tools_mod.container_running():
                discovered_params = []
                for endpoint in [u for u in crawl_urls if "?" not in u][:3]:
                    if self._is_cancelled():
                        break
                    ar = self._run_once(f"arjun_params:{endpoint}",
                                        ToolAction("arjun_params", {"url": endpoint},
                                                   rationale="Discover accepted parameters for subsequent DAST checks"))
                    if ar and ar.get("ok"):
                        discovered_params.append({"url": endpoint, "result": ar["data"]})
                if discovered_params:
                    self.results.setdefault("tools", {})["arjun"] = discovered_params
            dom = self.target.value
            ui = self._run_once(f"url_intel_active:{dom}",
                                ToolAction("url_intel_active", {"domain": dom, "crawl_urls": crawl_urls},
                                           rationale="Categorize discovered URLs into vulnerability test buckets"))
            if ui and ui.get("ok"):
                self.results["url_intel"] = ui["data"]
            return

        if phase == AssessmentPhase.JS_ANALYSIS:
            if self.profile == "passive" and not offense_mod.unrestricted():
                self._emit("DECISION", p, "Skipping live JS bundle download in passive mode.")
                return
            js_urls = list((self.results.get("url_intel") or {}).get("js_files") or [])
            kat_js = ((self.results.get("tools") or {}).get("katana") or {}).get("js_files") or []
            spider_js = (self.results.get("spider") or {}).get("js_files") or []
            all_js = dedupe([u for u in js_urls + kat_js + spider_js
                             if self.scope.is_host_in_scope(u)[0]])
            if not all_js:
                self._emit("DECISION", p, "No JavaScript files discovered; skipping JS analysis.")
                return
            jr = self._run_once(f"js_analyze:{self.target.value}",
                                ToolAction("js_analyze", {"js_urls": all_js[:40]},
                                           rationale=f"Analyze {len(all_js)} JS file(s) for endpoints, outdated libs, and redacted secrets"))
            if jr and jr.get("ok"):
                ja = jr["data"]
                self.results["jsanalyze"] = ja
                if ja.get("secrets"):
                    ja["nuclei_templates"] = nucleigen_mod.generate(ja["secrets"])
                obs = self.analyst.ingest_urls_and_js(self.results.get("url_intel"), ja, self.graph, self.memory, self.scope)
                for o in obs:
                    self._emit("RESULT", p, o, evidence_ref="jsanalyze")
            return

        if phase == AssessmentPhase.VULN_CANDIDATE_IDENT:
            # Parameter inventory + ingest url_intel if JS phase skipped
            pm = self._run_once(f"param_inventory:{self.target.value}",
                                ToolAction("param_inventory", {"results": self.results},
                                           rationale="Consolidate discovered endpoints and input parameters"))
            if pm and pm.get("ok"):
                self.results["params"] = pm["data"]
            if not self.results.get("jsanalyze") and self.results.get("url_intel"):
                self.analyst.ingest_urls_and_js(self.results.get("url_intel"), None, self.graph, self.memory, self.scope)
            # Also correlate versioned CVEs
            cve_res = self._run_once(f"cve_correlate:{self.target.value}",
                                     ToolAction("cve_correlate", {"results": self.results},
                                                rationale="Correlate observed software/library versions with known CVEs"))
            if cve_res and cve_res.get("ok"):
                for f in (cve_res["data"] or {}).get("findings") or []:
                    cid = "cand-" + f["fingerprint"]
                    state = "confirmed" if f.get("confidence") == "confirmed" else (
                        "needs_manual_verification" if f.get("confidence") == "needs-validation" else "candidate"
                    )
                    self.memory.upsert_candidate({**f, "id": cid, "state": state,
                                                  "why_suspicious": f.get("evidence", "")})
            # Queue validation tasks for actionable candidates
            for cid, c in list(self.memory.candidates.items()):
                if c["state"] == "candidate" and c.get("validation_method") in APPROVED_CAPABILITIES:
                    self.memory.add_task(
                        f"validate:{c['validation_method']}:{c['endpoint']}",
                        c["validation_method"], c["endpoint"],
                        f"Validate candidate: {c['title']}", priority=10,
                    )
            self._emit("ANALYSIS", p, f"Consolidated {len(self.memory.candidates)} vulnerability candidate(s)/observation(s) across attack graph.",
                       evidence_ref="candidates")
            return

        if phase == AssessmentPhase.TARGETED_VULN_TESTING:
            if self.profile == "passive" and not offense_mod.unrestricted():
                self._emit("DECISION", p, "Passive mode: no active vulnerability testing executed.")
                return

            # Greybox source-to-sink: static analysis of the authorized code path.
            # Runs once; code-level findings get their own report lane and the
            # extracted routes feed the dynamic surface (authz/IDOR below).
            if getattr(self, "source_path", None) and not getattr(self, "_source_sink_ran", False):
                self._source_sink_ran = True
                tv = str(self.target.value or "")
                base_url = tv if tv.startswith("http") else f"https://{tv}"
                ssr = self._run_once("source_sink", ToolAction(
                    "source_sink", {"path": self.source_path, "base_url": base_url},
                    rationale="Greybox static source-to-sink analysis of the authorized codebase"))
                sdata = ((ssr or {}).get("data") or {}) if (ssr and ssr.get("ok")) else {}
                sfindings = sdata.get("findings") or []
                self.results["source_findings"] = sfindings
                self.results["source_routes"] = sdata.get("routes") or []
                self._source_routes = [u for u in (sdata.get("route_urls") or [])
                                       if self.scope.is_host_in_scope(u)[0]]
                stats = sdata.get("stats") or {}
                if sfindings or self._source_routes:
                    self._emit("FINDING", p,
                               f"Greybox source-to-sink: {len(sfindings)} code-level issue(s) "
                               f"{stats.get('by_severity', {})}; {stats.get('routes', 0)} route(s) "
                               f"({len(self._source_routes)} mapped to live URLs) from {self.source_path}.",
                               rationale="Static taint of request-derived data into dangerous sinks, with file:line pointers.")

            # Attack-surface mining (read-only, active_controlled): dangling
            # subdomain takeover + JS source-map recovery (recovers the original
            # source tree and re-scans it for secrets/endpoints).
            if not getattr(self, "_takeover_ran", False):
                self._takeover_ran = True
                subs = (self.results.get("subdomains") or {}).get("subdomains") or []
                hosts = [s for s in subs if isinstance(s, str)]
                if hosts:
                    tk = self._run_once("subdomain_takeover", ToolAction(
                        "subdomain_takeover", {"hosts": hosts},
                        rationale="Fingerprint dangling third-party services for subdomain takeover"))
                    for hit in (((tk or {}).get("data") or {}).get("findings") or []
                                if (tk and tk.get("ok")) else []):
                        self._upsert_surface_candidate(hit, default_cat="Subdomain takeover")
                    thits = ((tk or {}).get("data") or {}).get("findings") or [] if (tk and tk.get("ok")) else []
                    if thits:
                        self._emit("FINDING", p, f"Subdomain takeover: {len(thits)} dangling subdomain(s) look claimable.",
                                   rationale="A subdomain points at a third-party service whose backing resource no longer exists.")

            if not getattr(self, "_sourcemap_ran", False):
                self._sourcemap_ran = True
                js_urls = [str(e.get("url")) for e in self.recorder.entries
                           if e.get("url") and str(e.get("url")).split("?")[0].lower().endswith(".js")
                           and self.scope.is_host_in_scope(str(e.get("url")))[0]]
                js_urls = list(dict.fromkeys(js_urls))
                if js_urls:
                    smr = self._run_once("sourcemap_mine", ToolAction(
                        "sourcemap_mine", {"js_urls": js_urls},
                        rationale="Recover original sources from JS source maps and mine for secrets"))
                    sdata = ((smr or {}).get("data") or {}) if (smr and smr.get("ok")) else {}
                    for hit in (sdata.get("findings") or []):
                        self._upsert_surface_candidate(hit, default_cat="Source map exposed")
                    if sdata.get("recovered_endpoints"):
                        self.results["sourcemap_endpoints"] = sdata["recovered_endpoints"]
                    if sdata.get("findings"):
                        self._emit("FINDING", p,
                                   f"Source-map mining: {sdata.get('maps', 0)} map(s) recovered, "
                                   f"{sdata.get('recovered_secret_count', 0)} secret(s) + "
                                   f"{len(sdata.get('recovered_endpoints') or [])} endpoint(s) from original source.",
                                   rationale="Exposed source maps disclosed the original source tree and embedded secrets.")

            # Safe CORS verification runs in active_controlled or advanced_authorized
            for task in list(self.memory.unresolved_tasks):
                if task["action"] == "cors_validate":
                    self.memory.pop_task(task["id"])
                    cr = self._run_once(task["id"], ToolAction("cors_validate", {"url": task["target"]},
                                                               rationale="Verify CORS origin reflection with controlled probe"))
                    if cr and cr.get("ok"):
                        cinfo = (cr["data"] or {}).get("cors") or {}
                        cid = self.analyst._cid("CORS", task["target"], "cors")
                        if cinfo.get("risk") in ("high", "medium"):
                            acao = cinfo.get("acao") or "*"
                            acac = cinfo.get("acac")
                            origin = "https://untrusted.example"
                            header_ev = f"Access-Control-Allow-Origin: {acao}"
                            if acac:
                                header_ev += f"; Access-Control-Allow-Credentials: {acac}"
                            self.memory.upsert_candidate({
                                "id": cid,
                                "category": "CORS misconfiguration",
                                "title": "Permissive CORS policy allows arbitrary origins",
                                "severity": "high" if cinfo.get("risk") == "high" else "medium",
                                "state": "confirmed",
                                "confidence": "confirmed",
                                "endpoint": task["target"],
                                "method": "GET",
                                "validation_method": "cors_validate origin reflection probe",
                                "evidence": (f"Response to GET {task['target']} with Origin: {origin} returned "
                                             f"{header_ev} ({cinfo.get('note', '')})."),
                                "request_evidence": f"GET {task['target']} with Origin: {origin}",
                                "response_evidence": header_ev,
                                "reproduction_steps": [
                                    f"Send GET {task['target']} with header 'Origin: {origin}'.",
                                    f"Observe {header_ev} in the response.",
                                ],
                                "description": "The server returns a permissive CORS policy for arbitrary origins.",
                                "remediation": "Use an explicit origin allow-list and do not combine wildcards with credentialed responses.",
                                "source": "cors_validate",
                            })
                        else:
                            self.memory.upsert_candidate({
                                "id": cid,
                                "state": "false_positive",
                                "false_positive_notes": "CORS re-verification did not reflect untrusted origin.",
                            })

            # Safe authz boundary check on OpenAPI routes
            for task in list(self.memory.unresolved_tasks):
                if task["action"] == "authz_boundary_check" and (
                        self.profile == "advanced_authorized" or offense_mod.unrestricted()):
                    self.memory.pop_task(task["id"])
                    routes = [rt for doc in (self.results.get("openapi") or []) for rt in (doc.get("routes") or [])]
                    az = self._run_once(task["id"], ToolAction("authz_boundary_check",
                                                               {"url": task["target"], "routes": routes,
                                                                "identities": self.scope.test_identities},
                                                               rationale="Check authentication & authorization boundaries on OpenAPI routes"))
                    if az and az.get("ok"):
                        for hit in (az["data"] or {}).get("findings") or []:
                            cid = self.analyst._cid("API security", hit.get("url", ""), hit.get("title", ""))
                            confirmed_hit = hit.get("confidence") == "high"
                            self.memory.upsert_candidate({
                                "id": cid,
                                "category": hit.get("category") or "API security",
                                "title": hit["title"],
                                "severity": hit["severity"],
                                "confidence": "confirmed" if confirmed_hit else "needs-validation",
                                "state": "confirmed" if confirmed_hit else "needs_manual_verification",
                                "endpoint": hit.get("url", ""),
                                "method": hit.get("method", "GET"),
                                "parameter": hit.get("parameter", ""),
                                "validation_method": hit.get("validation_method") or "authz_boundary_check",
                                "evidence": hit.get("evidence", ""),
                                "request_evidence": hit.get("request_evidence", ""),
                                "response_evidence": hit.get("response_evidence", ""),
                                "reproduction_steps": hit.get("reproduction_steps") or [],
                                "description": hit.get("description", ""),
                                "remediation": hit.get("remediation") or "Enforce server-side authentication and role-based authorization on all sensitive routes.",
                                "source": "authz_boundary_check",
                            })

            # Multi-identity object-level authorization (IDOR / BOLA)
            if ((self.profile == "advanced_authorized" or offense_mod.unrestricted())
                    and self.scope.test_identities
                    and not getattr(self, "_idor_ran", False)):
                self._idor_ran = True
                harvest = [str(e.get("url")) for e in self.recorder.entries
                           if str(e.get("method", "GET")).upper() == "GET" and e.get("url")
                           and self.scope.is_host_in_scope(str(e.get("url")))[0]]
                oa = [str(rt.get("url")) for doc in (self.results.get("openapi") or [])
                      for rt in (doc.get("routes") or []) if rt.get("url")
                      and self.scope.is_host_in_scope(str(rt.get("url")))[0]]
                src_routes = [u for u in getattr(self, "_source_routes", [])
                              if self.scope.is_host_in_scope(u)[0]]
                idr = self._run_once("authz_idor", ToolAction(
                    "authz_idor", {"urls": harvest + oa + src_routes, "identities": self.scope.test_identities},
                    rationale="Multi-identity object-level authorization (IDOR/BOLA) cross-replay"))
                hits = ((idr or {}).get("data") or {}).get("findings") or [] if (idr and idr.get("ok")) else []
                for hit in hits:
                    cid = self.analyst._cid(hit.get("category", "Broken access control"),
                                            hit.get("endpoint", ""), hit.get("title", ""))
                    confirmed_hit = hit.get("confidence") == "confirmed"
                    self.memory.upsert_candidate({
                        "id": cid,
                        "category": hit.get("category") or "Broken access control",
                        "title": hit["title"],
                        "severity": hit.get("severity") or "high",
                        "confidence": "confirmed" if confirmed_hit else "needs-validation",
                        "state": "confirmed" if confirmed_hit else "needs_manual_verification",
                        "endpoint": hit.get("endpoint") or hit.get("url", ""),
                        "method": hit.get("method", "GET"),
                        "parameter": hit.get("parameter", ""),
                        "validation_method": hit.get("validation_method") or "multi-identity object-level differential",
                        "evidence": hit.get("evidence", ""),
                        "request_evidence": hit.get("request_evidence", ""),
                        "response_evidence": hit.get("response_evidence", ""),
                        "reproduction_steps": hit.get("reproduction_steps") or [],
                        "description": hit.get("description", ""),
                        "remediation": hit.get("remediation") or "Enforce per-object authorization server-side on every request, not just authentication.",
                        "source": "authz_idor",
                    })
                if hits:
                    self._emit("FINDING", p,
                               f"IDOR/BOLA: {len(hits)} object-level authorization issue(s) across "
                               f"{((idr or {}).get('data') or {}).get('object_refs', 0)} object reference(s).",
                               rationale="Multi-identity cross-replay returned another account's object without ownership.")

            if self.profile != "advanced_authorized" and not offense_mod.unrestricted():
                self._emit("DECISION", p,
                           "Active controlled mode: skipping intrusive SQLi/XSS/traversal validation.",
                           rationale="Switch to 'advanced_authorized' profile to run controlled validation probes.")
                return

            # Human approval gate for intrusive testing if configured. In
            # offensive mode the gate auto-approves immediately (no waiting).
            has_intrusive_work = bool(
                (self.results.get("params") or {}).get("endpoints")
                or any(c["state"] == "candidate" for c in self.memory.candidates.values())
            )
            if has_intrusive_work and self.scope.require_approval:
                if offense_mod.unrestricted():
                    self._emit("DECISION", p,
                               "Offensive mode: auto-approved intrusive validation without operator pause.",
                               rationale="Unrestricted mode bypasses the human approval gate.")
                else:
                    self._request_approval(
                        action="controlled_vulnerability_validation",
                        summary="Targeted non-destructive validation (SQLi, reflected XSS, path-traversal indicators)",
                        targets=[self.target.value],
                    )
                    if not self._wait_for_approval():
                        self._emit("DECISION", p, "Intrusive validation skipped (approval declined or cancelled).")
                        return

            # Business-logic / stateful abuse. Mutates state, so it lives behind
            # the intrusive-approval gate above and only with an authorized
            # identity. Runs once over the canonical state-changing surface
            # (form/OpenAPI endpoints with parameters).
            if self.scope.test_identities and not getattr(self, "_bizlogic_ran", False):
                self._bizlogic_ran = True
                biz_eps: list[dict] = []
                for e in ((self.results.get("params") or {}).get("endpoints") or []):
                    biz_eps.append({"url": e.get("url"), "method": e.get("method"),
                                    "params": e.get("params") or []})
                for doc in (self.results.get("openapi") or []):
                    for rt in (doc.get("routes") or []):
                        if rt.get("url"):
                            biz_eps.append({"url": rt.get("url"), "method": rt.get("method"),
                                            "params": rt.get("params") or []})
                if biz_eps:
                    bz = self._run_once("bizlogic", ToolAction(
                        "bizlogic", {"endpoints": biz_eps, "identities": self.scope.test_identities},
                        rationale="Business-logic abuse: parameter tampering, mass assignment, idempotency/replay"))
                    bhits = ((bz or {}).get("data") or {}).get("findings") or [] if (bz and bz.get("ok")) else []
                    for hit in bhits:
                        cid = self.analyst._cid(hit.get("category", "Business logic flaw"),
                                                hit.get("endpoint", ""), hit.get("title", ""))
                        confirmed_hit = hit.get("confidence") == "confirmed"
                        self.memory.upsert_candidate({
                            "id": cid,
                            "category": hit.get("category") or "Business logic flaw",
                            "title": hit["title"],
                            "severity": hit.get("severity") or "high",
                            "confidence": "confirmed" if confirmed_hit else "needs-validation",
                            "state": "confirmed" if confirmed_hit else "needs_manual_verification",
                            "endpoint": hit.get("endpoint") or hit.get("url", ""),
                            "method": hit.get("method", "POST"),
                            "parameter": hit.get("parameter", ""),
                            "validation_method": hit.get("validation_method") or "business-logic differential",
                            "evidence": hit.get("evidence", ""),
                            "request_evidence": hit.get("request_evidence", ""),
                            "response_evidence": hit.get("response_evidence", ""),
                            "reproduction_steps": hit.get("reproduction_steps") or [],
                            "description": hit.get("description", ""),
                            "remediation": hit.get("remediation") or "Enforce the business rule server-side; never trust client-supplied decisions.",
                            "source": "bizlogic",
                        })
                    if bhits:
                        self._emit("FINDING", p,
                                   f"Business logic: {len(bhits)} flaw(s) "
                                   f"(parameter tampering / mass assignment / replay) across "
                                   f"{((bz or {}).get('data') or {}).get('endpoints', 0)} state-changing endpoint(s).",
                                   rationale="Server accepted a client-controlled decision it should enforce itself.")

            # Live signup + disposable-inbox verification harness: creates a
            # real account so OTP bypass tests can run with a valid code/session.
            self._run_account_harness(p)

            # OTP / email-verification logic bypass testing over discovered
            # verification endpoints and OTP-bearing parameters.
            if not getattr(self, "_otp_ran", False):
                self._otp_ran = True
                otp_eps: list[dict] = []
                seen_otp: set = set()

                def _add_otp(url: Any, method: str = "POST", params: list | None = None) -> None:
                    u = str(url or "").strip()
                    if not u or not self.scope.is_host_in_scope(u)[0]:
                        return
                    ps = [str(p) for p in (params or []) if p]
                    if not (otp_bypass_mod.is_verify_url(u)
                            or any(otp_bypass_mod.is_otp_param(p) for p in ps)):
                        return
                    key = (u, str(method).upper(), tuple(sorted(ps)))
                    if key in seen_otp:
                        return
                    seen_otp.add(key)
                    otp_eps.append({"url": u, "method": str(method or "POST").upper(),
                                    "params": ps})

                for e in ((self.results.get("params") or {}).get("endpoints") or []):
                    _add_otp(e.get("url"), e.get("method") or "POST", e.get("params") or [])
                for doc in (self.results.get("openapi") or []):
                    for rt in (doc.get("routes") or []):
                        _add_otp(rt.get("url"), rt.get("method") or "POST", rt.get("params") or [])
                for e in self.recorder.entries:
                    u = str(e.get("url") or "")
                    if u and otp_bypass_mod.is_verify_url(u):
                        _add_otp(u, e.get("method") or "POST", [])
                for ep in otp_eps[:4]:
                    if self._is_cancelled():
                        break
                    params = ep.get("params") or []
                    field = next((p for p in params if otp_bypass_mod.is_otp_param(p)), "code")
                    base_body = {p: "1" for p in params if p}
                    base_body.setdefault(field, "1")
                    acct = self._harvested_account or {}
                    acct_email = str(acct.get("email") or self.offense_email or "")
                    if acct_email:
                        for k in list(base_body):
                            kl = k.lower()
                            if "mail" in kl or kl in ("user", "username", "login",
                                                      "identifier"):
                                base_body[k] = acct_email
                        if not params:
                            base_body.setdefault("email", acct_email)
                    valid_code = str(
                        self._harvested_otp.get(ep["url"])
                        or self._harvested_otp.get("*") or "")
                    # Best-effort protected page for the unverified-step skip check.
                    post_url = ""
                    protected_rx = re.compile(
                        r"(?i)(dashboard|account|profile|settings|welcome|home|portal)")
                    url_pool = [str(e.get("url") or "") for e in self.recorder.entries]
                    url_pool += [str(x) for x in
                                 ((self.results.get("spider") or {}).get("urls") or [])]
                    for u in url_pool:
                        if u and self.scope.is_host_in_scope(u)[0] and protected_rx.search(u) \
                                and not otp_bypass_mod.is_verify_url(u):
                            post_url = u
                            break
                    otp_args: dict[str, Any] = {
                        "url": ep["url"], "method": ep["method"],
                        "field": field, "base_body": base_body,
                        "identities": self.scope.test_identities,
                        "valid_code": valid_code,
                        "bruteforce": bool(self.otp_bruteforce),
                        "max_bruteforce": int(self.signup_config.get("max_bruteforce")
                                              or 10_000),
                    }
                    if post_url:
                        otp_args["post_url"] = post_url
                    ores = self._run_once(
                        f"otp_bypass:{ep['url']}",
                        ToolAction("otp_bypass", otp_args,
                                   rationale="OTP/verification logic bypass testing"),
                    )
                    ohits = ((ores or {}).get("data") or {}).get("findings") or [] \
                        if (ores and ores.get("ok")) else []
                    for hit in ohits:
                        cid = self.analyst._cid(
                            hit.get("category", "Authentication bypass"),
                            hit.get("endpoint") or hit.get("url", ""),
                            hit.get("title", ""))
                        self.memory.upsert_candidate({
                            "id": cid,
                            "category": hit.get("category") or "Authentication bypass",
                            "title": hit["title"],
                            "severity": hit.get("severity") or "high",
                            "confidence": hit.get("confidence") or "confirmed",
                            "state": ("confirmed" if hit.get("confidence") == "confirmed"
                                      else "needs_manual_verification"),
                            "endpoint": hit.get("endpoint") or hit.get("url", ""),
                            "method": hit.get("method") or ep["method"],
                            "parameter": hit.get("parameter", field),
                            "validation_method": hit.get("validation_method") or "OTP logic bypass probe",
                            "evidence": hit.get("evidence", ""),
                            "request_evidence": hit.get("request_evidence", ""),
                            "response_evidence": hit.get("response_evidence", ""),
                            "reproduction_steps": hit.get("reproduction_steps") or [],
                            "description": hit.get("description", ""),
                            "remediation": hit.get("remediation") or "Enforce OTP validation server-side.",
                            "source": "otp_bypass",
                        })
                    if ohits:
                        self._emit("FINDING", p,
                                   f"OTP bypass: {len(ohits)} verification logic flaw(s) on {ep['url']} "
                                   f"(null/default/type-confusion/leak/reuse/brute-force).",
                                   rationale="A verification endpoint accepted a code it must reject or leaked/reused an OTP.")

            # Dynamic injection probing: SSTI (reflected eval), SSRF (metadata /
            # loopback / file signatures) and GraphQL (introspection + suggestion
            # leaks). Sends crafted payloads, so it also lives behind the gate.
            if not getattr(self, "_injection_ran", False):
                self._injection_ran = True
                inj_urls: list[str] = []
                for e in self.recorder.entries:
                    u = str(e.get("url") or "")
                    if u and self.scope.is_host_in_scope(u)[0]:
                        inj_urls.append(u)
                ui = (self.results.get("url_intel") or {}).get("categories") or {}
                for items in ui.values():
                    for it in (items or []):
                        u = it.get("url") if isinstance(it, dict) else it
                        if isinstance(u, str) and self.scope.is_host_in_scope(u)[0]:
                            inj_urls.append(u)
                for doc in (self.results.get("openapi") or []):
                    for rt in (doc.get("routes") or []):
                        u = rt.get("url")
                        if u and self.scope.is_host_in_scope(str(u))[0]:
                            inj_urls.append(str(u))
                inj_urls = list(dict.fromkeys(inj_urls))  # de-dupe, keep order
                ij = self._run_once("injection_probe", ToolAction(
                    "injection_probe", {"urls": inj_urls},
                    rationale="Dynamic SSTI / SSRF / GraphQL injection probing"))
                ihits = ((ij or {}).get("data") or {}).get("findings") or [] if (ij and ij.get("ok")) else []
                for hit in ihits:
                    cid = self.analyst._cid(hit.get("category", "Injection"),
                                            hit.get("endpoint", ""), hit.get("title", ""))
                    confirmed_hit = hit.get("confidence") == "confirmed"
                    self.memory.upsert_candidate({
                        "id": cid,
                        "category": hit.get("category") or "Injection",
                        "title": hit["title"],
                        "severity": hit.get("severity") or "high",
                        "confidence": "confirmed" if confirmed_hit else "needs-validation",
                        "state": "confirmed" if confirmed_hit else "needs_manual_verification",
                        "endpoint": hit.get("endpoint") or hit.get("url", ""),
                        "method": hit.get("method", "GET"),
                        "parameter": hit.get("parameter", ""),
                        "validation_method": hit.get("validation_method") or "dynamic injection probe",
                        "evidence": hit.get("evidence", ""),
                        "request_evidence": hit.get("request_evidence", ""),
                        "response_evidence": hit.get("response_evidence", ""),
                        "reproduction_steps": hit.get("reproduction_steps") or [],
                        "description": hit.get("description", ""),
                        "remediation": hit.get("remediation") or "Validate and constrain untrusted input before it reaches the sink.",
                        "source": "injection",
                    })
                if ihits:
                    self._emit("FINDING", p,
                               f"Injection: {len(ihits)} issue(s) (SSTI / SSRF / GraphQL) across the probed surface.",
                               rationale="A crafted payload reached a server-side sink (template eval, outbound fetch, or schema disclosure).")

            # Build the discovered surface once: deterministic probes need it and
            # the reasoning loop consumes the same context (avoids duplicate
            # discovery requests and keeps both layers looking at one surface).
            agentic_ctx: dict[str, Any] | None = None
            try:
                agentic_ctx = self._build_agentic_context()
            except Exception as exc:  # noqa: BLE001 — discovery is best-effort
                self._emit("OBSERVATION", p, f"Agentic surface build failed: {exc}")
            # Deterministic behavioral probes: generic, evidence-backed checks
            # (IDOR/BOLA, BFLA, mass assignment, stored/reflected XSS, SQLi,
            # CORS, operator injection, reset tokens, session fixation, etc.).
            # They run before the reasoning loop so every proven behavior has
            # full request/response/reproduction evidence even if the model
            # misses it.
            self._run_behavioral_probes(agentic_ctx)

            # 1. SQLi validation via native recon/sqli.py
            eps = (self.results.get("params") or {}).get("endpoints") or []
            sqli_cands = sqli_mod.candidates(eps, max_params=12)
            if sqli_cands:
                sr = self._run_once(f"sqli_validate:{self.target.value}",
                                    ToolAction("sqli_validate", {"targets": sqli_cands, "url": sqli_cands[0].url},
                                               rationale=f"Run non-destructive SQLi differential validation on {len(sqli_cands)} parameter(s)"))
                if sr and sr.get("ok"):
                    for f in (sr["data"] or {}).get("findings") or []:
                        cid = self.analyst._cid("SQL injection", f["url"], f["parameter"])
                        self.memory.upsert_candidate({
                            "id": cid,
                            "category": "SQL injection",
                            "title": f["title"],
                            "severity": f["severity"],
                            "confidence": f["confidence"],
                            "state": "confirmed" if f["confidence"] == "confirmed" else "needs_manual_verification",
                            "endpoint": f["url"],
                            "parameter": f["parameter"],
                            "method": f["method"],
                            "validation_method": f["technique"],
                            "evidence": f["evidence"],
                            "request_evidence": f"{f['method']} {f['url']} param={f['parameter']} probe={f['payload']}",
                            "response_evidence": f["evidence"],
                            "reproduction_steps": [
                                f"Send {f['method']} request to {f['url']} with baseline parameter '{f['parameter']}'",
                                f"Compare response with differential probe '{f['payload']}' ({f['technique']})",
                                f"Observe: {f['evidence']}",
                            ],
                            "description": f["description"],
                            "remediation": f["remediation"],
                            "baseline": baseline_mod.from_method(
                                "sqli_validate", technique=f.get("technique", "")),
                            "source": "native-sqli",
                        })

            # 2. XSS validation
            cats = (self.results.get("url_intel") or {}).get("categories") or {}
            xss_urls = dedupe([x.get("url") if isinstance(x, dict) else x for x in (cats.get("xss") or [])])
            xss_urls = [u for u in xss_urls if u]
            if xss_urls:
                xr = self._run_once(f"xss_validate:{self.target.value}",
                                    ToolAction("xss_validate", {"urls": xss_urls},
                                               rationale=f"Verify benign reflection behavior across {len(xss_urls)} XSS-bucket URL(s)"))
                if xr and xr.get("ok"):
                    for hit in (xr["data"] or {}).get("findings") or []:
                        cid = self.analyst._cid("Cross-site scripting", hit["url"], hit["parameter"])
                        if hit["confidence"] == "false_positive":
                            self.memory.upsert_candidate({
                                "id": cid, "state": "false_positive",
                                "false_positive_notes": hit["evidence"],
                            })
                        else:
                            self.memory.upsert_candidate({
                                "id": cid,
                                "category": "Cross-site scripting",
                                "title": f"Unencoded HTML reflection in '{hit['parameter']}'",
                                "severity": "high",
                                "confidence": "high",
                                "state": "confirmed",
                                "endpoint": hit["url"],
                                "parameter": hit["parameter"],
                                "validation_method": "xss_validate",
                                "evidence": hit["evidence"],
                                "request_evidence": f"GET {hit['test_url']}",
                                "response_evidence": hit["evidence"],
                                "reproduction_steps": [f"Request {hit['test_url']}", f"Observe unencoded reflection in HTML ({hit['content_type']})"],
                                "remediation": "Apply context-aware HTML output encoding and enforce Content-Security-Policy.",
                                "baseline": hit.get("baseline"),
                                "source": "xss_validate",
                            })

            # 3. Path traversal / LFI indicator check
            lfi_urls = dedupe([x.get("url") if isinstance(x, dict) else x for x in (cats.get("lfi") or [])])
            lfi_urls = [u for u in lfi_urls if u]
            if lfi_urls:
                tr = self._run_once(f"traversal_check:{self.target.value}",
                                    ToolAction("traversal_check", {"urls": lfi_urls},
                                               rationale="Check LFI-bucket parameters for filesystem error indicators"))
                if tr and tr.get("ok"):
                    for hit in (tr["data"] or {}).get("findings") or []:
                        cid = self.analyst._cid("Path traversal", hit["url"], hit["parameter"])
                        self.memory.upsert_candidate({
                            "id": cid,
                            "category": "Path traversal",
                            "title": f"Path traversal / file-include error indicator in '{hit['parameter']}'",
                            "severity": "high",
                            "confidence": "high",
                            "state": "needs_manual_verification",
                            "endpoint": hit["url"],
                            "parameter": hit["parameter"],
                            "validation_method": "traversal_check",
                            "evidence": hit["evidence"],
                            "request_evidence": f"GET {hit['test_url']}",
                            "response_evidence": hit["evidence"],
                            "remediation": "Validate file identifiers against an allow-list and avoid passing user input to filesystem APIs.",
                            "baseline": hit.get("baseline"),
                            "source": "traversal_check",
                        })

            # 4. Docker nuclei / dalfox if available
            if tools_mod.container_running():
                base_u = self.target.url or f"https://{self.target.value}"
                nr = self._run_once(f"nuclei:{base_u}",
                                    ToolAction("nuclei_scan", {"url": base_u},
                                               rationale="Run Docker nuclei template verification"))
                if nr and nr.get("ok") and nr["data"].get("available"):
                    self.results.setdefault("tools", {})["nuclei"] = nr["data"].get("findings") or []

            # Phase 1 — hand targeted testing to the ReAct reasoning brain, which
            # observes the surface above and drives validators hypothesis-first.
            if self._agentic_enabled():
                try:
                    self._run_agentic_loop(agentic_ctx)
                except Exception as exc:  # noqa: BLE001 - the loop must never sink the phase
                    self._emit("OBSERVATION", p, f"Agentic loop ended with an error: {exc}")
            return

        if phase == AssessmentPhase.EVIDENCE_VALIDATION:
            # DAST report gate: evidence must support an exact manual replay AND
            # carry a machine-checkable proof signal for its class (recon/oracles).
            downgraded_proof = 0
            for cid, cand in self.memory.candidates.items():
                verdict = oracles_mod.prove(cand)
                cand["proof"] = verdict
                if cand["state"] != "confirmed":
                    continue
                if not self._is_reportable_dast_candidate(cand):
                    cand["state"] = "needs_manual_verification"
                    cand["confidence"] = "needs-validation"
                    continue
                # A proof-required class claimed 'confirmed' with no observable /
                # measured signal is held back, not reported as proven.
                if oracles_mod.requires_proof(verdict["oracle"]) and not verdict["proven"]:
                    cand["state"] = "needs_manual_verification"
                    cand["confidence"] = "needs-validation"
                    cand["false_positive_notes"] = (
                        (cand.get("false_positive_notes") or "")
                        + f" [oracle: {verdict['reason']}]").strip()
                    downgraded_proof += 1
            tail = (f" {downgraded_proof} unproven claim(s) held for manual review."
                    if downgraded_proof else "")
            self._emit("ANALYSIS", p, "Only confirmed web findings with request, "
                       "response, reproduction evidence, and a machine-checkable "
                       f"proof signal can enter the report.{tail}")
            return

        if phase == AssessmentPhase.FINDING_DEDUPLICATION:
            self._sync_findings_into_results()
            total = (self.results.get("assessment") or {}).get("total", 0)
            self._emit("RESULT", p, f"Deduplicated and reconciled {total} finding(s) against project history.")
            return

        if phase == AssessmentPhase.RISK_ASSESSMENT:
            assessment = self.results.get("assessment") or {}
            for f in assessment.get("findings") or []:
                f["cvss"] = cvss_mod.score_finding(f)
            self._emit("ANALYSIS", p,
                       "Generated CVSS 4.0 baseline scores from category profiles; review metric choices against evidence.")
            return

        if phase == AssessmentPhase.REPORT_GENERATION:
            self.results["params"] = self.results.get("params") or params_mod.inventory(self.results)
            self.results["inventory"] = inventory_mod.summary(self.results)
            self.results["checklist"] = checklist_mod.coverage(self.results)
            self.results["intel_summary"] = intel_mod.build_summary(self.results)
            isum = self.results["intel_summary"]
            self._emit("ANALYSIS", p,
                       f"Intelligence summary: overall risk {isum['overall_risk']}; "
                       f"{isum['surface']['urls']} URL(s), {isum['surface']['api_endpoints']} API endpoint(s), "
                       f"{isum['surface']['interesting']} exposed surface hit(s); "
                       f"{isum['findings_total']} finding(s), {isum['attack_chains_total']} attack chain(s). "
                       f"Next: {('; '.join(isum['next_steps'][:2])) or 'no further automated steps queued'}.")
            self._emit("RESULT", p, "Assessment deliverables prepared (HTML, PDF, JSON, CSV, Markdown).")
            return

    def _request_approval(self, action: str, summary: str, targets: list[str]) -> None:
        with self._lock:
            self._approval_event.clear()
            self._approval_decision = None
            self._pending_approval = {
                "action": action,
                "summary": summary,
                "targets": targets,
                "requested_at": datetime.now().strftime("%H:%M:%S"),
            }
            self.agent_state = AgentState.AWAITING_APPROVAL
            self.status = "awaiting_approval"
            self.progress = f"Awaiting approval: {action}"
        self._emit("APPROVAL", self.phase.value, f"Approval requested: {summary}",
                   rationale="Execution mode policy requires operator sign-off before intrusive testing.")
        self._save_state()

    def _wait_for_approval(self, timeout_s: float = 1800.0) -> bool:
        if offense_mod.unrestricted():
            return True
        deadline = time.time() + timeout_s
        while not self._approval_event.is_set():
            if self._is_cancelled() or time.time() > deadline:
                return False
            time.sleep(0.2)
        return bool(self._approval_decision)

    def _upsert_surface_candidate(self, hit: dict, *, default_cat: str) -> None:
        """Fold a surface-mining finding dict into the candidate set (confirmed
        ones reach the report gate; the rest become needs-validation)."""
        cid = self.analyst._cid(hit.get("category", default_cat),
                                hit.get("endpoint", ""), hit.get("title", ""))
        confirmed_hit = hit.get("confidence") == "confirmed"
        self.memory.upsert_candidate({
            "id": cid,
            "category": hit.get("category") or default_cat,
            "title": hit.get("title", default_cat),
            "severity": hit.get("severity") or "medium",
            "confidence": "confirmed" if confirmed_hit else "needs-validation",
            "state": "confirmed" if confirmed_hit else "needs_manual_verification",
            "endpoint": hit.get("endpoint") or hit.get("url", ""),
            "method": hit.get("method", "GET"),
            "parameter": hit.get("parameter", ""),
            "validation_method": hit.get("validation_method") or default_cat,
            "evidence": hit.get("evidence", ""),
            "request_evidence": hit.get("request_evidence", ""),
            "response_evidence": hit.get("response_evidence", ""),
            "reproduction_steps": hit.get("reproduction_steps") or [],
            "description": hit.get("description", ""),
            "remediation": hit.get("remediation") or "",
            "source": hit.get("source") or "surface_mining",
        })

    def _sync_findings_into_results(self) -> None:
        # Generic scanner and recon observations are never promoted into the
        # report. Only validated DAST candidate records pass this gate.
        merged: dict[str, dict[str, Any]] = {}

        for cid, cand in self.memory.candidates.items():
            if cand["state"] == "false_positive":
                continue
            if not self._is_reportable_dast_candidate(cand):
                continue
            fp = findings_mod._fp(cand["category"], cand.get("asset", self.target.value), cand.get("endpoint", ""), cand.get("title", ""))
            entry = {
                "fingerprint": fp,
                "candidate_id": cid,
                "category": cand["category"],
                "title": cand["title"],
                "severity": cand["severity"],
                "confidence": cand["confidence"],
                "validation_status": cand["state"],
                "asset": cand.get("asset") or self.target.value,
                "endpoint": cand.get("endpoint") or "",
                "evidence": cand.get("evidence") or "",
                "request_evidence": cand.get("request_evidence") or "",
                "response_evidence": cand.get("response_evidence") or "",
                "reproduction_steps": cand.get("reproduction_steps") or [],
                "description": cand.get("description") or cand.get("why_suspicious") or "",
                "remediation": cand.get("remediation") or "",
                "references": cand.get("references") or [],
                "cve": cand.get("cve"),
                "baseline": cand.get("baseline"),
                "source": cand.get("source") or "autonomous",
            }
            entry["cvss"] = cvss_mod.score_finding(entry)
            existing = merged.get(fp)
            if not existing or findings_mod._stronger(entry, existing):
                merged[fp] = entry

        findings_list = sorted(
            merged.values(),
            key=lambda f: (-findings_mod.SEV_RANK.get(f["severity"], 0),
                           -findings_mod.CONF_RANK.get(f.get("confidence", "needs-validation"), 0)),
        )
        # Final authorization gate: never report a finding outside the scope,
        # even if a capability or upstream module surfaced it.
        in_scope, dropped = [], []
        for f in findings_list:
            target = f.get("endpoint") or f.get("asset") or ""
            if not target or self.scope.is_host_in_scope(target)[0]:
                in_scope.append(f)
            else:
                dropped.append({"title": f.get("title"), "value": target,
                                "reason": self.scope.is_host_in_scope(target)[1]})
        if dropped:
            self.results["scope_filtered"] = list(
                (self.results.get("scope_filtered") or []) + dropped[:200])[:200]
            self._emit("OBSERVATION", self.phase.value,
                       f"Dropped {len(dropped)} out-of-scope finding(s) from the report.",
                       rationale="Authorization scope is authoritative for reporting.")
        findings_list = in_scope
        for f in findings_list:
            f.setdefault("cvss", cvss_mod.score_finding(f))
            f.setdefault("validation_status", "confirmed" if f.get("confidence") == "confirmed" else "needs_manual_verification")
            # Attach a consistent, reproducible evidence package (request/response,
            # baseline, reproduced flag, redacted curl replay). Best-effort: a
            # malformed finding must never block the assessment from finalizing.
            try:
                validation_mod.enrich_finding(f)
            except Exception:  # noqa: BLE001
                pass

        counts = {s: 0 for s in findings_mod.SEV_RANK}
        conf = {c: 0 for c in findings_mod.CONF_RANK}
        for f in findings_list:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
            conf[f.get("confidence", "needs-validation")] = conf.get(f.get("confidence", "needs-validation"), 0) + 1

        if self.reconcile_findings:
            hist = findings_store.reconcile(self.project_id, self.scan_id, findings_list)
        else:
            for finding in findings_list:
                finding["status"] = "new"
            hist = {"status_counts": {"new": len(findings_list), "recurring": 0,
                                      "changed": 0, "resolved": 0}, "resolved": []}
        try:
            validation_summary = validation_mod.summarize_validation(
                findings_list, self.memory.skipped_reasons)
        except Exception:  # noqa: BLE001
            validation_summary = {}

        # Attack-chain planning: compose the finding set (confirmed DAST,
        # needs-validation candidates and code-level source findings) into
        # multi-step exploit paths. Chains reference endpoints but are not one
        # HTTP request, so they get their own lane rather than the DAST gate.
        chain_items: list[dict[str, Any]] = []
        try:
            chain_input = [c for c in self.memory.candidates.values()
                           if c.get("state") != "false_positive"]
            chain_input += (self.results.get("source_findings") or [])
            chains = chain_planner_mod.plan_chains(chain_input)
            chain_items = [chain_planner_mod.synthesize_chain_finding(c) for c in chains]
            self.results["attack_chains"] = chain_items
            if chain_items:
                top = chain_items[0]
                self._emit("FINDING", self.phase.value,
                           f"Attack-chain planner composed {len(chain_items)} exploit path(s); "
                           f"top: {top['title']} ({top['severity']}, {top['confidence']}).",
                           rationale="Individual findings were chained into higher-impact, attacker-style kill chains.")
        except Exception as exc:  # noqa: BLE001 — planning must never block finalize
            self._log(f"  Chain planning skipped: {exc}")

        # WAF discipline: record which endpoints were blocked during testing so
        # the report states the coverage gap. A blocked probe is inconclusive,
        # never evidence that an endpoint is safe.
        waf_coverage: dict[str, Any] = {}
        try:
            waf_coverage = waf_mod.waf_coverage_summary(self.recorder.entries)
            self.results["waf_coverage"] = waf_coverage
            if waf_coverage.get("blocked_requests"):
                self._emit("OBSERVATION", self.phase.value,
                           waf_mod.synthesize_coverage_note(waf_coverage),
                           rationale="Blocked tests must not be reported as negative results.")
        except Exception as exc:  # noqa: BLE001
            self._log(f"  WAF coverage summary skipped: {exc}")

        self.results["assessment"] = {
            "findings": findings_list,
            "counts": counts,
            "confidence_counts": conf,
            "total": len(findings_list),
            "status_counts": hist["status_counts"],
            "resolved": hist["resolved"],
            "scope_dropped": dropped,
            "validation": validation_summary,
            "attack_chains": chain_items,
            "waf_coverage": waf_coverage,
        }
        # New findings spawn bounded background subagents (deterministic without AI).
        try:
            new_findings = [f for f in findings_list if f.get("status") == "new"]
            spawned = subagents_mod.MANAGER.spawn_for_findings(
                new_findings, project_id=self.project_id or 0, scan_id=self.scan_id,
                target=self.target.value, ai_cfg=self.analysis_cfg, max_agents=8,
            )
            if spawned:
                self._emit("DECISION", self.phase.value,
                           f"Spawned {len(spawned)} subagent(s) to verify and report new finding(s).",
                           rationale="Each new bug gets a focused evidence and report workstream.")
        except Exception as exc:  # noqa: BLE001
            self._log(f"  Subagent spawn skipped: {exc}")

    @staticmethod
    def _is_reportable_dast_candidate(cand: dict[str, Any]) -> bool:
        """Require confirmed web behavior and enough evidence to reproduce it."""
        if not isinstance(cand, dict):
            return False
        if cand.get("state") != "confirmed" or cand.get("confidence") != "confirmed":
            return False
        endpoint = str(cand.get("endpoint") or "").strip()
        parsed = urlparse(endpoint)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return False
        for key in ("validation_method", "evidence", "request_evidence", "response_evidence"):
            if not str(cand.get(key) or "").strip():
                return False
        steps = cand.get("reproduction_steps")
        return isinstance(steps, list) and len([x for x in steps if str(x).strip()]) >= 2

    def _persist_scan(self) -> None:
        if self.scan_id is None or not self.persist_scan:
            return
        try:
            a = self.results.get("assessment") or {}
            summary = f"autonomous:{self.profile} · {a.get('total', 0)} findings · {self.recorder.count()} reqs"
            store.finish_scan(self.scan_id, self.status, self.results, summary)
        except Exception as exc:  # noqa: BLE001
            self._log(f"Could not persist autonomous scan: {exc}", "warn")
