"""Read-only HackerOne and Bugcrowd engagement-scope importers.

Scope is fetched from the platform API on preview and again on scan start. The
browser never supplies an authoritative asset list.
"""
from __future__ import annotations

import re
import ipaddress
from urllib.parse import urlparse
from urllib.parse import quote

import requests

from . import appsettings

UA = "Bountrex-ScopeImporter/1.0"
H1_API = "https://api.hackerone.com/v1"
BC_US = "https://hacker-api.bugcrowd.com/v1"
BC_EU = "https://hacker-api.eu.bugcrowd.net/v1"


class ScopeImportError(ValueError):
    pass


def _fetch(url: str, *, auth=None, headers=None, params=None):
    try:
        response = requests.get(url, auth=auth, headers=headers or {}, params=params,
                                timeout=15, allow_redirects=False)
    except requests.RequestException as exc:
        raise ScopeImportError(f"Could not reach the program scope API ({type(exc).__name__}).") from exc
    if response.status_code != 200:
        raise ScopeImportError(f"Scope API returned HTTP {response.status_code}; verify platform access and credentials.")
    try:
        return response.json()
    except ValueError as exc:
        raise ScopeImportError("Scope API returned invalid JSON.") from exc


def _engagement_url(raw: str) -> tuple[str, str]:
    parsed = urlparse((raw or "").strip())
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ScopeImportError("Enter an HTTPS HackerOne or Bugcrowd engagement URL.")
    host = parsed.hostname.lower().rstrip(".")
    parts = [p for p in parsed.path.split("/") if p]
    if host == "hackerone.com" and parts and parts[0] not in {"users", "directory"}:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", parts[0]):
            raise ScopeImportError("The HackerOne program handle in this URL is invalid.")
        return "hackerone", parts[0]
    if host in {"bugcrowd.com", "www.bugcrowd.com", "eu.bugcrowd.net"}:
        if len(parts) >= 2 and parts[0] == "engagements":
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,150}", parts[1]):
                raise ScopeImportError("The Bugcrowd engagement slug in this URL is invalid.")
            return ("bugcrowd_eu" if host == "eu.bugcrowd.net" else "bugcrowd"), parts[1]
    raise ScopeImportError("URL must be a HackerOne program URL or a Bugcrowd /engagements/<slug> URL.")


def _entry(asset: str, asset_type: str = "", instruction: str = "", eligible=True) -> dict:
    asset = str(asset or "").strip()
    atype = str(asset_type or "").strip()
    scan_target = ""
    supported = False
    if eligible and asset and asset.upper() != "REDACTED":
        candidate = asset
        if candidate.startswith("*."):
            candidate = candidate[2:]
        candidate = candidate.strip()
        # Only valid domain/IP/CIDR/URL entries can seed the existing recon engine.
        try:
            ipaddress.ip_network(candidate, strict=False)
            scan_target, supported = candidate, True
        except ValueError:
            parsed = urlparse(candidate if "://" in candidate else "//" + candidate)
            host = parsed.hostname or ""
            try:
                ipaddress.ip_address(host)
                valid_host = True
            except ValueError:
                valid_host = bool(re.fullmatch(r"(?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+", host))
            if valid_host and (not parsed.scheme or parsed.scheme in ("http", "https")):
                scan_target, supported = candidate, True
    return {"asset": asset, "type": atype, "instruction": str(instruction or ""),
            "eligible": bool(eligible), "supported": supported, "scan_target": scan_target}


def _bugcrowd_items(raw):
    """Walk the API's scope objects and extract target-like fields conservatively."""
    out = []
    def walk(obj):
        if isinstance(obj, dict):
            # Target resources generally expose name and description; accept other
            # documented/forward-compatible identifiers without trusting arbitrary URLs.
            asset = next((obj.get(k) for k in ("asset_identifier", "target", "name", "identifier", "url")
                          if isinstance(obj.get(k), str) and obj.get(k).strip()), "")
            if asset:
                out.append(_entry(asset, obj.get("type") or obj.get("category") or "target",
                                  obj.get("description") or obj.get("instruction") or "", True))
            for value in obj.values():
                if isinstance(value, (dict, list)):
                    walk(value)
        elif isinstance(obj, list):
            for value in obj:
                walk(value)
    walk(raw)
    # Preserve order while dropping exact duplicates from nested API relationships.
    seen, unique = set(), []
    for item in out:
        key = (item["asset"], item["type"], item["instruction"])
        if key not in seen:
            seen.add(key); unique.append(item)
    return unique


def fetch_program_scope(url: str) -> dict:
    platform, slug = _engagement_url(url)
    if platform == "hackerone":
        user, token = appsettings.get_key("hackerone"), appsettings.get_secret("hackerone")
        if not (user and token):
            raise ScopeImportError("Add your HackerOne API username and token in Settings → Integrations first.")
        base = f"{H1_API}/hackers/programs/{quote(slug, safe='_-')}"
        program = _fetch(base, auth=(user, token), headers={"Accept": "application/json", "User-Agent": UA})
        pstate = ((program.get("data") or {}).get("attributes") or {}).get("submission_state")
        if pstate and str(pstate).lower() != "open":
            raise ScopeImportError(f"HackerOne program submissions are {pstate}; refusing to start an assessment.")
        page = 1
        in_scope, out_scope = [], []
        while page <= 100:
            data = _fetch(f"{base}/structured_scopes", auth=(user, token),
                          headers={"Accept": "application/json", "User-Agent": UA},
                          params={"page[number]": page, "page[size]": 100})
            rows = data.get("data") or []
            for row in rows:
                a = row.get("attributes") or {}
                eligible = bool(a.get("eligible_for_submission"))
                item = _entry(a.get("asset_identifier"), a.get("asset_type"), a.get("instruction"), eligible)
                (in_scope if eligible else out_scope).append(item)
            if not (data.get("links") or {}).get("next") or not rows:
                break
            page += 1
        if not in_scope:
            raise ScopeImportError("No eligible HackerOne assets were returned; refusing to start a scan.")
        # These are finding-category exclusions, not host exclusions. Show them as program rules.
        exc = _fetch(f"{base}/scope_exclusions", auth=(user, token),
                     headers={"Accept": "application/json", "User-Agent": UA})
        rules = [" ".join(str(v) for v in (r.get("attributes") or {}).values() if v)
                 for r in exc.get("data", [])]
        name = slug
        updated = None
    else:
        token = appsettings.get_key(platform)
        if not token:
            raise ScopeImportError("Add your Bugcrowd API token in Settings → Integrations first.")
        base = BC_EU if platform == "bugcrowd_eu" else BC_US
        headers = {"Accept": "application/json", "Authorization": token if token.startswith("Token ") else f"Token {token}", "User-Agent": UA}
        found = None
        page = _fetch(f"{base}/engagements", headers=headers)
        for row in page.get("data") or []:
            attrs = row.get("attributes") or {}
            candidates = [attrs.get(k) for k in ("code", "slug", "name")]
            links = row.get("links") or {}
            candidates.extend([links.get("self"), attrs.get("url")])
            if any(isinstance(c, str) and (c.rstrip("/").split("/")[-1].lower() == slug.lower()
                   or re.sub(r"[^a-z0-9]+", "-", c.lower()).strip("-") == slug.lower()) for c in candidates):
                found = row; break
        if not found:
            raise ScopeImportError("That Bugcrowd engagement was not found in your accessible engagements.")
        data = _fetch(f"{base}/engagements/{found['id']}/scope", headers=headers)
        in_scope = _bugcrowd_items(data.get("in_scope") or [])
        out_scope = _bugcrowd_items(data.get("out_of_scope") or [])
        rules = [" · ".join(str(v) for v in item.values() if v) if isinstance(item, dict) else str(item)
                 for item in (data.get("vrt_exclusions") or [])]
        if not in_scope:
            raise ScopeImportError("No in-scope Bugcrowd assets were returned; scope may be unpublished, paused, or redacted.")
        name = ((found.get("attributes") or {}).get("name") or slug)
        updated = data.get("last_updated_at")

    targets = list(dict.fromkeys(x["scan_target"] for x in in_scope if x["supported"] and x["scan_target"]))
    if not targets:
        raise ScopeImportError("The program scope contains no supported web/IP assets. No scan was started.")
    # Entries are stored server-side in the assessment scope and re-applied on resume.
    return {"platform": platform, "slug": slug, "name": name, "url": url,
            "updated_at": updated, "in_scope": in_scope, "out_of_scope": out_scope,
            "rules": rules, "scan_targets": targets}
