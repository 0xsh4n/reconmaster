"""Generate nuclei templates from JS-analyzer secret findings, for re-validation.

For each JS URL that leaked secrets we emit ONE nuclei HTTP template that GETs
the file and regex-matches each exposed secret *type*. The template carries the
type's **detection pattern**, never the secret value itself, so the YAML is safe
to save and share (no secret ever lands on disk or in the UI download).

Run one with:  nuclei -u <source-url> -t <template>.yaml   (or -t on the dir)

Pure stdlib — the YAML is emitted directly so there's no PyYAML dependency.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from .jsanalyzer import PATTERN_BY_TYPE, SEVERITY_RANK

_NUCLEI_SEVERITIES = {"critical", "high", "medium", "low", "info"}


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-") or "secret"


def _sq(s: str) -> str:
    """Single-quoted YAML scalar (literal — good for regex). ' is doubled."""
    return "'" + s.replace("'", "''") + "'"


def _dq(s: str) -> str:
    """Double-quoted YAML scalar for free text (url / description)."""
    s = s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").replace("\r", " ")
    return '"' + s + '"'


def _max_severity(secrets: list[dict]) -> str:
    best = "info"
    for s in secrets:
        sev = s.get("severity", "medium")
        if SEVERITY_RANK.get(sev, 2) > SEVERITY_RANK.get(best, 0):
            best = sev
    return best if best in _NUCLEI_SEVERITIES else "medium"


def _types_at(secrets: list[dict]) -> list[str]:
    """Distinct, template-able secret types for a URL (skip low-signal generic)."""
    out, seen = [], set()
    for s in secrets:
        t = s.get("type")
        if (t and t in PATTERN_BY_TYPE and t not in seen
                and not t.startswith("Generic")):
            seen.add(t)
            out.append(t)
    return out


def template_yaml(url: str, secrets: list[dict]) -> str | None:
    """Build the nuclei template YAML (text) for one URL, or None if nothing
    template-able was found there."""
    types = _types_at(secrets)
    if not types:
        return None
    sev = _max_severity(secrets)
    h = hashlib.sha1(url.encode("utf-8")).hexdigest()[:10]
    lines = [
        f"id: reconmaster-js-secret-{h}",
        "info:",
        "  name: Secret material exposed in JavaScript",
        "  author: reconmaster",
        f"  severity: {sev}",
        "  tags: exposure,secret,js,reconmaster",
        f"  description: {_dq('Re-validates secret types exposed in a JS file: ' + ', '.join(types))}",
        "  metadata:",
        f"    source-url: {_dq(url)}",
        "http:",
        "  - method: GET",
        "    path:",
        '      - "{{BaseURL}}"',
        "    matchers-condition: or",
        "    matchers:",
    ]
    for t in types:
        lines += [
            "      - type: regex",
            f"        name: {_slug(t)}",
            "        part: body",
            "        regex:",
            f"          - {_sq(PATTERN_BY_TYPE[t])}",
        ]
    return "\n".join(lines) + "\n"


def generate(secrets: list[dict]) -> list[dict]:
    """Group secret findings by URL and build one template per URL.

    Returns [{id, target, severity, types, yaml}], highest severity first.
    """
    by_url: dict[str, list[dict]] = {}
    for s in secrets or []:
        u = s.get("url") or ""
        if u:
            by_url.setdefault(u, []).append(s)

    out: list[dict] = []
    for url, group in by_url.items():
        yaml = template_yaml(url, group)
        if not yaml:
            continue
        types = _types_at(group)
        out.append({
            "id": f"reconmaster-js-secret-{hashlib.sha1(url.encode()).hexdigest()[:10]}",
            "target": url,
            "severity": _max_severity(group),
            "types": types,
            "yaml": yaml,
        })
    out.sort(key=lambda t: -SEVERITY_RANK.get(t["severity"], 0))
    return out


def write_templates(templates: list[dict], dest_dir: str | Path) -> list[str]:
    """Write each template's YAML to dest_dir/<id>.yaml. Returns the paths."""
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    paths = []
    for t in templates:
        p = dest / f"{t['id']}.yaml"
        p.write_text(t["yaml"], encoding="utf-8")
        paths.append(str(p))
    return paths
