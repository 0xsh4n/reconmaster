"""Score engine findings against a target's ground-truth bug list.

Pure and dependency-free (stdlib only), so it is unit-testable offline with a
synthetic findings fixture — no Docker, no model, no engine import. The harness
feeds it real findings; ``_selftest.py`` feeds it a fixture.

Definitions
-----------
For each planted bug we ask: did the engine *find* it, and did it *prove* it?

* **found**  — at least one engine finding matches the bug (category class +
  endpoint token).
* **proven** — a matching finding is *confirmed* (``state == "confirmed"`` or
  ``confidence == "confirmed"``), i.e. backed by a deterministic oracle rather
  than flagged for manual review.
* **missed** — no matching finding.

A **false positive** is a confirmed *vuln-claim* finding that matches no planted
bug. Recon/enumeration findings (ports, dns, crawl, …) are not vuln claims and
never count as false positives.

North-star metrics (computed over the baseline-reachable subset *and* the full
set, so progress is visible before auth/browser phases land):

* ``proven_ratio`` = proven ÷ planted
* ``fp_rate``      = false_positives ÷ (false_positives + proven)
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

_DEFAULT_PORTS = {"http": 80, "https": 443}

# Categories the engine emits that represent an *actionable vulnerability claim*
# (as opposed to recon/inventory output). Only these can be false positives, and
# only these are matched against planted bugs.
_VULN_CLAIM_CATEGORIES = {
    "sql injection", "cross-site scripting", "path traversal",
    "api security", "information disclosure", "exposed secret",
    "sensitive file", "directory listing", "cors", "cors misconfiguration",
    "security headers", "security misconfiguration", "cookie security",
    "open redirect", "outdated software", "exposed service", "vuln",
}

# The access-control / authz family. Planted bugs declare these under the
# "API security" umbrella, but the synthesis model labels a confirmed finding
# with its own free text ("Broken Access Control", "BOLA", "IDOR", …). All of
# these are the same class, so a BOLA finding credits an "API security" bug.
_ACCESS_CONTROL = {
    "api security", "broken access control", "access control",
    "broken object level authorization", "bola",
    "broken function level authorization", "bfla",
    "broken object property level authorization", "bopla",
    "idor", "insecure direct object reference", "insecure direct object references",
    "mass assignment", "privilege escalation",
    "authorization", "broken authentication", "broken user authentication",
}

# Equivalence classes: a planted bug's declared category matches an engine
# finding's category if they fall in the same class. Keeps the matcher robust to
# the engine's synonymous labels (e.g. "CORS" vs "CORS misconfiguration") and to
# the fact that authz/IDOR findings surface under the "API security" umbrella.
_CATEGORY_CLASSES: list[set[str]] = [
    {"sql injection"},
    {"cross-site scripting"},
    {"path traversal"},
    _ACCESS_CONTROL,
    {"information disclosure", "exposed secret", "sensitive file",
     "directory listing", "exposed service"},
    {"security headers", "security misconfiguration", "cookie security",
     "cors", "cors misconfiguration", "open redirect", "outdated software"},
]

# Substring markers that route a model's free-text category into the
# access-control class even when the exact string is not enumerated above
# (e.g. "Broken Access Control (BOLA)", "IDOR on /api/employees",
# "Authz bypass"). The endpoint token in ``_matches`` remains the discriminator
# that keeps two different access-control bugs from matching each other.
_ACCESS_CONTROL_MARKERS = (
    "access control", "bola", "bfla", "bopla", "idor",
    "object level authorization", "function level authorization",
    "object property level authorization", "insecure direct object",
    "mass assignment", "privilege escal", "broken auth",
    "authz", "unauthorized access",
)


def _is_access_control(category: str) -> bool:
    c = _norm(category)
    return c in _ACCESS_CONTROL or any(m in c for m in _ACCESS_CONTROL_MARKERS)


def _norm(text: Any) -> str:
    return (str(text or "")).strip().lower()


# --------------------------------------------------------------------------- #
# Authority (host:port) scoping — keeps a neighbour-port target's finding from
# crediting THIS target's bug. In the Docker lab every target is on 127.0.0.1
# and differs only by port; the engine scopes by HOST, so an agent can wander to
# a neighbour port and "find" another target's bug. Endpoint tokens are PATHS,
# so without an authority check a :8082 finding matches a :8081 planted bug.
# --------------------------------------------------------------------------- #
def _authority_norm(text: Any) -> str:
    """Normalize a URL/endpoint to ``host`` or ``host:port`` (lowercased, scheme
    default port applied). Returns "" when no host is present (a bare path)."""
    s = (str(text or "")).strip()
    if not s:
        return ""
    scheme = ""
    if "://" in s:
        scheme = s.split("://", 1)[0].lower()
    else:
        if s.startswith("/"):
            return ""              # path only — no authority
        s = "//" + s               # let urlsplit read the netloc
    parts = urlsplit(s)
    host = (parts.hostname or "").lower()
    if not host:
        return ""
    try:
        port = parts.port
    except ValueError:
        port = None
    if port is None and scheme:
        port = _DEFAULT_PORTS.get(scheme)
    return f"{host}:{port}" if port else host


def authority_of(finding: dict) -> str:
    """The host[:port] a finding points at (from url / endpoint / asset), or ""."""
    for key in ("url", "endpoint", "asset"):
        a = _authority_norm(finding.get(key))
        if a:
            return a
    return ""


def _on_target(finding_authority: str, target_authority: str) -> bool:
    """Whether a finding belongs to the target under score.

    * no finding authority (a bare path / authority-less claim) → on-target
      (cannot disambiguate; it is scored under the run it came from);
    * exact host:port match → on-target;
    * host-only finding authority on the SAME host → on-target (port unknown,
      give the benefit of the doubt);
    * an explicit host:port (or host) that differs → OFF-target (the fix: a
      neighbour-port or foreign-host finding no longer credits this bug)."""
    fa = finding_authority
    if not fa:
        return True
    if fa == target_authority:
        return True
    f_host = fa.split(":", 1)[0]
    t_host = target_authority.split(":", 1)[0]
    if ":" not in fa and f_host == t_host:
        return True
    return False


def _class_of(category: str) -> frozenset[str]:
    """Return the equivalence class containing ``category`` (singleton if none)."""
    c = _norm(category)
    for cls in _CATEGORY_CLASSES:
        if c in cls:
            return frozenset(cls)
    if _is_access_control(c):
        return frozenset(_ACCESS_CONTROL)
    return frozenset({c})


def _finding_haystack(finding: dict) -> str:
    """Concatenated lowercase text a bug's endpoint tokens are matched against."""
    parts = [
        finding.get("endpoint"), finding.get("asset"), finding.get("url"),
        finding.get("parameter"), finding.get("title"),
    ]
    return " ".join(_norm(p) for p in parts if p)


def is_vuln_claim(finding: dict) -> bool:
    c = _norm(finding.get("category"))
    if c in _VULN_CLAIM_CATEGORIES:
        return True
    # Any category that resolves into a known vulnerability class — including an
    # access-control finding the model named in free text — is an actionable
    # claim, not recon. So an uncredited confirmed authz finding counts as an
    # honest false positive instead of being silently dropped.
    return any(c in cls for cls in _CATEGORY_CLASSES) or _is_access_control(c)


def is_confirmed(finding: dict) -> bool:
    """A finding the engine stands behind (oracle-proven), not 'needs review'."""
    state = _norm(finding.get("state"))
    conf = _norm(finding.get("confidence"))
    if state == "false_positive":
        return False
    if state == "confirmed":
        return True
    # Findings with no explicit state: treat an explicit 'confirmed' confidence
    # as proof; everything else is a lead, not proof.
    if not state and conf == "confirmed":
        return True
    return False


def _matches(bug: dict, finding: dict) -> bool:
    """True if ``finding`` plausibly corresponds to planted ``bug``."""
    if _norm(bug.get("category")) not in _class_of(finding.get("category")):
        return False
    tokens = [_norm(t) for t in (bug.get("endpoint_match") or []) if _norm(t)]
    if not tokens:
        return True  # category-only match (e.g. missing security headers)
    hay = _finding_haystack(finding)
    return any(tok in hay for tok in tokens)


def score_target(target: str, ground_truth: dict, findings: list[dict],
                 *, authority: str | None = None) -> dict[str, Any]:
    """Score one target's findings against its ground-truth bug list.

    ``authority`` is the target's base URL (host[:port]); when given, findings
    that explicitly point at a DIFFERENT authority (a neighbour port or foreign
    host the agent wandered onto) are excluded from both matching and the
    false-positive count, and reported under ``off_target`` instead. With no
    ``authority`` (single-origin targets, or the offline fixture) every finding
    is scored, so behaviour is unchanged."""
    bugs = ground_truth.get("bugs") or []
    all_findings = findings or []

    target_authority = _authority_norm(authority) if authority else ""
    findings, off_target = [], []
    if target_authority:
        for f in all_findings:
            (findings if _on_target(authority_of(f), target_authority) else off_target).append(f)
    else:
        findings = list(all_findings)

    # Which findings matched at least one bug — the complement (among vuln
    # claims that are confirmed) are the false positives.
    matched_finding_ids: set[int] = set()
    bug_rows: list[dict[str, Any]] = []

    for bug in bugs:
        hits = [f for i, f in enumerate(findings) if _matches(bug, f)]
        for i, f in enumerate(findings):
            if _matches(bug, f):
                matched_finding_ids.add(i)
        found = len(hits) > 0
        proven = any(is_confirmed(f) for f in hits)
        bug_rows.append({
            "id": bug.get("id"),
            "name": bug.get("name"),
            "wstg": bug.get("wstg"), "cwe": bug.get("cwe"),
            "category": bug.get("category"),
            "baseline_expected": bool(bug.get("baseline_expected")),
            "auth_required": bool(bug.get("auth_required")),
            "detectable_by": bug.get("detectable_by") or [],
            "status": "proven" if proven else ("found" if found else "missed"),
            "match_count": len(hits),
        })

    false_positives = [
        {"category": f.get("category"), "title": f.get("title"),
         "endpoint": f.get("endpoint") or f.get("asset")}
        for i, f in enumerate(findings)
        if i not in matched_finding_ids and is_vuln_claim(f) and is_confirmed(f)
    ]

    planted = len(bug_rows)
    found = sum(1 for b in bug_rows if b["status"] in ("found", "proven"))
    proven = sum(1 for b in bug_rows if b["status"] == "proven")
    reachable = [b for b in bug_rows if b["baseline_expected"]]
    reachable_proven = sum(1 for b in reachable if b["status"] == "proven")
    fp = len(false_positives)

    return {
        "target": target,
        "surface": ground_truth.get("surface"),
        "planted": planted,
        "found": found,
        "proven": proven,
        "missed": planted - found,
        "false_positives": fp,
        "reachable_planted": len(reachable),
        "reachable_proven": reachable_proven,
        "proven_ratio": round(proven / planted, 3) if planted else 0.0,
        "reachable_proven_ratio": round(reachable_proven / len(reachable), 3) if reachable else 0.0,
        "fp_rate": round(fp / (fp + proven), 3) if (fp + proven) else 0.0,
        "bugs": bug_rows,
        "false_positive_detail": false_positives,
        "findings_total": len(all_findings),
        "findings_scored": len(findings),
        "off_target": len(off_target),
        "off_target_detail": [
            {"authority": authority_of(f), "category": f.get("category"),
             "title": f.get("title"), "endpoint": f.get("endpoint") or f.get("url") or f.get("asset")}
            for f in off_target
        ][:25],
    }


def aggregate(target_scores: list[dict]) -> dict[str, Any]:
    """Roll per-target scores into lab-wide totals + the north-star metrics."""
    planted = sum(t["planted"] for t in target_scores)
    found = sum(t["found"] for t in target_scores)
    proven = sum(t["proven"] for t in target_scores)
    fp = sum(t["false_positives"] for t in target_scores)
    reach_planted = sum(t["reachable_planted"] for t in target_scores)
    reach_proven = sum(t["reachable_proven"] for t in target_scores)
    errored = [t["target"] for t in target_scores if t.get("error")]
    return {
        "targets": len(target_scores),
        "targets_errored": errored,
        "planted": planted,
        "found": found,
        "proven": proven,
        "missed": planted - found,
        "false_positives": fp,
        "reachable_planted": reach_planted,
        "reachable_proven": reach_proven,
        "north_star": {
            "proven_ratio": round(proven / planted, 3) if planted else 0.0,
            "reachable_proven_ratio": round(reach_proven / reach_planted, 3) if reach_planted else 0.0,
            "fp_rate": round(fp / (fp + proven), 3) if (fp + proven) else 0.0,
        },
    }


def build_scorecard(target_scores: list[dict], *, generated: str,
                    meta: dict | None = None) -> dict[str, Any]:
    return {
        "generated": generated,
        "meta": meta or {},
        "summary": aggregate(target_scores),
        "targets": {t["target"]: t for t in target_scores},
    }


# --------------------------------------------------------------------------- #
# Regression diff vs the previous scorecard.
# --------------------------------------------------------------------------- #
def diff_scorecards(previous: dict | None, current: dict) -> dict[str, Any]:
    """Compare two scorecards and surface what moved — the regression gate.

    Returns per-bug transitions (newly proven/found, regressions) and the delta
    on the north-star metrics. ``previous`` may be ``None`` (first run).
    """
    if not previous:
        return {"baseline": True, "note": "no previous scorecard — this run is the baseline",
                "regressions": [], "improvements": [], "metric_delta": {}}

    prev_targets = previous.get("targets", {})
    cur_targets = current.get("targets", {})
    improvements: list[dict] = []
    regressions: list[dict] = []
    _rank = {"missed": 0, "found": 1, "proven": 2}

    for name, cur in cur_targets.items():
        prev = prev_targets.get(name)
        prev_bugs = {b["id"]: b["status"] for b in (prev or {}).get("bugs", [])}
        for b in cur.get("bugs", []):
            old = prev_bugs.get(b["id"])
            new = b["status"]
            if old is None or old == new:
                continue
            row = {"target": name, "bug": b["id"], "name": b.get("name"),
                   "from": old, "to": new}
            if _rank[new] > _rank[old]:
                improvements.append(row)
            else:
                regressions.append(row)
        # false-positive movement
        pfp = (prev or {}).get("false_positives", 0)
        cfp = cur.get("false_positives", 0)
        if cfp > pfp:
            regressions.append({"target": name, "bug": "(false positives)",
                                "from": pfp, "to": cfp})
        elif cfp < pfp:
            improvements.append({"target": name, "bug": "(false positives)",
                                 "from": pfp, "to": cfp})

    pm = previous.get("summary", {}).get("north_star", {})
    cm = current.get("summary", {}).get("north_star", {})
    metric_delta = {
        k: {"from": pm.get(k), "to": cm.get(k),
            "delta": round((cm.get(k) or 0) - (pm.get(k) or 0), 3)}
        for k in ("proven_ratio", "reachable_proven_ratio", "fp_rate")
    }
    return {"baseline": False, "improvements": improvements,
            "regressions": regressions, "metric_delta": metric_delta}
