"""Multi-identity object-level authorization testing (IDOR / BOLA).

Scanners test *requests*; this module tests *authorization of objects* — the
single highest-value class in modern bug bounty and the gap the engine's
single-identity oracles cannot reach. It is the pure, dependency-light core for
the engine's ``authz_idor`` capability: the engine injects real HTTP (one
authenticated session per authorized test identity, plus an anonymous control)
and everything here is deterministic string/decision logic, so it is unit-
testable fully offline.

What it does:

* **harvest** ID-bearing object references from URLs the scan already saw
  (``/users/123``, ``/orders/<uuid>``, ``?account=...``) and classify each as
  numeric / uuid / objectid / hashid;
* **replay** the same object reference under a *different* identity, or under a
  *mutated* id, by rebuilding the URL deterministically;
* **decide**, from response summaries alone, whether a cross-identity access is
  a **confirmed** broken-object-level-authorization finding (identity B pulled
  back identity A's object that an anonymous control could **not** reach), a
  **probable** one, correctly **protected**, or simply **public**;
* **synthesize** the finding dict the engine folds into its candidate set.

The "two accounts + an anonymous control" differential is what keeps this low
false-positive: a finding requires A's object to be private (anon is blocked)
**and** B to receive A's content — not B's own object, and not a public page.
"""

from __future__ import annotations

import re
from typing import Any, Iterable
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

__all__ = [
    "classify_id", "extract_refs", "refs_from_urls", "prioritize",
    "mutate_value", "apply_value", "summarize", "similar",
    "decide_cross_access", "decide_enumeration", "synthesize_finding",
]

# ── identifier classification ───────────────────────────────────────────────
_UUID_RX = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_OBJECTID_RX = re.compile(r"^[0-9a-f]{24}$", re.I)
_NUM_RX = re.compile(r"^\d{1,12}$")
_HASHID_RX = re.compile(r"^[A-Za-z0-9_-]{8,64}$")

# Path segments that are route *names*, never object ids (avoid false refs).
_STOPWORDS = frozenset((
    "api", "v1", "v2", "v3", "rest", "graphql", "static", "assets", "public",
    "health", "status", "login", "logout", "signin", "signup", "register",
))


def classify_id(value: str) -> str | None:
    """Return the id *kind* for a URL segment/param value, or None if it is not
    object-id-like. Opaque words (``profile``, ``settings``) return None."""
    v = (value or "").strip()
    if not v or v.lower() in _STOPWORDS:
        return None
    if _UUID_RX.match(v):
        return "uuid"
    if _OBJECTID_RX.match(v):
        return "objectid"
    if _NUM_RX.match(v):
        return "numeric"
    # A hashid must carry a digit, else it is just a word (e.g. "dashboard").
    if _HASHID_RX.match(v) and any(c.isdigit() for c in v) and any(c.isalpha() for c in v):
        return "hashid"
    return None


def _templ_path(segs: list[str], i: int) -> str:
    parts = list(segs)
    parts[i] = "{id}"
    return "/".join(parts)


def extract_refs(url: str) -> list[dict[str, Any]]:
    """Pull every ID-bearing object reference out of one URL.

    Each ref is ``{url, locus (path|query), key (segment index or param name),
    value, kind, template}`` — enough to rebuild the URL with a different id."""
    out: list[dict[str, Any]] = []
    try:
        pr = urlsplit(url)
    except Exception:  # noqa: BLE001
        return out
    if not pr.scheme.startswith("http"):
        return out
    segs = pr.path.split("/")
    for i, seg in enumerate(segs):
        kind = classify_id(seg)
        if kind:
            out.append({"url": url, "locus": "path", "key": i, "value": seg,
                        "kind": kind, "template": _templ_path(segs, i)})
    try:
        q = parse_qs(pr.query, keep_blank_values=False)
    except Exception:  # noqa: BLE001
        q = {}
    for k, vals in q.items():
        for val in vals:
            kind = classify_id(val)
            if kind:
                out.append({"url": url, "locus": "query", "key": k, "value": val,
                            "kind": kind, "template": f"{pr.path}?{k}={{id}}"})
    return out


def refs_from_urls(urls: Iterable[str], *, in_scope=lambda u: True,
                   limit: int = 25, per_template: int = 3) -> list[dict[str, Any]]:
    """Harvest, de-duplicate and prioritize refs across many URLs."""
    seen: set[tuple] = set()
    refs: list[dict[str, Any]] = []
    for u in urls or []:
        if not isinstance(u, str) or not u.strip():
            continue
        try:
            if not in_scope(u):
                continue
        except Exception:  # noqa: BLE001
            continue
        for r in extract_refs(u):
            k = (r["template"], str(r["value"]), r["locus"], str(r["key"]))
            if k in seen:
                continue
            seen.add(k)
            refs.append(r)
    return prioritize(refs, limit=limit, per_template=per_template)


_KIND_RANK = {"uuid": 0, "objectid": 0, "hashid": 1, "numeric": 2, "opaque": 3}


def prioritize(refs: list[dict[str, Any]], *, limit: int = 25,
               per_template: int = 3) -> list[dict[str, Any]]:
    """Unguessable ids first, path over query, capped per endpoint template."""
    ordered = sorted(refs, key=lambda r: (_KIND_RANK.get(r.get("kind"), 9),
                                          0 if r.get("locus") == "path" else 1))
    out: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    for r in ordered:
        t = str(r.get("template", ""))
        if counts.get(t, 0) >= per_template:
            continue
        counts[t] = counts.get(t, 0) + 1
        out.append(r)
        if len(out) >= limit:
            break
    return out


def mutate_value(value: str, kind: str) -> list[str]:
    """Neighbouring ids to probe when only one identity is available.

    Only numeric ids are enumerable deterministically — guessing a uuid/hashid
    neighbour is noise, so those return nothing."""
    if kind == "numeric":
        try:
            n = int(value)
        except (TypeError, ValueError):
            return []
        return [str(d) for d in (n - 1, n + 1, n + 2) if d >= 0 and d != n]
    return []


def apply_value(ref: dict[str, Any], new_value: Any) -> str:
    """Rebuild the ref's URL with ``new_value`` substituted at its locus."""
    pr = urlsplit(ref.get("url", ""))
    if ref.get("locus") == "path":
        segs = pr.path.split("/")
        idx = ref.get("key")
        if not isinstance(idx, int) or idx < 0 or idx >= len(segs):
            return ref.get("url", "")
        segs[idx] = str(new_value)
        return urlunsplit((pr.scheme, pr.netloc, "/".join(segs), pr.query, pr.fragment))
    q = parse_qs(pr.query, keep_blank_values=True)
    q[str(ref.get("key"))] = [str(new_value)]
    return urlunsplit((pr.scheme, pr.netloc, pr.path, urlencode(q, doseq=True), pr.fragment))


# ── response differential ───────────────────────────────────────────────────
MIN_BODY = 16
TH_CONFIRM = 0.85
TH_PROBABLE = 0.6


def summarize(status: int, body: str, content_type: str = "") -> dict[str, Any]:
    """A lightweight, comparable response summary (no raw body retained whole)."""
    body = body or ""
    sample = re.sub(r"\s+", " ", body).strip()[:2000]
    return {"status": int(status or 0), "length": len(body), "sample": sample,
            "ctype": (content_type or "").split(";")[0].strip().lower()}


def similar(a: dict | None, b: dict | None) -> float:
    """0..1 content similarity of two response summaries (char-8-gram Jaccard
    blended with length ratio, so whitespace-free JSON compares correctly)."""
    if not a or not b:
        return 0.0
    sa, sb = a.get("sample") or "", b.get("sample") or ""
    la, lb = a.get("length", len(sa)), b.get("length", len(sb))
    lr = (min(la, lb) / max(la, lb)) if max(la, lb) else 1.0
    if not sa and not sb:
        return round(lr, 4)
    k = 8
    if len(sa) < k or len(sb) < k:
        base = 1.0 if sa == sb else 0.0
        return round(0.7 * base + 0.3 * lr, 4)
    A = {sa[i:i + k] for i in range(len(sa) - k + 1)}
    B = {sb[i:i + k] for i in range(len(sb) - k + 1)}
    union = A | B
    jac = (len(A & B) / len(union)) if union else 0.0
    return round(0.7 * jac + 0.3 * lr, 4)


def decide_cross_access(owner: dict | None, control: dict | None,
                        cross: dict | None) -> dict[str, Any]:
    """Two-account + anon-control verdict.

    ``owner``  = identity A fetching A's own object (the private baseline),
    ``control``= anonymous fetching the same object (is it protected?),
    ``cross``  = identity B fetching A's object.
    """
    if not owner or owner.get("status") != 200 or owner.get("length", 0) < MIN_BODY:
        return {"verdict": "inconclusive", "similarity": 0.0,
                "reason": "No private owner baseline (first identity did not get a 200 body for the object)."}
    if control is not None:
        cs = control.get("status")
        if cs == 200 and similar(owner, control) >= TH_PROBABLE:
            return {"verdict": "public", "similarity": similar(owner, control),
                    "reason": f"Anonymous request returned the same object (HTTP {cs}); the data is public, not access-controlled."}
        control_note = f"anonymous got HTTP {cs}"
    else:
        control_note = "no anonymous control captured"
    if not cross or cross.get("status") != 200:
        st = cross.get("status") if cross else "n/a"
        return {"verdict": "protected", "similarity": 0.0,
                "reason": f"Second identity was correctly denied (HTTP {st})."}
    sim = similar(owner, cross)
    if sim >= TH_CONFIRM:
        verdict = "confirmed" if control is not None else "probable"
        return {"verdict": verdict, "similarity": sim,
                "reason": (f"Second identity retrieved the first identity's protected object "
                           f"({control_note}); responses are {int(sim * 100)}% identical.")}
    if sim >= TH_PROBABLE:
        return {"verdict": "probable", "similarity": sim,
                "reason": (f"Second identity received a closely matching object "
                           f"({int(sim * 100)}% match, {control_note}); likely cross-account access.")}
    return {"verdict": "protected", "similarity": sim,
            "reason": f"Second identity got HTTP 200 but different content ({int(sim * 100)}% match) — likely its own object."}


def decide_enumeration(owner_self: dict | None, control_neighbor: dict | None,
                       neighbor: dict | None) -> dict[str, Any]:
    """Single-identity id-enumeration verdict: can identity A read a *neighbour*
    object id that an anonymous user cannot? Lower confidence than two-account."""
    if not owner_self or owner_self.get("status") != 200 or owner_self.get("length", 0) < MIN_BODY:
        return {"verdict": "inconclusive", "similarity": 0.0, "reason": "No owner baseline."}
    if not neighbor or neighbor.get("status") != 200 or neighbor.get("length", 0) < MIN_BODY:
        st = neighbor.get("status") if neighbor else "n/a"
        return {"verdict": "protected", "similarity": 0.0,
                "reason": f"Neighbouring id was not accessible (HTTP {st})."}
    if (control_neighbor is not None and control_neighbor.get("status") == 200
            and similar(neighbor, control_neighbor) >= TH_PROBABLE):
        return {"verdict": "public", "similarity": 0.0,
                "reason": "The neighbouring object is public (anonymous users can read it too)."}
    shape = similar(owner_self, neighbor)
    if shape >= 0.98:
        return {"verdict": "protected", "similarity": shape,
                "reason": "Neighbour returned the same object as the owner (server likely pins to the session's own record)."}
    if 0.30 <= shape < 0.98:
        return {"verdict": "probable", "similarity": shape,
                "reason": (f"Changing the id returned a different but structurally similar record "
                           f"({int(shape * 100)}% match) that an anonymous user cannot read — object ids appear enumerable.")}
    return {"verdict": "inconclusive", "similarity": shape,
            "reason": f"Neighbour response too dissimilar ({int(shape * 100)}%) to judge."}


# ── finding synthesis ───────────────────────────────────────────────────────
def _mutating(method: str) -> bool:
    return str(method or "GET").upper() in ("POST", "PUT", "PATCH", "DELETE")


def synthesize_finding(ref: dict[str, Any], verdict: dict[str, Any], *,
                       owner_label: str = "identity A", cross_label: str = "identity B",
                       method: str = "GET", mode: str = "cross") -> dict[str, Any]:
    """Build the finding dict the engine folds into its candidate set. The engine
    fills ``response_evidence`` with redacted bodies after the fact."""
    v = verdict.get("verdict")
    confirmed = v == "confirmed"
    sev = ("critical" if (confirmed and _mutating(method))
           else "high" if v in ("confirmed", "probable") else "medium")
    url = ref.get("url", "")
    tmpl = ref.get("template") or url
    if mode == "cross":
        title = f"IDOR / broken object-level authorization on {tmpl}"
        req_ev = f"{str(method).upper()} {url} as {cross_label} (object owned by {owner_label})"
        steps = [
            f"Authenticate as {owner_label} and open {url}; confirm it returns {owner_label}'s own private object.",
            f"Authenticate as {cross_label} (a different, same-privilege account) and send {str(method).upper()} {url}.",
            f"Observe that {cross_label} receives {owner_label}'s object — {verdict.get('reason', '')}",
        ]
    else:
        title = f"Enumerable object reference (IDOR) on {tmpl}"
        req_ev = f"{str(method).upper()} {url} as {owner_label}, iterating the '{ref.get('key')}' id"
        steps = [
            f"Authenticate as {owner_label} and note your own object id in {tmpl}.",
            f"Change the id to a neighbouring value and send {str(method).upper()} {url}.",
            f"Observe another account's record is returned — {verdict.get('reason', '')}",
        ]
    return {
        "category": "Broken access control",
        "title": title[:180],
        "url": url, "endpoint": url, "method": str(method).upper(),
        "parameter": (ref.get("key") if ref.get("locus") == "query" else ""),
        "severity": sev,
        "confidence": "confirmed" if confirmed else "needs-validation",
        "validation_method": ("multi-identity object-level differential"
                              if mode == "cross" else "object-id enumeration differential"),
        "evidence": verdict.get("reason", ""),
        "request_evidence": req_ev,
        "response_evidence": "",
        "reproduction_steps": steps,
        "description": ("An object is returned to a principal that does not own it: the server "
                        "authenticates the request but does not authorize access to the specific "
                        "object (BOLA / IDOR)."),
        "remediation": ("Enforce per-object ownership checks server-side on every request, not just "
                        "authentication. Deny object access by default and prefer unguessable identifiers."),
        "source": "authz_idor",
        "idor_kind": ref.get("kind"),
        "idor_similarity": verdict.get("similarity"),
        "wstg": "WSTG-ATHZ-04",
        "cwe": "CWE-639",
    }
