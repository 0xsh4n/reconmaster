"""CVSS 4.0 scoring with category-based baseline metric profiles.

Vectors are initial category heuristics and need review against finding evidence.
Numeric scores use the CVSS v4 scorer rather than a local approximation.
"""

from __future__ import annotations

try:
    from cvss import CVSS4
except ImportError:  # Keep report generation available if optional deps are not installed yet.
    CVSS4 = None


# (category_substring_lower) -> (AV, AC, AT, PR, UI, VC, VI, VA, SC, SI, SA)
_PROFILES: list[tuple[str, dict[str, str]]] = [
    ("sql injection", {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N",
                       "VC": "H", "VI": "H", "VA": "N", "SC": "N", "SI": "N", "SA": "N"}),
    ("cross-site scripting", {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "P",
                              "VC": "N", "VI": "N", "VA": "N", "SC": "L", "SI": "L", "SA": "N"}),
    ("xss", {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "P",
             "VC": "N", "VI": "N", "VA": "N", "SC": "L", "SI": "L", "SA": "N"}),
    ("ssrf", {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N",
              "VC": "L", "VI": "N", "VA": "N", "SC": "H", "SI": "L", "SA": "N"}),
    ("path traversal", {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N",
                        "VC": "H", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"}),
    ("lfi", {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N",
             "VC": "H", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"}),
    ("idor", {"AV": "N", "AC": "L", "AT": "N", "PR": "L", "UI": "N",
              "VC": "H", "VI": "L", "VA": "N", "SC": "N", "SI": "N", "SA": "N"}),
    ("authorization", {"AV": "N", "AC": "L", "AT": "N", "PR": "L", "UI": "N",
                       "VC": "H", "VI": "L", "VA": "N", "SC": "N", "SI": "N", "SA": "N"}),
    ("cors", {"AV": "N", "AC": "L", "AT": "P", "PR": "N", "UI": "A",
              "VC": "H", "VI": "L", "VA": "N", "SC": "N", "SI": "N", "SA": "N"}),
    ("sensitive file", {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N",
                        "VC": "H", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"}),
    ("exposed secret", {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N",
                        "VC": "H", "VI": "L", "VA": "N", "SC": "N", "SI": "N", "SA": "N"}),
    ("exposed service", {"AV": "N", "AC": "L", "AT": "P", "PR": "N", "UI": "N",
                         "VC": "L", "VI": "L", "VA": "N", "SC": "N", "SI": "N", "SA": "N"}),
    ("tls", {"AV": "N", "AC": "H", "AT": "P", "PR": "N", "UI": "N",
             "VC": "L", "VI": "L", "VA": "N", "SC": "N", "SI": "N", "SA": "N"}),
    ("cookie", {"AV": "N", "AC": "H", "AT": "P", "PR": "N", "UI": "P",
                "VC": "L", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"}),
    ("security headers", {"AV": "N", "AC": "H", "AT": "P", "PR": "N", "UI": "P",
                          "VC": "N", "VI": "L", "VA": "N", "SC": "N", "SI": "N", "SA": "N"}),
    ("open redirect", {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "A",
                       "VC": "N", "VI": "N", "VA": "N", "SC": "L", "SI": "L", "SA": "N"}),
]

def format_vector(metrics: dict[str, str]) -> str:
    order = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")
    return "CVSS:4.0/" + "/".join(f"{k}:{metrics.get(k, 'N')}" for k in order)


def score_finding(finding: dict) -> dict:
    """Calculate a CVSS v4 score for a category-based baseline metric profile.

    Metric selection is a conservative category heuristic and should be reviewed
    against the specific evidence. Numeric scoring uses the CVSS v4 implementation.
    """
    sev = (finding.get("severity") or "info").lower()
    if sev == "info":
        return {"version": "4.0", "score": None, "vector": "", "rating": "Informational"}

    cat = f"{finding.get('category', '')} {finding.get('title', '')}".lower()
    metrics = None
    for key, prof in _PROFILES:
        if key in cat:
            metrics = dict(prof)
            break
    if metrics is None:
        if sev == "critical":
            metrics = {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N",
                       "VC": "H", "VI": "H", "VA": "H", "SC": "N", "SI": "N", "SA": "N"}
        elif sev == "high":
            metrics = {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N",
                       "VC": "H", "VI": "L", "VA": "N", "SC": "N", "SI": "N", "SA": "N"}
        elif sev == "medium":
            metrics = {"AV": "N", "AC": "L", "AT": "P", "PR": "N", "UI": "P",
                       "VC": "L", "VI": "L", "VA": "N", "SC": "N", "SI": "N", "SA": "N"}
        else:
            metrics = {"AV": "N", "AC": "H", "AT": "P", "PR": "N", "UI": "P",
                       "VC": "L", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"}

    vector = format_vector(metrics)
    if CVSS4 is None:
        return {"version": "4.0", "score": None, "vector": vector,
                "rating": "Scorer unavailable", "source": "category-profile"}
    try:
        scorer = CVSS4(vector)
        score = scorer.scores()[0]
        rating = scorer.severities()[0]
    except Exception:  # noqa: BLE001 - malformed vectors should not break reporting.
        return {"version": "4.0", "score": None, "vector": vector,
                "rating": "Invalid vector", "source": "category-profile"}
    return {
        "version": "4.0",
        "score": float(score),
        "vector": vector,
        "rating": rating,
        "source": "category-profile",
    }
