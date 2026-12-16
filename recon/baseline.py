"""Structured baseline-vs-probe comparison for safe differential validation.

Confirmation is only trustworthy when an anomalous response is compared against
a control. A finding that reflects a marker, returns a server error, or responds
slowly means little on its own — but *introduced by the probe and absent from a
benign baseline* is a real differential signal. This module turns a
``(baseline response, probe response)`` pair into one normalized dict (status,
length and timing deltas, and whether a marker was introduced) and derives a
conservative ``confirmed`` flag from it, so trivial dynamic-content jitter is
not mistaken for a vulnerability.

It is pure and stdlib-only (it does not import ``requests``): callers pass
response-like objects exposing ``.status_code`` / ``.text``, or raw values, so
every comparison is testable without a network. For checks whose differential
happens inside another module (e.g. ``recon/sqli.py``'s boolean/time
comparison), :func:`from_method` produces an honest descriptor baseline without
re-running anything. Nothing here raises on malformed input.
"""

from __future__ import annotations

from typing import Any

# A length change counts as "significant" only past BOTH thresholds, so trivial
# dynamic-content jitter (timestamps, CSRF tokens, nonces) is not read as signal.
MIN_LEN_DELTA = 48            # absolute byte delta
MIN_LEN_RATIO = 0.25         # |1 - probe_len / baseline_len|
# A timing differential (time-based blind SQLi, etc.) needs a clear gap.
MIN_TIME_DELTA_MS = 3000.0

# Validation-method / technique phrases meaning the check ran its own baseline
# comparison; used only by from_method, when no responses were captured here.
_DIFFERENTIAL_SIGNALS = (
    "differential", "baseline", "boolean", "time-based", "time based", "time",
    "blind", "soft-404", "soft404", "origin reflection", "comparison",
    "compared", "diff", "control request", "absent at baseline",
)


def _len(body: Any) -> int:
    try:
        return len(body or "")
    except Exception:
        return 0


def _body(resp: Any) -> str:
    """Best-effort response body as text, duck-typing a requests.Response."""
    if resp is None:
        return ""
    if isinstance(resp, str):
        return resp
    txt = getattr(resp, "text", None)
    if txt is not None:
        try:
            return str(txt)
        except Exception:
            return ""
    return ""


def _status(resp: Any) -> int | None:
    sc = getattr(resp, "status_code", None)
    if sc is None and isinstance(resp, int):
        sc = resp
    try:
        return int(sc) if sc is not None else None
    except Exception:
        return None


def _summary(kind: str, confirmed: bool, b_status: Any, p_status: Any,
             status_changed: bool, len_delta: int, marker: str,
             marker_introduced: bool, time_delta: float | None,
             time_significant: bool) -> str:
    bits: list[str] = []
    if b_status is not None or p_status is not None:
        arrow = f"{b_status}→{p_status}" if status_changed else f"{p_status}"
        bits.append(f"status {arrow}")
    if len_delta:
        bits.append(f"len {'+' if len_delta > 0 else ''}{len_delta}B")
    if marker and marker_introduced:
        short = marker if len(marker) <= 40 else marker[:37] + "..."
        bits.append(f"marker '{short}' introduced by probe, absent at baseline")
    if time_delta is not None and time_significant:
        bits.append(f"+{time_delta:.0f}ms over baseline")
    head = "Differential confirmed" if confirmed else "No baseline differential"
    tail = (" · " + ", ".join(bits)) if bits else ""
    if kind:
        head = f"{head} ({kind})"
    return head + tail


def _method_summary(validation_method: str, technique: str, confirmed: bool) -> str:
    label = technique or validation_method or "validation routine"
    if confirmed:
        return f"Differential performed inside {label} (responses not captured here)."
    return f"No baseline comparison recorded for {label}."


def compare(*, baseline_status: Any = None, probe_status: Any = None,
            baseline_body: Any = "", probe_body: Any = "", marker: str = "",
            kind: str = "", technique: str = "",
            baseline_ms: float | None = None, probe_ms: float | None = None,
            note: str = "") -> dict[str, Any]:
    """Compare a baseline and a probe observation into one normalized dict.

    ``confirmed`` is conservative: a marker the probe introduced (present in the
    probe, absent at baseline) is the strongest signal; otherwise a clear timing
    gap, or a status change paired with a real body-size change. A lone length
    wobble is never enough.
    """
    b_body = baseline_body if isinstance(baseline_body, str) else _body(baseline_body)
    p_body = probe_body if isinstance(probe_body, str) else _body(probe_body)
    b_len, p_len = _len(b_body), _len(p_body)
    len_delta = p_len - b_len
    len_ratio = abs(1.0 - (p_len / b_len)) if b_len else (1.0 if p_len else 0.0)

    try:
        status_changed = (baseline_status is not None and probe_status is not None
                          and int(baseline_status) != int(probe_status))
    except Exception:
        status_changed = False

    marker = str(marker or "")
    marker_in_baseline = bool(marker) and marker in b_body
    marker_in_probe = bool(marker) and marker in p_body
    marker_introduced = marker_in_probe and not marker_in_baseline

    time_delta: float | None = None
    if baseline_ms is not None and probe_ms is not None:
        try:
            time_delta = round(float(probe_ms) - float(baseline_ms), 1)
        except Exception:
            time_delta = None

    len_significant = abs(len_delta) >= MIN_LEN_DELTA and len_ratio >= MIN_LEN_RATIO
    time_significant = time_delta is not None and time_delta >= MIN_TIME_DELTA_MS
    confirmed = bool(marker_introduced or time_significant
                     or (status_changed and len_significant))

    return {
        "captured": True,
        "kind": str(kind or ""),
        "technique": str(technique or ""),
        "baseline_status": baseline_status,
        "probe_status": probe_status,
        "status_changed": status_changed,
        "baseline_len": b_len,
        "probe_len": p_len,
        "length_delta": len_delta,
        "length_ratio": round(len_ratio, 3),
        "length_significant": len_significant,
        "marker": marker[:120],
        "marker_in_baseline": marker_in_baseline,
        "marker_in_probe": marker_in_probe,
        "marker_introduced": marker_introduced,
        "time_delta_ms": time_delta,
        "time_significant": time_significant,
        "confirmed": confirmed,
        "summary": _summary(str(kind or ""), confirmed, baseline_status,
                            probe_status, status_changed, len_delta, marker,
                            marker_introduced, time_delta, time_significant),
        "note": str(note or ""),
    }


def compare_responses(baseline_resp: Any, probe_resp: Any, *, marker: str = "",
                      kind: str = "", technique: str = "",
                      baseline_ms: float | None = None,
                      probe_ms: float | None = None,
                      note: str = "") -> dict[str, Any]:
    """Compare two response-like objects (``.status_code`` / ``.text``)."""
    return compare(
        baseline_status=_status(baseline_resp), probe_status=_status(probe_resp),
        baseline_body=_body(baseline_resp), probe_body=_body(probe_resp),
        marker=marker, kind=kind, technique=technique,
        baseline_ms=baseline_ms, probe_ms=probe_ms, note=note)


def from_method(validation_method: str, technique: str = "", *,
                note: str = "", confirmed: bool | None = None) -> dict[str, Any]:
    """Descriptor baseline for a check whose differential ran in another module.

    No responses are captured here; ``confirmed`` is inferred from the method /
    technique text unless given explicitly. ``captured`` is False so the UI and
    summary can distinguish a described baseline from a measured one.
    """
    blob = f"{validation_method} {technique}".lower()
    inferred = any(sig in blob for sig in _DIFFERENTIAL_SIGNALS)
    conf = inferred if confirmed is None else bool(confirmed)
    tech = str(technique or "")
    default_note = ("Differential performed by the validation routine; responses "
                    "not captured in this layer." if inferred else "")
    return {
        "captured": False,
        "kind": "differential",
        "technique": tech,
        "confirmed": conf,
        "marker_introduced": False,
        "summary": _method_summary(str(validation_method or ""), tech, conf),
        "note": str(note or default_note),
    }
