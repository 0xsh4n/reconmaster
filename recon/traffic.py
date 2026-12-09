"""HTTP traffic capture.

A :class:`TrafficRecorder` hands out a ``requests.Session`` whose response hook
logs every HTTP request/response the scanner makes — method, URL, status,
timing, sizes, key headers — so the UI can show a Burp-style "HTTP history".
Raw-socket work (DNS, port scan, TLS handshake) isn't HTTP and is surfaced in
the event log instead.
"""

from __future__ import annotations

import threading
from datetime import datetime

import requests

from .utils import DEFAULT_UA


class TrafficRecorder:
    def __init__(self, cap: int = 2000):
        self._entries: list[dict] = []
        self._lock = threading.RLock()
        self._cap = cap
        self._seq = 0

    # -- the session every HTTP-making module should use -------------------
    def session(self, verify: bool = True) -> requests.Session:
        s = requests.Session()
        s.verify = verify
        s.headers.update({"User-Agent": DEFAULT_UA})
        s.hooks["response"].append(self._hook)
        return s

    def _hook(self, resp, *args, **kwargs):
        # Fires once per response (including each redirect hop).
        try:
            req = resp.request
            with self._lock:
                if len(self._entries) >= self._cap:
                    return
                self._seq += 1
                self._entries.append({
                    "n": self._seq,
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "method": req.method,
                    "url": req.url,
                    "status": resp.status_code,
                    "reason": resp.reason,
                    "ms": int(resp.elapsed.total_seconds() * 1000),
                    "req_bytes": len(req.body or b"") if req.body else 0,
                    # Do not access resp.content here: doing so eagerly drains
                    # streamed probe responses and defeats stream=True callers.
                    "resp_bytes": int(resp.headers.get("Content-Length") or 0),
                    "content_type": (resp.headers.get("Content-Type") or "").split(";")[0],
                    "server": resp.headers.get("Server") or "",
                    "redirect": resp.is_redirect,
                })
        except Exception:  # pragma: no cover - never let logging break a scan
            pass

    # -- manual record for a request that never got a response -------------
    def record_error(self, method: str, url: str, error: str):
        with self._lock:
            self._seq += 1
            self._entries.append({
                "n": self._seq,
                "time": datetime.now().strftime("%H:%M:%S"),
                "method": method, "url": url, "status": None,
                "reason": "ERROR", "ms": None, "req_bytes": 0, "resp_bytes": 0,
                "content_type": "", "server": "", "redirect": False,
                "error": error[:200],
            })

    @property
    def entries(self) -> list[dict]:
        with self._lock:
            return list(self._entries)

    def count(self) -> int:
        with self._lock:
            return len(self._entries)
