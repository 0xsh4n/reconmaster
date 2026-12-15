"""mitmproxy addon: forward captured flows to the Bountrex app.

Run by :class:`recon.intercept.Interceptor` via ``mitmdump -s``. It deliberately
uses only the Python standard library so it works inside the toolbox container's
mitmproxy environment without importing the recon package.

Configuration (environment variables set by the launcher):

  * ``BOUNTREX_INGEST_URL``   – full URL of ``/api/intercept/ingest``
  * ``BOUNTREX_INGEST_TOKEN`` – shared token expected by the ingest endpoint

Flows are queued and posted by a daemon thread so a slow or stopped app can never
stall the browser. Bodies are truncated; request credentials are redacted.
"""

from __future__ import annotations

import json
import os
import queue
import threading
import time
import urllib.error
import urllib.request

INGEST_URL = os.environ.get("BOUNTREX_INGEST_URL", "")
TOKEN = os.environ.get("BOUNTREX_INGEST_TOKEN", "")
BODY_LIMIT = 16_384
QUEUE = queue.Queue(maxsize=3000)
_DROP = {"count": 0}


def _post(payload: dict) -> None:
    if not INGEST_URL:
        return
    data = json.dumps(payload, default=str).encode("utf-8")
    req = urllib.request.Request(
        INGEST_URL, data=data, method="POST",
        headers={"Content-Type": "application/json",
                 "X-Bountrex-Token": TOKEN},
    )
    try:
        with urllib.request.urlopen(req, timeout=4) as resp:
            resp.read(2048)
    except (urllib.error.URLError, TimeoutError, OSError):
        pass


def _worker() -> None:
    while True:
        payload = QUEUE.get()
        try:
            _post(payload)
        except Exception:
            pass
        finally:
            QUEUE.task_done()


threading.Thread(target=_worker, name="bountrex-ingest", daemon=True).start()


def _text_preview(resp) -> tuple[str, str]:
    ctype = (resp.headers.get("content-type") or "").split(";")[0].strip().lower()
    if not (ctype.startswith("text/") or ctype in (
            "application/json", "application/javascript", "application/xml",
            "application/xhtml+xml", "image/svg+xml")):
        return ctype, ""
    try:
        raw = resp.content[:BODY_LIMIT]
        return ctype, raw.decode("utf-8", "replace")
    except Exception:
        return ctype, ""


def _redacted(headers) -> dict:
    out = {}
    for key in ("authorization", "cookie", "proxy-authorization", "x-api-key"):
        value = headers.get(key)
        if value:
            out[key] = "[redacted]"
    return out


class BountrexAddon:
    def response(self, flow) -> None:
        try:
            request = flow.request
            response = flow.response
            if response is None:
                return
            url = request.pretty_url
            if "/api/intercept/ingest" in url:
                return
            ctype, body = _text_preview(response)
            headers = {str(k).lower(): str(v) for k, v in response.headers.items()}
            req_headers = {str(k).lower(): str(v) for k, v in request.headers.items()}
            req_headers.update(_redacted(request.headers))
            try:
                started = float(request.timestamp_start or 0)
                ended = float(response.timestamp_end or 0)
                ms = int(max(0.0, ended - started) * 1000) if ended and started else None
            except Exception:
                ms = None
            payload = {
                "source": "mitmproxy",
                "method": request.method,
                "url": url,
                "scheme": request.scheme,
                "host": request.host,
                "status": response.status_code,
                "reason": response.reason,
                "ms": ms,
                "size": len(response.content or b""),
                "content_type": ctype,
                "req_headers": req_headers,
                "resp_headers": headers,
                "set_cookie": response.headers.get_all("set-cookie") or [],
                "resp_body_preview": body,
                "captured": time.strftime("%Y-%m-%d %H:%M:%S"),
            }
            try:
                QUEUE.put_nowait(payload)
            except queue.Full:
                _DROP["count"] += 1
        except Exception:
            # Never let an addon error break the proxy.
            pass
