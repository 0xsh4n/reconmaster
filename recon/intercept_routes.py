"""Authenticated mitmproxy flow ingestion for autonomous assessments."""

from __future__ import annotations

import hmac
from typing import Any

from flask import jsonify, request

from .intercept import InterceptStore, Interceptor


def register_intercept_routes(app, state: dict[str, Any]) -> None:
    state.setdefault("intercept_store", InterceptStore())
    state.setdefault("interceptor", Interceptor(app.config.get("PORT", 7878)))
    state.setdefault("intercept_token", "")
    state.setdefault("intercept_scope", None)

    @app.post("/api/intercept/ingest")
    def intercept_ingest():
        expected = state.get("intercept_token") or ""
        supplied = request.headers.get("X-Bountrex-Token", "")
        if not expected or not supplied or not hmac.compare_digest(expected, supplied):
            return jsonify(error="Invalid ingestion token."), 403
        flow = request.get_json(force=True, silent=True) or {}
        result = state["intercept_store"].ingest(flow, scope=state.get("intercept_scope"))
        return jsonify(result), 200 if result.get("ok") else 202

    @app.get("/api/intercept/status")
    def intercept_status():
        return jsonify(proxy=state["interceptor"].status(),
                       stats=state["intercept_store"].stats())

    @app.get("/api/intercept/flows")
    def intercept_flows():
        limit = min(500, max(1, request.args.get("limit", 100, type=int)))
        return jsonify(flows=state["intercept_store"].flows(limit=limit),
                       dropped=state["intercept_store"].dropped(limit=limit))
