"""Evidence-backed attack-surface relationship graph.

Entities:
    domain, subdomain, ip, cidr, port, service, technology, url,
    api_endpoint, js_file, parameter, vuln_candidate, validated_finding

Every node and directed edge MUST carry an explicit ``evidence`` reference
from actual tool/module output. Edges are never inferred merely from naming
similarity.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


ENTITY_TYPES = frozenset({
    "domain",
    "subdomain",
    "ip",
    "cidr",
    "port",
    "service",
    "technology",
    "url",
    "api_endpoint",
    "js_file",
    "parameter",
    "vuln_candidate",
    "validated_finding",
})

EDGE_TYPES = frozenset({
    "contains",
    "resolves_to",
    "exposes_port",
    "runs_service",
    "serves_http",
    "uses_tech",
    "has_url",
    "exposes_api",
    "loads_js",
    "accepts_param",
    "has_candidate",
    "confirmed_as",
})


@dataclass
class AttackSurfaceGraph:
    """Directed, evidence-backed graph of discovered assets and signals."""

    nodes: dict[str, dict[str, Any]] = field(default_factory=dict)
    edges: list[dict[str, Any]] = field(default_factory=list)
    _edge_keys: set[tuple[str, str, str]] = field(default_factory=set)

    @staticmethod
    def node_id(kind: str, key: str) -> str:
        return f"{kind}:{key}"

    def add_node(
        self,
        kind: str,
        key: str,
        *,
        label: str = "",
        evidence: str = "",
        meta: dict[str, Any] | None = None,
    ) -> str:
        if kind not in ENTITY_TYPES:
            raise ValueError(f"Unsupported entity type: {kind}")
        if not evidence:
            raise ValueError(f"Evidence required to add graph node {kind}:{key}")
        nid = self.node_id(kind, key)
        existing = self.nodes.get(nid)
        if existing:
            if meta:
                existing.setdefault("meta", {}).update(meta)
            if evidence not in existing["evidence"]:
                existing["evidence"].append(evidence)
            return nid
        self.nodes[nid] = {
            "id": nid,
            "kind": kind,
            "key": key,
            "label": label or key,
            "evidence": [evidence],
            "meta": dict(meta or {}),
        }
        return nid

    def add_edge(
        self,
        src_id: str,
        rel: str,
        dst_id: str,
        *,
        evidence: str,
    ) -> None:
        if rel not in EDGE_TYPES:
            raise ValueError(f"Unsupported edge type: {rel}")
        if not evidence:
            raise ValueError(f"Evidence required for edge {src_id} -[{rel}]-> {dst_id}")
        if src_id not in self.nodes or dst_id not in self.nodes:
            return
        k = (src_id, rel, dst_id)
        if k in self._edge_keys:
            return
        self._edge_keys.add(k)
        self.edges.append({
            "src": src_id,
            "rel": rel,
            "dst": dst_id,
            "evidence": evidence,
        })

    def nodes_of(self, kind: str) -> list[dict[str, Any]]:
        return [n for n in self.nodes.values() if n["kind"] == kind]

    def outgoing(self, src_id: str, rel: str | None = None) -> list[dict[str, Any]]:
        out = []
        for e in self.edges:
            if e["src"] == src_id and (rel is None or e["rel"] == rel):
                node = self.nodes.get(e["dst"])
                if node:
                    out.append(node)
        return out

    def incoming(self, dst_id: str, rel: str | None = None) -> list[dict[str, Any]]:
        out = []
        for e in self.edges:
            if e["dst"] == dst_id and (rel is None or e["rel"] == rel):
                node = self.nodes.get(e["src"])
                if node:
                    out.append(node)
        return out

    def unprobed_http_ports(self) -> list[dict[str, Any]]:
        """Return open HTTP-like port nodes that do not yet link to a served HTTP URL."""
        http_ports = {80, 443, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 3000, 5000}
        out = []
        for pnode in self.nodes_of("port"):
            meta = pnode.get("meta") or {}
            port_num = meta.get("port")
            svc = (meta.get("service") or "").lower()
            if port_num in http_ports or "http" in svc:
                if not self.outgoing(pnode["id"], "serves_http"):
                    out.append(pnode)
        return out

    def summary(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for n in self.nodes.values():
            counts[n["kind"]] = counts.get(n["kind"], 0) + 1
        return {
            "total_nodes": len(self.nodes),
            "total_edges": len(self.edges),
            "entity_counts": counts,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": list(self.nodes.values()),
            "edges": list(self.edges),
            "summary": self.summary(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "AttackSurfaceGraph":
        g = cls()
        if not data:
            return g
        for n in data.get("nodes") or []:
            nid = n.get("id")
            if nid and n.get("kind") in ENTITY_TYPES:
                g.nodes[nid] = {
                    "id": nid,
                    "kind": n["kind"],
                    "key": n.get("key", nid),
                    "label": n.get("label", n.get("key", nid)),
                    "evidence": list(n.get("evidence") or ["persisted"]),
                    "meta": dict(n.get("meta") or {}),
                }
        for e in data.get("edges") or []:
            src, rel, dst = e.get("src"), e.get("rel"), e.get("dst")
            if src in g.nodes and dst in g.nodes and rel in EDGE_TYPES:
                k = (src, rel, dst)
                if k not in g._edge_keys:
                    g._edge_keys.add(k)
                    g.edges.append({
                        "src": src,
                        "rel": rel,
                        "dst": dst,
                        "evidence": e.get("evidence", "persisted"),
                    })
        return g
