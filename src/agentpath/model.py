# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Pedro Sordo Martínez
"""Audit Knowledge Graph data model.

The model follows the description in AgentLens (arXiv:2611.34380, Sec. III-B):
component nodes, dependency edges, weakness annotations <entity, category, detail>
and guardrails <entity, mechanism, rule>. This is an independent implementation.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

SCHEMA = "agentpath/graph/1"
LEGACY_SCHEMAS = ("agent-audit-kg/graph/1",)  # files written by 0.1.x
EDGE_KINDS = ("invocation", "data_flow", "control_flow")
ROLES = ("entry", "critical")
NODE_TYPES = ("llm_interface", "tool_wrapper", "memory_op", "other")

# Project-default severity heuristic on a 0-10 scale (NOT CVSS). Overridable per weakness.
DEFAULT_SEVERITY: dict[str, float] = {
    "CWE-20": 5.0,
    "CWE-22": 7.0,
    "CWE-78": 9.0,
    "CWE-79": 4.0,
    "CWE-89": 8.0,
    "CWE-94": 9.0,
    "CWE-95": 9.0,
    "CWE-200": 5.0,
    "CWE-269": 7.0,
    "CWE-284": 6.0,
    "CWE-287": 7.0,
    "CWE-319": 5.0,
    "CWE-502": 8.0,
    "CWE-693": 6.0,
    "CWE-918": 7.0,
    "CWE-1427": 7.0,
}
FALLBACK_SEVERITY = 5.0
LOW_CONFIDENCE = ("ambiguous", "typed-override", "typed-factory")  # over-approximated edge resolutions (opt-in)

_CWE_RE = re.compile(r"^cwe-?(\d+)$", re.IGNORECASE)


class GraphError(ValueError):
    """Raised when a graph (or graph file) is structurally invalid."""


def normalize_category(category: str) -> str:
    """Normalise 'cwe918' / 'CWE-918' to 'CWE-918'; leave other categories untouched."""
    category = category.strip()
    m = _CWE_RE.match(category)
    return f"CWE-{m.group(1)}" if m else category


@dataclass
class Node:
    entity: str
    type: str = "other"
    roles: list[str] = field(default_factory=list)
    attrs: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity": self.entity,
            "type": self.type,
            "roles": sorted(set(self.roles)),
            "attrs": self.attrs,
        }


@dataclass
class Edge:
    src: str
    dst: str
    kind: str = "invocation"
    resolution: str = ""

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"src": self.src, "dst": self.dst, "kind": self.kind}
        if self.resolution:
            d["resolution"] = self.resolution
        return d


@dataclass
class Weakness:
    entity: str
    category: str
    detail: str = ""
    severity: float | None = None

    @property
    def effective_severity(self) -> float:
        if self.severity is not None:
            return float(self.severity)
        return DEFAULT_SEVERITY.get(self.category, FALLBACK_SEVERITY)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "entity": self.entity,
            "category": self.category,
            "detail": self.detail,
        }
        if self.severity is not None:
            d["severity"] = self.severity
        return d


@dataclass
class Guardrail:
    entity: str
    mechanism: str
    rule: str

    def to_dict(self) -> dict[str, Any]:
        return {"entity": self.entity, "mechanism": self.mechanism, "rule": self.rule}


@dataclass
class Graph:
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    weaknesses: list[Weakness] = field(default_factory=list)
    guardrails: list[Guardrail] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)

    # -- queries ---------------------------------------------------------
    def entries(self) -> list[str]:
        return sorted(e for e, n in self.nodes.items() if "entry" in n.roles)

    def criticals(self) -> list[str]:
        return sorted(e for e, n in self.nodes.items() if "critical" in n.roles)

    def adjacency(self, kinds: Iterable[str] | None = None) -> dict[str, list[str]]:
        allowed = set(kinds) if kinds is not None else set(EDGE_KINDS)
        adj: dict[str, set[str]] = {}
        for e in self.edges:
            if e.kind in allowed and e.src != e.dst:
                adj.setdefault(e.src, set()).add(e.dst)
        return {k: sorted(v) for k, v in adj.items()}

    def edge_resolution(self, src: str, dst: str) -> str:
        """How the hop src->dst was established. If parallel edges exist, any firm (non low-confidence) resolution wins."""
        res = sorted({e.resolution for e in self.edges if e.src == src and e.dst == dst})
        firm = [r for r in res if r not in LOW_CONFIDENCE]
        if firm:
            return firm[0]
        for low in ("typed-factory", "typed-override", "ambiguous"):  # strongest low-confidence label first
            if low in res:
                return low
        return ""

    def weaknesses_of(self, entity: str) -> list[Weakness]:
        return [w for w in self.weaknesses if w.entity == entity]

    def guardrails_of(self, entity: str) -> list[Guardrail]:
        return [g for g in self.guardrails if g.entity == entity]

    # -- validation ------------------------------------------------------
    def validate(self) -> None:
        for ent, node in self.nodes.items():
            if ent != node.entity:
                raise GraphError(f"node key {ent!r} does not match entity {node.entity!r}")
            if node.type not in NODE_TYPES:
                raise GraphError(f"node {ent!r}: unknown type {node.type!r} (allowed: {NODE_TYPES})")
            for r in node.roles:
                if r not in ROLES:
                    raise GraphError(f"node {ent!r}: unknown role {r!r} (allowed: {ROLES})")
        for e in self.edges:
            if e.kind not in EDGE_KINDS:
                raise GraphError(f"edge {e.src!r}->{e.dst!r}: unknown kind {e.kind!r}")
            for end in (e.src, e.dst):
                if end not in self.nodes:
                    raise GraphError(f"edge references unknown node {end!r}")
        for w in self.weaknesses:
            if w.entity not in self.nodes:
                raise GraphError(f"weakness references unknown node {w.entity!r}")
            if not w.category:
                raise GraphError(f"weakness on {w.entity!r} has an empty category")
            if w.severity is not None and not (0.0 <= float(w.severity) <= 10.0):
                raise GraphError(f"weakness {w.category} on {w.entity!r}: severity must be within 0..10")
        for g in self.guardrails:
            if g.entity not in self.nodes:
                raise GraphError(f"guardrail references unknown node {g.entity!r}")

    # -- (de)serialisation ----------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        edges = sorted({(e.src, e.dst, e.kind, e.resolution) for e in self.edges})
        wk = sorted(
            {(w.entity, w.category, w.detail, w.severity) for w in self.weaknesses},
            key=lambda t: (t[0], t[1], t[2], -1.0 if t[3] is None else t[3]),
        )
        gr = sorted({(g.entity, g.mechanism, g.rule) for g in self.guardrails})
        return {
            "schema": SCHEMA,
            "meta": self.meta,
            "nodes": [self.nodes[k].to_dict() for k in sorted(self.nodes)],
            "edges": [Edge(*t).to_dict() for t in edges],
            "weaknesses": [Weakness(*t).to_dict() for t in wk],
            "guardrails": [Guardrail(*t).to_dict() for t in gr],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Graph":
        if not isinstance(data, dict):
            raise GraphError("graph must be a JSON object")
        schema = data.get("schema", SCHEMA)
        if schema != SCHEMA and schema not in LEGACY_SCHEMAS:
            raise GraphError(f"unsupported graph schema {schema!r}; expected {SCHEMA!r}")
        g = cls(meta=dict(data.get("meta", {})))
        try:
            for nd in data.get("nodes", []):
                n = Node(
                    entity=nd["entity"],
                    type=nd.get("type", "other"),
                    roles=list(nd.get("roles", [])),
                    attrs=dict(nd.get("attrs", {})),
                )
                if n.entity in g.nodes:
                    raise GraphError(f"duplicate node {n.entity!r}")
                g.nodes[n.entity] = n
            for ed in data.get("edges", []):
                g.edges.append(
                    Edge(ed["src"], ed["dst"], ed.get("kind", "invocation"), ed.get("resolution", ""))
                )
            for wd in data.get("weaknesses", []):
                g.weaknesses.append(
                    Weakness(
                        wd["entity"],
                        normalize_category(wd["category"]),
                        wd.get("detail", ""),
                        wd.get("severity"),
                    )
                )
            for gd in data.get("guardrails", []):
                g.guardrails.append(Guardrail(gd["entity"], gd["mechanism"], gd["rule"]))
        except KeyError as exc:
            raise GraphError(f"missing required field {exc.args[0]!r}") from None
        g.validate()
        return g
