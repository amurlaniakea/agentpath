# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Pedro Sordo Martínez
"""User-supplied annotations: entry/critical marking, weaknesses and guardrails.

Entities may be exact qualified names or fnmatch patterns (e.g. ``agent.handlers.*``).
"""
from __future__ import annotations

import fnmatch
import json
from pathlib import Path
from typing import Any

from .model import EDGE_KINDS, Edge, Graph, Guardrail, Weakness, normalize_category

_ALLOWED_KEYS = {"schema", "entries", "critical", "edges", "weaknesses", "guardrails"}
ANNOTATIONS_SCHEMA = "agentpath/annotations/1"
LEGACY_ANNOTATIONS_SCHEMAS = ("agent-audit-kg/annotations/1",)


class AnnotationError(ValueError):
    """Raised for malformed annotations or (in strict mode) unknown entities."""


def load_annotations(path: str | Path) -> dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise AnnotationError(f"{path}: invalid JSON ({exc})") from None
    if not isinstance(data, dict):
        raise AnnotationError(f"{path}: annotations must be a JSON object")
    return data


def _match(graph: Graph, pattern: str) -> list[str]:
    if pattern in graph.nodes:
        return [pattern]
    return sorted(e for e in graph.nodes if fnmatch.fnmatchcase(e, pattern))


def apply_annotations(graph: Graph, ann: dict[str, Any], *, strict: bool = True) -> list[str]:
    """Apply annotations in place. Returns a list of warnings (non-strict mode)."""
    unknown = set(ann) - _ALLOWED_KEYS
    if unknown:
        raise AnnotationError(f"unknown annotation keys: {sorted(unknown)} (allowed: {sorted(_ALLOWED_KEYS)})")
    if ann.get("schema", ANNOTATIONS_SCHEMA) not in (ANNOTATIONS_SCHEMA, *LEGACY_ANNOTATIONS_SCHEMAS):
        raise AnnotationError(f"unsupported annotations schema {ann.get('schema')!r}")

    warnings: list[str] = []

    def resolve(pattern: str, where: str) -> list[str]:
        if not isinstance(pattern, str) or not pattern:
            raise AnnotationError(f"{where}: entity must be a non-empty string")
        found = _match(graph, pattern)
        if not found:
            msg = f"{where}: no node matches {pattern!r}"
            if strict:
                raise AnnotationError(msg)
            warnings.append(msg)
        return found

    for role_key, role in (("entries", "entry"), ("critical", "critical")):
        items = ann.get(role_key, [])
        if not isinstance(items, list):
            raise AnnotationError(f"{role_key!r} must be a list")
        for pat in items:
            for ent in resolve(pat, role_key):
                node = graph.nodes[ent]
                if role not in node.roles:
                    node.roles.append(role)

    # Manual edges bridge calls the static builder cannot resolve (factories, dynamic dispatch, callbacks).
    for i, e in enumerate(ann.get("edges", [])):
        if not isinstance(e, dict) or not {"src", "dst"} <= set(e):
            raise AnnotationError(f"edges[{i}]: 'src' and 'dst' are required")
        kind = e.get("kind", "invocation")
        if kind not in EDGE_KINDS:
            raise AnnotationError(f"edges[{i}]: unknown kind {kind!r} (allowed: {EDGE_KINDS})")
        missing = [x for x in (e["src"], e["dst"]) if x not in graph.nodes]
        if missing:
            msg = f"edges[{i}]: unknown node(s) {missing} (edges need exact qualified names, no patterns)"
            if strict:
                raise AnnotationError(msg)
            warnings.append(msg)
            continue
        new_e = Edge(e["src"], e["dst"], kind, "annotated")
        if not any((x.src, x.dst, x.kind) == (new_e.src, new_e.dst, new_e.kind) for x in graph.edges):
            graph.edges.append(new_e)

    for i, w in enumerate(ann.get("weaknesses", [])):
        if not isinstance(w, dict) or "entity" not in w or "category" not in w:
            raise AnnotationError(f"weaknesses[{i}]: 'entity' and 'category' are required")
        sev = w.get("severity")
        if sev is not None and not (isinstance(sev, (int, float)) and 0 <= sev <= 10):
            raise AnnotationError(f"weaknesses[{i}]: severity must be a number within 0..10")
        for ent in resolve(w["entity"], f"weaknesses[{i}]"):
            new = Weakness(ent, normalize_category(str(w["category"])), str(w.get("detail", "")), sev)
            if not any(
                (x.entity, x.category, x.detail) == (new.entity, new.category, new.detail)
                for x in graph.weaknesses
            ):
                graph.weaknesses.append(new)

    for i, g in enumerate(ann.get("guardrails", [])):
        if not isinstance(g, dict) or not {"entity", "mechanism", "rule"} <= set(g):
            raise AnnotationError(f"guardrails[{i}]: 'entity', 'mechanism' and 'rule' are required")
        for ent in resolve(g["entity"], f"guardrails[{i}]"):
            new_g = Guardrail(ent, str(g["mechanism"]), str(g["rule"]))
            if new_g not in graph.guardrails:
                graph.guardrails.append(new_g)

    graph.validate()
    return warnings
