# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Pedro Sordo Martínez
"""SARIF 2.1.0 export. Output is deterministic: no timestamps, sorted keys, stable ordering."""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from . import __version__
from .model import Graph
from .paths import DerivationResult, ScoredPath
from .trace import PathObservation, TraceSummary

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
NO_WEAKNESS_RULE = "AGENTPATH-NO-WEAKNESS"
_CWE_RE = re.compile(r"^CWE-(\d+)$")


def _level(sp: ScoredPath) -> str:
    top = max((w.effective_severity for w in sp.weaknesses), default=0.0)
    if top >= 8:
        return "error"
    if top >= 5:
        return "warning"
    return "note"


def _primary_category(sp: ScoredPath) -> str:
    if not sp.weaknesses:
        return NO_WEAKNESS_RULE
    best = max(sp.weaknesses, key=lambda w: (w.effective_severity, w.category))
    return best.category


def normalize_uri_prefix(prefix: str) -> str:
    """Normalise a repo-relative directory prefix ('./a\\b/' -> 'a/b'). Absolute paths and '..' are rejected."""
    p = prefix.strip().replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    p = p.strip("/") if p not in ("", ".") else ""
    if prefix.strip().startswith("/") or ".." in p.split("/"):
        raise ValueError("--uri-prefix must be a relative path without '..' (use the scan root's path inside the repository)")
    return p


def _location(graph: Graph, entity: str, message: str | None = None, uri_prefix: str = "") -> dict[str, Any]:
    node = graph.nodes[entity]
    loc: dict[str, Any] = {
        "logicalLocations": [{"name": entity.split(".")[-1], "fullyQualifiedName": entity, "kind": "function"}]
    }
    a = node.attrs
    if isinstance(a.get("file"), str) and isinstance(a.get("line_start"), int):
        region = {"startLine": a["line_start"]}
        if isinstance(a.get("line_end"), int):
            region["endLine"] = a["line_end"]
        loc["physicalLocation"] = {
            "artifactLocation": {"uri": f"{uri_prefix}/{a['file']}" if uri_prefix else a["file"], "uriBaseId": "%SRCROOT%"},
            "region": region,
        }
    if message:
        loc["message"] = {"text": message}
    return loc


def _step_message(graph: Graph, sp: ScoredPath, entity: str) -> str:
    ws = [f"{w.category}" + (f": {w.detail}" if w.detail else "") for w in sp.weaknesses if w.entity == entity]
    gs = [f"{g.mechanism} ({g.rule})" for g in sp.guardrails if g.entity == entity]
    parts = [entity]
    if ws:
        parts.append("weaknesses: " + "; ".join(ws))
    if gs:
        parts.append("guardrails: " + "; ".join(gs))
    return " | ".join(parts)


def to_sarif(
    graph: Graph,
    result: DerivationResult,
    params: dict[str, Any] | None = None,
    observations: dict[tuple[str, ...], PathObservation] | None = None,
    trace: TraceSummary | None = None,
    uri_prefix: str = "",
) -> dict[str, Any]:
    uri_prefix = normalize_uri_prefix(uri_prefix)
    categories = sorted({_primary_category(sp) for sp in result.paths})
    rules = []
    for cat in categories:
        rule: dict[str, Any] = {
            "id": cat,
            "name": cat,
            "shortDescription": {
                "text": "Audit path reaching a security-critical operation with no recorded weakness"
                if cat == NO_WEAKNESS_RULE
                else f"Audit path through a component with a {cat} weakness"
            },
            "properties": {"tags": ["agent-audit", "graph-path"]},
        }
        m = _CWE_RE.match(cat)
        if m:
            rule["helpUri"] = f"https://cwe.mitre.org/data/definitions/{m.group(1)}.html"
        rules.append(rule)
    rule_index = {r["id"]: i for i, r in enumerate(rules)}

    results = []
    for sp in result.paths:
        cat = _primary_category(sp)
        wsum = ", ".join(f"{w.category}@{w.entity}" for w in sp.weaknesses) or "none"
        text = (
            f"Audit path {sp.entry} -> {sp.critical} ({sp.length} nodes, priority {sp.priority:.3f}); "
            f"weaknesses: {wsum}. Static candidate: reachability and exploitability are NOT validated."
        )
        fingerprint = hashlib.sha256("|".join(sp.nodes).encode("utf-8")).hexdigest()[:32]
        hops = [graph.edge_resolution(a, b) for a, b in zip(sp.nodes, sp.nodes[1:])]
        props_extra: dict[str, Any] = {
            "edgeResolutions": hops,
            "ambiguousEdges": sum(1 for h in hops if h == "ambiguous"),
            "approximateEdges": sum(1 for h in hops if h in ("typed-override", "typed-factory")),
            "factoryEdges": sum(1 for h in hops if h == "typed-factory"),
        }
        if observations is not None:
            props_extra["observed"] = observations[sp.nodes].to_dict()
        results.append(
            {
                "ruleId": cat,
                "ruleIndex": rule_index[cat],
                "level": _level(sp),
                "message": {"text": text},
                "locations": [_location(graph, sp.critical, uri_prefix=uri_prefix)],
                "codeFlows": [
                    {
                        "threadFlows": [
                            {
                                "locations": [
                                    {"location": _location(graph, e, _step_message(graph, sp, e), uri_prefix), "nestingLevel": 0}
                                    for e in sp.nodes
                                ]
                            }
                        ]
                    }
                ],
                "partialFingerprints": {"agentpathHash/v1": fingerprint},
                "properties": {
                    "entry": sp.entry,
                    "critical": sp.critical,
                    "priority": sp.priority,
                    "v": sp.v,
                    "vNorm": sp.v_norm,
                    "length": sp.length,
                    "lenNorm": sp.len_norm,
                    "weaknesses": [w.to_dict() | {"severity": w.effective_severity} for w in sp.weaknesses],
                    "guardrails": [g.to_dict() for g in sp.guardrails],
                    "validated": False,
                    **props_extra,
                },
            }
        )

    run_props: dict[str, Any] = {
        "candidates": result.candidates,
        "afterFilter": result.after_filter,
        "afterReduction": result.after_reduction,
        "truncated": result.truncated,
    }
    if params:
        run_props["params"] = params
    if trace is not None:
        run_props["trace"] = {
            "events": trace.events,
            "sessions": len(trace.sessions),
            "unmatchedEvents": trace.unmatched_total,
            "unmatchedEntities": trace.unmatched,
        }
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agentpath",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": run_props,
            }
        ],
    }


def dumps(obj: Any) -> str:
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
