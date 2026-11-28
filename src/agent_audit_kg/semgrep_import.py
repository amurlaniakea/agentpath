# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Pedro Sordo Martínez
"""Import Semgrep JSON results as weakness annotations.

Run Semgrep from the scanned repository root (``semgrep --json``) so that result paths
match the node ``file`` attributes (paths relative to the scan root).
"""
from __future__ import annotations

import re
from typing import Any

from .model import Graph, Weakness, normalize_category

_CWE_FIND = re.compile(r"CWE-\d+", re.IGNORECASE)
_SEMGREP_SEVERITY = {"ERROR": 8.0, "WARNING": 5.0, "INFO": 2.0}


def _norm_path(p: str) -> str:
    p = p.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def _cwes(meta: dict[str, Any]) -> list[str]:
    raw = meta.get("cwe", [])
    items = [raw] if isinstance(raw, str) else list(raw or [])
    found: list[str] = []
    for it in items:
        found += [normalize_category(m) for m in _CWE_FIND.findall(str(it))]
    return sorted(set(found))


def import_semgrep(graph: Graph, data: dict[str, Any]) -> tuple[int, int]:
    """Add weaknesses from Semgrep JSON. Returns (added, unmatched)."""
    results = data.get("results", [])
    if not isinstance(results, list):
        raise ValueError("semgrep JSON: 'results' must be a list")

    spans = [
        (n.attrs["file"], n.attrs["line_start"], n.attrs["line_end"], n.entity)
        for n in graph.nodes.values()
        if {"file", "line_start", "line_end"} <= set(n.attrs)
    ]

    def key(r: dict[str, Any]) -> tuple:
        return (_norm_path(str(r.get("path", ""))), r.get("start", {}).get("line", 0), str(r.get("check_id", "")))

    added = unmatched = 0
    existing = {(w.entity, w.category, w.detail) for w in graph.weaknesses}
    for r in sorted(results, key=key):
        path, line, check_id = key(r)
        enclosing = [s for s in spans if s[0] == path and s[1] <= line <= s[2]]
        if not enclosing:
            unmatched += 1
            continue
        entity = min(enclosing, key=lambda s: (s[2] - s[1], s[3]))[3]
        extra = r.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        sev = _SEMGREP_SEVERITY.get(str(extra.get("severity", "")).upper())
        detail = " ".join(str(extra.get("message", "")).split())[:200]
        categories = _cwes(meta) or [f"semgrep:{check_id}"]
        for cat in categories:
            k = (entity, cat, detail)
            if k in existing:
                continue
            existing.add(k)
            graph.weaknesses.append(Weakness(entity, cat, detail, sev))
            added += 1
    graph.validate()
    return added, unmatched
