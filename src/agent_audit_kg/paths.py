# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Pedro Sordo Martínez
"""Audit-path derivation, reduction and prioritisation (AgentLens Sec. III-C1, independent implementation).

Pipeline: derive (DFS entry -> critical) -> filter (min weaknesses) -> reduce
(drop contained sub-paths, group by entry+critical+weaknesses) -> score.

    Priority(p) = alpha * V(p)/max V  -  beta * Len(p)/max Len     (zero denominator -> 0)

where V(p) is the sum of severities (0..10, divided by 10) of the *unique* (entity, category)
weaknesses on the path, and Len(p) is the number of nodes.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from .model import Graph, Guardrail, Weakness

Path = tuple[str, ...]


@dataclass
class ScoredPath:
    nodes: Path
    weaknesses: list[Weakness]
    guardrails: list[Guardrail]
    v: float
    length: int
    v_norm: float
    len_norm: float
    priority: float

    @property
    def entry(self) -> str:
        return self.nodes[0]

    @property
    def critical(self) -> str:
        return self.nodes[-1]


@dataclass
class DerivationResult:
    paths: list[ScoredPath] = field(default_factory=list)
    candidates: int = 0
    after_filter: int = 0
    after_reduction: int = 0
    truncated: bool = False


def derive_paths(
    graph: Graph,
    *,
    max_depth: int = 12,
    max_paths: int = 10_000,
    max_steps: int = 1_000_000,
    edge_kinds: Iterable[str] | None = None,
) -> tuple[list[Path], bool]:
    """All simple paths from entry nodes to critical nodes (bounded). Returns (paths, truncated)."""
    if not 1 <= max_depth <= 200:
        raise ValueError("max_depth must be within 1..200")
    adj = graph.adjacency(edge_kinds)
    critical = set(graph.criticals())
    out: list[Path] = []
    state = {"steps": 0, "truncated": False}

    def dfs(path: list[str], on_path: set[str]) -> None:
        if state["truncated"]:
            return
        state["steps"] += 1
        if state["steps"] > max_steps:
            state["truncated"] = True
            return
        node = path[-1]
        if node in critical:
            if len(out) >= max_paths:
                state["truncated"] = True
                return
            out.append(tuple(path))
        if len(path) >= max_depth:
            return
        for nxt in adj.get(node, ()):
            if nxt in on_path:
                continue
            path.append(nxt)
            on_path.add(nxt)
            dfs(path, on_path)
            path.pop()
            on_path.discard(nxt)

    for entry in graph.entries():
        dfs([entry], {entry})
    return out, state["truncated"]


def _weakness_map(graph: Graph, path: Path) -> dict[tuple[str, str], Weakness]:
    """Unique (entity, category) weaknesses on the path; on duplicates keep the highest severity."""
    best: dict[tuple[str, str], Weakness] = {}
    for ent in path:
        for w in graph.weaknesses_of(ent):
            k = (w.entity, w.category)
            if k not in best or w.effective_severity > best[k].effective_severity:
                best[k] = w
    return best


def drop_subpaths(paths: Iterable[Path]) -> list[Path]:
    """Remove paths that are contiguous sub-sequences of another (longer) path."""
    paths = list(paths)
    contained: set[Path] = set()
    for p in paths:
        n = len(p)
        for i in range(n):
            for j in range(i + 1, n + 1):
                if j - i < n:
                    contained.add(p[i:j])
    return [p for p in paths if p not in contained]


def group_paths(graph: Graph, paths: Iterable[Path]) -> list[Path]:
    """Keep one path per (entry, critical, weakness-set); shortest wins, then lexicographic."""
    groups: dict[tuple, Path] = {}
    for p in paths:
        key = (p[0], p[-1], frozenset(_weakness_map(graph, p)))
        cur = groups.get(key)
        if cur is None or (len(p), p) < (len(cur), cur):
            groups[key] = p
    return sorted(groups.values())


def score_paths(graph: Graph, paths: list[Path], *, alpha: float = 0.7, beta: float = 0.3) -> list[ScoredPath]:
    raw = []
    for p in paths:
        wmap = _weakness_map(graph, p)
        v = sum(w.effective_severity for w in wmap.values()) / 10.0
        raw.append((p, wmap, v, len(p)))
    max_v = max((r[2] for r in raw), default=0.0)
    max_len = max((r[3] for r in raw), default=0)
    scored: list[ScoredPath] = []
    for p, wmap, v, ln in raw:
        v_norm = v / max_v if max_v else 0.0
        len_norm = ln / max_len if max_len else 0.0
        guards: list[Guardrail] = []
        for ent in p:
            guards.extend(graph.guardrails_of(ent))
        scored.append(
            ScoredPath(
                nodes=p,
                weaknesses=[wmap[k] for k in sorted(wmap)],
                guardrails=guards,
                v=round(v, 9),
                length=ln,
                v_norm=round(v_norm, 9),
                len_norm=round(len_norm, 9),
                priority=round(alpha * v_norm - beta * len_norm, 9),
            )
        )
    scored.sort(key=lambda s: (-s.priority, s.nodes))
    return scored


def audit(
    graph: Graph,
    *,
    max_depth: int = 12,
    max_paths: int = 10_000,
    alpha: float = 0.7,
    beta: float = 0.3,
    min_weaknesses: int = 1,
    keep_subpaths: bool = False,
    edge_kinds: Iterable[str] | None = None,
) -> DerivationResult:
    if alpha <= 0 or beta <= 0:
        raise ValueError("alpha and beta must be positive")
    cands, truncated = derive_paths(graph, max_depth=max_depth, max_paths=max_paths, edge_kinds=edge_kinds)
    res = DerivationResult(candidates=len(cands), truncated=truncated)
    filtered = [p for p in cands if len(_weakness_map(graph, p)) >= min_weaknesses]
    res.after_filter = len(filtered)
    reduced = filtered if keep_subpaths else drop_subpaths(filtered)
    reduced = group_paths(graph, reduced)
    res.after_reduction = len(reduced)
    res.paths = score_paths(graph, reduced, alpha=alpha, beta=beta)
    return res
