# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Pedro Sordo Martínez
"""Execution-trace overlay: which audit paths were actually *observed* running.

A trace is a JSON-Lines file; each line is an object with an ``entity`` (a node name of the graph)
and an optional ``session`` (events of one run/conversation). Other keys are ignored. Example::

    {"session": "s1", "entity": "agent.Agent.handle_message"}
    {"session": "s1", "entity": "agent.Agent.fetch"}

Semantics (important): *observed* means the nodes of a path appeared in a trace. It is evidence that
the path is reachable in practice. It is NOT proof that a vulnerability was triggered or exploited.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path as FsPath
from typing import Any, Iterable

from .model import Graph

Path = tuple[str, ...]
MAX_UNMATCHED_LISTED = 50


@dataclass
class TraceSummary:
    events: int = 0
    sessions: dict[str, list[str]] = field(default_factory=dict)  # session -> matched entities, in order
    unmatched: list[str] = field(default_factory=list)
    unmatched_total: int = 0

    @property
    def observed_nodes(self) -> set[str]:
        return {e for seq in self.sessions.values() for e in seq}


@dataclass
class PathObservation:
    status: str  # "full" | "partial" | "none"
    observed: list[bool]
    session: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"status": self.status}
        if self.session is not None:
            d["session"] = self.session
        return d


def load_trace(path: str | FsPath) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{lineno}: invalid JSON ({exc.msg})") from None
            if not isinstance(obj, dict) or not isinstance(obj.get("entity"), str):
                raise ValueError(f"{path}:{lineno}: each event needs a string 'entity'")
            sess = obj.get("session", "default")
            if not isinstance(sess, str):
                raise ValueError(f"{path}:{lineno}: 'session' must be a string")
            events.append({"entity": obj["entity"], "session": sess})
    return events


def summarize(graph: Graph, events: Iterable[dict[str, Any]]) -> TraceSummary:
    s = TraceSummary()
    unmatched: set[str] = set()
    for ev in events:
        s.events += 1
        ent, sess = ev["entity"], ev.get("session", "default")
        if ent in graph.nodes:
            s.sessions.setdefault(sess, []).append(ent)
        else:
            s.unmatched_total += 1
            unmatched.add(ent)
    s.unmatched = sorted(unmatched)[:MAX_UNMATCHED_LISTED]
    return s


def _in_order(path: Path, seq: list[str]) -> bool:
    i = 0
    for ent in seq:
        if ent == path[i]:
            i += 1
            if i == len(path):
                return True
    return False


def observe_path(summary: TraceSummary, path: Path) -> PathObservation:
    seen = summary.observed_nodes
    flags = [n in seen for n in path]
    for sess in sorted(summary.sessions):
        if _in_order(path, summary.sessions[sess]):
            return PathObservation("full", flags, sess)
    return PathObservation("partial" if any(flags) else "none", flags)
