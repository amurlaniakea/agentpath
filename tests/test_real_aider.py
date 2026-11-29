# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Pedro Sordo Martínez
"""Optional real-code check. Set AGENTPATH_AIDER_SRC to a checkout of https://github.com/Aider-AI/aider."""
import os
from pathlib import Path

import pytest

from agentpath.annotations import apply_annotations, load_annotations
from agentpath.builder import build_graph
from agentpath.paths import audit

SRC = os.environ.get("AGENTPATH_AIDER_SRC")
pytestmark = pytest.mark.skipif(
    not SRC or not (Path(SRC) / "aider" / "scrape.py").exists(),
    reason="set AGENTPATH_AIDER_SRC to an Aider checkout to run the real-code check",
)

CHAIN = [
    "aider.main.main",
    "aider.coders.base_coder.Coder.run",
    "aider.coders.base_coder.Coder.run_one",
    "aider.coders.base_coder.Coder.preproc_user_input",
    "aider.coders.base_coder.Coder.check_for_urls",
    "aider.commands.Commands.cmd_web",
    "aider.scrape.Scraper.scrape",
    "aider.scrape.Scraper.scrape_with_httpx",
]


def test_ssrf_chain_is_top_ranked_on_real_aider(root):
    g = build_graph(SRC)
    apply_annotations(g, load_annotations(root / "examples" / "aider_real" / "annotations.json"))
    top = audit(g).paths[0]
    assert list(top.nodes) == CHAIN
    assert {w.category for w in top.weaknesses} == {"CWE-20", "CWE-918", "CWE-200"}


def test_chain_is_derived_from_code_without_the_manual_bridge_only_below_main():
    g = build_graph(SRC)
    adj = g.adjacency()
    # everything from Coder.run onwards is resolved statically; only main -> Coder.run needs the annotation
    for a, b in zip(CHAIN[1:], CHAIN[2:]):
        assert b in adj.get(a, []), f"{a} -> {b} not resolved by the builder"
    assert CHAIN[1] not in adj.get(CHAIN[0], [])


def test_no_auto_critical_leaves_exactly_the_ssrf_chain(root):
    g = build_graph(SRC)
    for n in g.nodes.values():
        n.roles = [r for r in n.roles if r != "critical"]
    apply_annotations(g, load_annotations(root / "examples" / "aider_real" / "annotations.json"))
    res = audit(g)
    assert [list(p.nodes[:1]) + list(p.nodes[-1:]) for p in res.paths] == [["aider.main.main", "aider.scrape.Scraper.scrape"]]


def test_factory_returns_recovers_the_bridge_without_manual_edge(root):
    ann = load_annotations(root / "examples" / "aider_real" / "annotations.json")
    ann = {k: v for k, v in ann.items() if k != "edges"}  # no manual bridge edge
    for fr, expected in ((False, []), (True, [CHAIN[:1] + CHAIN[1:7]])):
        g = build_graph(SRC, factory_returns=fr)
        for n in g.nodes.values():
            n.roles = [r for r in n.roles if r != "critical"]
        apply_annotations(g, ann)
        res = audit(g)
        assert [list(p.nodes) for p in res.paths] == expected
        if fr:
            hops = [g.edge_resolution(a, b) for a, b in zip(res.paths[0].nodes, res.paths[0].nodes[1:])]
            assert hops[0] == "typed-factory" and "ambiguous" not in hops
