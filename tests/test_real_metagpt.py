# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Pedro Sordo Martínez
"""Optional: records the documented limitation on MetaGPT. Set AGENTPATH_METAGPT_SRC to a checkout of FoundationAgents/MetaGPT."""
import os
from pathlib import Path

import pytest

from agentpath.annotations import apply_annotations, load_annotations
from agentpath.builder import build_graph
from agentpath.paths import audit

SRC = os.environ.get("AGENTPATH_METAGPT_SRC")
pytestmark = pytest.mark.skipif(
    not SRC or not (Path(SRC) / "metagpt" / "roles" / "role.py").exists(),
    reason="set AGENTPATH_METAGPT_SRC to a MetaGPT checkout to run the real-code exploration",
)


def scan(root, limit):
    g = build_graph(SRC, ambiguous_limit=limit)
    apply_annotations(g, load_annotations(root / "examples" / "metagpt_real" / "annotations.json"))
    return g, audit(g, min_weaknesses=0)


def test_default_builder_finds_no_path_from_role_run(root):
    _, res = scan(root, 0)
    assert res.paths == []  # false negatives on dynamically dispatched code: documented limitation


def test_every_path_found_with_ambiguous_links_contains_an_ambiguous_hop(root):
    g, res = scan(root, 3)
    assert res.paths
    for sp in res.paths:
        hops = [g.edge_resolution(a, b) for a, b in zip(sp.nodes, sp.nodes[1:])]
        assert "ambiguous" in hops
