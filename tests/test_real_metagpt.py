# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Pedro Sordo Martínez
"""Optional real-code check on MetaGPT (set AGENTPATH_METAGPT_SRC to a checkout of FoundationAgents/MetaGPT).

Records how much declared-type resolution recovers on a dynamically dispatched framework, and that approximate
links stay visible."""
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

CHAIN = [
    "metagpt.roles.role.Role.run",
    "metagpt.roles.role.Role.react",
    "metagpt.roles.role.Role._react",
    "metagpt.roles.role.Role._act",
    "metagpt.actions.action.Action.run",
    "metagpt.actions.action.Action._run_action_node",
    "metagpt.actions.action_node.ActionNode.fill",
    "metagpt.actions.action_node.ActionNode.xml_fill",
]


def scan(root, **kw):
    g = build_graph(SRC, **kw)
    apply_annotations(g, load_annotations(root / "examples" / "metagpt_real" / "annotations.json"))
    return g, audit(g, min_weaknesses=0)


def hops(g, sp):
    return [g.edge_resolution(a, b) for a, b in zip(sp.nodes, sp.nodes[1:])]


def test_without_type_resolution_there_is_no_path_from_role_run(root):
    _, res = scan(root, type_resolution=False)
    assert res.paths == []  # the 0.4/0.5 behaviour: false negatives on dynamically dispatched code


def test_declared_types_recover_a_fully_firm_path(root):
    g, res = scan(root)
    assert [list(p.nodes) for p in res.paths] == [CHAIN]
    h = hops(g, res.paths[0])
    assert "typed" in h and not {"ambiguous", "typed-override"} & set(h)


def test_overrides_and_ambiguity_only_add_visibly_low_confidence_paths(root):
    g, res = scan(root, typed_overrides=5, ambiguous_limit=3)
    assert len(res.paths) > 1
    firm = [sp for sp in res.paths if not {"ambiguous", "typed-override"} & set(hops(g, sp))]
    assert [list(p.nodes) for p in firm] == [CHAIN]  # every extra path carries a low-confidence hop


def test_return_annotations_resolve_llm_factory_calls():
    g = build_graph(SRC)
    # `rsp = await LLM().aask(...)`: LLM() is annotated to return BaseLLM
    assert g.edge_resolution("metagpt.tools.tool_recommend.ToolRecommender.rank_tools", "metagpt.provider.base_llm.BaseLLM.aask") == "typed"
