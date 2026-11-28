# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Pedro Sordo Martínez
import json

import pytest

from agent_audit_kg.model import Edge, Graph, Node, Weakness
from agent_audit_kg.paths import audit, derive_paths, drop_subpaths, group_paths, score_paths


def load(root, name):
    return Graph.from_dict(json.loads((root / "examples" / name / "graph.json").read_text(encoding="utf-8")))


def mk(nodes, edges, entries=(), critical=(), weaknesses=()):
    g = Graph()
    for n in nodes:
        roles = (["entry"] if n in entries else []) + (["critical"] if n in critical else [])
        g.nodes[n] = Node(n, roles=roles)
    g.edges = [Edge(a, b) for a, b in edges]
    g.weaknesses = [Weakness(e, c, severity=s) for e, c, s in weaknesses]
    g.validate()
    return g


def test_central_aider_ssrf_path(root):
    """Core acceptance test: the CVE-2026-10177 path of the paper (Fig. 4) must be derived and ranked first."""
    g = load(root, "aider_ssrf")
    res = audit(g)
    assert [p.nodes for p in res.paths] == [
        ("aider.main", "aider.Coder.check_for_urls", "aider.Commands.cmd_web", "aider.Scraper.scrape"),
        ("aider.main", "aider.GitRepo.commit"),
    ]
    top, second = res.paths
    assert {w.category for w in top.weaknesses} == {"CWE-20", "CWE-918", "CWE-200"}
    assert top.v == pytest.approx(2.2)
    assert top.priority == pytest.approx(0.4)
    assert second.v == pytest.approx(1.1)
    assert second.priority == pytest.approx(0.2)
    assert [g.mechanism for g in top.guardrails] == ["URL confirmation gate", "allow_never rejection memory"]


def test_architect_handoff_path(root):
    g = load(root, "aider_architect_handoff")
    res = audit(g)
    assert [p.nodes for p in res.paths] == [("aider.ArchitectCoder.reply_completed", "aider.Coder.run")]
    assert [w.category for w in res.paths[0].weaknesses] == ["CWE-693"]
    assert len(res.paths[0].guardrails) == 2


def test_short_path_without_weaknesses_is_filtered_by_default_and_ranked_last_otherwise(root):
    g = load(root, "aider_ssrf")
    # synthetic decoy: a second, weakness-free entry reaching a critical node in one hop
    g.nodes["aider.other_entry"] = Node("aider.other_entry", roles=["entry"])
    g.nodes["aider.read_readme"] = Node("aider.read_readme", roles=["critical"])
    g.edges.append(Edge("aider.other_entry", "aider.read_readme"))
    decoy = ("aider.other_entry", "aider.read_readme")
    assert decoy not in [p.nodes for p in audit(g).paths]
    res = audit(g, min_weaknesses=0)
    nodes = [p.nodes for p in res.paths]
    assert nodes[0][-1] == "aider.Scraper.scrape"
    assert nodes[-1] == decoy
    assert res.paths[-1].priority < res.paths[0].priority


def test_priority_formula_and_zero_denominators():
    g = mk(["a", "b"], [("a", "b")], entries=["a"], critical=["b"])
    res = audit(g, min_weaknesses=0)
    p = res.paths[0]
    assert (p.v, p.v_norm, p.len_norm, p.priority) == (0.0, 0.0, 1.0, -0.3)


def test_priority_weights_are_configurable():
    g = mk(["a", "b"], [("a", "b")], entries=["a"], critical=["b"], weaknesses=[("b", "CWE-78", None)])
    assert audit(g, alpha=0.5, beta=0.1).paths[0].priority == pytest.approx(0.4)
    with pytest.raises(ValueError):
        audit(g, alpha=0)


def test_cycles_do_not_loop_forever():
    g = mk(["a", "b", "c"], [("a", "b"), ("b", "a"), ("b", "c"), ("c", "b")], entries=["a"], critical=["c"])
    paths, truncated = derive_paths(g)
    assert paths == [("a", "b", "c")] and not truncated


def test_max_depth_limits_paths():
    g = mk(list("abcd"), [("a", "b"), ("b", "c"), ("c", "d")], entries=["a"], critical=["d"])
    assert derive_paths(g, max_depth=3)[0] == []
    assert derive_paths(g, max_depth=4)[0] == [tuple("abcd")]
    with pytest.raises(ValueError):
        derive_paths(g, max_depth=0)


def test_max_paths_truncates():
    nodes = ["e"] + [f"m{i}" for i in range(5)] + ["c"]
    edges = [("e", f"m{i}") for i in range(5)] + [(f"m{i}", "c") for i in range(5)]
    g = mk(nodes, edges, entries=["e"], critical=["c"])
    paths, truncated = derive_paths(g, max_paths=2)
    assert len(paths) == 2 and truncated


def test_entry_that_is_critical_gives_single_node_path():
    g = mk(["a"], [], entries=["a"], critical=["a"], weaknesses=[("a", "CWE-78", None)])
    assert audit(g).paths[0].nodes == ("a",)


def test_drop_subpaths_contiguous_only():
    paths = [("a", "b"), ("a", "b", "c"), ("a", "c"), ("b", "c")]
    assert drop_subpaths(paths) == [("a", "b", "c"), ("a", "c")]


def test_critical_through_critical_keeps_longer_path_only():
    g = mk(["e", "c1", "c2"], [("e", "c1"), ("c1", "c2")], entries=["e"], critical=["c1", "c2"],
           weaknesses=[("c1", "CWE-78", None)])
    res = audit(g)
    assert [p.nodes for p in res.paths] == [("e", "c1", "c2")]
    assert audit(g, keep_subpaths=True).after_reduction == 2


def test_group_keeps_shortest_for_same_entry_critical_weaknesses():
    # two routes e->c; both carry the same weakness set {(c, CWE-78)} -> keep the shorter one
    g = mk(["e", "x", "y", "c"], [("e", "c"), ("e", "x"), ("x", "y"), ("y", "c")], entries=["e"], critical=["c"],
           weaknesses=[("c", "CWE-78", None)])
    cands, _ = derive_paths(g)
    assert group_paths(g, cands) == [("e", "c")]


def test_different_weakness_sets_are_both_kept():
    g = mk(["e", "x", "c"], [("e", "c"), ("e", "x"), ("x", "c")], entries=["e"], critical=["c"],
           weaknesses=[("c", "CWE-78", None), ("x", "CWE-20", None)])
    res = audit(g)
    assert {p.nodes for p in res.paths} == {("e", "c"), ("e", "x", "c")}


def test_duplicate_weakness_counts_once_with_highest_severity():
    g = mk(["a", "b"], [("a", "b")], entries=["a"], critical=["b"],
           weaknesses=[("b", "CWE-78", 2.0), ("b", "CWE-78", 6.0)])
    p = audit(g).paths[0]
    assert len(p.weaknesses) == 1 and p.v == pytest.approx(0.6)


def test_score_order_is_deterministic_on_ties():
    g = mk(["e", "c1", "c2"], [("e", "c1"), ("e", "c2")], entries=["e"], critical=["c1", "c2"],
           weaknesses=[("c1", "CWE-78", None), ("c2", "CWE-78", None)])
    a = [p.nodes for p in score_paths(g, [("e", "c2"), ("e", "c1")])]
    assert a == [("e", "c1"), ("e", "c2")]


def test_data_flow_edges_can_be_filtered():
    g = mk(["a", "b"], [], entries=["a"], critical=["b"])
    g.edges.append(Edge("a", "b", kind="data_flow"))
    assert derive_paths(g)[0] == [("a", "b")]
    assert derive_paths(g, edge_kinds=["invocation"])[0] == []
