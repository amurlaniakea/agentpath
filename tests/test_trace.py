# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Pedro Sordo Martínez
import json

import pytest

from agentpath.model import Edge, Graph, Node
from agentpath.sarif import to_sarif
from agentpath.paths import audit
from agentpath.trace import load_trace, observe_path, summarize


def ev(*pairs):
    return [{"session": s, "entity": e} for s, e in pairs]


@pytest.fixture
def g():
    graph = Graph()
    for n, roles in (("a", ["entry"]), ("b", []), ("c", ["critical"])):
        graph.nodes[n] = Node(n, roles=roles)
    graph.edges = [Edge("a", "b"), Edge("b", "c")]
    return graph


def test_load_trace_ok_and_errors(tmp_path):
    f = tmp_path / "t.jsonl"
    f.write_text('{"entity": "a"}\n\n{"entity": "b", "session": "s", "extra": 1}\n', encoding="utf-8")
    assert load_trace(f) == [{"entity": "a", "session": "default"}, {"entity": "b", "session": "s"}]
    f.write_text('{"entity": "a"}\nnot json\n', encoding="utf-8")
    with pytest.raises(ValueError, match=r":2: invalid JSON"):
        load_trace(f)
    f.write_text('{"nope": 1}\n', encoding="utf-8")
    with pytest.raises(ValueError, match=r":1: each event needs"):
        load_trace(f)
    f.write_text('{"entity": "a", "session": 3}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="session"):
        load_trace(f)


def test_unmatched_entities_are_counted(g):
    s = summarize(g, ev(("s", "a"), ("s", "ghost"), ("s", "ghost")))
    assert (s.events, s.unmatched_total, s.unmatched) == (3, 2, ["ghost"])
    assert s.sessions == {"s": ["a"]}


def test_full_requires_order_within_one_session(g):
    path = ("a", "b", "c")
    assert observe_path(summarize(g, ev(("s", "a"), ("s", "x"), ("s", "b"), ("s", "c"))), path).status == "full"
    # wrong order
    assert observe_path(summarize(g, ev(("s", "c"), ("s", "b"), ("s", "a"))), path).status == "partial"
    # nodes spread over different sessions never count as a full observation
    split = observe_path(summarize(g, ev(("s1", "a"), ("s2", "b"), ("s3", "c"))), path)
    assert split.status == "partial" and split.observed == [True, True, True]
    none = observe_path(summarize(g, []), path)
    assert none.status == "none" and none.observed == [False, False, False]


def test_full_reports_first_session_sorted(g):
    s = summarize(g, ev(("z", "a"), ("z", "b"), ("z", "c"), ("m", "a"), ("m", "b"), ("m", "c")))
    assert observe_path(s, ("a", "b", "c")).session == "m"


def test_sarif_carries_observation(g):
    from agentpath.model import Weakness
    g.weaknesses.append(Weakness("c", "CWE-78"))
    res = audit(g)
    summary = summarize(g, ev(("s", "a"), ("s", "b"), ("s", "c"), ("s", "ghost")))
    obs = {sp.nodes: observe_path(summary, sp.nodes) for sp in res.paths}
    sarif = to_sarif(g, res, None, obs, summary)
    props = sarif["runs"][0]["results"][0]["properties"]
    assert props["observed"] == {"status": "full", "session": "s"}
    assert props["validated"] is False
    assert sarif["runs"][0]["properties"]["trace"]["unmatchedEntities"] == ["ghost"]
    # without trace there is no 'observed' key at all
    assert "observed" not in to_sarif(g, res)["runs"][0]["results"][0]["properties"]
    json.dumps(sarif)
