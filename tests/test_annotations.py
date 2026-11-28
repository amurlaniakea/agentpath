# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Pedro Sordo Martínez
import pytest

from agentpath.annotations import AnnotationError, apply_annotations, load_annotations
from agentpath.builder import build_graph


@pytest.fixture
def toy(root):
    return build_graph(root / "examples" / "toy_agent")


def test_toy_annotations(root, toy):
    warnings = apply_annotations(toy, load_annotations(root / "examples" / "toy_agent" / "annotations.json"))
    assert warnings == []
    assert toy.entries() == ["agent.Agent.handle_message"]
    assert {w.category for w in toy.weaknesses} == {"CWE-918", "CWE-78"}
    assert len(toy.guardrails) == 1


def test_patterns_expand(toy):
    apply_annotations(toy, {"entries": ["agent.Agent.*"]})
    assert len(toy.entries()) == 4


def test_unknown_entity_strict_vs_lenient(toy):
    with pytest.raises(AnnotationError, match="no node matches"):
        apply_annotations(toy, {"entries": ["nope.*"]})
    warnings = apply_annotations(toy, {"entries": ["nope.*"]}, strict=False)
    assert len(warnings) == 1


def test_unknown_keys_rejected(toy):
    with pytest.raises(AnnotationError, match="unknown annotation keys"):
        apply_annotations(toy, {"entires": []})


@pytest.mark.parametrize(
    "ann",
    [
        {"weaknesses": [{"entity": "agent.Agent.fetch"}]},
        {"weaknesses": [{"entity": "agent.Agent.fetch", "category": "CWE-20", "severity": 12}]},
        {"guardrails": [{"entity": "agent.Agent.fetch", "mechanism": "m"}]},
        {"entries": "agent.Agent.fetch"},
    ],
)
def test_malformed_annotations(toy, ann):
    with pytest.raises(AnnotationError):
        apply_annotations(toy, ann)


def test_duplicate_weaknesses_not_added_twice(toy):
    ann = {"weaknesses": [{"entity": "agent.Agent.fetch", "category": "cwe918", "detail": "d"}] * 2}
    apply_annotations(toy, ann)
    apply_annotations(toy, ann)
    assert len(toy.weaknesses) == 1
    assert toy.weaknesses[0].category == "CWE-918"


def test_legacy_annotation_schema_accepted(toy):
    apply_annotations(toy, {"schema": "agent-audit-kg/annotations/1", "entries": ["agent.Agent.fetch"]})
    assert toy.entries() == ["agent.Agent.fetch"]


def test_manual_edges_bridge_unresolved_calls(toy):
    ann = {"edges": [{"src": "agent.Agent.extract_url", "dst": "agent.Agent.run_tool"}]}
    apply_annotations(toy, ann)
    apply_annotations(toy, ann)  # idempotent
    added = [e for e in toy.edges if e.resolution == "annotated"]
    assert [(e.src, e.dst, e.kind) for e in added] == [("agent.Agent.extract_url", "agent.Agent.run_tool", "invocation")]


@pytest.mark.parametrize(
    "ann, msg",
    [
        ({"edges": [{"src": "agent.Agent.fetch"}]}, "required"),
        ({"edges": [{"src": "agent.Agent.fetch", "dst": "agent.Agent.run_tool", "kind": "teleport"}]}, "unknown kind"),
        ({"edges": [{"src": "agent.Agent.fetch", "dst": "nope"}]}, "unknown node"),
        ({"edges": [{"src": "agent.Agent.*", "dst": "agent.Agent.run_tool"}]}, "no patterns"),
    ],
)
def test_manual_edge_errors(toy, ann, msg):
    with pytest.raises(AnnotationError, match=msg):
        apply_annotations(toy, ann)


def test_lenient_mode_warns_on_unknown_edge_nodes_but_keeps_format_errors_fatal(toy):
    warnings = apply_annotations(toy, {"edges": [{"src": "agent.Agent.fetch", "dst": "nope"}]}, strict=False)
    assert len(warnings) == 1 and "unknown node" in warnings[0]
    with pytest.raises(AnnotationError):
        apply_annotations(toy, {"edges": [{"src": "x"}]}, strict=False)
