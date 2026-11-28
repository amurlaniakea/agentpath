# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Pedro Sordo Martínez
import json

import pytest

from agentpath.model import Graph, GraphError, Weakness, normalize_category
from agentpath.sarif import dumps


def load(root, name):
    return Graph.from_dict(json.loads((root / "examples" / name / "graph.json").read_text(encoding="utf-8")))


def test_roundtrip_is_canonical(root):
    g = load(root, "aider_ssrf")
    first = dumps(g.to_dict())
    second = dumps(Graph.from_dict(json.loads(first)).to_dict())
    assert first == second


def test_normalize_category():
    assert normalize_category("cwe918") == "CWE-918"
    assert normalize_category(" CWE-20 ") == "CWE-20"
    assert normalize_category("semgrep:foo") == "semgrep:foo"


def test_default_and_explicit_severity():
    assert Weakness("x", "CWE-918").effective_severity == 7.0
    assert Weakness("x", "CWE-99999").effective_severity == 5.0
    assert Weakness("x", "CWE-918", severity=1.5).effective_severity == 1.5


@pytest.mark.parametrize(
    "mutation, message",
    [
        (lambda d: d["edges"].append({"src": "nope", "dst": "aider.main"}), "unknown node"),
        (lambda d: d["nodes"][0].update(type="weird"), "unknown type"),
        (lambda d: d["nodes"][0].update(roles=["boss"]), "unknown role"),
        (lambda d: d["weaknesses"][0].update(severity=11), "severity"),
        (lambda d: d.update(schema="other/1"), "unsupported graph schema"),
        (lambda d: d["edges"][0].update(kind="teleport"), "unknown kind"),
        (lambda d: d["nodes"].append(dict(d["nodes"][0])), "duplicate node"),
    ],
)
def test_validation_errors(root, mutation, message):
    d = json.loads((root / "examples" / "aider_ssrf" / "graph.json").read_text(encoding="utf-8"))
    mutation(d)
    with pytest.raises(GraphError, match=message):
        Graph.from_dict(d)


def test_missing_field_is_reported():
    with pytest.raises(GraphError, match="missing required field"):
        Graph.from_dict({"nodes": [{"type": "other"}]})


def test_legacy_0_1_schema_ids_are_still_accepted(root):
    d = json.loads((root / "examples" / "aider_ssrf" / "graph.json").read_text(encoding="utf-8"))
    d["schema"] = "agent-audit-kg/graph/1"
    assert Graph.from_dict(d).entries() == ["aider.main"]
