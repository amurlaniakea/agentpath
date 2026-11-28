# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Pedro Sordo Martínez
from agent_audit_kg.builder import build_graph
from agent_audit_kg.semgrep_import import import_semgrep


def semgrep_result(path, line, check_id="rules.ssrf", cwe=("CWE-918: Server-Side Request Forgery (SSRF)",), sev="ERROR"):
    return {
        "check_id": check_id,
        "path": path,
        "start": {"line": line},
        "extra": {"message": "tainted   URL reaches\nrequests", "severity": sev, "metadata": {"cwe": list(cwe)}},
    }


def test_import_maps_to_enclosing_function(root):
    g = build_graph(root / "examples" / "toy_agent")
    fetch_line = g.nodes["agent.Agent.fetch"].attrs["line_start"] + 1
    data = {"results": [semgrep_result("./agent.py", fetch_line), semgrep_result("other.py", 3)]}
    added, unmatched = import_semgrep(g, data)
    assert (added, unmatched) == (1, 1)
    w = g.weaknesses[0]
    assert (w.entity, w.category, w.severity) == ("agent.Agent.fetch", "CWE-918", 8.0)
    assert w.detail == "tainted URL reaches requests"


def test_import_without_cwe_uses_rule_id_and_is_idempotent(root):
    g = build_graph(root / "examples" / "toy_agent")
    line = g.nodes["agent.Agent.run_tool"].attrs["line_start"] + 1
    data = {"results": [semgrep_result("agent.py", line, cwe=(), sev="INFO")]}
    assert import_semgrep(g, data)[0] == 1
    assert import_semgrep(g, data)[0] == 0
    assert g.weaknesses[0].category == "semgrep:rules.ssrf"
    assert g.weaknesses[0].severity == 2.0


def test_multiple_cwes_create_multiple_weaknesses(root):
    g = build_graph(root / "examples" / "toy_agent")
    line = g.nodes["agent.Agent.fetch"].attrs["line_start"] + 1
    data = {"results": [semgrep_result("agent.py", line, cwe=("CWE-918: x", "CWE-20: y"))]}
    assert import_semgrep(g, data)[0] == 2
