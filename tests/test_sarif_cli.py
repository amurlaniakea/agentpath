# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Pedro Sordo Martínez
import json
from pathlib import Path

import pytest

from agentpath.cli import main

SCHEMA = Path(__file__).parent / "sarif-schema-2.1.0.json"


def run(args):
    return main([str(a) for a in args])


def test_scan_toy_agent_writes_valid_sarif(root, tmp_path, capsys):
    out = tmp_path / "out.sarif"
    code = run(["scan", root / "examples" / "toy_agent", "--annotations",
                root / "examples" / "toy_agent" / "annotations.json", "-o", out, "--graph-out", tmp_path / "g.json"])
    assert code == 0
    sarif = json.loads(out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert {r["properties"]["critical"] for r in results} == {"agent.Agent.fetch", "agent.Agent.run_tool"}
    assert all(r["properties"]["validated"] is False for r in results)
    first = results[0]["codeFlows"][0]["threadFlows"][0]["locations"][0]["location"]
    assert first["physicalLocation"]["artifactLocation"]["uri"] == "agent.py"
    assert (tmp_path / "g.json").exists()


def test_output_is_deterministic(root, tmp_path, capsys):
    outs = []
    for i in range(2):
        out = tmp_path / f"o{i}.sarif"
        run(["scan", root / "examples" / "toy_agent", "--annotations",
             root / "examples" / "toy_agent" / "annotations.json", "-o", out, "--print-hash"])
        outs.append((out.read_bytes(), capsys.readouterr().out.strip()))
    assert outs[0] == outs[1]
    assert len(outs[0][1]) == 64


def test_build_then_audit_equals_scan(root, tmp_path):
    ann = root / "examples" / "toy_agent" / "annotations.json"
    src = root / "examples" / "toy_agent"
    assert run(["build", src, "-o", tmp_path / "g.json", "--annotations", ann]) == 0
    assert run(["audit", tmp_path / "g.json", "-o", tmp_path / "a.sarif"]) == 0
    assert run(["scan", src, "--annotations", ann, "-o", tmp_path / "s.sarif"]) == 0
    assert (tmp_path / "a.sarif").read_bytes() == (tmp_path / "s.sarif").read_bytes()


def test_audit_handwritten_graph(root, tmp_path):
    out = tmp_path / "o.sarif"
    assert run(["audit", root / "examples" / "aider_ssrf" / "graph.json", "-o", out]) == 0
    sarif = json.loads(out.read_text(encoding="utf-8"))
    top = sarif["runs"][0]["results"][0]
    assert top["properties"]["critical"] == "aider.Scraper.scrape"
    assert top["ruleId"] == "CWE-918"
    assert top["level"] == "warning"
    assert "NOT validated" in top["message"]["text"]
    assert "physicalLocation" not in top["locations"][0]  # hand graph has no file attrs
    assert top["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == "aider.Scraper.scrape"


def test_no_entries_warns_but_succeeds(root, tmp_path, capsys):
    out = tmp_path / "o.sarif"
    assert run(["scan", root / "examples" / "toy_agent", "-o", out]) == 0
    assert "no entry nodes" in capsys.readouterr().err
    assert json.loads(out.read_text(encoding="utf-8"))["runs"][0]["results"] == []


@pytest.mark.parametrize(
    "args",
    [
        ["audit", "does-not-exist.json", "-o", "x.sarif"],
        ["scan", "does-not-exist-dir", "-o", "x.sarif"],
    ],
)
def test_errors_exit_code_2(args, tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert run(args) == 2
    assert "error:" in capsys.readouterr().err


def test_bad_annotations_exit_code_2(root, tmp_path, capsys):
    bad = tmp_path / "a.json"
    bad.write_text('{"entries": ["nope"]}', encoding="utf-8")
    assert run(["scan", root / "examples" / "toy_agent", "--annotations", bad, "-o", tmp_path / "o.sarif"]) == 2
    assert "no node matches" in capsys.readouterr().err


@pytest.mark.skipif(not SCHEMA.exists(), reason="run scripts/fetch_sarif_schema.sh to enable schema validation")
@pytest.mark.parametrize("example", ["aider_ssrf", "aider_architect_handoff"])
def test_sarif_validates_against_official_schema(root, tmp_path, example):
    jsonschema = pytest.importorskip("jsonschema")
    out = tmp_path / "o.sarif"
    assert run(["audit", root / "examples" / example / "graph.json", "-o", out]) == 0
    jsonschema.validate(json.loads(out.read_text(encoding="utf-8")), json.loads(SCHEMA.read_text(encoding="utf-8")))


@pytest.mark.skipif(not SCHEMA.exists(), reason="run scripts/fetch_sarif_schema.sh to enable schema validation")
def test_scan_output_validates_against_official_schema(root, tmp_path):
    jsonschema = pytest.importorskip("jsonschema")
    out = tmp_path / "o.sarif"
    ann = root / "examples" / "toy_agent" / "annotations.json"
    assert run(["scan", root / "examples" / "toy_agent", "--annotations", ann, "-o", out]) == 0
    jsonschema.validate(json.loads(out.read_text(encoding="utf-8")), json.loads(SCHEMA.read_text(encoding="utf-8")))


def test_scan_with_trace_and_html(root, tmp_path, capsys):
    src = root / "examples" / "toy_agent"
    out, html_out = tmp_path / "o.sarif", tmp_path / "r.html"
    args = ["scan", src, "--annotations", src / "annotations.json", "--trace", src / "trace.jsonl",
            "-o", out, "--html", html_out]
    assert run(args) == 0
    err = capsys.readouterr().err
    assert "2 paths fully observed" in err and "1 events outside the graph" in err
    sarif = json.loads(out.read_text(encoding="utf-8"))
    statuses = {r["properties"]["observed"]["status"] for r in sarif["runs"][0]["results"]}
    assert statuses == {"full"}
    assert "Paths fully seen" in html_out.read_text(encoding="utf-8")
    first = html_out.read_bytes()
    assert run(args) == 0 and html_out.read_bytes() == first  # deterministic


def test_bad_trace_exit_code_2(root, tmp_path, capsys):
    bad = tmp_path / "t.jsonl"
    bad.write_text("not json\n", encoding="utf-8")
    src = root / "examples" / "toy_agent"
    assert run(["scan", src, "--annotations", src / "annotations.json", "--trace", bad, "-o", tmp_path / "o.sarif"]) == 2
    assert "invalid JSON" in capsys.readouterr().err
