# agent-audit-kg

Deterministic **Audit Knowledge Graph** and **audit-path derivation** for LLM-agent code.
Static, no LLM calls, no network, no execution of the audited agent. Output: **SARIF 2.1.0**.

> **Status: alpha (0.1.0).** This is a pre-screening tool: it derives and ranks *candidate* paths from
> attacker-controllable entry points to security-critical operations. It does **not** validate that
> a path is reachable or exploitable. Every SARIF result carries `"validated": false`.

## Why

A single weak function rarely explains an agent compromise; risk appears when weaknesses chain along a
workflow (input → tool → sensitive operation) under the agent's own guardrails. This tool makes that
structure explicit and reproducible, so it can run in CI and be reviewed like any other finding.

## Inspiration and independence

The graph schema and the path pipeline follow the *description* in
**AgentLens: Graph-guided Security Auditing for LLM-based Agents** (Lv et al., arXiv:2611.34380, 25 Nov 2026).
This is an **independent re-implementation of the deterministic part only** (graph, path derivation,
reduction, prioritisation). No code from the paper's artifact is used. AgentLens additionally generates
payloads with an LLM and validates paths dynamically; that is **out of scope** here. Nothing in this repo
claims the paper's detection results.

## Install

```bash
git clone git@github.com:amurlaniakea/agent-audit-kg.git agent-audit-kg && cd agent-audit-kg
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

Requires Python ≥ 3.10. Runtime dependencies: none (standard library only).

## Quick start

```bash
# 1. scan a Python agent project with an annotations file
agent-audit-kg scan examples/toy_agent \
  --annotations examples/toy_agent/annotations.json \
  -o out.sarif --graph-out graph.json

# 2. or audit a hand-written graph (e.g. the paper's Aider SSRF case, CVE-2026-10177)
agent-audit-kg audit examples/aider_ssrf/graph.json -o aider.sarif

# 3. reproducibility: print the SHA-256 of the SARIF (same input -> same hash)
agent-audit-kg scan examples/toy_agent --annotations examples/toy_agent/annotations.json -o out.sarif --print-hash
```

Subcommands: `build` (code → graph.json), `audit` (graph.json → SARIF), `scan` (both).

## Annotations (JSON)

Entry points must be declared by you (an agent's attack surface is a design fact, not something to guess).
Critical operations are auto-detected from a small catalogue of dangerous calls (`subprocess.*`, `eval`,
`exec`, `open`, `requests.*`, `httpx.*`, `urllib.request.*`, SQL `.execute`, `pickle.load`, ...) and can be extended manually.

```json
{
  "entries":   ["agent.Agent.handle_message", "agent.handlers.*"],
  "critical":  ["agent.Agent.send_email"],
  "weaknesses": [
    {"entity": "agent.Agent.fetch", "category": "CWE-918", "detail": "URL fetched without validation", "severity": 7}
  ],
  "guardrails": [
    {"entity": "agent.Agent.handle_message", "mechanism": "input length check", "rule": "< 4000 chars"}
  ]
}
```

* Entities are qualified names (`module.Class.method`) or `fnmatch` patterns.
* Unknown entities fail the run (use `--lenient` to warn instead).
* `severity` is 0–10; if omitted, a project-default table by CWE is used (a heuristic, **not CVSS**; see `src/agent_audit_kg/model.py`).
* Weaknesses can also come from **Semgrep**: run `semgrep --json` from the repo root and pass `--semgrep-json results.json`.

## How paths are derived and ranked

1. DFS (bounded by `--max-depth`, `--max-paths`) from every `entry` node to every `critical` node.
2. Keep paths with at least `--min-weaknesses` weaknesses (default 1).
3. Reduce: drop paths contained in longer ones (disable with `--keep-subpaths`), then keep one path per
   (entry, critical, weakness set), shortest first.
4. Score: `priority = α·V̂ − β·L̂` with α = 0.7, β = 0.3 (the paper's values; configurable), where
   `V = Σ severity/10` over unique (entity, category) weaknesses and `V̂`, `L̂` are normalised by the maximum
   (zero denominator → 0).

Guardrails are **attached** to each path for the reviewer; they do **not** prune paths (decision D4).

## Limitations (read before trusting a result)

* Static only: no reachability or exploitability validation. Results are leads, not findings.
* Python only. `ast`-based call resolution is conservative: dynamic dispatch, callbacks, reflection and
  tool registries are not resolved; calls on objects of unknown type are linked only when the method name is unique in the project.
* Only invocation edges are produced by the builder (graph files may contain `data_flow`/`control_flow` edges).
* Guardrails and non-obvious weaknesses are not extracted automatically.
* No false-positive/false-negative rates are claimed; none have been measured.

See `docs/decisions.md` for design decisions and `docs/SPEC.md` for the specification.

## Tests

```bash
./scripts/fetch_sarif_schema.sh   # optional: enables validation against the official SARIF 2.1.0 schema
pytest
```

The central acceptance test derives the paper's Aider SSRF path (`main → check_for_urls → cmd_web → scrape`)
from the hand-annotated graph in `examples/aider_ssrf` and checks that it ranks first.

## Related work (not evaluated here)

AgentFuzz (USENIX Security 2025), Agent Audit (arXiv:2603.22853), Agent-BOM (arXiv:2605.06812),
AgentSecGraph (arXiv:2610.03014), ClawAudit (arXiv:2606.21071). No comparison against them has been made.

## License

Copyright (C) 2026 Pedro Sordo Martínez. Licensed under **AGPL-3.0-or-later** (see `LICENSE`).
