# agentpath

[![ci](https://github.com/amurlaniakea/agentpath/actions/workflows/ci.yml/badge.svg)](https://github.com/amurlaniakea/agentpath/actions/workflows/ci.yml)
[![license: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg)](LICENSE)

**Attack-path auditing for LLM agents.** `agentpath` reads an agent's Python code, builds an *audit knowledge graph*,
derives and ranks the paths that lead from attacker-controllable entry points to security-critical operations
(shell, filesystem, network, SQL, deserialisation…), and exports **SARIF 2.1.0** plus an **offline HTML dashboard**.
Deterministic, no LLM calls, no network, never executes the audited agent.

> **Status: alpha (0.7.0).** It produces ranked *candidate* paths for review. It does **not** prove that a path is
> reachable or exploitable: every SARIF result carries `"validated": false`. No detection rates are claimed.

## Why

A single weak function rarely explains an agent compromise. Risk appears when weaknesses chain along a workflow
(input → tool → sensitive operation) under the agent's own guardrails. `agentpath` makes that structure explicit,
reproducible (same input → same bytes) and reviewable in CI.

## Inspiration and independence

The graph schema and the path pipeline follow the *description* in **AgentLens: Graph-guided Security Auditing for
LLM-based Agents** (Lv et al., arXiv:2611.34380, 25 Nov 2026). `agentpath` is an **independent re-implementation of
the deterministic part only** (graph, path derivation, reduction, prioritisation). No code from the paper's artifact is
used. AgentLens also generates payloads with an LLM and validates paths by executing the agent; that is **out of scope**
here. Nothing in this repository claims the paper's results.

## Install

```bash
git clone git@github.com:amurlaniakea/agentpath.git && cd agentpath
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

Python ≥ 3.10. Runtime dependencies: none (standard library only).

## Quick start

```bash
# scan a Python agent project -> SARIF + HTML dashboard
agentpath scan examples/toy_agent \
  --annotations examples/toy_agent/annotations.json \
  -o out.sarif --html report.html

# overlay a recorded execution trace: which paths were actually seen running?
agentpath scan examples/toy_agent \
  --annotations examples/toy_agent/annotations.json \
  --trace examples/toy_agent/trace.jsonl \
  -o out.sarif --html report.html

# audit a hand-written graph (the paper's Aider SSRF case, CVE-2026-10177)
agentpath audit examples/aider_ssrf/graph.json -o aider.sarif --html aider.html

# reproducibility: same input -> same hash
agentpath scan examples/toy_agent --annotations examples/toy_agent/annotations.json -o out.sarif --print-hash
```

Subcommands: `build` (code → graph.json), `audit` (graph.json → SARIF/HTML), `scan` (both).

## The HTML dashboard

`--html report.html` writes one self-contained file: summary counters, the graph of reported paths, a ranked table and a
per-path detail panel (weaknesses, guardrails, trace evidence). Click a row to highlight its path. It works offline and
is deterministic. Because node names and details come from *untrusted* scanned code, everything is HTML-escaped,
data is rendered with `textContent`, and a strict Content-Security-Policy (no network, script/style by SHA-256 only) is embedded.

## Execution traces: "seen running" is not "exploited"

`--trace trace.jsonl` takes JSON Lines, one event per line, with the graph node name in `entity` and an optional `session`:

```json
{"session": "s1", "entity": "agent.Agent.handle_message"}
{"session": "s1", "entity": "agent.Agent.fetch"}
```

A path is **full** if its nodes appear in order within one session, **partial** if only some nodes were seen, **none**
otherwise. This is evidence of practical reachability, *not* proof that a weakness was triggered. `agentpath` is an
offline analyser: it does not intercept or monitor agents in real time. Any tracer can feed it (convert its output to JSONL).

## Annotations (JSON)

Entry points must be declared by you (an agent's attack surface is a design fact, not something to guess). Critical
operations are auto-detected from a small catalogue (`subprocess.*`, `eval`, `exec`, `open`, `requests.*`, `httpx.*`,
`urllib.request.*`, SQL `.execute`, `pickle.load`, …) and can be extended manually.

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

* Entities are qualified names (`module.Class.method`) or `fnmatch` patterns. Unknown entities fail the run (`--lenient` warns instead).
* `severity` is 0–10; if omitted, a project-default table by CWE is used (a heuristic, **not CVSS**; see `src/agentpath/model.py`).
* Weaknesses can also come from **Semgrep**: run `semgrep --json` from the repo root and pass `--semgrep-json results.json`.

## How paths are derived and ranked

1. Bounded DFS (`--max-depth`, `--max-paths`) from every `entry` node to every `critical` node.
2. Keep paths with at least `--min-weaknesses` weaknesses (default 1).
3. Reduce: drop paths contained in longer ones (`--keep-subpaths` disables it), then keep one path per (entry, critical, weakness set), shortest first.
4. Score: `priority = α·V̂ − β·L̂` with α = 0.7, β = 0.3 (the paper's values; configurable), where `V = Σ severity/10`
   over unique (entity, category) weaknesses and `V̂`, `L̂` are normalised by the maximum (zero denominator → 0).

Guardrails are **attached** to each path for the reviewer; they do **not** prune paths.

## GitHub Action and code scanning

```yaml
permissions:
  contents: read
  security-events: write          # needed to upload SARIF to code scanning
steps:
  - uses: actions/checkout@v6
  - uses: amurlaniakea/agentpath@v0.5.0
    with:
      path: .                                   # directory with the agent's Python code
      annotations: agentpath.annotations.json   # entries are required to get any path
      html: agentpath-report.html               # optional: also uploaded as a workflow artifact
```

Inputs: `path`, `annotations`, `output`, `html`, `min-weaknesses`, `extra-args` (e.g. `--no-auto-critical`), `upload` (`true`/`false`),
`category`, `python-version`. Workflow inputs reach the shell only through environment variables.

* Entity names in the annotations are **relative to the scan path** (scanning `src/` makes `app.agent.run`, not `src.app.agent.run`).
* When `path` is a subdirectory, the Action passes `--uri-prefix` so SARIF file paths are relative to the repository root, as code scanning requires.
  Use `--uri-prefix` yourself if you call the CLI on a subdirectory.
* Only `scan` results carry file/line locations. A hand-written graph (`audit`) without `file`/`line_start` attributes cannot be shown in code scanning.
* Code scanning is free on public repositories; private ones need GitHub Advanced Security.
* **Verification:** the manual workflow **code-scanning-demo** (Actions tab → *Run workflow*) has been run on a real runner by the author (2026-11-29): the SARIF upload
  worked and code scanning showed the two demo alerts (CWE-78 as error, CWE-918 as warning). It scans the deliberately vulnerable toy example; dismiss the alerts as "used in tests".

## How calls are resolved (and what the confidence labels mean)

The builder resolves each call, in order, by: `self.m` in the same class; **declared types**; imports and local names; and finally a project-unique method name.
Declared types come from class-level or `self.x: T` annotations, `self.x = Cls(...)`, parameter annotations, `x = Cls(...)`, **return annotations / `return cls(...)` / `-> Self`
of the called function** (also through `await` and chained calls such as `self.get_llm().aask()`), and inherited methods. `Optional`/`| None`/`Union`/`Annotated`/forward references are
understood; containers are not. Edges carry their `resolution`: `self`, `typed`, `local`, `import`, `unique-name` and `annotated` (manual) are **firm**.

Three **opt-in over-approximations** add low-confidence edges (a path using one reports it in SARIF, and the HTML marks the hop):

* `--typed-overrides N`: a typed call is also linked to every subclass override when there are 1..N of them (`typed-override`, class-hierarchy analysis).
* `--factory-returns`: an **unannotated** classmethod/staticmethod is assumed to return an instance of its own class or a subclass (`typed-factory`). It resolves
  `coder = Coder.create(...); coder.run()` in Aider (the assumption is exactly what the code does not declare, hence the label).
* `--ambiguous-limit N`: a call on a receiver of unknown type is linked to all N or fewer project methods with that name (`ambiguous`).

`--no-type-resolution` switches the type machinery off (0.5.0 behaviour); `--no-auto-critical` keeps only the critical nodes you list in the annotations
(on Aider: 22 paths → the single SSRF chain). Priority is relative: compare it only within one report (a single path always scores α − β).

Measured on real code: MetaGPT (dynamic dispatch): 0 → 1 fully firm path from `Role.run`; Aider: with `--factory-returns` the SSRF chain is derived **without** the manual bridge
edge. See [`examples/aider_real`](examples/aider_real) and [`examples/metagpt_real`](examples/metagpt_real).

## Limitations (read before trusting a result)

* Static analysis: no reachability or exploitability validation. Results are leads, not findings.
* Python only. Call resolution is conservative: reflection, callbacks, factories (`Cls.create()`), untyped receivers and tool registries are not resolved
  (calls on objects of unknown type link only when the method name is unique in the project).
* The builder produces invocation edges only (graph files may contain `data_flow`/`control_flow` edges).
* Guardrails and non-obvious weaknesses are not extracted automatically.
* Traces are an offline overlay; there is no live monitoring.
* No false-positive/false-negative rates have been measured, and no comparison with other tools has been made.

See [`docs/SPEC.md`](docs/SPEC.md), [`docs/decisions.md`](docs/decisions.md) and [`docs/GITHUB.md`](docs/GITHUB.md).

## Tests

```bash
./scripts/fetch_sarif_schema.sh   # optional: enables validation against the official SARIF 2.1.0 schema
pytest
```

The central acceptance test derives the paper's Aider SSRF path (`main → check_for_urls → cmd_web → scrape`) from the
hand-annotated graph in `examples/aider_ssrf` and checks that it ranks first.

## Related work (not evaluated here)

AgentFuzz (USENIX Security 2025), Agent Audit (arXiv:2603.22853), Agent-BOM (arXiv:2605.06812),
AgentSecGraph (arXiv:2610.03014), ClawAudit (arXiv:2606.21071).

## License

Copyright (C) 2026 Pedro Sordo Martínez. Licensed under **AGPL-3.0-or-later** (see [`LICENSE`](LICENSE)).
