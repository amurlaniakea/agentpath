# Changelog

## 0.2.0

* **Renamed to `agentpath`** (package, CLI, SARIF tool name, schema ids). Files from 0.1.x are still accepted.
* `--html`: self-contained, deterministic, offline HTML dashboard (graph, ranked paths, details) with a strict embedded CSP.
* `--trace`: JSONL execution-trace overlay; paths marked `full`/`partial`/`none` in HTML and SARIF (`properties.observed`). Evidence, not validation.
* More tests (74), including hostile-node-name injection tests for the report.
* Docs: SPEC v0.2, decisions D14–D18, `docs/GITHUB.md`, `CITATION.cff`, `SECURITY.md`.

## 0.1.0

* Graph model with canonical JSON, validation and CWE-based default severities.
* `ast` builder for Python (invocation edges, critical-call catalogue).
* JSON annotations and Semgrep JSON import.
* Path derivation, reduction and prioritisation (independent implementation of the AgentLens description).
* Deterministic SARIF 2.1.0 export; CLI `build`, `audit`, `scan`.
* Fixtures from the paper: Aider SSRF (Fig. 4) and architect→editor hand-off (Fig. 1).
