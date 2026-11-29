# Specification (MVP)

## Goal

CLI/library in Python that, given an agent's Python source and optional annotations, builds an Audit Knowledge
Graph, derives and prioritises audit paths, and emits SARIF. No LLM, no network, no execution of the agent.

## Out of scope

LLM payload generation, multi-turn scenarios, sandboxed execution, dynamic validation, languages other than
Python, automatic weakness discovery with an LLM, automatic guardrail extraction.

## Data model (`agentpath/graph/1`)

* **Node**: `entity` (qualified name), `type`, `roles` (`entry` / `critical`), `attrs` (`file`, `line_start`, `line_end`, `params`, `critical_calls`).
* **Edge**: `src`, `dst`, `kind` (`invocation` | `data_flow` | `control_flow`), `resolution`.
* **Weakness**: `entity`, `category` (usually `CWE-nnn`), `detail`, optional `severity` 0–10.
* **Guardrail**: `entity`, `mechanism`, `rule`.
* Canonical JSON: sorted keys, sorted collections, trailing newline.

## Path algorithm

1. Bounded DFS (simple paths) from entries to critical nodes.
2. Filter by minimum number of weaknesses.
3. Remove paths contained (contiguously) in longer paths; group by (entry, critical, weakness set) keeping the shortest.
4. `priority = α·V̂ − β·L̂` (α = 0.7, β = 0.3), normalised by the maximum over retained paths; zero denominator → 0.
5. Attach weaknesses and guardrails of each path's nodes.

## SARIF

SARIF 2.1.0; one `result` per path; `codeFlows/threadFlows` follow the path; `ruleId` = highest-severity CWE on the path
(or `AGENTPATH-NO-WEAKNESS`); `level` from the highest severity (≥ 8 error, ≥ 5 warning, else note);
`properties` carry priority, weaknesses, guardrails and `validated: false`.

## Phases and status (0.1.0)

| Phase | Content | Status |
|-------|---------|--------|
| 1 | Graph schema, JSON (de)serialisation, validation | done |
| 2 | `ast` builder (functions, methods, direct calls, imports, critical-call catalogue) | done, limits documented |
| 3 | Path derivation, reduction, prioritisation | done |
| 4 | SARIF exporter, deterministic | done, validated against the official schema in tests when available |
| 5 | Annotations (JSON) and Semgrep JSON import | done |

## Acceptance tests

* Aider SSRF fixture (paper Fig. 4, CVE-2026-10177): `main → check_for_urls → cmd_web → scrape` is derived and ranked first.
* Architect→editor hand-off fixture (paper Fig. 1, CVE-2026-10175).
* Determinism: same input → same SARIF bytes (also across different checkout paths).
* Reduction, priority formula, zero denominators, cycles, depth and path-count limits.
* SARIF validates against the SARIF 2.1.0 schema.

## v0.2 additions

| Item | Content | Status |
|------|---------|--------|
| 6 | HTML report (`--html`): counters, graph of reported paths, ranked table, details; offline, deterministic, CSP-hardened | done |
| 7 | Trace overlay (`--trace`): JSONL events -> per-path `full/partial/none`; shown in SARIF (`properties.observed`) and HTML | done |
| 8 | Rename to `agentpath`; legacy 0.1.x schema ids accepted | done |

Acceptance: hostile node names cannot inject markup or script; CSP hashes match the inline blocks; report and SARIF are byte-identical across runs;
a path split across sessions is never reported as `full`.

## v0.3 additions

| Item | Content | Status |
|------|---------|--------|
| 9 | Manual `edges` in annotations (bridge unresolved calls) | done |
| 10 | Real-code check on Aider 0.86.3.dev: paper's SSRF chain recovered and ranked first | done (optional test) |

## v0.4 additions

| Item | Content | Status |
|------|---------|--------|
| 11 | `--no-auto-critical`: critical nodes only from annotations | done |
| 12 | `--ambiguous-limit`: opt-in over-approximation + per-path hop confidence (SARIF + HTML) | done |
| 13 | MetaGPT exploration documenting dynamic-dispatch limits (optional test) | done |

## v0.5 additions

| Item | Content | Status |
|------|---------|--------|
| 14 | `--uri-prefix`: repository-relative SARIF paths | done, tested |
| 15 | Composite GitHub Action + manual demo workflow | done; upload verified on a real runner (2026-11-29) |

## v0.6 additions

| Item | Content | Status |
|------|---------|--------|
| 16 | Declared-type call resolution (`typed`), inherited methods, forward refs/Optional/Union | done, measured on Aider and MetaGPT |
| 17 | `--typed-overrides N`, `--no-type-resolution`; `approximateEdges` in SARIF and HTML marking | done |

## v0.7 additions

| Item | Content | Status |
|------|---------|--------|
| 18 | Return-type resolution (annotations, `Self`, `return cls(...)`, `await`, chained calls) | done, measured |
| 19 | `--factory-returns` (`typed-factory`, low confidence); SARIF `factoryEdges`; HTML marking | done; Aider SSRF chain derived without manual edge |

## Roadmap (not committed)

* More real-code fixtures from the paper's Table II: MetaGPT (Python) is feasible; Cline, Roo-Code (TypeScript) and Goose (Rust) are out of scope for a Python-only builder.
* Optional YAML annotations; `data_flow` edges from a lightweight intra-procedural analysis.
* Publish the Action to the Marketplace if desired.
* Registry/plugin lookups (`for c in REGISTRY`) and callbacks remain unresolved; explicit `edges` annotations are the escape hatch.
* Bridge to dynamic validation: consume the result of an *external* sandboxed run as evidence per path (no payload generation inside this repo).

## Not yet covered

The other ten CVEs in the paper's Table II (all but the two with function-level detail) need the real code of the evaluated versions
(Aider 0.86.3, MetaGPT 1.0.0, Roo-Code 3.51.1) to build fixtures; this is future work.
