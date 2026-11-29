# Changelog

## 0.7.0

* **Return types** feed the call resolution: return annotations, `-> Self`, `return cls(...)` / `return Cls(...)` (all returns agree), `await`, and chained calls (`self.get_llm().aask()`).
  Measured on MetaGPT: +71 `typed` edges, 10/10 sampled verified correct; 5 old name-only edges removed (3 false `model_dump_json`, 1 false `LLM().ask`, 1 polymorphic case recoverable with `--typed-overrides`).
  Aider is unchanged by default.
* **`--factory-returns`** (opt-in): an unannotated classmethod/staticmethod is assumed to return its own class (`typed-factory`, low confidence). On Aider it derives the SSRF chain
  **without the manual bridge edge** (`main → Coder.run` becomes a `typed-factory` hop).
* SARIF `factoryEdges` and `approximateEdges` (typed-override + typed-factory); the HTML marks assumed-factory hops.
* The builder is refactored around a single `resolve_call` / `expr_type` pair (no behaviour change by default on the 0.6.0 real-code tests).
* 115 tests (+ 8 optional real-code tests).

## 0.6.0

* **Declared-type call resolution** (on by default): class-level / `self.x: T` annotations, `self.x = Cls(...)`, parameter annotations, `x = Cls(...)`, inherited methods,
  `Optional`/`| None`/`Union`/`Annotated`/forward references, project-unique re-exports. Edges are marked `typed` (firm). A receiver of known type whose method is not defined in the project
  no longer falls back to a name-only guess.
* `--typed-overrides N` (opt-in): link a typed call to its 1..N subclass overrides (`typed-override`, low confidence). `--no-type-resolution` restores the 0.5.0 behaviour.
* Low-confidence hops are reported per path: SARIF `approximateEdges` (+ existing `ambiguousEdges`), HTML marks both.
* **MetaGPT**: from `Role.run`, 0 → 1 path with all hops firm (checked in the source); reach 48 → 138 nodes. 14 old name-only edges removed (13 false, 1 true recovered by `--typed-overrides`).
  Aider is essentially unchanged (reach from `main` 220 → 241 nodes; the SSRF chain test still holds).
* The code-scanning upload was **verified on a real runner** by the author (two demo alerts: CWE-78 error, CWE-918 warning).
* 106 tests (+ optional real-code tests).

## 0.5.0

* **GitHub Action** (`action.yml`, composite): installs agentpath, scans, optionally uploads the SARIF to code scanning and the HTML report as an artifact.
  Inputs reach the shell only through environment variables. Manual demo workflow `code-scanning-demo`.
* `--uri-prefix DIR`: SARIF file paths relative to the repository root when scanning a subdirectory (previously they were relative to the scan root, which code scanning cannot map).
* CI and Action dependencies updated (`checkout`/`setup-python`/`upload-artifact` v6, `codeql-action` v4) and `permissions: contents: read` set.
* 93 tests. Not yet verified: the upload to GitHub on a real runner (use the demo workflow).

## 0.4.0

* `--no-auto-critical` (build/scan): only nodes listed under `critical` in the annotations are critical. On Aider this takes the report from 22 paths to the single SSRF chain.
* `--ambiguous-limit N` (build/scan, off by default): links an attribute call that matches 2..N project methods to all of them (edge resolution `ambiguous`). An over-approximation for dynamically dispatched code.
* Every path now carries its hop confidence: SARIF `properties.edgeResolutions` / `ambiguousEdges`, and the HTML report marks ambiguous hops.
* Scanned code's `SyntaxWarning`s (e.g. invalid escape sequences) no longer leak to the output.
* **Real-code exploration of MetaGPT** (`examples/metagpt_real`): documents a limitation, including one path that is false because of ambiguous linking.
* 85 tests (+ optional real-code tests via `AGENTPATH_AIDER_SRC` / `AGENTPATH_METAGPT_SRC`).

## 0.3.0

* Annotations accept **manual `edges`** (exact qualified names) to bridge calls the static builder cannot resolve (factories, dynamic dispatch, callbacks). They are marked `resolution: "annotated"`.
* **Real-code check on Aider** (`examples/aider_real`, optional test via `AGENTPATH_AIDER_SRC`): on a `0.86.3.dev` checkout (764 nodes, 1071 edges, ~0.5 s) the call chain of the paper's SSRF case is recovered from the code and ranked first. Entry, weaknesses and one bridge edge were annotated by hand; see the README in that folder for exactly what was automatic.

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
