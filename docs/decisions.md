# Design decisions

Decisions D1–D7 were left open in the spec. They were taken **by default** so that implementation could proceed;
each one is reversible. Review and overturn any of them.

| ID | Decision taken | Notes |
|----|----------------|-------|
| D1 | Severity is a number 0–10 per weakness; default by CWE from a small table in `model.py`, overridable per annotation. `V(p) = Σ severity/10` over unique (entity, category) weaknesses on the path. | The paper uses "standardised scores" without defining them. This table is a project heuristic, not CVSS. |
| D2 | **Entries are declared manually** (names or `fnmatch` patterns). **Critical** nodes are auto-detected from a call catalogue (`builder.py`) and can be added manually. | An agent's attack surface is a design fact; guessing entries would create misleading paths. |
| D3 | Guardrails are **manual only** (annotations). | The paper does not describe automatic extraction. |
| D4 | Guardrails are **attached to paths, not used to prune them**. | The paper says guardrails affect feasibility but its derivation does not prune. Pruning is left to validation. |
| D5 | `ast` only, Python only; the builder emits **invocation edges only**. Unresolved dynamic dispatch is a documented limit. | `data_flow`/`control_flow` edges are accepted in graph files and traversed. |
| D6 | Standalone repository. | Positioning versus Agent Audit, Agent-BOM, AgentSecGraph and ClawAudit still needs a GitHub check (stars, licence, activity); not done. |
| D7 | Name `agentpath` kept (provisional). | |

Refinements made while implementing (not in the original spec):

* **D8 — annotations are JSON, not YAML**, to keep the tool dependency-free. YAML can be added later.
* **D9 — node roles are flags** (`entry`, `critical`) separate from the functional `type`
  (`llm_interface`, `tool_wrapper`, `memory_op`, `other`), because one node can be both entry and critical.
* **D10 — `--min-weaknesses` defaults to 1**: weakness-free paths are not reported unless asked for. Filtering happens *before* reduction.
* **D11 — path reduction order follows the paper**: derive → filter → drop contained sub-paths → group by (entry, critical, weaknesses) → score.
  Consequence: a path ending at a critical node that continues to another critical node is dropped in favour of the longer one (use `--keep-subpaths` to keep both).
* **D12 — determinism**: no timestamps, sorted keys, stable tie-breaking; results rounded to 9 decimals. A `partialFingerprint` per path is the SHA-256 of its node list.
* **D13 — fixtures derived from the paper** (Fig. 1 and Fig. 4) use simplified entity names, no file paths, and collapse edges the paper omits. They are marked as hand-annotated in `meta`.

## 0.2.0 decisions

* **D14 — name: `agentpath`.** Chosen because it says what the tool derives (attack paths of agents), is short, and was free on PyPI
  with no significant GitHub collision (checked 2026-11-28: only repos with ≤ 1 star). `agentlens` was discarded (it is the paper's name and
  a 1000+ star repository exists). Availability can change and a free PyPI name is not reserved until something is published.
  Schema ids moved to `agentpath/...`; files written by 0.1.x (`agent-audit-kg/...`) are still accepted.
* **D15 — trace overlay is evidence, not validation.** *full / partial / none* only says that nodes were seen in a trace (full = in order within one session).
  SARIF keeps `validated: false`; the HTML says so explicitly.
* **D16 — offline analyser, no live monitoring.** A real-time monitor needs interception of the running agent, which is a different product
  (an external witness/DFIR tool). `agentpath` only consumes recorded traces in a minimal JSONL format.
* **D17 — HTML report hardening.** Escaping everywhere, inert JSON data + `textContent`, CSP with SHA-256 for the only inline script and style,
  no inline event handlers or `style=` attributes, no external resources. Covered by tests with hostile node names.
* **D18 — report graph shows only nodes on reported paths**, laid out by the earliest position of each node in any path (deterministic).

## 0.3.0 decisions

* **D19 — manual edges instead of guessing receiver types.** Real code showed the builder cannot resolve `coder = Coder.create(...); coder.run()`
  (factory + non-unique method name). Instead of adding heuristics that would create false edges, annotations may declare bridge edges explicitly.
  They are visible in the graph (`resolution: "annotated"`), exact names only.
* **D20 — real-code result is reported with its provenance.** What was derived from code and what was annotated from the paper is spelled out in `examples/aider_real/README.md`.
  Not checked: whether the evaluated weakness still exists in that checkout.
* **D21 — known noise source.** The critical-call catalogue is deliberately broad (140 critical nodes in Aider). Severity-based ranking pushes weak candidates down, but
  an entry with its own weakness makes every reachable critical node a reportable path. A way to restrict criticals to annotated ones is a candidate for the roadmap.

## 0.4.0 decisions

* **D22 — `--no-auto-critical` is a build-time switch**, not an audit-time one: a saved graph no longer knows which critical roles were automatic.
* **D23 — ambiguity is opt-in and always visible.** The default builder never guesses. With `--ambiguous-limit N`, edges are marked `ambiguous`, paths report `ambiguousEdges`,
  and the HTML says "reached via an AMBIGUOUS call link". Measured on MetaGPT: reach grows with the limit, but so do false paths (verified example in `examples/metagpt_real`).
* **D24 — a documented failure is part of the deliverable.** MetaGPT shows the builder's false-negative side; it is kept as a README and an optional test rather than hidden.
* **D25 — priority is relative.** With a single reported path, `α·V̂ − β·L̂` is always `α − β` (0.4 with the defaults); compare priorities only within one report.

## 0.5.0 decisions

* **D26 — composite Action installing from `github.action_path`.** No PyPI release is needed; the action version is the repository tag.
* **D27 — inputs only via environment variables.** Interpolating `${{ inputs.* }}` into a shell script allows command injection; the Action passes them through `env`
  and builds the argument list in bash (tested locally with a hostile path).
* **D28 — `--uri-prefix` instead of guessing the repository root.** The scan root's location inside the repository is a fact of the workflow, so the Action computes it
  and the CLI takes it explicitly. Absolute prefixes and `..` are rejected.
* **D29 — action versions pinned one major behind the newest** (`checkout`/`setup-python`/`upload-artifact` v6, `codeql-action` v4) at the time of writing; bump deliberately.
* **D30 — the demo workflow is manual (`workflow_dispatch`)** so that the deliberately vulnerable toy example never creates alerts on its own.

## 0.6.0 decisions

* **D31 — declared types, not inference.** Only what the source declares is used (annotations, `self.x = Cls(...)`, `x = Cls(...)`); no flow analysis, no return-type propagation, no containers.
  This keeps the edges firm and explainable.
* **D32 — a typed receiver suppresses the name-only fallback.** If the receiver's type is known but the method is not defined in the project (e.g. a pydantic method inherited from the library),
  guessing by name creates false edges (13 of the 14 edges removed on MetaGPT). The cost is losing polymorphic targets reached through an abstract base; `--typed-overrides` recovers them as low-confidence hops.
* **D33 — override fan-out is class-hierarchy analysis and stays opt-in** (`--typed-overrides N`), marked `typed-override`, and counted as low confidence next to `ambiguous`.
* **D34 — type resolution is on by default** (it is precise on the measured codebases) with `--no-type-resolution` for reproducibility.
* **D35 — factories remain unresolved** (`coder = Coder.create(...)` in Aider needs the manual `edges` annotation).
* **D36 — verification claims follow evidence.** The Action's upload was marked unverified until the author ran the demo workflow on a real runner; it is documented as verified only after that.

## 0.7.0 decisions

* **D37 — the plan was corrected by evidence.** The roadmap item was "propagate declared return types to resolve factories". Looking at Aider's `Coder.create` showed it has no return annotation and returns
  a value built from a loop over a registry, so declarations alone cannot resolve the case that motivated the item. Declared return types are implemented anyway (they help annotated code, e.g. `LLM() -> BaseLLM` in MetaGPT),
  and the unannotated case is handled by an explicit, opt-in assumption.
* **D38 — return types are declarations only:** annotation, `-> Self`, or every `return` being a constructor call of one class (`cls(...)` included). Returns of nested functions are ignored; mixed or unknown returns give no type.
* **D39 — `--factory-returns` is an assumption and is labelled as one** (`typed-factory`, low confidence, `factoryEdges` in SARIF). It never overrides a declared return type.
* **D40 — a manual `edges` annotation remains the way to state a bridge the author knows to be true** (`annotated`, firm); `--factory-returns` is for exploring without knowing it.
