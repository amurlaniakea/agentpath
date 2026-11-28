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
| D7 | Name `agent-audit-kg` kept (provisional). | |

Refinements made while implementing (not in the original spec):

* **D8 — annotations are JSON, not YAML**, to keep the tool dependency-free. YAML can be added later.
* **D9 — node roles are flags** (`entry`, `critical`) separate from the functional `type`
  (`llm_interface`, `tool_wrapper`, `memory_op`, `other`), because one node can be both entry and critical.
* **D10 — `--min-weaknesses` defaults to 1**: weakness-free paths are not reported unless asked for. Filtering happens *before* reduction.
* **D11 — path reduction order follows the paper**: derive → filter → drop contained sub-paths → group by (entry, critical, weaknesses) → score.
  Consequence: a path ending at a critical node that continues to another critical node is dropped in favour of the longer one (use `--keep-subpaths` to keep both).
* **D12 — determinism**: no timestamps, sorted keys, stable tie-breaking; results rounded to 9 decimals. A `partialFingerprint` per path is the SHA-256 of its node list.
* **D13 — fixtures derived from the paper** (Fig. 1 and Fig. 4) use simplified entity names, no file paths, and collapse edges the paper omits. They are marked as hand-annotated in `meta`.
