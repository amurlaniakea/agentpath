# Real-code exploration: MetaGPT (dynamic dispatch)

Aider's call chain is resolved well statically (see `../aider_real`). MetaGPT dispatches almost everything through
attributes (`self.rc.todo.run()`, `self.rc.msg_buffer.push(...)`, `self.llm.aask(...)`). This folder records how the builder behaves on it,
and how much **declared-type resolution** (0.6.0) improves things. This is a connectivity experiment, not an audit: no weaknesses are annotated.

```bash
git clone https://github.com/FoundationAgents/MetaGPT.git && cd MetaGPT && git checkout 11cdf466d042aece04fc6cfd13b28e1a70341b1f
A=/path/to/agentpath/examples/metagpt_real/annotations.json
agentpath scan . --annotations $A --min-weaknesses 0 --no-type-resolution -o a.sarif   # 0.5.0 behaviour
agentpath scan . --annotations $A --min-weaknesses 0 -o b.sarif                        # default
agentpath scan . --annotations $A --min-weaknesses 0 --typed-overrides 5 --ambiguous-limit 3 -o c.sarif
```

## Observed (commit `11cdf466d042…`, checked 2026-11-29; 890 files, 2999 nodes, ≈ 1.3 s)

| configuration | edges | paths from `Role.run` | of which all hops firm |
|---|---|---|---|
| `--no-type-resolution` (0.5.0) | 3067 | 0 | 0 |
| **default (declared types)** | 3515 | **1** | **1** |
| `--typed-overrides 5` | 3915 | 4 | 1 |
| `--typed-overrides 5 --ambiguous-limit 3` | 5095 | 10 | 1 |

* Reach from `Role.run` grows from 48 to 138 nodes (and from 0 to 2 critical nodes); from `Team.run`, from 5 to 24 nodes.
* The single firm path is
  `Role.run → react → _react → _act → Action.run → Action._run_action_node → ActionNode.fill → ActionNode.xml_fill` (critical: `eval`).
  Checked by hand in the source: `_act` calls `self.rc.todo.run(...)` (`todo` is annotated), `Action.run` calls `_run_action_node`, which calls `self.node.fill(...)`, which calls `self.xml_fill(...)`.
  The hops `_act → Action.run` and `_run_action_node → ActionNode.fill` are `typed`; whether the branch is taken at runtime depends on the action's configuration.
* Precision spot check (10 random added `typed` edges, all plausible and correct) and the 14 edges removed relative to 0.5.0: 13 were false name-only links
  (`x.model_dump_json()` linked to an unrelated class) that typed receivers now suppress; 1 was correct (`Environment.add_role → Role.set_env`, through the abstract `BaseRole`), and it is
  recovered with `--typed-overrides` (as a `typed-override` hop).
* Opt-in over-approximations add more paths, and **every extra path carries a low-confidence hop** (`typed-override` or `ambiguous`). With `--ambiguous-limit 3` a path
  `Role.put_message → GitRepository.push → shell_execute` appears that is **false** (`put_message` really calls `MessageQueue.push`).

## Takeaways

* Declared types are a cheap, precise gain on annotated code; they do not help where types are missing or where objects come from factories (`Coder.create(...)` in Aider).
* A path with low-confidence hops is a lead to read, not a finding. The HTML report and SARIF (`ambiguousEdges`, `approximateEdges`) mark them.
* The paper's approach (LLM-assisted component extraction) targets this kind of code; the deterministic builder here only covers what the source declares.
