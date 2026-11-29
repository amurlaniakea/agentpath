# Real-code exploration: MetaGPT (a limitation, documented on purpose)

Aider's call chain is resolved well statically (see `../aider_real`). MetaGPT is the opposite case: it dispatches almost everything
dynamically (`self.rc.todo.run()`, `self.rc.msg_buffer.push(...)`, `await self.env.run()`), which a conservative static builder cannot resolve.
This folder records what happens, so nobody mistakes the result for a finding.

```bash
git clone https://github.com/FoundationAgents/MetaGPT.git && cd MetaGPT && git checkout 11cdf466d042aece04fc6cfd13b28e1a70341b1f
agentpath scan . --annotations /path/to/agentpath/examples/metagpt_real/annotations.json --min-weaknesses 0 -o mg.sarif                      # default
agentpath scan . --annotations /path/to/agentpath/examples/metagpt_real/annotations.json --min-weaknesses 0 --ambiguous-limit 3 -o mg3.sarif  # opt-in
```

## Observed (commit `11cdf466d042…`, checked 2026-11-29)

* 890 Python files, **2999 nodes**, 3067 edges, ≈ 0.8 s. No weaknesses were annotated (this is a connectivity experiment, not an audit).
* Entry `Role.run`, default settings: it reaches 48 nodes and **0 critical nodes → 0 paths**. From `software_company.startup` it reaches only 10 nodes.
  Most real execution paths are invisible to the static builder (**false negatives**).
* With `--ambiguous-limit 3` (links an attribute call to *all* methods of that name when there are 2–3): reach grows (e.g. `startup` 10 → 38 nodes),
  and 2 paths appear. **Both contain ambiguous hops, and one is false**: `Role.put_message → GitRepository.push → shell_execute`.
  `put_message` actually calls `self.rc.msg_buffer.push(...)` (`MessageQueue.push` in `schema.py`); the ambiguous link also connected it to the unrelated `GitRepository.push`.
  The second path (`… → SimpleEngine._try_reconstruct_obj → import_class`) has one ambiguous hop and was not verified.
* With larger limits the over-approximation explodes (`--ambiguous-limit 10`: `startup` reaches ≈ 198 nodes).

## Takeaways

* A path with `ambiguousEdges > 0` is a **lead of lower confidence**; the HTML report marks the ambiguous hops. Never report it without reading the code.
* For dynamically dispatched frameworks, add explicit `edges` to the annotations for the hops you care about, or use a tool that models the framework.
* The paper's approach (LLM-assisted component extraction) is designed for this kind of code; the deterministic builder here is not.
