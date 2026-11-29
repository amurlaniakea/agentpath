# Real-code check: Aider (the paper's CVE-2026-10177 path)

This directory holds only the annotations; Aider itself is **not** vendored (Apache-2.0, clone it yourself).

```bash
git clone https://github.com/Aider-AI/aider.git && cd aider && git checkout 5dc9490bb35f9729ef2c95d00a19ccd30c26339c
agentpath scan . --annotations /path/to/agentpath/examples/aider_real/annotations.json \
  -o aider.sarif --html aider.html
```

## What was observed (checkout of `main` taken 2026-11-28, version string `0.86.3.dev`, commit `5dc9490bb35f9729ef2c95d00a19ccd30c26339c`)

* 80 Python files parsed, **764 nodes, 1071 edges**, 140 critical nodes auto-detected; whole run **≈ 0.5 s**; no truncation.
* The top-ranked path (priority 0.5) is
  `main.main → Coder.run → Coder.run_one → Coder.preproc_user_input → Coder.check_for_urls → Commands.cmd_web → Scraper.scrape → Scraper.scrape_with_httpx`.

## What was automatic and what was manual (read this before quoting the result)

* **Automatic:** the call chain `Coder.run → … → Scraper.scrape → scrape_with_httpx` (resolved from the code) and the critical node
  `scrape_with_httpx` (detected from `httpx.Client`).
* **Manual, taken from the paper:** the entry point, the weakness annotations (CWE-20 / CWE-918 / CWE-200 and the URL-confirmation guardrail),
  and one bridge edge `main.main → Coder.run`. The builder cannot resolve it because `coder = Coder.create(...)` is a factory call and
  `.run` is not a unique method name.
* The tool did **not** discover the weakness and did **not** check whether this checkout is still vulnerable (the paper's CVE may be fixed
  upstream). It only shows that the structure described in the paper is recovered from real code and ranked first.
* Other paths in the report are noise from the entry's own CWE-20 annotation combined with 139 other auto-detected critical nodes
  (for example file or shell calls in helpers). Ranking by severity pushes them down; review them with that in mind.

## Without the manual bridge edge (0.7.0)

`coder = Coder.create(...)` is a factory with **no return annotation** (it returns `res = coder(...)` from a loop over `coders.__all__`), so declared types cannot resolve it.
The opt-in `--factory-returns` assumes an unannotated classmethod returns its own class:

```bash
# annotations.json without the "edges" entry
agentpath scan . --annotations annotations-no-bridge.json --no-auto-critical --factory-returns -o aider.sarif
```

Result on the same commit: one path, `main → Coder.run → run_one → preproc_user_input → check_for_urls → cmd_web → scrape`, whose first hop is labelled `typed-factory`
(low confidence: it is an assumption, not a declaration) and the rest firm (`self`, `unique-name`, `typed`). Without the flag there is no path, as before.
The flag also adds 5 other `typed-factory` edges, all of the form `<caller> → Coder.run / Coder.get_repo_map` (checked: they are real `coder.run()` calls).
