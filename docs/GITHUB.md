# GitHub repository settings

## About → Description (≤ 350 characters)

```
Static, deterministic attack-path auditing for LLM agents: builds an audit knowledge graph from Python agent code, ranks entry→critical-operation paths, exports SARIF + an offline HTML dashboard. No LLM, no network. Inspired by AgentLens (arXiv:2611.34380).
```

## Topics (GitHub allows up to 20; lowercase, hyphens)

```
llm-agents  ai-agent-security  llm-security  ai-security  agent-security  security-audit  attack-path
knowledge-graph  static-analysis  sarif  devsecops  appsec  python  cwe  vulnerability-analysis  agentic-ai
```

## Optional checks before announcing

* Settings → General: enable Issues; disable Wiki/Projects if unused.
* Settings → Code security: enable *Private vulnerability reporting* (referenced by `SECURITY.md`).
* Add a screenshot of `report.html` to the README once you have generated one.
* Release: `git tag -a v0.2.0 -m "agentpath 0.2.0" && git push origin v0.2.0`, then create a GitHub release from the tag
  (the `CHANGELOG.md` entry is the release text). Connect the repository to Zenodo before releasing if you want a DOI.
* PyPI: a free name is not reserved until something is published. Only publish when you are ready to maintain it.
