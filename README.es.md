# agent-audit-kg

**Audit Knowledge Graph** determinista y **derivación de caminos de auditoría** para código de agentes LLM.
Estático, sin llamadas a LLM, sin red y sin ejecutar el agente auditado. Salida: **SARIF 2.1.0**.

> **Estado: alfa (0.1.0).** Es una herramienta de cribado previo: deriva y prioriza caminos *candidatos* desde
> puntos de entrada controlables por un atacante hasta operaciones críticas. **No** valida que el camino sea
> alcanzable ni explotable. Cada resultado SARIF lleva `"validated": false`.

## Inspiración e independencia

El esquema del grafo y el pipeline de caminos siguen la *descripción* de **AgentLens** (Lv et al.,
arXiv:2611.34380, 25-nov-2026). Es una **reimplementación independiente solo de la parte determinista**
(grafo, derivación, reducción y priorización). No se usa código del artefacto del paper. La generación de
payloads con LLM y la validación dinámica quedan **fuera de alcance**. Este repo no afirma los resultados de detección del paper.

## Instalación

```bash
git clone <url-de-tu-remoto> agent-audit-kg && cd agent-audit-kg
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

Python ≥ 3.10, sin dependencias en tiempo de ejecución.

## Uso rápido

```bash
agent-audit-kg scan examples/toy_agent --annotations examples/toy_agent/annotations.json -o out.sarif --graph-out graph.json
agent-audit-kg audit examples/aider_ssrf/graph.json -o aider.sarif      # caso SSRF de Aider (CVE-2026-10177)
agent-audit-kg scan examples/toy_agent --annotations examples/toy_agent/annotations.json -o out.sarif --print-hash
```

Subcomandos: `build` (código → graph.json), `audit` (graph.json → SARIF), `scan` (ambos).

## Anotaciones

Los puntos de entrada los declaras tú (la superficie de ataque es una decisión de diseño). Las operaciones
críticas se detectan automáticamente con un catálogo pequeño de llamadas peligrosas y se pueden ampliar a mano.
Las debilidades pueden venir también de **Semgrep** (`semgrep --json` desde la raíz del repo y `--semgrep-json`).
Formato y detalles en el README en inglés.

## Limitaciones

* Solo estático; no valida alcanzabilidad ni explotabilidad. Los resultados son pistas, no hallazgos.
* Solo Python; la resolución de llamadas con `ast` es conservadora (no resuelve despacho dinámico, callbacks, reflexión ni registros de herramientas).
* El constructor solo emite aristas de invocación.
* Guardrails y debilidades no evidentes no se extraen automáticamente.
* No se afirma ninguna tasa de falsos positivos/negativos; no se ha medido ninguna.

Decisiones de diseño en `docs/decisions.md`; especificación en `docs/SPEC.md`.

## Licencia

Copyright (C) 2026 Pedro Sordo Martínez. Licencia **AGPL-3.0-or-later** (ver `LICENSE`).
