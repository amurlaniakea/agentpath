# agentpath

**Auditoría de caminos de ataque para agentes LLM.** Lee el código Python de un agente, construye un *Audit Knowledge
Graph*, deriva y prioriza los caminos desde puntos de entrada controlables por un atacante hasta operaciones críticas
(shell, ficheros, red, SQL, deserialización…) y exporta **SARIF 2.1.0** y un **panel HTML sin conexión**.
Determinista, sin llamadas a LLM, sin red y sin ejecutar nunca el agente auditado.

> **Estado: alfa (0.4.0).** Produce caminos *candidatos* ordenados para revisión. **No** demuestra que un camino sea
> alcanzable ni explotable: cada resultado SARIF lleva `"validated": false`. No se afirma ninguna tasa de detección.

## Inspiración e independencia

El esquema del grafo y el pipeline siguen la *descripción* de **AgentLens** (Lv et al., arXiv:2611.34380, 25-nov-2026).
`agentpath` es una **reimplementación independiente solo de la parte determinista** (grafo, derivación, reducción y
priorización). No usa código del artefacto del paper. La generación de payloads con LLM y la validación ejecutando el
agente quedan **fuera de alcance**. Este repo no afirma los resultados del paper.

## Instalación y uso

```bash
git clone git@github.com:amurlaniakea/agentpath.git && cd agentpath
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

agentpath scan examples/toy_agent --annotations examples/toy_agent/annotations.json -o out.sarif --html informe.html
agentpath scan examples/toy_agent --annotations examples/toy_agent/annotations.json --trace examples/toy_agent/trace.jsonl -o out.sarif --html informe.html
agentpath audit examples/aider_ssrf/graph.json -o aider.sarif --html aider.html     # caso SSRF de Aider (CVE-2026-10177)
```

Python ≥ 3.10, sin dependencias en ejecución. Subcomandos: `build`, `audit`, `scan`.

## Panel HTML y trazas

`--html` escribe un único fichero autocontenido, determinista y sin conexión: contadores, grafo de los caminos
reportados, tabla ordenada y panel de detalle (debilidades, guardrails, evidencia de traza). Como los nombres vienen de
código **no confiable**, todo se escapa, los datos se pintan con `textContent` y el fichero incluye una
Content-Security-Policy estricta (sin red; script y estilo solo por hash SHA-256).

`--trace trace.jsonl` (una línea JSON por evento, con `entity` y `session` opcional) marca cada camino como **full**
(sus nodos aparecen en orden dentro de una sesión), **partial** o **none**. «Visto ejecutándose» es evidencia de
alcanzabilidad práctica, **no** prueba de explotación. `agentpath` es un analizador *offline*: no monitoriza agentes en
tiempo real; cualquier trazador puede alimentarlo convirtiendo su salida a JSONL.

## Limitaciones

* Solo estático; no valida alcanzabilidad ni explotabilidad. Los resultados son pistas, no hallazgos.
* Solo Python; la resolución de llamadas con `ast` es conservadora (sin despacho dinámico, callbacks, reflexión ni registros de herramientas).
* El constructor solo emite aristas de invocación; los guardrails y las debilidades no evidentes no se extraen automáticamente.
* No se ha medido ninguna tasa de falsos positivos/negativos ni se ha comparado con otras herramientas.

Más detalle en el README en inglés, `docs/SPEC.md`, `docs/decisions.md` y `docs/GITHUB.md`.

## Licencia

Copyright (C) 2026 Pedro Sordo Martínez. Licencia **AGPL-3.0-or-later** (ver `LICENSE`).
