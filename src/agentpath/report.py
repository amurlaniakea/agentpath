# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Pedro Sordo Martínez
"""Self-contained HTML report (graph + ranked paths + optional trace overlay).

Security notes (node names, details and rule text come from *untrusted* scanned code):
* every dynamic string is HTML-escaped; data for the interactive script is embedded as inert JSON
  with ``<``, ``>`` and ``&`` escaped, and rendered with ``textContent`` only;
* a strict Content-Security-Policy is embedded: no network, no external resources, script and style
  allowed only by SHA-256 hash of the exact inline blocks;
* the file is deterministic (no timestamps).
"""
from __future__ import annotations

import base64
import hashlib
import html
import json
from typing import Any

from . import __version__
from .model import Graph
from .paths import DerivationResult, ScoredPath
from .sarif import _level
from .trace import PathObservation, TraceSummary

X0, Y0, COLW, NODEW, NODEH, ROWH = 24, 24, 250, 200, 46, 64

CSS = """
:root{--bg:#fafafa;--fg:#1b1f24;--muted:#5b6570;--card:#fff;--line:#c9d1d9;--entry:#1f6feb;--crit:#cf222e;--sel:#bf8700;--ok:#1a7f37;--err:#cf222e;--warn:#9a6700;--note:#57606a}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#9da7b3;--card:#161b22;--line:#30363d;--entry:#58a6ff;--crit:#ff7b72;--sel:#e3b341;--ok:#3fb950;--err:#ff7b72;--warn:#d29922;--note:#8b949e}}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg)}
header,main{max-width:1200px;margin:0 auto;padding:16px}h1{margin:0;font-size:22px}h2{font-size:16px;margin:24px 0 8px}
.muted{color:var(--muted)}.warnbox{border:1px solid var(--warn);border-radius:6px;padding:8px 12px;margin:12px 0;background:var(--card)}
.stats{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}.stat{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:6px 12px}.stat b{display:block;font-size:18px}
.scroll{overflow:auto;border:1px solid var(--line);border-radius:6px;background:var(--card)}
svg{display:block}.node rect{fill:var(--card);stroke:var(--line);stroke-width:1.5}.node.entry rect{stroke:var(--entry);stroke-width:2.5}.node.crit rect{stroke:var(--crit);stroke-width:2.5}
.node.obs rect{fill:color-mix(in srgb,var(--ok) 14%,var(--card))}.node text{fill:var(--fg);font-size:12px}.node .sub{fill:var(--muted);font-size:10px}
.edge{fill:none;stroke:var(--muted);stroke-width:1.5;opacity:.8}.arrow{fill:var(--muted)}
.node.sel rect{stroke:var(--sel);stroke-width:3.5}.edge.sel{stroke:var(--sel);stroke-width:3;opacity:1}.node.dim,.edge.dim{opacity:.25}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line)}th,td{padding:6px 8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;word-break:break-word}
tr[data-i]{cursor:pointer}tr[data-i]:hover,tr[data-i]:focus,tr.sel{outline:2px solid var(--sel);outline-offset:-2px}
.badge{display:inline-block;padding:0 8px;border-radius:10px;border:1px solid currentColor;font-size:12px}.error{color:var(--err)}.warning{color:var(--warn)}.note{color:var(--note)}
.legend{display:flex;flex-wrap:wrap;gap:16px;margin:8px 0;color:var(--muted);font-size:12px}.legend i{display:inline-block;width:14px;height:10px;border:2px solid;margin-right:4px;vertical-align:middle}
.l-entry{border-color:var(--entry)}.l-crit{border-color:var(--crit)}.l-obs{border-color:var(--ok);background:color-mix(in srgb,var(--ok) 25%,transparent)}
#details{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:8px 16px}#details li{margin:8px 0}.wk{color:var(--err);font-size:13px}.gr{color:var(--ok);font-size:13px}
"""

JS = """(function(){"use strict";
var data=JSON.parse(document.getElementById("data").textContent);
var rows=document.querySelectorAll("tr[data-i]"),nodes=document.querySelectorAll("[data-node]"),edges=document.querySelectorAll("[data-edge]"),det=document.getElementById("details");
function el(t,x,c){var e=document.createElement(t);if(x!==undefined)e.textContent=x;if(c)e.className=c;return e}
function render(p){det.textContent="";
det.appendChild(el("h2","Path "+(p.i+1)+": "+p.names[0]+" \u2192 "+p.names[p.names.length-1]));
det.appendChild(el("p","Priority "+p.priority.toFixed(3)+" \u00b7 "+p.length+" nodes \u00b7 level "+p.level+(p.obs?" \u00b7 trace: "+p.obs.status:"")+" \u00b7 static candidate, not validated","muted"));
var ol=el("ol");p.names.forEach(function(name,k){var li=el("li");li.appendChild(el("strong",name));
if(p.amb.indexOf(k)>=0)li.appendChild(el("span"," \u00b7 reached via an AMBIGUOUS call link (lower confidence)","wk"));
if(p.ovr.indexOf(k)>=0)li.appendChild(el("span"," \u00b7 reached via a subclass-OVERRIDE link (approximate)","wk"));
if(p.fac.indexOf(k)>=0)li.appendChild(el("span"," \u00b7 reached via an ASSUMED FACTORY return (approximate)","wk"));
if(p.obs)li.appendChild(el("span",p.obs.flags[k]?" \u00b7 seen in trace":" \u00b7 not seen in trace","muted"));
p.w.forEach(function(w){if(w.e===name)li.appendChild(el("div","Weakness "+w.c+(w.d?": "+w.d:"")+" (severity "+w.s+")","wk"))});
p.g.forEach(function(g){if(g.e===name)li.appendChild(el("div","Guardrail "+g.m+": "+g.r,"gr"))});
ol.appendChild(li)});det.appendChild(ol)}
function select(i){var p=data.paths[i],ns={},es={};p.n.forEach(function(x){ns[x]=1});
for(var k=0;k<p.n.length-1;k++)es[p.n[k]+">"+p.n[k+1]]=1;
nodes.forEach(function(n){var on=!!ns[n.getAttribute("data-node")];n.classList.toggle("sel",on);n.classList.toggle("dim",!on)});
edges.forEach(function(e){var on=!!es[e.getAttribute("data-edge")];e.classList.toggle("sel",on);e.classList.toggle("dim",!on)});
rows.forEach(function(r){r.classList.toggle("sel",+r.getAttribute("data-i")===i)});render(p)}
rows.forEach(function(r){var i=+r.getAttribute("data-i");r.addEventListener("click",function(){select(i)});
r.addEventListener("keydown",function(e){if(e.key==="Enter"||e.key===" "){e.preventDefault();select(i)}})});
if(data.paths.length)select(0)})();"""


def _esc(x: Any) -> str:
    return html.escape(str(x), quote=True)


def _short(entity: str, limit: int = 28) -> str:
    s = ".".join(entity.split(".")[-2:])
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _hash(text: str) -> str:
    return "sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode("ascii")


def _safe_json(obj: Any) -> str:
    return (
        json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
        .replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    )


def build_html(
    graph: Graph,
    result: DerivationResult,
    observations: dict[tuple[str, ...], PathObservation] | None = None,
    trace: TraceSummary | None = None,
) -> str:
    paths: list[ScoredPath] = result.paths
    layer: dict[str, int] = {}
    first_rank: dict[str, int] = {}
    for rank, sp in enumerate(paths):
        for pos, n in enumerate(sp.nodes):
            if n not in layer or pos < layer[n]:
                layer[n] = pos
            first_rank.setdefault(n, rank)
    ordering = sorted(layer, key=lambda n: (layer[n], first_rank[n], n))
    ids = {n: i for i, n in enumerate(ordering)}
    row_in_layer: dict[int, int] = {}
    pos_xy: dict[str, tuple[int, int]] = {}
    for n in ordering:
        r = row_in_layer.get(layer[n], 0)
        row_in_layer[layer[n]] = r + 1
        pos_xy[n] = (X0 + layer[n] * COLW, Y0 + r * ROWH)
    max_layer = max(layer.values(), default=0)
    max_rows = max(row_in_layer.values(), default=1)
    width = X0 * 2 + max_layer * COLW + NODEW
    height = Y0 * 2 + (max_rows - 1) * ROWH + NODEH
    edge_set = sorted({(ids[a], ids[b]) for sp in paths for a, b in zip(sp.nodes, sp.nodes[1:])})
    observed_nodes = trace.observed_nodes if trace is not None else set()

    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
        f'role="img" aria-label="Audit graph with {len(ids)} nodes and {len(edge_set)} edges">',
        '<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">'
        '<path class="arrow" d="M0,0 L10,5 L0,10 z"/></marker></defs>',
    ]
    by_id = {i: n for n, i in ids.items()}
    for a, b in edge_set:
        (xa, ya), (xb, yb) = pos_xy[by_id[a]], pos_xy[by_id[b]]
        x1, y1, x2, y2 = xa + NODEW, ya + NODEH // 2, xb, yb + NODEH // 2
        svg.append(
            f'<path class="edge" data-edge="{a}&gt;{b}" marker-end="url(#ah)" '
            f'd="M{x1} {y1} C{x1 + 60} {y1} {x2 - 60} {y2} {x2} {y2}"/>'
        )
    for n in ordering:
        x, y = pos_xy[n]
        node = graph.nodes[n]
        cls = ["node"] + (["entry"] if "entry" in node.roles else []) + (["crit"] if "critical" in node.roles else [])
        if trace is not None and n in observed_nodes:
            cls.append("obs")
        cats = sorted({w.category for w in graph.weaknesses_of(n)})
        sub = " · ".join([r.upper() for r in sorted(node.roles)] + cats)
        sub = sub if len(sub) <= 34 else sub[:33] + "…"
        svg.append(
            f'<g class="{" ".join(cls)}" data-node="{ids[n]}"><title>{_esc(n)}</title>'
            f'<rect x="{x}" y="{y}" width="{NODEW}" height="{NODEH}" rx="6"/>'
            f'<text x="{x + 10}" y="{y + 19}">{_esc(_short(n))}</text>'
            f'<text class="sub" x="{x + 10}" y="{y + 35}">{_esc(sub)}</text></g>'
        )
    svg.append("</svg>")

    data_paths = []
    rows = []
    for i, sp in enumerate(paths):
        obs = observations[sp.nodes] if observations is not None else None
        level = _level(sp)
        data_paths.append(
            {
                "i": i, "n": [ids[x] for x in sp.nodes], "names": list(sp.nodes),
                "priority": sp.priority, "length": sp.length, "level": level,
                "w": [{"e": w.entity, "c": w.category, "d": w.detail, "s": w.effective_severity} for w in sp.weaknesses],
                "g": [{"e": g.entity, "m": g.mechanism, "r": g.rule} for g in sp.guardrails],
                "obs": {"status": obs.status, "flags": obs.observed} if obs else None,
                "amb": [k + 1 for k, (a, b) in enumerate(zip(sp.nodes, sp.nodes[1:])) if graph.edge_resolution(a, b) == "ambiguous"],
                "ovr": [k + 1 for k, (a, b) in enumerate(zip(sp.nodes, sp.nodes[1:])) if graph.edge_resolution(a, b) == "typed-override"],
                "fac": [k + 1 for k, (a, b) in enumerate(zip(sp.nodes, sp.nodes[1:])) if graph.edge_resolution(a, b) == "typed-factory"],
            }
        )
        cats = ", ".join(sorted({w.category for w in sp.weaknesses})) or "—"
        rows.append(
            f'<tr tabindex="0" data-i="{i}"><td>{i + 1}</td><td><span class="badge {level}">{level}</span></td>'
            f"<td>{sp.priority:.3f}</td><td>{_esc(sp.entry)} → {_esc(sp.critical)}</td><td>{sp.length}</td>"
            f"<td>{_esc(cats)}</td><td>{len(sp.guardrails)}</td><td>{len(data_paths[-1]['amb']) + len(data_paths[-1]['ovr']) + len(data_paths[-1]['fac'])}</td>"
            + (f"<td>{_esc(obs.status)}</td>" if obs else "")
            + "</tr>"
        )
    head = "<th>#</th><th>Level</th><th>Priority</th><th>Path</th><th>Nodes</th><th>Weaknesses</th><th>Guardrails</th><th>Low-confidence hops</th>"
    head += "<th>Trace</th>" if observations is not None else ""

    stats = [
        ("Nodes", len(graph.nodes)), ("Edges", len(graph.edges)), ("Entries", len(graph.entries())),
        ("Critical", len(graph.criticals())), ("Candidates", result.candidates), ("Reported", len(paths)),
    ]
    if trace is not None:
        full = sum(1 for o in (observations or {}).values() if o.status == "full")
        stats += [("Trace events", trace.events), ("Sessions", len(trace.sessions)), ("Paths fully seen", full)]
    stats_html = "".join(f'<div class="stat"><b>{_esc(v)}</b>{_esc(k)}</div>' for k, v in stats)

    legend = '<span><i class="l-entry"></i>entry</span><span><i class="l-crit"></i>critical operation</span>'
    if trace is not None:
        legend += '<span><i class="l-obs"></i>seen in trace</span>'

    notes = ["Static candidates: reachability and exploitability are <b>not validated</b>."]
    if trace is not None:
        notes.append("“Seen in trace” is evidence of reachability, <b>not</b> proof that a weakness was triggered.")
    if result.truncated:
        notes.append("Path enumeration was <b>truncated</b> by the limits; results are incomplete.")
    if trace is not None and trace.unmatched_total:
        notes.append(f"{trace.unmatched_total} trace events referenced entities that are not in the graph.")

    body_paths = (
        f'<table><caption class="muted">Ranked audit paths (click a row to highlight it)</caption>'
        f"<thead><tr>{head}</tr></thead><tbody>{''.join(rows)}</tbody></table>"
        if rows else '<p class="muted">No audit paths. Declare entry points in the annotations file and check that critical operations exist.</p>'
    )
    data_json = _safe_json({"paths": data_paths})
    csp = (
        f"default-src 'none'; style-src '{_hash(CSS)}'; script-src '{_hash(JS)}'; "
        "base-uri 'none'; form-action 'none'"
    )
    return (
        '<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{csp}">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>agentpath report</title>\n<style>{CSS}</style>\n</head>\n<body>\n"
        f'<header><h1>agentpath report</h1><div class="muted">agentpath {_esc(__version__)} · deterministic static audit</div>'
        + "".join(f'<div class="warnbox">{n}</div>' for n in notes)
        + f'<div class="stats">{stats_html}</div></header>\n<main>\n'
        f'<h2>Graph</h2><div class="legend">{legend}</div><div class="scroll">{"".join(svg)}</div>\n'
        f"<h2>Paths</h2>{body_paths}\n"
        '<h2>Details</h2><div id="details" aria-live="polite"><p class="muted">Select a path.</p></div>\n</main>\n'
        f'<script id="data" type="application/json">{data_json}</script>\n<script>{JS}</script>\n</body>\n</html>\n'
    )
