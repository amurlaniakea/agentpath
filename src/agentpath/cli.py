# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Pedro Sordo Martínez
"""Command-line interface: build | audit | scan."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .annotations import AnnotationError, apply_annotations, load_annotations
from .builder import build_graph
from .model import Graph, GraphError
from .paths import audit
from .report import build_html
from .sarif import dumps, sha256_text, to_sarif
from .semgrep_import import import_semgrep
from .trace import load_trace, observe_path, summarize


def _common_graph_opts(p: argparse.ArgumentParser, *, builds: bool = False) -> None:
    if builds:
        p.add_argument("--no-type-resolution", action="store_true",
                       help="do not resolve receivers through declared types (class/param annotations, self.x = Cls(...))")
        p.add_argument("--factory-returns", action="store_true",
                       help="assume an unannotated classmethod/staticmethod returns an instance of its own class "
                            "(edges marked 'typed-factory'; approximate; resolves e.g. coder = Coder.create(...); coder.run())")
        p.add_argument("--typed-overrides", type=int, default=0, metavar="N",
                       help="also link a typed call to every subclass override when there are 1..N of them "
                            "(edges marked 'typed-override'; class-hierarchy over-approximation; default 0 = off)")
        p.add_argument(
            "--ambiguous-limit", type=int, default=0, metavar="N",
            help="also link attribute calls whose method name matches 2..N methods to all of them (edges marked 'ambiguous'; "
                 "over-approximation for dynamically dispatched code; default 0 = off)",
        )
        p.add_argument(
            "--no-auto-critical", action="store_true",
            help="ignore auto-detected critical calls; only nodes listed under 'critical' in the annotations are critical",
        )
    p.add_argument("--annotations", metavar="FILE", help="JSON annotations (entries, critical, weaknesses, guardrails)")
    p.add_argument("--semgrep-json", metavar="FILE", help="Semgrep --json output to import as weaknesses")
    p.add_argument("--lenient", action="store_true", help="warn instead of failing on annotations that match no node")


def _audit_opts(p: argparse.ArgumentParser) -> None:
    p.add_argument("-o", "--output", required=True, metavar="FILE", help="SARIF output file")
    p.add_argument("--uri-prefix", default="", metavar="DIR",
                   help="directory of the scan root relative to the repository root; prepended to SARIF file paths "
                        "(needed for GitHub code scanning when scanning a subdirectory)")
    p.add_argument("--max-depth", type=int, default=12, help="max nodes per path (default 12)")
    p.add_argument("--max-paths", type=int, default=10_000, help="max candidate paths (default 10000)")
    p.add_argument("--alpha", type=float, default=0.7, help="weakness-severity weight (default 0.7)")
    p.add_argument("--beta", type=float, default=0.3, help="path-length penalty weight (default 0.3)")
    p.add_argument("--min-weaknesses", type=int, default=1, help="min weaknesses for a path to be reported (default 1)")
    p.add_argument("--keep-subpaths", action="store_true", help="do not drop paths contained in longer paths")
    p.add_argument("--trace", metavar="FILE", help="JSONL execution trace ({\"entity\": ..., \"session\": ...}); marks paths as observed")
    p.add_argument("--html", metavar="FILE", help="also write a self-contained HTML report")
    p.add_argument("--print-hash", action="store_true", help="print the SHA-256 of the SARIF file to stdout")


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="agentpath",
        description="Deterministic Audit Knowledge Graph and audit-path derivation for LLM agents (static, no LLM, no execution).",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build", help="build graph.json from a Python source tree")
    b.add_argument("path", help="directory with the agent's Python code")
    b.add_argument("-o", "--output", required=True, metavar="FILE", help="graph JSON output")
    _common_graph_opts(b, builds=True)

    a = sub.add_parser("audit", help="derive audit paths from a graph.json and write SARIF")
    a.add_argument("graph", help="graph JSON (from 'build' or hand-written)")
    _common_graph_opts(a)
    _audit_opts(a)

    s = sub.add_parser("scan", help="build + audit in one step")
    s.add_argument("path", help="directory with the agent's Python code")
    s.add_argument("--graph-out", metavar="FILE", help="also write the graph JSON")
    _common_graph_opts(s, builds=True)
    _audit_opts(s)
    return ap


def _prepare(graph: Graph, args: argparse.Namespace) -> None:
    if getattr(args, "no_auto_critical", False):
        for node in graph.nodes.values():
            node.roles = [r for r in node.roles if r != "critical"]  # 'critical_calls' attrs are kept for reference
    if args.annotations:
        for w in apply_annotations(graph, load_annotations(args.annotations), strict=not args.lenient):
            print(f"warning: {w}", file=sys.stderr)
    if args.semgrep_json:
        data = json.loads(Path(args.semgrep_json).read_text(encoding="utf-8"))
        added, unmatched = import_semgrep(graph, data)
        print(f"semgrep: {added} weaknesses imported, {unmatched} results outside any known function", file=sys.stderr)


def _write_graph(graph: Graph, path: str) -> None:
    Path(path).write_text(dumps(graph.to_dict()), encoding="utf-8")


def _run_audit(graph: Graph, args: argparse.Namespace) -> None:
    if not graph.entries():
        print("warning: no entry nodes (use 'entries' in the annotations file); no paths can be derived", file=sys.stderr)
    if not graph.criticals():
        print("warning: no critical nodes; no paths can be derived", file=sys.stderr)
    res = audit(
        graph,
        max_depth=args.max_depth,
        max_paths=args.max_paths,
        alpha=args.alpha,
        beta=args.beta,
        min_weaknesses=args.min_weaknesses,
        keep_subpaths=args.keep_subpaths,
    )
    params = {
        "maxDepth": args.max_depth, "maxPaths": args.max_paths, "alpha": args.alpha, "beta": args.beta,
        "minWeaknesses": args.min_weaknesses, "keepSubpaths": args.keep_subpaths, "uriPrefix": args.uri_prefix,
    }
    observations = trace_summary = None
    if args.trace:
        trace_summary = summarize(graph, load_trace(args.trace))
        observations = {sp.nodes: observe_path(trace_summary, sp.nodes) for sp in res.paths}
        print(
            f"trace: {trace_summary.events} events, {len(trace_summary.sessions)} sessions, "
            f"{trace_summary.unmatched_total} events outside the graph, "
            f"{sum(1 for o in observations.values() if o.status == 'full')} paths fully observed",
            file=sys.stderr,
        )
    text = dumps(to_sarif(graph, res, params, observations, trace_summary, args.uri_prefix))
    Path(args.output).write_text(text, encoding="utf-8")
    if args.html:
        Path(args.html).write_text(build_html(graph, res, observations, trace_summary), encoding="utf-8")
    print(
        f"nodes={len(graph.nodes)} edges={len(graph.edges)} entries={len(graph.entries())} "
        f"critical={len(graph.criticals())} candidates={res.candidates} reported={len(res.paths)}"
        + (" TRUNCATED" if res.truncated else ""),
        file=sys.stderr,
    )
    if args.print_hash:
        print(sha256_text(text))


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.cmd == "build":
            graph = build_graph(
                args.path, ambiguous_limit=args.ambiguous_limit, typed_overrides=args.typed_overrides,
                type_resolution=not args.no_type_resolution, factory_returns=args.factory_returns,
            )
            _prepare(graph, args)
            _write_graph(graph, args.output)
        elif args.cmd == "audit":
            graph = Graph.from_dict(json.loads(Path(args.graph).read_text(encoding="utf-8")))
            _prepare(graph, args)
            _run_audit(graph, args)
        else:  # scan
            graph = build_graph(
                args.path, ambiguous_limit=args.ambiguous_limit, typed_overrides=args.typed_overrides,
                type_resolution=not args.no_type_resolution, factory_returns=args.factory_returns,
            )
            _prepare(graph, args)
            if args.graph_out:
                _write_graph(graph, args.graph_out)
            _run_audit(graph, args)
    except (AnnotationError, GraphError, ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0
