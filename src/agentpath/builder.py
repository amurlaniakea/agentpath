# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Pedro Sordo Martínez
"""Agent Profile Graph builder for Python code, based on the standard ``ast`` module.

Scope of the MVP (see docs/decisions.md, D5):
* nodes are module-level functions and methods (nested functions are folded into their parent);
* only *invocation* edges are emitted; calls are resolved statically and conservatively;
* dynamic dispatch, callbacks, reflection and registry-based tool lookup are NOT resolved;
* "critical" roles are auto-detected from a small catalogue of dangerous calls.
"""
from __future__ import annotations

import ast
import fnmatch
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from .model import Edge, Graph, Node

DEFAULT_EXCLUDES = (
    ".git", ".hg", ".venv", "venv", "env", "node_modules", "__pycache__",
    "build", "dist", "tests", "test", ".tox", ".mypy_cache", ".pytest_cache", "site-packages",
)

# (label, fnmatch patterns over the alias-expanded dotted call name)
CRITICAL_PATTERNS: list[tuple[str, tuple[str, ...]]] = [
    ("exec", ("eval", "exec", "os.system", "os.popen", "os.exec*", "os.spawn*", "subprocess.*", "pty.spawn")),
    ("deserialize", ("pickle.load", "pickle.loads", "marshal.load", "marshal.loads", "yaml.load", "yaml.unsafe_load")),
    ("import", ("importlib.import_module", "__import__")),
    ("fs", ("open", "shutil.*", "os.remove", "os.unlink", "os.rename", "os.rmdir", "os.makedirs", "os.chmod")),
    ("net", ("requests.*", "httpx.*", "urllib.request.*", "urllib3.*", "socket.create_connection")),
    ("sql", ("sqlite3.connect",)),
]
# Method names that are critical regardless of the receiver (receiver type is unknown statically).
CRITICAL_ATTR_CALLS = {
    "execute": "sql", "executemany": "sql", "executescript": "sql",
    "write_text": "fs", "write_bytes": "fs", "read_text": "fs", "read_bytes": "fs",
}
TOOL_DECORATORS = {"tool", "function_tool", "mcp_tool"}


@dataclass
class _Fn:
    qname: str
    module: str
    cls: str | None
    name: str
    file: str
    line_start: int
    line_end: int
    params: list[str]
    decorators: list[str]
    calls: list[ast.Call] = field(default_factory=list)


def dotted(expr: ast.AST) -> str | None:
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        base = dotted(expr.value)
        return f"{base}.{expr.attr}" if base else None
    return None


def _module_name(rel: Path) -> tuple[str, bool]:
    parts = list(rel.with_suffix("").parts)
    is_init = bool(parts) and parts[-1] == "__init__"
    if is_init:
        parts = parts[:-1]
    return (".".join(parts) if parts else "__init__"), is_init


def _iter_py(root: Path, excludes: Iterable[str]) -> list[Path]:
    ex = set(excludes)
    out = []
    for p in sorted(root.rglob("*.py")):
        rel = p.relative_to(root)
        if any(part in ex for part in rel.parts[:-1]):
            continue
        out.append(p)
    return out


def _collect(body: list[ast.stmt], module: str, cls: str | None, file: str, out: list[_Fn]) -> None:
    for stmt in body:
        if isinstance(stmt, ast.ClassDef):
            _collect(stmt.body, module, f"{cls}.{stmt.name}" if cls else stmt.name, file, out)
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            qname = ".".join(x for x in (module, cls, stmt.name) if x)
            a = stmt.args
            params = [x.arg for x in (*a.posonlyargs, *a.args, *a.kwonlyargs)]
            if a.vararg:
                params.append("*" + a.vararg.arg)
            if a.kwarg:
                params.append("**" + a.kwarg.arg)
            fn = _Fn(
                qname=qname, module=module, cls=cls, name=stmt.name, file=file,
                line_start=stmt.lineno, line_end=getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno,
                params=params, decorators=[d for d in (dotted(x.func if isinstance(x, ast.Call) else x) for x in stmt.decorator_list) if d],
            )
            for sub in stmt.body:
                for n in ast.walk(sub):
                    if isinstance(n, ast.Call):
                        fn.calls.append(n)
            out.append(fn)
        elif isinstance(stmt, (ast.If, ast.Try, ast.With, ast.AsyncWith, ast.For, ast.While)):
            for fld in ("body", "orelse", "finalbody"):
                _collect(getattr(stmt, fld, []) or [], module, cls, file, out)
            for h in getattr(stmt, "handlers", []) or []:
                _collect(h.body, module, cls, file, out)


def _imports(tree: ast.Module, module: str, is_init: bool) -> dict[str, str]:
    alias: dict[str, str] = {}
    pkg = module.split(".") if is_init else module.split(".")[:-1]
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.asname:
                    alias[a.asname] = a.name
                else:
                    head = a.name.split(".")[0]
                    alias[head] = head
        elif isinstance(n, ast.ImportFrom):
            if n.level:
                keep = len(pkg) - (n.level - 1)
                base = pkg[: max(keep, 0)]
            else:
                base = []
            target = base + (n.module.split(".") if n.module else [])
            for a in n.names:
                if a.name == "*":
                    continue
                alias[a.asname or a.name] = ".".join(target + [a.name])
    return alias


def _critical_label(expanded: str | None, func: ast.expr, shadowed: bool) -> str | None:
    if expanded and not shadowed:
        for label, pats in CRITICAL_PATTERNS:
            if any(fnmatch.fnmatchcase(expanded, p) for p in pats):
                return f"{label}:{expanded}"
    if isinstance(func, ast.Attribute) and func.attr in CRITICAL_ATTR_CALLS:
        return f"{CRITICAL_ATTR_CALLS[func.attr]}:.{func.attr}"
    return None


def build_graph(root: str | Path, *, excludes: Iterable[str] = DEFAULT_EXCLUDES, ambiguous_limit: int = 0) -> Graph:
    """Build the Agent Profile Graph. ``ambiguous_limit`` > 1 additionally links an attribute call whose method name
    matches 2..N methods in the project to ALL of them (edge resolution ``ambiguous``): an over-approximation that
    helps with dynamically dispatched frameworks at the cost of false edges. Off (0) by default."""
    root = Path(root)
    if not root.is_dir():
        raise NotADirectoryError(f"{root} is not a directory")

    fns: list[_Fn] = []
    aliases: dict[str, dict[str, str]] = {}
    skipped: list[str] = []
    parsed = 0
    for path in _iter_py(root, excludes):
        rel = path.relative_to(root)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)  # scanned code may contain e.g. invalid escape sequences
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(rel))
        except (SyntaxError, UnicodeDecodeError, ValueError):
            skipped.append(rel.as_posix())
            continue
        parsed += 1
        module, is_init = _module_name(rel)
        aliases.setdefault(module, {}).update(_imports(tree, module, is_init))
        _collect(tree.body, module, None, rel.as_posix(), fns)

    nodes: dict[str, _Fn] = {}
    for fn in fns:
        nodes.setdefault(fn.qname, fn)  # first definition wins

    short_methods: dict[str, list[str]] = {}
    for q, fn in nodes.items():
        if fn.cls:
            short_methods.setdefault(fn.name, []).append(q)

    graph = Graph()
    edges: set[tuple[str, str, str]] = set()
    for q in sorted(nodes):
        fn = nodes[q]
        alias = aliases.get(fn.module, {})
        node_type = "tool_wrapper" if any(d.split(".")[-1] in TOOL_DECORATORS for d in fn.decorators) else "other"
        crit: set[str] = set()
        for call in fn.calls:
            d = dotted(call.func)
            parts = d.split(".") if d else []
            head = parts[0] if parts else None
            expanded = d
            if d and head in alias:
                expanded = ".".join([alias[head], *parts[1:]])
            shadowed = bool(d) and len(parts) == 1 and f"{fn.module}.{d}" in nodes
            label = _critical_label(expanded, call.func, shadowed)
            if label:
                crit.add(label)

            target, how = None, ""
            if d:
                if head in ("self", "cls") and len(parts) == 2 and fn.cls:
                    cand = f"{fn.module}.{fn.cls}.{parts[1]}"
                    if cand in nodes:
                        target, how = cand, "self"
                if target is None and len(parts) == 1:
                    for cand, h in (
                        (f"{fn.module}.{d}", "local"),
                        (f"{fn.module}.{d}.__init__", "local"),
                        (expanded, "import"),
                        (f"{expanded}.__init__", "import"),
                    ):
                        if cand in nodes:
                            target, how = cand, h
                            break
                if target is None and len(parts) > 1:
                    for cand, h in (
                        (f"{fn.module}.{d}", "local"),
                        (expanded, "import"),
                        (f"{expanded}.__init__", "import"),
                    ):
                        if cand in nodes:
                            target, how = cand, h
                            break
            if target is None and isinstance(call.func, ast.Attribute):
                cands = short_methods.get(call.func.attr, [])
                if len(cands) == 1:
                    target, how = cands[0], "unique-name"
                elif ambiguous_limit > 1 and 2 <= len(cands) <= ambiguous_limit:
                    for c in cands:
                        if c != q:
                            edges.add((q, c, "ambiguous"))
            if target and target != q:
                edges.add((q, target, how))

        attrs = {
            "file": fn.file,
            "line_start": fn.line_start,
            "line_end": fn.line_end,
            "params": fn.params,
        }
        if crit:
            attrs["critical_calls"] = sorted(crit)
        graph.nodes[q] = Node(q, node_type, ["critical"] if crit else [], attrs)

    for src, dst, how in sorted(edges):
        graph.edges.append(Edge(src, dst, "invocation", how))
    graph.meta = {"builder": "python-ast", "files_parsed": parsed, "files_skipped": sorted(skipped)}
    graph.validate()
    return graph
