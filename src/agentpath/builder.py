# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Pedro Sordo Martínez
"""Agent Profile Graph builder for Python code, based on the standard ``ast`` module.

Scope (see docs/decisions.md):
* nodes are module-level functions and methods (nested functions are folded into their parent);
* only *invocation* edges are emitted; calls are resolved statically and conservatively;
* call targets are resolved, in order, by: ``self.m`` in the same class, **declared types** (class-level / ``self.x: T``
  annotations, ``self.x = Cls(...)``, parameter annotations, ``x = Cls(...)``; inherited methods included), imports and
  local names, and finally a project-unique method name;
* opt-in over-approximations (always marked on the edge): ``typed_overrides`` (subclass overrides of a typed receiver) and
  ``ambiguous_limit`` (method name shared by 2..N methods);
* reflection, callbacks, factories (``Cls.create()``) and registry-based tool lookup are NOT resolved;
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
class _Cls:
    qname: str
    module: str
    bases: list[ast.expr]
    fields: dict[str, ast.expr] = field(default_factory=dict)         # declared annotations (class-level or self.x: T)
    ctor_assigned: dict[str, ast.expr] = field(default_factory=dict)  # self.x = Cls(...)  -> the Cls expression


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
    local_types: dict[str, tuple[str, ast.expr]] = field(default_factory=dict)  # name -> ("ann"|"ctor", expr)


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


def _self_attr(target: ast.AST) -> str | None:
    if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "self":
        return target.attr
    return None


def _collect(body: list[ast.stmt], module: str, cls: str | None, file: str, out: list[_Fn], classes: dict[str, _Cls]) -> None:
    for stmt in body:
        if isinstance(stmt, ast.ClassDef):
            path = f"{cls}.{stmt.name}" if cls else stmt.name
            cq = f"{module}.{path}"
            c = classes.setdefault(cq, _Cls(cq, module, list(stmt.bases)))
            for item in stmt.body:
                if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                    c.fields.setdefault(item.target.id, item.annotation)
            _collect(stmt.body, module, path, file, out, classes)
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            qname = ".".join(x for x in (module, cls, stmt.name) if x)
            a = stmt.args
            allargs = [*a.posonlyargs, *a.args, *a.kwonlyargs]
            params = [x.arg for x in allargs]
            if a.vararg:
                params.append("*" + a.vararg.arg)
            if a.kwarg:
                params.append("**" + a.kwarg.arg)
            fn = _Fn(
                qname=qname, module=module, cls=cls, name=stmt.name, file=file,
                line_start=stmt.lineno, line_end=getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno,
                params=params, decorators=[d for d in (dotted(x.func if isinstance(x, ast.Call) else x) for x in stmt.decorator_list) if d],
            )
            for x in allargs:
                if x.annotation is not None and x.arg not in ("self", "cls"):
                    fn.local_types[x.arg] = ("ann", x.annotation)
            owner = classes.get(f"{module}.{cls}") if cls else None
            for sub in stmt.body:
                for n in ast.walk(sub):
                    if isinstance(n, ast.Call):
                        fn.calls.append(n)
                    elif isinstance(n, ast.AnnAssign):
                        if isinstance(n.target, ast.Name):
                            fn.local_types[n.target.id] = ("ann", n.annotation)
                        elif owner is not None and (attr := _self_attr(n.target)):
                            owner.fields.setdefault(attr, n.annotation)
                    elif isinstance(n, ast.Assign) and isinstance(n.value, ast.Call):
                        for t in n.targets:
                            if isinstance(t, ast.Name):
                                fn.local_types.setdefault(t.id, ("ctor", n.value.func))
                            elif owner is not None and (attr := _self_attr(t)):
                                owner.ctor_assigned.setdefault(attr, n.value.func)
            out.append(fn)
        elif isinstance(stmt, (ast.If, ast.Try, ast.With, ast.AsyncWith, ast.For, ast.While)):
            for fld in ("body", "orelse", "finalbody"):
                _collect(getattr(stmt, fld, []) or [], module, cls, file, out, classes)
            for h in getattr(stmt, "handlers", []) or []:
                _collect(h.body, module, cls, file, out, classes)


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


def build_graph(
    root: str | Path,
    *,
    excludes: Iterable[str] = DEFAULT_EXCLUDES,
    ambiguous_limit: int = 0,
    typed_overrides: int = 0,
    type_resolution: bool = True,
) -> Graph:
    """Build the Agent Profile Graph.

    ``type_resolution``: resolve receivers through declared types (on by default; edge resolution ``typed``).
    ``typed_overrides`` = N > 0: also link a typed call to every subclass override when there are 1..N of them
    (edge resolution ``typed-override``, class-hierarchy over-approximation).
    ``ambiguous_limit`` = N > 1: link an attribute call of unknown receiver type whose method name matches 2..N
    methods to all of them (edge resolution ``ambiguous``). Both over-approximations are off by default.
    """
    root = Path(root)
    if not root.is_dir():
        raise NotADirectoryError(f"{root} is not a directory")

    fns: list[_Fn] = []
    classes: dict[str, _Cls] = {}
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
        _collect(tree.body, module, None, rel.as_posix(), fns, classes)

    nodes: dict[str, _Fn] = {}
    for fn in fns:
        nodes.setdefault(fn.qname, fn)  # first definition wins

    short_methods: dict[str, list[str]] = {}
    for q, fn in nodes.items():
        if fn.cls:
            short_methods.setdefault(fn.name, []).append(q)
    short_classes: dict[str, list[str]] = {}
    for cq in classes:
        short_classes.setdefault(cq.rsplit(".", 1)[-1], []).append(cq)

    # -- type machinery -------------------------------------------------------------------------
    def resolve_class(d: str, module: str) -> str | None:
        alias = aliases.get(module, {})
        parts = d.split(".")
        expanded = ".".join([alias[parts[0]], *parts[1:]]) if parts[0] in alias else d
        for cand in (f"{module}.{d}", expanded, d):
            if cand in classes:
                return cand
        if parts[0] in alias:  # re-exported through a package __init__: accept a project-unique class name
            uniq = short_classes.get(expanded.rsplit(".", 1)[-1], [])
            if len(uniq) == 1:
                return uniq[0]
        return None

    def type_from_ann(expr: ast.expr | None, module: str, depth: int = 0) -> str | None:
        if expr is None or depth > 4:
            return None
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):  # forward reference
            try:
                return type_from_ann(ast.parse(expr.value, mode="eval").body, module, depth + 1)
            except SyntaxError:
                return None
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):  # X | None
            sides = [type_from_ann(s, module, depth + 1) for s in (expr.left, expr.right)]
            found = [s for s in sides if s]
            return found[0] if len(found) == 1 else None
        if isinstance(expr, ast.Subscript):
            head = (dotted(expr.value) or "").split(".")[-1]
            sl = expr.slice
            if head in ("Optional", "Annotated"):
                first = sl.elts[0] if isinstance(sl, ast.Tuple) and sl.elts else sl
                return type_from_ann(first, module, depth + 1)
            if head == "Union" and isinstance(sl, ast.Tuple):
                found = [t for t in (type_from_ann(e, module, depth + 1) for e in sl.elts) if t]
                return found[0] if len(set(found)) == 1 else None
            return None  # List[X], Dict[...] and other containers are not followed
        d = dotted(expr)
        return resolve_class(d, module) if d else None

    mro_cache: dict[str, list[str]] = {}

    def mro(cq: str) -> list[str]:
        if cq in mro_cache:
            return mro_cache[cq]
        seen: list[str] = []

        def visit(c: str) -> None:
            if c in seen:
                return
            seen.append(c)
            for b in classes[c].bases:
                bd = dotted(b)
                r = resolve_class(bd, classes[c].module) if bd else None
                if r:
                    visit(r)

        visit(cq)
        mro_cache[cq] = seen
        return seen

    children: dict[str, set[str]] = {}
    for cq in classes:
        for parent in mro(cq)[1:]:
            children.setdefault(parent, set()).add(cq)

    def field_type(cq: str, name: str) -> str | None:
        for c in mro(cq):
            cl = classes[c]
            if name in cl.fields:
                t = type_from_ann(cl.fields[name], cl.module)
                if t:
                    return t
            if name in cl.ctor_assigned:
                bd = dotted(cl.ctor_assigned[name])
                r = resolve_class(bd, cl.module) if bd else None
                if r:
                    return r
        return None

    def find_method(cq: str, m: str) -> str | None:
        for c in mro(cq):
            if f"{c}.{m}" in nodes:
                return f"{c}.{m}"
        return None

    def receiver_type(fn: _Fn, head: str) -> str | None:
        if head in ("self", "cls") and fn.cls:
            cq = f"{fn.module}.{fn.cls}"
            return cq if cq in classes else None
        if head in fn.local_types:
            kind, expr = fn.local_types[head]
            if kind == "ann":
                return type_from_ann(expr, fn.module)
            d = dotted(expr)
            return resolve_class(d, fn.module) if d else None
        return None

    # -- graph -----------------------------------------------------------------------------------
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
            typed_known = False
            if d:
                if head in ("self", "cls") and len(parts) == 2 and fn.cls:
                    cand = f"{fn.module}.{fn.cls}.{parts[1]}"
                    if cand in nodes:
                        target, how = cand, "self"
                if target is None and type_resolution and len(parts) >= 2:
                    t = receiver_type(fn, parts[0])
                    for attr in parts[1:-1]:
                        t = field_type(t, attr) if t else None
                    if t:
                        typed_known = True
                        found = find_method(t, parts[-1])
                        if found:
                            target, how = found, "typed"
                        if typed_overrides > 0:
                            base_cls = found.rsplit(".", 1)[0] if found else t
                            ovr = sorted(
                                f"{c}.{parts[-1]}" for c in children.get(base_cls, ())
                                if f"{c}.{parts[-1]}" in nodes and f"{c}.{parts[-1]}" != q
                            )
                            if 0 < len(ovr) <= typed_overrides:
                                for o in ovr:
                                    edges.add((q, o, "typed-override"))
                if target is None and not typed_known and len(parts) == 1:
                    for cand, h in (
                        (f"{fn.module}.{d}", "local"),
                        (f"{fn.module}.{d}.__init__", "local"),
                        (expanded, "import"),
                        (f"{expanded}.__init__", "import"),
                    ):
                        if cand in nodes:
                            target, how = cand, h
                            break
                if target is None and not typed_known and len(parts) > 1:
                    for cand, h in (
                        (f"{fn.module}.{d}", "local"),
                        (expanded, "import"),
                        (f"{expanded}.__init__", "import"),
                    ):
                        if cand in nodes:
                            target, how = cand, h
                            break
            if target is None and not typed_known and isinstance(call.func, ast.Attribute):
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
