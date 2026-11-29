# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Pedro Sordo Martínez
from agentpath.builder import build_graph


def write(tmp_path, rel, text):
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def edges(g):
    return {(e.src, e.dst, e.resolution) for e in g.edges}


def test_toy_agent(root):
    g = build_graph(root / "examples" / "toy_agent")
    assert set(g.nodes) == {
        "agent.Agent.handle_message", "agent.Agent.extract_url", "agent.Agent.fetch", "agent.Agent.run_tool",
    }
    assert g.criticals() == ["agent.Agent.fetch", "agent.Agent.run_tool"]
    assert g.nodes["agent.Agent.fetch"].attrs["critical_calls"] == ["net:requests.get"]
    assert g.nodes["agent.Agent.run_tool"].attrs["critical_calls"] == ["exec:subprocess.run"]
    assert ("agent.Agent.handle_message", "agent.Agent.fetch", "self") in edges(g)
    assert g.nodes["agent.Agent.fetch"].attrs["file"] == "agent.py"


def test_imports_aliases_and_relative(tmp_path):
    write(tmp_path, "pkg/__init__.py", "")
    write(tmp_path, "pkg/tools.py", "import subprocess as sp\n\ndef shell(cmd):\n    return sp.run(cmd)\n")
    write(tmp_path, "pkg/core.py", (
        "from .tools import shell\nfrom . import tools\n\n"
        "def a(x):\n    return shell(x)\n\n"
        "def b(x):\n    return tools.shell(x)\n"
    ))
    g = build_graph(tmp_path)
    assert ("pkg.core.a", "pkg.tools.shell", "import") in edges(g)
    assert ("pkg.core.b", "pkg.tools.shell", "import") in edges(g)
    assert g.nodes["pkg.tools.shell"].attrs["critical_calls"] == ["exec:subprocess.run"]


def test_local_function_shadowing_open_is_not_critical(tmp_path):
    write(tmp_path, "m.py", "def open(x):\n    return x\n\ndef f():\n    return open(1)\n")
    g = build_graph(tmp_path)
    assert "critical" not in g.nodes["m.f"].roles


def test_builtin_open_and_sql_attr_are_critical(tmp_path):
    write(tmp_path, "m.py", "def f(cur):\n    cur.execute('select 1')\n    return open('x')\n")
    g = build_graph(tmp_path)
    assert g.nodes["m.f"].attrs["critical_calls"] == ["fs:open", "sql:.execute"]


def test_unique_name_resolution_only_when_unambiguous(tmp_path):
    write(tmp_path, "m.py", (
        "class A:\n    def go(self):\n        pass\n    def only_a(self):\n        pass\n\n"
        "class B:\n    def go(self):\n        pass\n\n"
        "def f(obj):\n    obj.only_a()\n    obj.go()\n"
    ))
    g = build_graph(tmp_path)
    assert ("m.f", "m.A.only_a", "unique-name") in edges(g)
    assert not any(e.dst.endswith(".go") for e in g.edges)


def test_constructor_resolves_to_init(tmp_path):
    write(tmp_path, "m.py", "class K:\n    def __init__(self):\n        pass\n\ndef f():\n    return K()\n")
    g = build_graph(tmp_path)
    assert ("m.f", "m.K.__init__", "local") in edges(g)


def test_nested_functions_fold_into_parent(tmp_path):
    write(tmp_path, "m.py", "import os\n\ndef outer():\n    def inner():\n        os.system('x')\n    inner()\n")
    g = build_graph(tmp_path)
    assert set(g.nodes) == {"m.outer"}
    assert "critical" in g.nodes["m.outer"].roles


def test_syntax_errors_and_excluded_dirs(tmp_path):
    write(tmp_path, "good.py", "def f():\n    pass\n")
    write(tmp_path, "bad.py", "def (:\n")
    write(tmp_path, "tests/t.py", "def t():\n    pass\n")
    write(tmp_path, ".venv/x.py", "def v():\n    pass\n")
    g = build_graph(tmp_path)
    assert set(g.nodes) == {"good.f"}
    assert g.meta["files_skipped"] == ["bad.py"]
    assert g.meta["files_parsed"] == 1


def test_tool_decorator_sets_type(tmp_path):
    write(tmp_path, "m.py", "def tool(f):\n    return f\n\n@tool\ndef t():\n    pass\n")
    g = build_graph(tmp_path)
    assert g.nodes["m.t"].type == "tool_wrapper"


def test_build_is_deterministic(root):
    from agentpath.sarif import dumps
    a = dumps(build_graph(root / "examples" / "toy_agent").to_dict())
    b = dumps(build_graph(root / "examples" / "toy_agent").to_dict())
    assert a == b


def test_ambiguous_limit_links_all_candidates_but_is_off_by_default(tmp_path):
    write(tmp_path, "m.py", (
        "class A:\n    def go(self):\n        pass\n\nclass B:\n    def go(self):\n        pass\n\n"
        "class C:\n    def go(self):\n        pass\n\ndef f(obj):\n    obj.go()\n"
    ))
    assert not [e for e in build_graph(tmp_path).edges if e.src == "m.f"]
    g = build_graph(tmp_path, ambiguous_limit=3)
    assert {(e.dst, e.resolution) for e in g.edges if e.src == "m.f"} == {
        ("m.A.go", "ambiguous"), ("m.B.go", "ambiguous"), ("m.C.go", "ambiguous")}
    assert not [e for e in build_graph(tmp_path, ambiguous_limit=2).edges if e.src == "m.f"]  # 3 candidates > limit


def test_scanned_code_syntax_warnings_do_not_leak(tmp_path, recwarn):
    write(tmp_path, "m.py", 'import re\n\ndef f():\n    return re.compile("\\d+")\n')
    build_graph(tmp_path)
    assert not [w for w in recwarn if issubclass(w.category, SyntaxWarning)]


def test_edge_resolution_prefers_firm_over_ambiguous():
    from agentpath.model import Edge, Graph, Node
    g = Graph()
    g.nodes = {"a": Node("a"), "b": Node("b")}
    g.edges = [Edge("a", "b", resolution="ambiguous")]
    assert g.edge_resolution("a", "b") == "ambiguous"
    g.edges.append(Edge("a", "b", resolution="self"))
    assert g.edge_resolution("a", "b") == "self"
    assert g.edge_resolution("b", "a") == ""
