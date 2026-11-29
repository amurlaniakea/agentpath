# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Pedro Sordo Martínez
import pytest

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


# ---- declared-type resolution -------------------------------------------------------------------

def hop(g, a, b):
    return g.edge_resolution(a, b)


def test_class_level_annotation_chain_and_inherited_method(tmp_path):
    write(tmp_path, "m.py", (
        "class Action:\n    def run(self):\n        pass\n    def helper(self):\n        pass\n\n"
        "class Sub(Action):\n    pass\n\n"
        "class Ctx:\n    todo: Action = None\n\n"
        "class Role:\n    rc: Ctx\n    def act(self):\n        self.rc.todo.run()\n\n"
        "class Child(Role):\n    def go(self):\n        self.act()\n"
    ))
    g = build_graph(tmp_path)
    assert hop(g, "m.Role.act", "m.Action.run") == "typed"
    assert hop(g, "m.Child.go", "m.Role.act") == "typed"  # inherited method through self
    assert hop(g, "m.Role.act", "m.Sub.run") == ""      # no override fan-out unless asked
    assert hop(build_graph(tmp_path, type_resolution=False), "m.Role.act", "m.Action.run") == "unique-name"  # name-only fallback


@pytest.mark.parametrize("ann", ["Optional[Target]", "Target | None", '"Target"', "Union[Target, None]", "Annotated[Target, 1]"])
def test_annotation_forms_that_resolve(tmp_path, ann):
    write(tmp_path, "m.py", (
        "from typing import Optional, Union, Annotated\n\n"
        "class Target:\n    def hit(self):\n        pass\n\n"
        f"class A:\n    t: {ann}\n    def f(self):\n        self.t.hit()\n"
    ))
    assert hop(build_graph(tmp_path), "m.A.f", "m.Target.hit") == "typed"


def test_containers_and_unknown_types_are_not_followed(tmp_path):
    write(tmp_path, "m.py", (
        "class Target:\n    def hit(self):\n        pass\n\n"
        "class A:\n    items: list[Target]\n    ext: SomethingExternal\n"
        "    def f(self):\n        self.items.hit()\n        self.ext.hit()\n"
    ))
    g = build_graph(tmp_path)
    # 'items' is a list and 'ext' is not a project class: neither is typed, so only the unique-name rule applies
    assert hop(g, "m.A.f", "m.Target.hit") == "unique-name"
    assert not [e for e in g.edges if e.resolution == "typed"]


def test_self_assigned_constructor_and_param_and_local_types(tmp_path):
    write(tmp_path, "m.py", (
        "class Engine:\n    def start(self):\n        pass\n    def stop(self):\n        pass\n\n"
        "class Car:\n    def __init__(self):\n        self.engine = Engine()\n"
        "    def drive(self, other: Engine):\n        self.engine.start()\n        other.stop()\n\n"
        "def main():\n    e = Engine()\n    e.start()\n"
    ))
    g = build_graph(tmp_path)
    assert hop(g, "m.Car.drive", "m.Engine.start") == "typed"
    assert hop(g, "m.Car.drive", "m.Engine.stop") == "typed"
    assert hop(g, "m.main", "m.Engine.start") == "typed"


def test_typed_receiver_without_project_method_does_not_fall_back_to_unique_name(tmp_path):
    write(tmp_path, "m.py", (
        "class Other:\n    def dump(self):\n        pass\n\n"
        "class Model:\n    pass\n\n"
        "class User:\n    m: Model\n    def f(self):\n        self.m.dump()\n"
    ))
    g = build_graph(tmp_path)
    assert not [e for e in g.edges if e.src == "m.User.f"]  # known type, method not in the project: no guessed edge
    assert hop(build_graph(tmp_path, type_resolution=False), "m.User.f", "m.Other.dump") == "unique-name"


def test_typed_overrides_fan_out_respects_limit(tmp_path):
    write(tmp_path, "m.py", (
        "class Base:\n    def go(self):\n        pass\n\n"
        "class A(Base):\n    def go(self):\n        pass\n\nclass B(Base):\n    def go(self):\n        pass\n\n"
        "class Holder:\n    b: Base\n    def f(self):\n        self.b.go()\n"
    ))
    assert hop(build_graph(tmp_path), "m.Holder.f", "m.A.go") == ""
    g = build_graph(tmp_path, typed_overrides=2)
    assert hop(g, "m.Holder.f", "m.Base.go") == "typed"
    assert hop(g, "m.Holder.f", "m.A.go") == "typed-override" and hop(g, "m.Holder.f", "m.B.go") == "typed-override"
    assert hop(build_graph(tmp_path, typed_overrides=1), "m.Holder.f", "m.A.go") == ""  # 2 overrides > limit 1


def test_abstract_base_without_method_is_recovered_by_overrides(tmp_path):
    write(tmp_path, "m.py", (
        "class BaseRole:\n    pass\n\nclass Role(BaseRole):\n    def set_env(self):\n        pass\n\n"
        "class Env:\n    def add(self, role: BaseRole):\n        role.set_env()\n"
    ))
    assert not [e for e in build_graph(tmp_path).edges if e.src == "m.Env.add"]
    assert hop(build_graph(tmp_path, typed_overrides=3), "m.Env.add", "m.Role.set_env") == "typed-override"


def test_reexported_class_through_package_init(tmp_path):
    write(tmp_path, "pkg/__init__.py", "from .core import Engine\n")
    write(tmp_path, "pkg/core.py", "class Engine:\n    def start(self):\n        pass\n")
    write(tmp_path, "app.py", "from pkg import Engine\n\ndef f(e: Engine):\n    e.start()\n")
    assert hop(build_graph(tmp_path), "app.f", "pkg.core.Engine.start") == "typed"


def test_typed_override_is_low_confidence_in_sarif(tmp_path):
    import json as _json
    from agentpath.cli import main
    src = tmp_path / "proj"
    src.mkdir()
    (src / "m.py").write_text(
        "import subprocess\n\nclass Base:\n    def go(self, x):\n        pass\n\nclass Impl(Base):\n    def go(self, x):\n        return subprocess.run(x)\n\n"
        "class Holder:\n    b: Base\n    def entry(self, x):\n        return self.b.go(x)\n", encoding="utf-8")
    ann = tmp_path / "a.json"
    ann.write_text(_json.dumps({"entries": ["m.Holder.entry"], "weaknesses": [{"entity": "m.Impl.go", "category": "CWE-78"}]}), encoding="utf-8")
    out = tmp_path / "o.sarif"
    assert main(["scan", str(src), "--annotations", str(ann), "-o", str(out)]) == 0
    assert _json.loads(out.read_text(encoding="utf-8"))["runs"][0]["results"] == []
    assert main(["scan", str(src), "--annotations", str(ann), "--typed-overrides", "3", "-o", str(out), "--html", str(tmp_path / "r.html")]) == 0
    props = _json.loads(out.read_text(encoding="utf-8"))["runs"][0]["results"][0]["properties"]
    assert props["edgeResolutions"] == ["typed-override"] and props["approximateEdges"] == 1 and props["ambiguousEdges"] == 0
    assert "subclass-OVERRIDE link" in (tmp_path / "r.html").read_text(encoding="utf-8")
    assert main(["scan", str(src), "--annotations", str(ann), "--no-type-resolution", "-o", str(out)]) == 0


# ---- return types, await and factories ------------------------------------------------------------

def test_return_annotation_resolves_chained_and_assigned_calls(tmp_path):
    write(tmp_path, "m.py", (
        "from typing import Optional\n\n"
        "class LLM:\n    def aask(self):\n        pass\n\n"
        "def make() -> LLM:\n    return None\n\n"
        "class Role:\n    def get(self) -> Optional[LLM]:\n        return None\n"
        "    def a(self):\n        self.get().aask()\n"
        "    def b(self):\n        x = make()\n        x.aask()\n"
    ))
    g = build_graph(tmp_path)
    assert hop(g, "m.Role.a", "m.LLM.aask") == "typed"
    assert hop(g, "m.Role.b", "m.LLM.aask") == "typed"


def test_self_annotation_and_return_cls_are_declarations_not_assumptions(tmp_path):
    write(tmp_path, "m.py", (
        "from typing import Self\n\n"
        "class Foo:\n    @classmethod\n    def create(cls):\n        return cls()\n"
        "    def clone(self) -> Self:\n        return self\n    def go(self):\n        pass\n\n"
        "class Bar:\n    def go(self):\n        pass\n\n"
        "def f():\n    x = Foo.create()\n    x.go()\n    y = Foo().clone()\n    y.go()\n"
    ))
    g = build_graph(tmp_path)
    assert {e.resolution for e in g.edges if e.src == "m.f" and e.dst == "m.Foo.go"} == {"typed"}


def test_await_uses_the_annotation_of_the_async_function(tmp_path):
    write(tmp_path, "m.py", (
        "class Target:\n    def hit(self):\n        pass\n\nclass Other:\n    def hit(self):\n        pass\n\n"
        "class A:\n    async def load(self) -> Target:\n        return None\n"
        "    async def f(self):\n        t = await self.load()\n        t.hit()\n"
    ))
    assert hop(build_graph(tmp_path), "m.A.f", "m.Target.hit") == "typed"


def test_nested_function_returns_and_mixed_returns_do_not_define_a_type(tmp_path):
    write(tmp_path, "m.py", (
        "class A:\n    def go(self):\n        pass\n\nclass B:\n    def go(self):\n        pass\n\n"
        "def outer():\n    def inner():\n        return A()\n    inner()\n\n"
        "def mixed(flag):\n    if flag:\n        return A()\n    return B()\n\n"
        "def use1():\n    outer().go()\n\ndef use2():\n    mixed(1).go()\n"
    ))
    g = build_graph(tmp_path)
    assert not [e for e in g.edges if e.src in ("m.use1", "m.use2") and e.dst.endswith(".go")]  # unknown receivers; 'go' is not unique
    assert hop(g, "m.use1", "m.outer") == "local" and hop(g, "m.use2", "m.mixed") == "local"  # the plain calls still resolve


def test_recursion_and_self_reference_terminate(tmp_path):
    write(tmp_path, "m.py", (
        "class A:\n    def go(self):\n        pass\n\n"
        "def f():\n    return f()\n\n"
        "def g():\n    x = x.foo()\n    x.go()\n    y = y2()\n\ndef y2():\n    return y2().z()\n"
    ))
    build_graph(tmp_path)  # must not hang or raise


FACTORY_SRC = (
    "class Coder:\n    @classmethod\n    def create(cls, kind):\n        for c in REGISTRY:\n            res = c(kind)\n            return res\n"
    "    def run(self):\n        pass\n\nclass Other:\n    def run(self):\n        pass\n\n"
    "def main():\n    coder = Coder.create('x')\n    coder.run()\n"
)


def test_factory_returns_is_opt_in_and_marked_low_confidence(tmp_path):
    write(tmp_path, "m.py", FACTORY_SRC)
    assert not [e for e in build_graph(tmp_path).edges if e.src == "m.main" and e.dst == "m.Coder.run"]
    g = build_graph(tmp_path, factory_returns=True)
    assert hop(g, "m.main", "m.Coder.run") == "typed-factory"
    assert not [e for e in g.edges if e.src == "m.main" and e.dst == "m.Other.run"]


def test_factory_flag_does_not_override_declarations(tmp_path):
    write(tmp_path, "m.py", (
        "class Real:\n    def run(self):\n        pass\n\nclass Coder:\n    @classmethod\n    def create(cls) -> Real:\n        return Real()\n"
        "    def run(self):\n        pass\n\ndef main():\n    Coder.create().run()\n"
    ))
    g = build_graph(tmp_path, factory_returns=True)
    assert hop(g, "m.main", "m.Real.run") == "typed" and hop(g, "m.main", "m.Coder.run") == ""


def test_typed_factory_is_low_confidence_in_sarif_and_html(tmp_path):
    import json as _json
    from agentpath.cli import main
    src = tmp_path / "proj"
    src.mkdir()
    (src / "m.py").write_text(
        "import subprocess\n\n" + FACTORY_SRC.replace("    def run(self):\n        pass\n\nclass Other",
                                                     "    def run(self):\n        return subprocess.run('x')\n\nclass Other"),
        encoding="utf-8")
    ann = tmp_path / "a.json"
    ann.write_text(_json.dumps({"entries": ["m.main"], "weaknesses": [{"entity": "m.Coder.run", "category": "CWE-78"}]}), encoding="utf-8")
    out, html_out = tmp_path / "o.sarif", tmp_path / "r.html"
    assert main(["scan", str(src), "--annotations", str(ann), "-o", str(out)]) == 0
    assert _json.loads(out.read_text(encoding="utf-8"))["runs"][0]["results"] == []
    assert main(["scan", str(src), "--annotations", str(ann), "--factory-returns", "-o", str(out), "--html", str(html_out)]) == 0
    props = _json.loads(out.read_text(encoding="utf-8"))["runs"][0]["results"][0]["properties"]
    assert props["edgeResolutions"] == ["typed-factory"] and props["factoryEdges"] == 1 and props["approximateEdges"] == 1
    assert "ASSUMED FACTORY" in html_out.read_text(encoding="utf-8")


def test_edge_resolution_ranks_low_confidence_labels():
    from agentpath.model import Edge, Graph, Node
    g = Graph()
    g.nodes = {"a": Node("a"), "b": Node("b")}
    g.edges = [Edge("a", "b", resolution="ambiguous"), Edge("a", "b", resolution="typed-override")]
    assert g.edge_resolution("a", "b") == "typed-override"
    g.edges.append(Edge("a", "b", resolution="typed-factory"))
    assert g.edge_resolution("a", "b") == "typed-factory"
    g.edges.append(Edge("a", "b", resolution="typed"))
    assert g.edge_resolution("a", "b") == "typed"
