# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Pedro Sordo Martínez
import base64
import hashlib
import re
from html.parser import HTMLParser

from agentpath.model import Edge, Graph, Guardrail, Node, Weakness
from agentpath.paths import audit
from agentpath.report import CSS, JS, build_html
from agentpath.trace import observe_path, summarize

EVIL = '<img src=x onerror=alert(1)>"\'&'
EVIL_DETAIL = "</script><script>alert(2)</script>"


def evil_graph():
    g = Graph()
    g.nodes["entry<svg onload=alert(1)>"] = Node("entry<svg onload=alert(1)>", roles=["entry"])
    g.nodes["mid" + EVIL] = Node("mid" + EVIL)
    g.nodes["crit"] = Node("crit", roles=["critical"])
    g.edges = [Edge("entry<svg onload=alert(1)>", "mid" + EVIL), Edge("mid" + EVIL, "crit")]
    g.weaknesses = [Weakness("mid" + EVIL, "CWE-78" + EVIL, EVIL_DETAIL, 9)]
    g.guardrails = [Guardrail("crit", "gate" + EVIL, EVIL_DETAIL)]
    g.validate()
    return g


class Collect(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags, self.attrs = [], []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attrs += [(tag, k) for k, _ in attrs]


def test_untrusted_names_cannot_inject_markup_or_script():
    g = evil_graph()
    res = audit(g)
    assert res.paths
    out = build_html(g, res)
    p = Collect()
    p.feed(out)
    assert "img" not in p.tags
    assert p.tags.count("script") == 2  # inert JSON data + the one hashed script
    assert not [a for a in p.attrs if a[1].startswith("on")]
    data = re.search(r'<script id="data" type="application/json">(.*?)</script>', out, re.S).group(1)
    assert "<" not in data and ">" not in data and "&" not in data
    assert "alert(2)" not in out.split('<script id="data"')[0]


def test_csp_hashes_match_inline_blocks_and_no_inline_styles():
    g = evil_graph()
    out = build_html(g, audit(g))
    csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', out).group(1)
    h = lambda t: "sha256-" + base64.b64encode(hashlib.sha256(t.encode("utf-8")).digest()).decode()
    assert h(CSS) in csp and h(JS) in csp
    assert "default-src 'none'" in csp and "unsafe-inline" not in csp and "http" not in csp
    assert f"<style>{CSS}</style>" in out and f"<script>{JS}</script>" in out
    assert not re.search(r'\sstyle="', out)


def test_report_is_deterministic_and_marks_static_limits(tmp_path):
    g = evil_graph()
    a, b = build_html(g, audit(g)), build_html(g, audit(g))
    assert a == b
    assert "not validated" in a


def test_trace_overlay_in_report():
    g = Graph()
    for n, r in (("a", ["entry"]), ("b", ["critical"])):
        g.nodes[n] = Node(n, roles=r)
    g.edges = [Edge("a", "b")]
    g.weaknesses = [Weakness("b", "CWE-78")]
    res = audit(g)
    summary = summarize(g, [{"session": "s", "entity": "a"}, {"session": "s", "entity": "b"}, {"session": "s", "entity": "zzz"}])
    obs = {sp.nodes: observe_path(summary, sp.nodes) for sp in res.paths}
    out = build_html(g, res, obs, summary)
    assert "seen in trace" in out and "Paths fully seen" in out and "not</b> proof" in out
    assert "1 trace events referenced entities that are not in the graph" in out
    assert 'class="node entry obs"' in out


def test_empty_report_is_valid_and_explains_why():
    g = Graph()
    g.nodes["a"] = Node("a")
    out = build_html(g, audit(g))
    assert "No audit paths" in out and "<table" not in out
    Collect().feed(out)
