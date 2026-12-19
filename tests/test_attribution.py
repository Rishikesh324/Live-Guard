"""Caller evidence supplements the original sink. All snippets are inert."""
import ast
from copy import deepcopy
import json

import pytest

from datasets import locations
from llm_sast.attribution import Boundary, boundary
from llm_sast.heap import State
from llm_sast.values import Value
from llm_sast.live import analyze
from llm_sast.parser import parse_source
from llm_sast.detector import detect


def recorded(code):
    raw, events = locations.locate("sample.py", code)
    assert set(events) == {p for p, hit in raw.items() if hit}
    return events


@pytest.mark.parametrize(("invocation", "column"), [
    ("send(_test_source())", 5),
    ("send(x=_test_source())", 7),
    ("send([_test_source()])", 5),
    ("send({_test_source(): 2})", 5),
    ("send(dict(k=_test_source()))", 5),
])
def test_argument_locations_for_whole_values(invocation, column):
    assert recorded("def send(x): _test_sink(x)\n" + invocation) == {(1, 24): {((2, column), 2)}}


def test_keep_both_callers_even_when_sink_is_shared():
    assert recorded("def send(x): _test_sink(x)\nsend(_test_source())\nsend(_test_source())") == {
        (1, 24): {((2, 5), 2), ((3, 5), 3)}}


def test_outermost_confirmed_call_in_forwarding_chain():
    assert recorded("def send(x): _test_sink(x)\ndef relay(x): send(x)\nrelay(_test_source())") == {
        (1, 24): {((3, 6), 3)}}


def test_an_internal_source_is_not_attributed_to_the_argument():
    events = recorded("def send(x):\n if flag: x = _test_source()\n _test_sink(x)\nsend(_test_source())")
    assert (3, 12) in events
    assert ((3, 12), 2) in events[3, 12]


def test_an_argument_with_no_identifiable_port_keeps_the_sink():
    assert recorded("def send(x,y): _test_sink(y)\nv=_test_source()\nsend(v,v)") == {(1, 26): {((1, 26), 2)}}


def test_setter_key_is_distinct_from_assignment_value():
    code = "class D:\n def __setitem__(self,k,v): _test_sink(k)\nd=D()\nd[_test_source()]=1"
    assert recorded(code) == {(2, 39): {((4, 2), 4)}}
    code = code.replace("_test_sink(k)", "_test_sink(v)").replace("d[_test_source()]=1", "d[1]=_test_source()")
    assert recorded(code) == {(2, 39): {((2, 39), 4)}}


def test_receiver_is_read_in_the_pre_call_state():
    events = recorded("class A:\n def f(self):\n  self.x = _test_source()\n  _test_sink(self.x)\na=A()\na.f()")
    assert events == {(4, 13): {((4, 13), 3)}}


@pytest.mark.parametrize("role,rule", [("input", "LLM-SEC-004"), ("instructions", "LLM-SEC-002")])
def test_editor_includes_receiver_even_when_the_source_line_is_different(role, rule):
    result = analyze(f"""class Box:
 def send(self):
  client.responses.create({role}=self.value)
b = Box()
b.value = input()
b.send()""")
    item, = (f for f in result["items"] if f["rule"] == rule)
    assert item["flow"] == [5, 6, 3]
    assert item["line"] == 3


def test_cross_module_evidence_preserves_paths():
    main = "from library import send\nbox = [input()]\nsend(box)"
    library = "def send(x):\n client.responses.create(input=x[0])"
    result = detect([parse_source(main, "main.py"), parse_source(library, "library.py")])
    assert not result.errors
    alert, = result.findings_by_rule()["LLM-SEC-004"]
    assert alert.locations == [("main.py", 2), ("main.py", 3), ("library.py", 2)]


def test_bound_optional_traversal_and_cycles():
    trace = (("module", 1), ("module", 8))
    site = ast.parse("send(x)").body[0].value
    ref = Value(refs=("object",))
    env = {"object": State({0: ref, 1: Value(external=trace[:1])})}
    frame = ("module", site, env, [ref], {})
    assert boundary([frame], trace) == Boundary("module", 1, 5, 1)
    env["object"] = State(dict.fromkeys(range(200), ref))
    assert boundary([frame], trace) is None
    assert boundary([frame], ()) is None


def test_long_trace_preserves_final_request_and_does_not_grow():
    trace = tuple(("module", line) for line in range(64))
    assert Boundary("module", 100, 5, 1).extend(trace) == trace


def reference():
    return json.loads((locations.HERE / "pysa-locations.json").read_text(encoding="utf8"))


@pytest.mark.parametrize("change", ["drop", "label", "case", "unsupported", "replacement", "path"])
def test_issue_guard_rejects_changed_predictions_or_coverage(change):
    old = reference()
    new = deepcopy(old)
    row = new["baseline"]
    if change == "drop":
        new.pop("transfer")
    if change == "label":
        row["issues"]["labels_sha256"] = "changed"
    if change == "case":
        row["files"] -= 1
    if change == "unsupported":
        row["assigned"].append("unsupported")
    if change == "replacement":
        errors = row["issues"]["mismatches"]
        errors["added"] = errors.pop(next(iter(errors)))
    if change == "path":
        row["verified"].pop()
    with pytest.raises(ValueError):
        locations.verify(old, new)


def test_direct_positive_cannot_be_displaced_even_if_caller_position_is_valid():
    source = "_test_sink(_test_source())"
    def entry(line, start):
        return dict(kind="issue", data=dict(code=5002, filename="test.py", line=line, start=start, traces=[]))
    model = "@generated\n" + "\n".join(json.dumps(entry(n, 11)) for n in [1, 2])
    group = locations.score({"test.py": source}, {"test.py.models": model},
                            {"test.py": ({(1, 11): True}, {(1, 11): {((2, 11), 1)}})})
    with pytest.raises(ValueError, match="Lost a direct positive"):
        locations.check_history(group, "blind", {})
