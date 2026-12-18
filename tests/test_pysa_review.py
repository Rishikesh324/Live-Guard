"""Review controls use authored Python examples. No downloaded code is executed."""
from collections import Counter
import json

import pytest

from datasets import pysa_review as review


def test_review_inventory_and_exact_path_count():
    cases = json.loads((review.HERE / "pysa-review.json").read_text(encoding="utf8"))
    assert Counter(v["split"] for v in cases.values()) == {
        "baseline": 12, "confirmation": 12, "transfer": 7}
    assert sum(bool(v["callers"]) for v in cases.values()) == 11
    assert all(len(k) == 64 for k in cases)


def leaf(name, line, column):
    return dict(origin=dict(line=line, start=column),
                kinds=[dict(kind="Test", leaves=[dict(name="pysa." + name)])])


def edge(name, port):
    return dict(kinds=[dict(kind="Test")], call=dict(resolves_to=[name], port=port))


def snapshot(*records):
    return "@generated\n" + "\n".join(map(json.dumps, records))


@pytest.mark.parametrize("fault", ["none", "file", "port", "column", "cycle", "code", "kind", "source"])
def test_issue_must_connect_both_ends_on_the_same_model_port(fault):
    text = "def f(x):\n    _test_sink(x)\nf(_test_source())"
    end = leaf("_test_sink", 2, 16 if fault == "column" else 15)
    if fault == "kind":
        end["kinds"][0]["kind"] = "Other"
    if fault == "cycle":
        end = edge("f", "x")
    model = dict(kind="model", data=dict(
        filename="other.py" if fault == "file" else "unit.py", callable="f",
        sinks=[dict(port="x", taint=[end])]))
    source = leaf("_test_source", 3, 1 if fault == "source" else 2)
    issue = dict(kind="issue", data=dict(
        filename="unit.py", code=5001 if fault == "code" else 5002, line=3, start=2,
        traces=[dict(name="forward", roots=[source]),
                dict(name="backward", roots=[edge("f", "y" if fault == "port" else "x")])]))
    result = review.paths(text, snapshot(issue, model), "unit.py")
    assert result == {(2, 15): [(3, 2)] if fault == "none" else []}
    raw = snapshot(issue, model)
    wrong = review.paths(text, raw, "unit.py", origins={(2, 15): (3, 4)})
    assert wrong == {(2, 15): []}
    supported = review.corroborated("unit.py", text, raw)
    if fault == "none":
        assert supported == {review.digest("unit.py#2:15")}
    else:
        assert not supported


def test_review_does_not_pair_different_issues():
    text = "def f(x):\n    _test_sink(x)\nf(_test_source())"
    def record(direction, frame):
        return dict(kind="issue", data=dict(
            filename="unit.py", line=3, start=2, code=5002,
            traces=[dict(name=direction, roots=[frame])]))
    raw = snapshot(record("forward", leaf("_test_source", 3, 2)),
                   record("backward", leaf("_test_sink", 2, 15)))
    assert review.paths(text, raw, "unit.py") == {(2, 15): []}


def test_concrete_alias_copy_and_shared_state_witnesses():
    marker = object()

    class Document:
        shared = None

        def current(self):
            return self

        def write(self, data):
            self.body = data
            return self

    a, b = Document(), Document()
    a.current().write(marker)
    assert a.body is marker and a.current().body is marker
    Document.shared = marker
    assert b.shared is marker
    assert {"document": a}.copy()["document"].body is marker
    a.write(None)
    assert a.current().body is None


def test_concrete_projection_and_position_witnesses():
    from collections import UserDict
    marker = object()
    for mapping in (dict, UserDict):
        table = mapping({"local": ("header", marker)})
        assert marker not in table.keys()
        assert table.get(marker) is None and table.get(marker, marker) is marker
        for key, pair in table.items():
            assert key != marker and pair[0] != marker and pair[1] is marker
    cells = [None] * 6
    cells[1] = marker
    assert cells[2] is None
    assert [marker for _ in []] == []
    with pytest.raises(IndexError):
        empty = []
        empty[0] = marker
    assert "external".__class__ is str and "local".__class__ is str

def test_uncorroborated_negatives_are_rejected(capsys):
    with pytest.raises(ValueError, match="without matching"):
        review.require_corroboration({"a", "b"}, {"b", "c"})
    review.require_corroboration({"b"}, {"b", "c"})
    assert "Release remains blocked" in capsys.readouterr().out
