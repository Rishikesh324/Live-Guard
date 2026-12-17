import ast
import json

import pytest

from datasets import blind


def test_verdict_name_cannot_affect_prediction():
    code = "ensure_tainted(TAINTED_LIST, 'fixed')"
    # Pad the positive name so both versions have the same argument locations.
    positive = code.replace("tainted(", "tainted    (")
    negative = code.replace("tainted(", "not_tainted(")
    def check(source):
        return blind.predict({"example.py": source})["example.py"]
    assert check(positive) == check(negative)
    assert list(check(negative).values()) == [True, False]
    tree = blind.Mask().visit(ast.parse(negative))
    assert "ensure_" not in ast.dump(tree)
    assert len([n for n in ast.walk(tree) if isinstance(n, ast.Call)]) == 2


def test_direct_arguments_only_and_exclusions_are_counted():
    code = "_test_sink(_test_source())\n_test_sink('constant')"
    def issue(line, column, code=5002):
        return json.dumps(dict(kind="issue", data=dict(
            code=code, line=line, start=column, filename="file.py")))
    models = "@generated\n" + "\n".join([issue(1, 11), issue(2, 11, 999), issue(3, 9)])
    labels, outside = blind.unmask(code, models, "file.py")
    assert outside == 1 and labels == {(1, 11): True, (2, 11): False}
    assert blind.predict({"file.py": code})["file.py"] == labels
    with pytest.raises(ValueError):
        blind.unmask(code, models, "other.py")
    with pytest.raises(ValueError):
        blind.unmask(code, None, "file.py")


@pytest.mark.parametrize("source", ["bad(", "__synthetic_observation__()", "def f():\n return f()"])
def test_incomplete_or_ambiguous_projects_fail(source):
    with pytest.raises(ValueError):
        blind.predict({"bad.py": source})


def test_initial_freeze_is_separate_from_confirmation():
    manifest = json.loads((blind.HERE / "blind.json").read_text(encoding="utf8"))
    before = json.loads((blind.HERE / "blind-before.json").read_text(encoding="utf8"))
    baseline = [e for e in manifest if e["split"] == "baseline"]
    held = [e for e in manifest if e["split"] == "confirmation"]
    assert before["manifest_sha256"] == blind.digest(baseline)
    assert len(baseline) == 10 and len(held) == 5
    assert {p["project"] for p in baseline}.isdisjoint(p["project"] for p in held)
    existing = json.loads((blind.HERE / "independent.json").read_text(encoding="utf8"))
    assert {p["repo"] for p in existing}.isdisjoint(p["repo"] for p in manifest)
