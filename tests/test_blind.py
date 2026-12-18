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


def test_confirmation_manifest_and_coverage():
    manifest = json.loads((blind.HERE / "blind.json").read_text(encoding="utf8"))
    held = [e for e in manifest if e["split"] == "confirmation"]
    for suffix in ["before", "after", "current"]:
        result = json.loads((blind.HERE / f"confirmation-{suffix}.json").read_text(encoding="utf8"))
        assert result["manifest_sha256"] == blind.digest(held)
        assert sum(v["files"] for v in result["results"].values()) == 10
        assert all(not v["files_without_probes"] for v in result["results"].values())


def test_comparison_cannot_hide_a_recall_drop_with_fewer_false_alarms():
    from datasets.compare import compare, paired
    result = paired("confirmation")
    assert result["meta/pyre-check"]["regression"]
    assert not result["github/codeql"]["regression"]
    for name in ("blind", "confirmation"):
        original = json.loads((blind.HERE / f"{name}-before.json").read_text(encoding="utf8"))
        modified = json.loads(json.dumps(original))
        sample = modified["results"]["github/codeql"]
        sample["mismatches"].clear()
        with pytest.raises(ValueError):
            compare(original, modified)
        sample["labels_sha256"] = "changed"
        with pytest.raises(ValueError, match="labels_sha256"):
            compare(original, modified)


@pytest.mark.parametrize("prefix", ["blind", "confirmation"])
def test_repeated_measurement_preserves_coverage(prefix):
    from datasets.compare import paired
    for version in ("after", "current"):
        assert set(paired(prefix, version)) == {"github/codeql", "meta/pyre-check"}

def test_transfer_freeze_is_disjoint_and_preserves_the_first_measurement():
    from datasets.compare import paired
    entries = blind.select("transfer")
    assert len(entries) == 6
    for suffix in ("before", "after", "current"):
        record = json.loads((blind.HERE / f"transfer-{suffix}.json").read_text(encoding="utf8"))
        assert record["manifest_sha256"] == blind.digest(entries)
        row = record["results"]["meta/pyre-check"]
        assert row["files"] == 6 and row["files_without_probes"] == 1
        assert row["other_issue_positions"] == 26
        assert sum(row[k] for k in ("tp", "fp", "fn", "tn")) == 32
    first = paired("transfer")["meta/pyre-check"]
    assert first["corrected"] == {"fn": 1}
    assert first["introduced"] == {"fp": 4}
    assert first["regression"]
    assert set(paired("transfer", "current")) == {"meta/pyre-check"}


@pytest.mark.parametrize("change", ["source", "snapshot", "duplicate", "project", "split"])
def test_reject_ambiguous_or_incomplete_transfer_manifest(tmp_path, monkeypatch, change):
    original = (blind.HERE / "blind.json").read_text(encoding="utf8")
    additions = blind.select("transfer")
    first, second = additions[:2]
    path, model = first["files"]
    if change == "source":
        del first["files"][path]
    elif change == "snapshot":
        del first["files"][model]
    elif change == "duplicate":
        first["files"][path] = next(iter(json.loads(original)[0]["files"].values()))
    elif change == "project":
        first["project"] = second["project"]
    else:
        first["split"] = "baseline"
    (tmp_path / "blind.json").write_text(original, encoding="utf8")
    (tmp_path / "transfer.json").write_text(json.dumps(additions), encoding="utf8")
    monkeypatch.setattr(blind, "HERE", tmp_path)
    with pytest.raises(ValueError):
        blind.select("transfer")


def test_sealed_evaluation_never_fetches_expectations(monkeypatch):
    source = "_test_sink(_test_source())"
    def sources(entries, cache, extension):
        assert extension == ".py"
        return {p: source for e in entries for p in e["files"] if p.endswith(".py")}

    monkeypatch.setattr(blind, "fetch", sources)
    seal = blind.evaluate("transfer", seal_only=True)
    assert set(seal) == {"manifest_sha256", "predictions_sha256", "split"}
    assert seal == blind.evaluate("transfer", seal_only=True, audit=True)


def test_audit_cannot_relabel_or_guess_the_origin_column():
    path = "case.py"
    case = {path: "def show(x):\n    _test_sink(x)\nshow(_test_source())"}
    origins = {}
    predicted = blind.predict(case, origins=origins)[path]
    point, = predicted.keys()
    assert predicted == blind.predict(case)[path] == {point: True}
    assert origins == {(path, point): (3, 5)}
    key = blind.digest(f"{path}#{point[0]}:{point[1]}")
    labels = {point: False}
    assert blind.audit_locations(path, labels, {(3, 5)}, origins, {key: "fp"}) == {
        "aligned": 1, "newly_aligned": 0}
    assert blind.audit_locations(path, labels, {(3, 6)}, origins, {})["aligned"] == 0
    assert blind.audit_locations(path, {point: True}, {(3, 5)}, origins, {})["aligned"] == 0
    assert labels == {point: False}
    ambiguous = {}
    blind.predict({path: case[path] + " + _test_source()"}, origins=ambiguous)
    assert ambiguous == {}

def test_precision_guard_rejects_substituted_errors_even_when_totals_match(monkeypatch):
    from datasets import compare
    original = json.loads((blind.HERE / "blind-precision.json").read_text(encoding="utf8"))
    changed = json.loads(json.dumps(original))
    row = changed["results"]["meta/pyre-check"]["mismatches"]
    for kind in ("fn", "fp"):
        key = next(k for k, v in row.items() if v == kind)
        row[blind.digest("another " + kind)] = row.pop(key)
    delta = compare.compare(original, changed)
    assert not delta["meta/pyre-check"]["regression"]
    monkeypatch.setattr(compare, "paired", lambda *args, **kwargs: delta)
    with pytest.raises(SystemExit, match="New observation"):
        compare.require_no_new_errors()


@pytest.mark.parametrize("suite", ["blind", "confirmation", "transfer"])
def test_current_reports_retain_each_positive_and_both_error_budgets(suite):
    from datasets.compare import precision_delta
    precision_delta(suite)  # New negatives also require a full upstream path in CI.


@pytest.mark.parametrize("kind", ["fn", "fp"])
def test_precision_delta_rejects_lost_positives_and_increased_errors(kind, monkeypatch, tmp_path):
    from datasets import compare
    original = (blind.HERE / "blind-precision.json").read_text(encoding="utf8")
    changed = json.loads(original)
    row = changed["results"]["meta/pyre-check"]
    if kind == "fn":
        key = next(k for k, v in row["mismatches"].items() if v == kind)
        del row["mismatches"][key]
    else:
        row["fp"] += 1
        row["tn"] -= 1
    row["mismatches"][blind.digest("changed")] = kind
    monkeypatch.setattr(compare, "HERE", tmp_path)
    (tmp_path / "blind-precision.json").write_text(original, encoding="utf8")
    (tmp_path / "blind-current.json").write_text(json.dumps(changed), encoding="utf8")
    with pytest.raises(ValueError, match="Lost positives"):
        compare.precision_delta("blind")
