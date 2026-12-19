"""Integrity checks for previously unused, externally labeled examples."""
from copy import deepcopy

import pytest

from datasets import unseen


def manifest():
    return unseen.read(unseen.HERE / "unseen.json")


def test_disjoint_inventory_and_prediction_pass():
    data = manifest()
    modules, graphs = unseen.inventory(data)
    assert len(modules["files"]) == 26
    assert len(graphs["cases"]) == 52
    first = unseen.read(unseen.HERE / "unseen-preflight.json")
    final = unseen.read(unseen.HERE / "unseen-seal.json")
    assert final["manifest_sha256"] == unseen.blind.digest(data)
    assert first["pysa"] == final["pysa_sha256"]
    assert len(first["failed"]) == 1
    assert len(first["graphs"]) == 51
    assert set(first["failed"]).isdisjoint(first["graphs"])
    assert set(first["failed"]) | first["graphs"].keys() == {c["source"] for c in graphs["cases"]}


@pytest.mark.parametrize("fault", ["old", "repeat", "fewer", "path", "repo", "wrong-version", "unpaired", "label"])
def test_manifest_rejected_before_fetch(fault):
    data = manifest()
    spec = data["pycg"]
    cases = spec["cases"]
    if fault == "old":
        cases[0]["source"] = unseen.read(unseen.HERE / "external.json")["pycg"]["cases"][0]["source"]
    if fault == "repeat":
        cases[1]["source"] = cases[0]["source"]
    if fault == "fewer":
        cases.pop()
    if fault == "path":
        cases[0]["name"] = "../secret"
    if fault == "repo":
        spec["repo"] = "different"
    if fault == "wrong-version":
        data["pysa"]["commit"] = "unverified"
    if fault == "unpaired":
        data["pysa"]["files"].popitem()
    if fault == "label":
        cases[0]["graph"] = "invalid"
    with pytest.raises(ValueError):
        unseen.inventory(data)


def test_abort_before_label_access(monkeypatch):
    first = unseen.read(unseen.HERE / "unseen-preflight.json")
    requested = []

    def get(entries, cache, suffix):
        requested.append(suffix)
        return {}

    def graphs(spec, cases, cache, *, by_source):
        by_source.update({c["source"]: set() for c in cases})
        return set(), {}

    monkeypatch.setattr(unseen.blind, "fetch", get)
    monkeypatch.setattr(unseen.locations, "freeze", lambda files: ({}, first["pysa"]))
    monkeypatch.setattr(unseen.external, "predict_edges", graphs)
    assert "pycg_sha256" in unseen.evaluate({}, seal_only=True)
    with pytest.raises(ValueError, match="preflight"):
        unseen.evaluate({}, seal=unseen.read(unseen.HERE / "unseen-seal.json"))
    with pytest.raises(ValueError, match="changed before scoring"):
        unseen.evaluate({}, seal={})
    assert requested == [".py", ".py", ".py"]


def test_first_run_keeps_the_full_seal_and_splits_the_diagnostic_case():
    report = unseen.read(unseen.HERE / "unseen-first.json")
    assert unseen.read(unseen.HERE / "unseen-seal.json").items() <= report.items()
    assert report["pysa"]["files"] == 13
    assert report["pysa"]["displaced"] == []
    assert {k: v["files"] for k, v in report["pycg"].items()} == {"unseen": 51, "diagnostic": 1}
    unseen.verify(deepcopy(report), report)


@pytest.mark.parametrize("fault", ["graph", "cohort", "outside", "direct", "issue", "link", "displaced", "empty"])
def test_new_gains_cannot_hide_a_regression(fault):
    old = unseen.read(unseen.HERE / "unseen-first.json")
    new = deepcopy(old)
    if fault == "graph":
        new["pycg"]["unseen"]["mismatches"]["new"] = "fn"
    if fault == "cohort":
        new["pycg"].pop("diagnostic")
    if fault in ("outside", "empty"):
        new["pycg"]["unseen"][fault] += 1
    if fault in ("direct", "issue"):
        errors = new["pysa"]["issues" if fault == "issue" else fault]["mismatches"]
        errors["new"] = errors.pop(next(iter(errors)))
    if fault == "link":
        new["pysa"]["verified"].pop()
    if fault == "displaced":
        new["pysa"]["displaced"].append("moved")
    with pytest.raises(ValueError):
        unseen.verify(old, new)


def test_reviewed_pattern_reference_preserves_every_first_run_hit():
    original = unseen.read(unseen.HERE / "unseen-first.json")
    current = unseen.read(unseen.HERE / "unseen-patterns.json")
    unseen.verify(original, current)
    assert original["pycg"] == current["pycg"]


def test_method_projection_preserves_the_pattern_results():
    unseen.verify(unseen.read(unseen.HERE / "unseen-patterns.json"),
                  unseen.read(unseen.HERE / "unseen-methods.json"))


def test_context_snapshot_keeps_each_hit_and_exposes_one_disputed_negative():
    methods = unseen.read(unseen.HERE / "unseen-methods.json")
    contexts = unseen.read(unseen.HERE / "unseen-contexts.json")
    assert methods["pycg"] == contexts["pycg"]
    assert methods["manifest_sha256"] == contexts["manifest_sha256"]
    before, after = methods["pysa"], contexts["pysa"]
    assert before["verified"] == after["verified"]
    assert before["displaced"] == after["displaced"] == []
    extra = []
    for kind in ("direct", "issues"):
        assert before[kind]["labels_sha256"] == after[kind]["labels_sha256"]
        a, b = [row[kind]["mismatches"].items() for row in (before, after)]
        assert len(b - a) == 1 and all(v == "fp" for _, v in b - a)
        assert len(a - b) == 2 and all(v == "fn" for _, v in a - b)
        extra.append(b - a)
    assert extra[0] == extra[1]
    # The strict comparator still exposes the historical mismatch. No
    # fixture-specific exclusion applies to subsequent engine changes.
    with pytest.raises(ValueError):
        unseen.verify(methods, contexts)


def test_condition_report_retains_every_previous_project_hit():
    unseen.verify(unseen.read(unseen.HERE / "unseen-contexts.json"),
                  unseen.read(unseen.HERE / "unseen-conditions.json"))
