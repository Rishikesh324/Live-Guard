"""Integrity checks for the disjoint control-flow evaluation."""
import pytest

from datasets import unseen


def load(name):
    return unseen.read(unseen.HERE / f"holdout{name}.json")


def test_both_seals_cover_identical_projects():
    manifest = load("")
    modules, graph = unseen.inventory(manifest, holdout=True)
    assert len(modules["files"]) == 30
    assert len(graph["cases"]) == 63
    for stage in ("before", "candidate"):
        assert load(f"-{stage}-seal")["manifest_sha256"] == unseen.blind.digest(manifest)


@pytest.mark.parametrize("change", ["module", "project", "repeated", "missing", "tamper"])
def test_projects_are_disjoint_and_complete(change):
    earlier = unseen.read(unseen.HERE / "unseen.json")
    manifest = load("")
    cases = manifest["pycg"]["cases"]
    if change == "module":
        key = next(iter(manifest["pysa"]["files"]))
        manifest["pysa"]["files"][key] = next(iter(earlier["pysa"]["files"].values()))
    elif change == "project":
        cases[0]["source"] = earlier["pycg"]["cases"][0]["source"]
    elif change == "repeated":
        cases[0]["source"] = cases[-1]["source"]
    elif change == "missing":
        cases.pop()
    else:
        cases[0]["group"] = "other"
    with pytest.raises(ValueError):
        unseen.inventory(manifest, holdout=True)


def test_no_label_read_before_both_predictions_are_frozen(monkeypatch):
    requested = []
    def fetch(entries, cache, suffix):
        requested.append(suffix)
        return {}

    def graphs(spec, cases, cache, *, by_source):
        requested.append("graph")
        return set(), {}

    monkeypatch.setattr(unseen.blind, "fetch", fetch)
    monkeypatch.setattr(unseen.locations, "freeze", lambda files: ({}, "changed"))
    monkeypatch.setattr(unseen.external, "predict_edges", graphs)
    with pytest.raises(ValueError, match="changed before scoring"):
        unseen.evaluate({}, holdout=True, seal=load("-candidate-seal"))
    assert requested == [".py", "graph"]
