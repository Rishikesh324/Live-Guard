"""Location reconciliation must be independent of the detector's verdicts."""
from copy import deepcopy
import json

import pytest

from datasets.independent import score
from datasets import reconcile


def test_projection_reconstructs_historical_predictions_without_changing_direct_labels():
    labels = {"direct": True, "delegated": False, "other": False}
    earlier = score([("direct", True, True), ("delegated", False, True), ("other", False, False)])
    frozen = deepcopy(earlier)
    predictions, row = reconcile.project(labels, {"delegated"}, earlier)
    assert predictions == {"direct": True, "delegated": True, "other": False}
    assert row["tp"] == 2 and not row["fp"]
    assert not labels["delegated"] and earlier == frozen and earlier["fp"] == 1


def test_missed_caller_path_remains_a_miss_even_for_earlier_clean_result():
    reference = score([("x", False, False)])
    observed, row = reconcile.project({"x": False}, {"x"}, reference)
    assert not observed["x"]
    assert row["mismatches"] == {"x": "fn"}


@pytest.mark.parametrize("change", ["direct", "key", "count", "label", "kind"])
def test_projection_rejects_corrupt_reference(change):
    labels = {"x": True}
    reference = score([("x", True, False)])
    callers = set()
    if change == "key":
        callers.add("other")
    elif change == "direct":
        callers.add("x")
    elif change == "count":
        reference["tp"] += 1
    elif change == "label":
        labels["x"] = False
    else:
        reference["mismatches"]["x"] = "fp"
    with pytest.raises(ValueError):
        reconcile.project(labels, callers, reference)


@pytest.mark.parametrize("change", ["caller_labels", "ambiguous", "endpoint_matches", "current", "precision"])
def test_frozen_evidence_cannot_be_erased_or_exchanged(change):
    reference = json.loads((reconcile.HERE / "pysa-reachable.json").read_text(encoding="utf8"))
    after = deepcopy(reference)
    row = after["transfer"]
    if change in ("precision", "current"):
        row["results"][change]["mismatches"]["different"] = "fp"
    elif change == "endpoint_matches":
        row[change][next(iter(row[change]))] = "different"
    else:
        row[change].clear()
    with pytest.raises(ValueError):
        reconcile.verify(reference, after)


def test_ambiguous_origins_do_not_establish_a_unique_flow():
    def origin(line, col, name):
        return {"origin": {"line": line, "start": col},
                "kinds": [{"kind": "Test", "leaves": [{"name": "pysa._test_" + name}]}]}
    text = "x = _test_source()\ny = _test_source()\n_test_sink(x)"
    issue = dict(filename="test.py", code=5002, line=1, start=4, traces=[
        dict(name="forward", roots=[origin(1, 4, "source"), origin(2, 4, "source")]),
        dict(name="backward", roots=[origin(3, 11, "sink")])])
    snapshot = "@generated\n" + json.dumps(dict(kind="issue", data=issue))
    labels, callers, multi = reconcile.evidence_for("test.py", text, snapshot)
    assert labels == {(3, 11): False} and multi == {(3, 11)} and not callers

def test_current_paths_retain_the_original_evidence_and_each_positive():
    def read(name):
        return json.loads((reconcile.HERE / name).read_text(encoding="utf8"))

    reconcile.verify(read("pysa-reachable.json"), read("pysa-reachable-current.json"))
