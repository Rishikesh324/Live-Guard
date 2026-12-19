"""Exact placement is a second measurement. Raw sink observations stay intact."""
from copy import deepcopy
import json

import pytest

from datasets import independent, placement
from datasets.pysa_review import SPLITS


def example():
    rows = [("a", True, True), ("b", False, True), ("c", False, False)]
    group = dict(direct=independent.score(rows), displaced=[],
                 corroborated_sinks=["b"], caller_positives=["b"])
    return rows, group


def test_score_all_reports_including_collisions_at_another_probe():
    rows, group = example()
    saved = deepcopy(group)
    result = placement.evaluate(rows, {"a", "c"}, group)
    assert result["located"]["mismatches"] == {"c": "fp"}
    assert result["caller_only"] == ["b"]
    assert group == saved


def test_direct_result_keeps_credit_even_with_a_second_caller_report():
    rows, group = example()
    result = placement.evaluate(iter(rows), {"a", "b", "elsewhere"}, group)
    assert result["located"] == group["direct"]
    assert not result["caller_only"]


@pytest.mark.parametrize("change", ["label", "unverified", "direct", "displace", "missing"])
def test_report_cannot_win_by_losing_a_witness_or_changing_truth(change):
    rows, group = example()
    predicted = {"a", "elsewhere"}
    if change == "label":
        rows[-1] = ("c", True, False)
    if change == "unverified":
        group["corroborated_sinks"].clear()
    if change == "direct":
        predicted.remove("a")
    if change == "displace":
        group["displaced"].append("a")
    if change == "missing":
        rows.pop()
    with pytest.raises(ValueError):
        placement.evaluate(rows, predicted, group)


def test_equal_error_counts_cannot_hide_a_new_negative():
    rows, group = example()
    positions = placement.evaluate(rows, {"a", "c"}, group)
    with pytest.raises(ValueError, match="individual"):
        placement.diagnose(group, positions, group["direct"], group["direct"])


def test_conflict_lower_bound_uses_just_the_required_endpoints():
    rows, group = example()
    positions = placement.evaluate(rows, {"a", "elsewhere"}, group)
    perfect = positions["located"]
    result = placement.diagnose(group, positions, perfect, perfect)
    assert result["minimum_endpoint_losses"] == 1
    assert result["protected_new_disagreements"] == ["b"]
    group["caller_positives"].clear()
    with pytest.raises(ValueError, match="coverage"):
        placement.diagnose(group, positions, perfect, perfect)


def test_saved_diagnosis_uses_the_original_manifests_and_labels():
    def read(name):
        return json.loads((placement.HERE / name).read_text(encoding="utf8"))

    original = read("pysa-locations.json")
    evidence = read("pysa-placement.json")
    assert original.keys() == evidence.keys() == SPLITS.keys()
    for split, prefix in SPLITS.items():
        group, proof = original[split], evidence[split]
        assert group["predictions_sha256"] == proof["predictions_sha256"]
        assert set(proof["caller_only"]) <= set(group["corroborated_sinks"])
        assert proof["located"]["labels_sha256"] == group["direct"]["labels_sha256"]
        positions = {k: proof[k] for k in ("located", "caller_only")}
        assert placement.check(prefix, group, positions) == dict(positions, constraints=proof["constraints"])
