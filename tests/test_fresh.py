"""Negative controls for the sealed, independent evaluation."""
from copy import deepcopy
import json

import pytest

from datasets import fresh

SOURCE = """def dfb_source():  # DFB-SOURCE: entry
    return 'placeholder'
def dfb_sink(item):  # DFB-SINK: end
    pass
def run():
    one = dfb_source()
    dfb_sink(one)
"""


def read(filename):
    return json.loads((fresh.HERE / filename).read_text(encoding="utf8"))


def metadata(expected):
    edge = {"source": "DFB-SOURCE: entry", "sink": "DFB-SINK: end"}
    return dict(schema_version=2, language="python", track="taint", model_profile="benchmark-controlled",
                fixture_files=["case.py"], polarity="positive" if expected else "negative",
                source_anchors=[dict(file="case.py", marker=edge["source"], line_hint=1)],
                sink_anchors=[dict(file="case.py", marker=edge["sink"], line_hint=3)],
                expected_flows=[edge] if expected else [], expected_nonflows=[] if expected else [edge])


def test_reference_covers_disjoint_complete_inputs():
    manifest = read("fresh.json")
    report = read("fresh-before.json")
    assert report["manifest_sha256"] == fresh.blind.digest(manifest)
    assert len(fresh.inventory(manifest)) == 62
    assert {name: row["files"] for name, row in report["results"].items()} == {
        "dataflowbench": 56, "codeql/commonSanitizer": 1, "codeql/customSanitizer": 3,
        "codeql/isinstance": 1, "codeql/unwanted-global-flow": 1,
    }


@pytest.mark.parametrize("change", ["partial", "path", "prior", "duplicate", "sha", "repo"])
def test_invalid_manifest_rejected_before_loading(change):
    manifest = read("fresh.json")
    spec = manifest["codeql"]
    row = spec["files"][0]
    if change == "partial":
        spec["files"].pop()
    elif change == "path":
        row["path"] = row["path"].replace(".py", "/../sample.py")
    elif change == "prior":
        entry = next(e for e in fresh.blind.select("baseline") if e["repo"] == spec["repo"])
        row["path"] = next(iter(entry["files"]))
    elif change == "duplicate":
        row["blob"] = manifest["dataflowbench"]["files"][0]["label"]
    else:
        spec[change] = "unknown"
    with pytest.raises(ValueError):
        fresh.inventory(manifest)


def test_seal_reads_only_sources_and_uses_neutral_names(monkeypatch):
    observed = []
    manifest = read("fresh.json")
    inputs = {row["blob"] for spec in manifest.values() for row in spec["files"]}

    def source(case, cache):
        assert case["blob"] in inputs and case["path"].endswith(".py")
        return SOURCE if "label" in case else "ensure_tainted(TAINTED_STRING)"

    def predict(files):
        assert list(files) == ["fixture.py"]
        observed.append(True)
        return {"fixture.py": {(1, 15): True}}

    monkeypatch.setattr(fresh, "load", source)
    monkeypatch.setattr(fresh.blind, "predict", predict)
    monkeypatch.setattr(fresh.blind, "unmask", lambda *a: pytest.fail("Verdicts opened"))
    seal, records = fresh.freeze(manifest, {})
    assert len(records) == 62 and len(observed) == 6
    assert set(seal) == {"manifest_sha256", "predictions_sha256"}


def test_same_probe_position_is_independent_of_expected_name():
    # Put the argument on another line so its position stays fixed.
    positive = "ensure_tainted(\n    TAINTED_STRING)"
    negative = positive.replace("ensure_tainted", "ensure_not_tainted")
    assert fresh.predictions("codeql", positive) == fresh.predictions("codeql", negative) == {"2:4": True}


def test_probe_requires_a_flow_to_at_least_one_sink_call():
    assert fresh.dataflow_prediction(SOURCE)
    assert fresh.dataflow_prediction(SOURCE + "    dfb_sink(None)\n")
    assert not fresh.dataflow_prediction(SOURCE.replace("dfb_sink(one)", "dfb_sink(None)"))


@pytest.mark.parametrize("change", ["dfb_sink()", "dfb_sink(one, one)", "observe(one)"])
def test_invalid_sink_shape_is_never_a_true_negative(change):
    with pytest.raises(ValueError):
        fresh.dataflow_prediction(SOURCE.replace("dfb_sink(one)", change))


@pytest.mark.parametrize("expected", [True, False])
def test_verdict_comes_from_the_full_anchored_pair(expected):
    assert fresh.verdict(SOURCE, "case.py", json.dumps(metadata(expected))) is expected


@pytest.mark.parametrize("change", ["wrong-edge", "polarity", "moved", "duplicate", "other-file", "conflict"])
def test_mismatched_or_ambiguous_metadata_rejected(change):
    row = metadata(True)
    if change == "wrong-edge":
        row["expected_flows"][0]["sink"] = "another"
    elif change == "polarity":
        row["polarity"] = "negative"
    elif change == "moved":
        row["source_anchors"][0]["line_hint"] += 1
    elif change == "duplicate":
        row["sink_anchors"] *= 2
    elif change == "other-file":
        row["fixture_files"] = ["different.py"]
    else:
        row["expected_nonflows"] = row["expected_flows"]
    with pytest.raises(ValueError):
        fresh.verdict(SOURCE, "case.py", json.dumps(row))


def test_missing_pair_member_fails_closed(monkeypatch):
    case = dict(path="sample-positive/case.py", blob="a", label="b")
    monkeypatch.setattr(fresh, "read_files", lambda *args: [json.dumps(metadata(True))])
    with pytest.raises(ValueError, match="Missing half"):
        fresh.score_records([("dataflowbench", case, SOURCE, {"file": True})], {})


@pytest.mark.parametrize("change", ["manifest", "lost", "swap", "coverage", "labels"])
def test_check_rejects_substitution_or_loss(change):
    before = read("fresh-before.json")
    after = deepcopy(before)
    row = after["results"]["dataflowbench"]
    if change == "manifest":
        after["manifest_sha256"] = "drift"
    elif change == "lost":
        row["mismatches"]["new"] = "fn"
        row["fn"] += 1
        row["tp"] -= 1
    elif change == "swap":
        row["mismatches"]["new"] = row["mismatches"].popitem()[1]
    elif change == "coverage":
        row["files"] -= 1
    else:
        row["labels_sha256"] = "drift"
    with pytest.raises(ValueError):
        fresh.verify(after, before)

def test_guard_reference_retains_each_original_observation():
    fresh.verify(read("fresh-guards.json"), read("fresh-before.json"))

def test_exception_reference_keeps_all_previous_guards():
    fresh.verify(read("fresh-exceptions.json"), read("fresh-guards.json"))


def test_dispatch_reference_keeps_all_exception_results():
    fresh.verify(read("fresh-dispatch.json"), read("fresh-exceptions.json"))


def test_counted_loop_reference_preserves_dispatch_observations():
    fresh.verify(read("fresh-loops.json"), read("fresh-dispatch.json"))
