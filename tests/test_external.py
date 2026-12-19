import ast
from copy import deepcopy
import json

import pytest

from datasets import external


def test_only_module_rooted_invocations_count():
    source = """
def leaf(): pass
def preview(): leaf()
class Base:
    def run(self): leaf()
class Child(Base): pass
Child().run()
"""
    graph = external.CallGraph(ast.parse(source))
    assert graph.edges == {("main", "main.Base.run"), ("main.Base.run", "main.leaf")}


def test_local_edge_denominator_and_duplicates():
    actual, outside = external.local_edges({"main": ["main.f", "main.f", "print"]}, {"main.f"})
    assert actual == {("main", "main.f")}
    assert outside == {("main", "print")}
    with pytest.raises(ValueError):
        external.local_edges({"main": "main.f"}, {"main.f"})
    with pytest.raises(ValueError):
        external.local_edges({}, set())


def test_new_error_cannot_replace_an_old_one():
    result = external.edge_scores({"one", "two"}, {"two", "extra"})
    reference = dict(split="initial", manifest_sha256="abc", results={"pycg": result})
    current = deepcopy(reference)
    current["results"]["pycg"] = external.edge_scores({"one", "two"}, {"one", "extra"})
    with pytest.raises(ValueError, match="individual"):
        external.verify(reference, current)


def test_joern_expected_outcome_cannot_change_prediction():
    example = '''val cpg = code("""
        |y = 17
        |display(y)
        |""".stripMargin)
        val source = cpg.literal("17")
        val sink = cpg.call("display").argument
        sink.reachableByFlows(source).size shouldBe 1'''
    assert external.joern_case(example) == (True, True)
    assert external.joern_case(example.replace(".size shouldBe 1", " shouldBe empty")) == (False, True)
    for bad in (example.replace("17", "19", 1), example.replace("display(y)", "display(y, y)"),
                example.replace("shouldBe 1", "no label")):
        with pytest.raises(ValueError):
            external.joern_case(bad)


def test_external_projects_are_fresh_and_pinned():
    read = lambda name: json.loads((external.HERE / name).read_text(encoding="utf8"))
    manifest = read("external.json")
    prior = [row for name in ("blind.json", "transfer.json", "independent.json") for row in read(name)]
    repos = {row["repo"] for row in prior}
    blobs = {blob for row in prior for blob in row["files"].values()}
    assert len({group["repo"] for group in manifest.values()} - repos) == 2
    cases = manifest["pycg"]["cases"]
    assert len({case["source"] for case in cases} - blobs) == len(cases) == 46
    assert all(len(group["commit"]) == 40 for group in manifest.values())
    assert {c["group"] for c in cases if c["split"] == "initial"} == {"classes", "dynamic"}
    assert {c["group"] for c in cases if c["split"] == "reserved"} == {"mro", "dicts"}


def test_development_reference_preserves_every_prior_success():
    def report(name):
        return json.loads((external.HERE / name).read_text(encoding="utf8"))

    reference = report("external-current.json")
    external.verify(report("external-initial.json"), reference)
    assert reference["manifest_sha256"] == external.digest(report("external.json"))
    assert all(row["mismatches"] == {} for row in reference["results"].values())


def test_reserved_evaluation_matches_prelabel_fingerprints():
    def read(name):
        return json.loads((external.HERE / name).read_text(encoding="utf8"))

    before = read("external-reserved-before.json")
    after = read("external-reserved.json")
    assert before["manifest_sha256"] == after["manifest_sha256"] == external.digest(read("external.json"))
    assert before["predictions_sha256"] == "4e6086f201ab29b127ec667d800709e5bf9bd35405e6e8c29594b5fc735e44cc"
    assert after["predictions_sha256"] == "627875e1a56ace8cafee0abd3c30e9c711077fcba998cbc9ea872d6a2d216bf3"
    a, b = [report["results"]["pycg"] for report in (before, after)]
    assert a["labels_sha256"] == b["labels_sha256"]
    assert a["files"] == b["files"] == 18
    assert a["outside"] == b["outside"] == 12
    new_errors = b["mismatches"].items() - a["mismatches"].items()
    assert [error for _, error in new_errors] == ["fp"]
    assert len(a["mismatches"].items() - b["mismatches"].items()) == 12
    with pytest.raises(ValueError, match="individual"):
        external.verify(before, after)


def test_additional_graph_selection_is_disjoint():
    baseline, followup = [json.loads((external.HERE / name).read_text(encoding="utf8"))["pycg"]
                          for name in ("external.json", "external-followup.json")]
    for key in ("repo", "commit", "prefix"):
        assert followup[key] == baseline[key]
    used = {case["source"] for case in baseline["cases"]}
    cases = followup["cases"]
    assert len({case["source"] for case in cases} - used) == len(cases) == 16
    for group in ("operators", "lists"):
        assert sum(case["group"] == group and case["split"] == "followup" for case in cases) == 8


def test_corrected_unions_match_both_reserved_references():
    def report(name):
        return json.loads((external.HERE / name).read_text(encoding="utf8"))

    fixed = report("external-reserved-current.json")
    for name in ("external-reserved-before.json", "external-reserved.json"):
        external.verify(report(name), fixed)
    assert fixed["results"]["pycg"]["fp"] == 0


def test_additional_predictions_match_prelabel_fingerprints():
    def read(name):
        return json.loads((external.HERE / name).read_text(encoding="utf8"))

    before, after = [read(f"external-followup-{state}.json") for state in ("before", "current")]
    manifest = read("external-followup.json")
    external.verify(before, after)
    assert before["manifest_sha256"] == external.digest(manifest)
    assert before["predictions_sha256"] == "f7295cb60dca56ec473c0cfbfa3ab3cfe1f86b10591868b76e27e4ca45e9ff4e"
    assert after["predictions_sha256"] == "762bd2633c00fc6688a7922a88cfdf14cbac597c0486117e548d60914b5ec3b0"
    inspected = "0b786d0066c5ae8cae62f89f917bceb4bfde0fe5"
    assert sum(c["source"] == inspected for c in manifest["pycg"]["cases"]) == 1
    reviewed_edges = {external.digest((inspected, *edge)) for edge in (
        ("main", "main.func1"), ("main.func1", "main.func2"))}
    for report, matches, reviewed in ((before, 6, 1), (after, 16, 2)):
        row = report["results"]["pycg"]
        assert row["files"] == 16 and row["outside"] == 13 and row["empty"] == 0
        assert row["fp"] == 0 and row["tp"] + row["fn"] == 28
        assert len(reviewed_edges - row["mismatches"].keys()) == reviewed
        assert row["tp"] - reviewed == matches

@pytest.mark.parametrize("split, matches", [("reserved", 31), ("followup", 28)])
def test_protocol_references_preserve_each_earlier_edge(split, matches):
    def report(stage):
        path = external.HERE / f"external-{split}-{stage}.json"
        return json.loads(path.read_text(encoding="utf8"))

    revised = report("protocols")
    external.verify(report("current"), revised)
    assert revised["results"]["pycg"]["tp"] == matches
    assert revised["results"]["pycg"]["fp"] == 0

def test_nested_helper_and_class_resolution_reference():
    def read(stage):
        path = external.HERE / f"external-reserved-{stage}.json"
        return json.loads(path.read_text(encoding="utf8"))

    result = read("scopes")
    external.verify(read("protocols"), result)
    assert result["results"]["pycg"]["mismatches"] == {}
