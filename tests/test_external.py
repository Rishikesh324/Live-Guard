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
