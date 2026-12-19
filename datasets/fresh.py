"""Evaluate two pinned, disjoint synthetic cohorts with an optional prediction-only pass."""
import argparse
import ast
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path, PurePosixPath
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from datasets import blind, independent
from datasets.check_sdk import load, read_cache
from llm_sast.flow import ProjectFlow, Value

DFB = "dataflowbench"
QL = "codeql"
GROUPS = {
    DFB: ("BrokkAi/dataflowbench", "cases/taint/python/", 56),
    QL: ("github/codeql", "python/ql/test/library-tests/dataflow/tainttracking/", 6),
}
SOURCE = "dfb_source"
SINK = "dfb_sink"
FIXTURE = "fixture.py"


def inventory(manifest):
    """Check prior project membership, source uniqueness and group sizes."""
    prior = [case for split in blind.SPLITS for case in blind.select(split)]
    blobs = {b for case in prior for b in case["files"].values()}
    directories = {PurePosixPath(p).parent for case in prior for p in case["files"]}
    if manifest.keys() != GROUPS.keys():
        raise ValueError("Missing fresh cohort")
    cases, paths = [], set()
    for group, (repo, root, count) in GROUPS.items():
        spec = manifest[group]
        if (spec["repo"] != repo or not re.fullmatch("[0-9a-f]{40}", spec["sha"])
                or len(spec["files"]) != count):
            raise ValueError("Unexpected project or file count")
        for item in spec["files"]:
            path = PurePosixPath(item["path"])
            if (item["path"] != str(path) or not item["path"].startswith(root) or not re.fullmatch(r"[\w./-]+\.py", item["path"])
                    or ".." in path.parts or path.parent in directories or path in paths):
                raise ValueError("Invalid or previously used project path")
            paths.add(path)
            for field in (("blob", "label") if group == DFB else ("blob",)):
                key = item[field]
                if not re.fullmatch("[0-9a-f]{40}", key) or key in blobs:
                    raise ValueError("Duplicate or invalid upstream object")
                blobs.add(key)
            cases.append((group, dict(item, sha=spec["sha"], repo=repo)))
    return cases


class FixtureFlow(ProjectFlow):
    """Recognize only the benchmark's synthetic source, without evaluating the stub."""

    def expr(self, path, node, env):
        if blind.call_name(node) == SOURCE:
            return Value(external=((path, node.lineno),))
        return super().expr(path, node, env)


def dataflow_prediction(source):
    tree = ast.parse(source)
    nodes = list(ast.walk(tree))
    sources = [n for n in nodes if blind.call_name(n) == SOURCE]
    sinks = [n for n in nodes if blind.call_name(n) == SINK]
    if (not sources or not sinks or any(n.args or n.keywords for n in sources)
            or any(len(n.args) != 1 or n.keywords for n in sinks)):
        raise ValueError("Missing or unsupported benchmark call")
    for name in (SOURCE, SINK):
        definitions = [n for n in nodes if isinstance(n, ast.FunctionDef) and n.name == name]
        if len(definitions) != 1 or definitions[0] not in tree.body:
            raise ValueError("Ambiguous benchmark stub")
        tree.body.remove(definitions[0])
    flow = FixtureFlow({FIXTURE: tree}, lambda n: blind.call_name(n) == SINK)
    facts = flow.facts[FIXTURE]
    if facts.error:
        raise ValueError(f"Incomplete flow analysis: {facts.error}")
    origins = {(FIXTURE, n.lineno) for n in sources}
    for call in sinks:
        trace = facts.requests.get(call, Value()).external
        if trace and trace[0] not in origins:
            raise ValueError("Unexpected origin")
    return any(facts.requests.get(call, Value()).external for call in sinks)


def predictions(group, source):
    if group == DFB:
        return {"file": dataflow_prediction(source)}
    points = blind.predict({FIXTURE: source})[FIXTURE]
    if not points:
        raise ValueError("Missing CodeQL probes")
    return {f"{line}:{column}": value for (line, column), value in points.items()}


def read_files(cases, cache):
    with ThreadPoolExecutor(max_workers=4) as pool:
        return list(pool.map(lambda item: load(item, cache), cases))


def freeze(manifest, cache):
    cases = inventory(manifest)
    sources = read_files([case for _, case in cases], cache)
    observations, records = {}, []
    for (group, case), source in zip(cases, sources, strict=True):
        results = predictions(group, source)
        observations[case["blob"]] = results
        records.append((group, case, source, results))
    seal = dict(manifest_sha256=blind.digest(manifest), predictions_sha256=blind.digest(observations))
    return seal, records


def verdict(source, filename, metadata):
    """Require one explicit, anchored flow or non-flow, independent of path names."""
    row = json.loads(metadata)
    if (row["schema_version"] != 2 or row["track"] != "taint" or row["language"] != "python"
            or row["model_profile"] != "benchmark-controlled" or row["fixture_files"] != [filename]):
        raise ValueError("Unexpected benchmark contract")
    lines = source.splitlines()
    defs = {n.name: n.lineno for n in ast.parse(source).body if isinstance(n, ast.FunctionDef)}
    pair = {}
    for role, function in (("source", SOURCE), ("sink", SINK)):
        anchors = row[role + "_anchors"]
        if len(anchors) != 1:
            raise ValueError("Ambiguous benchmark anchor")
        anchor = anchors[0]
        marker, line = anchor["marker"], anchor["line_hint"]
        if (anchor["file"] != filename or type(line) is not int or defs.get(function) != line
                or not marker.startswith("DFB-" + role.upper() + ": ")
                or lines[line - 1].partition("#")[2].strip() != marker):
            raise ValueError("Incorrect benchmark anchor")
        pair[role] = marker
    flows, negatives = row["expected_flows"], row["expected_nonflows"]
    if (flows, negatives) == ([pair], []) and row["polarity"] == "positive":
        return True
    if (flows, negatives) == ([], [pair]) and row["polarity"] == "negative":
        return False
    raise ValueError("Invalid, ambiguous or inconsistent flow expectation")


def score_records(records, cache):
    metadata = [dict(case, path=str(PurePosixPath(case["path"]).with_name("case.json")),
                     blob=case["label"]) for group, case, _, _ in records if group == DFB]
    labels = {case["blob"]: text for case, text in zip(metadata, read_files(metadata, cache), strict=True)}
    observations, projects, pairs = defaultdict(list), defaultdict(set), defaultdict(set)
    for group, case, source, results in records:
        file = PurePosixPath(case["path"])
        if group == DFB:
            expected = verdict(source, file.name, labels[case["label"]])
            template = file.parent.name.rpartition("-")[0]
            if expected in pairs[template]:
                raise ValueError("Repeated polarity in a benchmark pair")
            pairs[template].add(expected)
            truth = {"file": expected}
            suite = DFB
        else:
            points, _ = blind.unmask(source, None, file.name)
            truth = {f"{line}:{column}": v for (line, column), v in points.items()}
            suite = QL + "/" + file.parent.name
        if not truth or truth.keys() != results.keys():
            raise ValueError("Mismatched observations")
        projects[suite].add(case["blob"])
        for point, value in truth.items():
            key = blind.digest((case["blob"], point))
            observations[suite].append((key, value, results[point]))
    if any(values != {True, False} for values in pairs.values()):
        raise ValueError("Missing half of a benchmark pair")
    return {name: dict(files=len(projects[name]), **independent.score(rows))
            for name, rows in observations.items()}


def verify(report, reference):
    if report["manifest_sha256"] != reference["manifest_sha256"]:
        raise ValueError("Changed fresh manifest")
    independent.verify(report["results"], reference["results"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--seal-only", action="store_true", help="Stop before reading verdicts")
    parser.add_argument("--seal", type=Path, help="Require a previously saved prediction digest")
    parser.add_argument("--check", type=Path, help="Reject changed coverage or newly incorrect cases")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.seal_only and (args.check or args.seal):
        parser.error("--seal-only cannot score or compare")
    cache = read_cache(args.cache)
    manifest = json.loads((HERE / "fresh.json").read_text(encoding="utf8"))
    seal, records = freeze(manifest, cache)
    print("Frozen predictions", seal["predictions_sha256"], flush=True)
    if args.seal and seal != json.loads(args.seal.read_text(encoding="utf8")):
        raise ValueError("Predictions or manifest changed since sealing")
    report = seal
    if not args.seal_only:
        report = dict(seal, results=score_records(records, cache))
        if args.check:
            verify(report, json.loads(args.check.read_text(encoding="utf8")))
        for name, row in report["results"].items():
            print("fresh cohort", name, {k: row[k] for k in ("files", "tp", "fp", "fn", "tn")})
    if args.output:
        args.output.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf8", newline="\n")


if __name__ == "__main__":
    main()
