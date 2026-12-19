"""Seal synthetic project predictions separately from the upstream labels."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from datasets import blind, external, locations
from datasets.check_sdk import read_cache

PREFIX = "source/interprocedural_analyses/taint/test/integration/"
HOLDOUT = {"context_managers": 12, "exceptions": 17, "match": 14, "comprehensions": 13, "tuples": 7}
GROUPS = {"closures": 9, "control_flow": 26, "kwargs": 6, "lambdas": 11}


def read(path):
    return json.loads(path.read_text(encoding="utf8"))


def inventory(manifest, *, holdout=False):
    """Validate project membership and disjoint source blobs before any fetch."""
    if set(manifest) != {"pysa", "pycg"}:
        raise ValueError("Missing suite")
    historic = [e for s in blind.SPLITS for e in blind.select(s) if e["repo"] == locations.REPO]
    previous = [read(HERE / name)["pycg"] for name in ("external.json", "external-followup.json")]
    if holdout:
        earlier = read(HERE / "unseen.json")
        historic.append(earlier["pysa"])
        previous.append(earlier["pycg"])
    blobs = {b for entry in historic for b in entry["files"].values()}
    blobs.update(c["source"] for g in previous for c in g["cases"])
    projects = {(c["group"], c["name"]) for g in previous for c in g["cases"]}
    paths = {p for e in historic for p in e["files"]}

    def register(key):
        if not re.fullmatch("[0-9a-f]{40}", key) or key in blobs:
            raise ValueError("Invalid or repeated source blob")
        blobs.add(key)

    group = manifest["pysa"]
    sources = {p for p in group["files"] if p.endswith(".py")}
    if (group["repo"] != locations.REPO or group["commit"] != historic[0]["commit"]
            or len(sources) != (15 if holdout else 13) or group["files"].keys() != sources | {p + ".models" for p in sources}):
        raise ValueError("Invalid or unpaired Pysa modules")
    for path in sources:
        if path in paths or not re.fullmatch(PREFIX + r"\w+\.py", path):
            raise ValueError("Unsafe or overlapping module")
        register(group["files"][path])
        register(group["files"][path + ".models"])

    graph = manifest["pycg"]
    if (any(graph[key] != previous[0][key] for key in ("repo", "commit", "prefix"))
            or Counter(c["group"] for c in graph["cases"]) != (HOLDOUT if holdout else GROUPS)):
        raise ValueError("Changed call graph coverage")
    for case in graph["cases"]:
        project = case["group"], case["name"]
        if project in projects or not re.fullmatch(r"\w+", case["name"]):
            raise ValueError("Unsafe or overlapping graph project")
        projects.add(project)
        register(case["source"])
        # Different inputs can have identical expected graphs.
        if not re.fullmatch("[0-9a-f]{40}", case["graph"]):
            raise ValueError("Invalid reference blob")
    return group, graph


def evaluate(cache=None, *, seal_only=False, seal=None, holdout=False):
    manifest = read(HERE / ("holdout.json" if holdout else "unseen.json"))
    group, graph = inventory(manifest, holdout=holdout)
    files = blind.fetch([group], cache, ".py")
    results, digest = locations.freeze(files)
    cases = graph["cases"]
    by_source = {}
    edges, names = external.predict_edges(graph, cases, cache, by_source=by_source)
    if holdout:
        partitions = {key: [c for c in cases if c["group"] == key] for key in HOLDOUT}
    else:
        preflight = read(HERE / "unseen-preflight.json")
        diagnostic = set(preflight["failed"])
        original = {key: blind.digest(sorted(items)) for key, items in by_source.items() if key not in diagnostic}
        if len(diagnostic) != 1 or diagnostic | preflight["graphs"].keys() != by_source.keys() or len(original) != 51:
            raise ValueError("Changed preflight membership")
        # Only the first run must reproduce the preflight. A later engine can
        # seal new predictions and compare every result against the frozen run.
        if (seal is not None and seal == read(HERE / "unseen-seal.json")
                and (preflight["pysa"] != digest or preflight["graphs"] != original)):
            raise ValueError("Changed completed preflight predictions")
        partitions = {key: [c for c in cases if (c["source"] in diagnostic) == flagged]
                      for key, flagged in (("unseen", False), ("diagnostic", True))}
    stamp = dict(manifest_sha256=blind.digest(manifest), pysa_sha256=digest,
                 pycg_sha256=blind.digest(sorted(edges)))
    print("Frozen predictions", stamp, flush=True)
    if seal_only:
        return stamp
    if seal is not None and stamp != seal:
        raise ValueError("Predictions or manifest changed before scoring")
    models = blind.fetch([group], cache, ".models")
    scored = locations.score(files, models, results)
    groups = {}
    for key, subset in partitions.items():
        predicted = set().union(*(by_source[c["source"]] for c in subset))
        groups[key] = external.score_edges(graph, subset, cache, predicted, names)
    return dict(stamp, pysa=dict(manifest_sha256=stamp["manifest_sha256"], **scored), pycg=groups)


def verify(before, after):
    if before["manifest_sha256"] != after["manifest_sha256"]:
        raise ValueError("Changed evaluation cohort")
    locations.verify({"pysa": before["pysa"]}, {"pysa": after["pysa"]})

    def wrap(report):
        return dict(split="unseen", manifest_sha256=report["manifest_sha256"], results=report["pycg"])

    external.verify(wrap(before), wrap(after))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--holdout", action="store_true", help="Use the 78-project control-flow cohort")
    cli.add_argument("--cache", type=Path)
    cli.add_argument("--output", type=Path)
    cli.add_argument("--seal-only", action="store_true")
    cli.add_argument("--seal", type=Path)
    cli.add_argument("--check", type=Path)
    args = cli.parse_args()
    if args.seal_only and (args.seal or args.check):
        cli.error("Use a separate scoring pass to compare reports")
    report = evaluate(read_cache(args.cache), seal_only=args.seal_only, holdout=args.holdout,
                      seal=read(args.seal) if args.seal else None)
    if not args.seal_only:
        locations.summary({"pysa": report["pysa"]})
        for subset, row in report["pycg"].items():
            print("pycg", subset, {key: v for key, v in row.items() if key not in ("labels_sha256", "mismatches")})
    if args.check:
        verify(read(args.check), report)
    if args.output:
        args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf8", newline="\n")
