"""Validate a fixed review cohort using Pysa's graph, without running its fixtures."""
import argparse
import ast
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from datasets.blind import call_name, digest, fetch, predict, select, snapshot_records
from datasets.check_sdk import read_cache
from datasets.compare import precision_delta

REPO = "meta/pyre-check"
SPLITS = {"baseline": "blind", "confirmation": "confirmation", "transfer": "transfer"}


def position(item):
    return item["line"], item["start"]


def endpoints(roots, models, direction):
    """Only follow exact (callable, port) edges with the expected Test leaf."""
    field, leaf = {"forward": ("sources", "pysa._test_source"),
                   "backward": ("sinks", "pysa._test_sink")}[direction]
    stack = list(roots)
    seen = set()
    while stack:
        frame = stack.pop()
        kinds = [k for k in frame.get("kinds", ()) if k.get("kind") == "Test"]
        if not kinds:
            continue
        if "origin" in frame:
            if any(v.get("name") == leaf for k in kinds for v in k.get("leaves", ())):
                yield position(frame["origin"])
            continue
        call = frame.get("call")
        if not call:
            continue
        for name in call["resolves_to"]:
            edge = name, field, call["port"]
            if edge not in seen:
                seen.add(edge)
                stack.extend(models.get(edge, ()))


def paths(source, snapshot, filename, *, origins=None, unique=False, witnesses=None):
    """Match both ends of one issue against syntax in the same pinned module."""
    tree = ast.parse(source)
    sources = {(n.lineno, n.col_offset) for n in ast.walk(tree) if call_name(n) == "_test_source"}
    probes = {(a.lineno, a.col_offset) for n in ast.walk(tree) if call_name(n) == "_test_sink"
              for a in [*n.args, *(kw.value for kw in n.keywords)]}
    models = defaultdict(list)
    issues = []
    for record in snapshot_records(snapshot):
        data = record["data"]
        if record["kind"] == "issue" and data["code"] == 5002:
            if Path(data["filename"]).name != filename:
                raise ValueError("Pysa filename mismatch")
            issues.append(data)
        if record["kind"] == "model" and Path(data.get("filename", "")).name == filename:
            for field in ("sources", "sinks"):
                for entry in data.get(field, ()):
                    models[data["callable"], field, entry["port"]].extend(entry["taint"])
    direct = {position(issue) for issue in issues} & probes
    result = defaultdict(set)
    for issue in issues:
        at = position(issue)
        if at in probes:
            continue
        ends = defaultdict(set)
        for trace in issue["traces"]:
            direction = trace["name"]
            if direction in ("forward", "backward"):
                ends[direction].update(endpoints(trace["roots"], models, direction))
        # A polymorphic issue can name several sources and destinations.
        # Never manufacture exact endpoint pairs from their Cartesian product.
        if unique and (len(ends["forward"]) != 1 or len(ends["backward"]) != 1):
            continue
        starts = ends["forward"] & sources
        for sink in ends["backward"] & probes:
            if starts and (origins is None or origins.get(sink) in starts):
                result[sink].add(at)
                if witnesses is not None and unique:
                    witnesses.add((sink, at, next(iter(starts))))
    return {p: sorted(result[p]) for p in probes - direct}


def corroborated(path, source, snapshot):
    """Verify both ends against a single issue, independently of score labels."""
    origins = {}
    predicted = predict({path: source}, origins=origins)[path]
    points = {point: loc for (file, point), loc in origins.items() if file == path and predicted[point]}
    evidence = paths(source, snapshot, Path(path).name, origins=points)
    return {digest(f"{path}#{line}:{column}") for (line, column), sites in evidence.items() if sites}


def require_corroboration(introduced, supported):
    if introduced - supported:
        raise ValueError("New direct negatives without matching Pysa paths")
    if introduced:
        print(f"::warning::{len(introduced)} new direct negative(s) with matching Pysa paths. "
              "Raw observation guard failed. Release remains blocked.")


def review(cache_dir=None, *, validate=False):
    # This historical cohort is fixed. A corrected observation must remain auditable.
    cohort = json.loads((HERE / "pysa-review.json").read_text(encoding="utf8"))
    counts = Counter()
    for split, prefix in SPLITS.items():
        entries = select(split)
        current = json.loads((HERE / f"{prefix}-current.json").read_text(encoding="utf8"))
        if current["manifest_sha256"] != digest(entries):
            raise ValueError("Changed evaluation cohort")
        pinned = [e for e in entries if e["repo"] == REPO]
        cache = None
        if cache_dir:
            cache = read_cache(cache_dir / f"blind-{split}.json")
        sources = fetch(pinned, cache, ".py")
        snapshots = fetch(pinned, cache, ".models")
        missed = {k for k, v in current["results"][REPO]["mismatches"].items() if v == "fp"}
        introduced = precision_delta(prefix) if validate else set()
        reviewed, supported = set(), set()
        for path, source in sources.items():
            snapshot = snapshots[path + ".models"]
            evidence = paths(source, snapshot, Path(path).name)
            if introduced:
                supported.update(corroborated(path, source, snapshot))
            for point, callers in evidence.items():
                key = digest(f"{path}#{point[0]}:{point[1]}")
                if key not in cohort:
                    continue
                item = cohort[key]
                if item["split"] != split or item["callers"] != [list(p) for p in callers]:
                    raise ValueError(f"Changed Pysa evidence for {key}")
                if bool(callers) != (item["basis"] == "upstream-path"):
                    raise ValueError(f"Inconsistent review category for {key}")
                reviewed.add(key)
                counts[item["basis"]] += 1
        require_corroboration(introduced, supported)
        if reviewed != {k for k, row in cohort.items() if row["split"] == split}:
            raise ValueError("Reviewed observations missing")
        print(split, "reviewed", len(reviewed), "still reported", len(reviewed & missed),
              "outside review", len(missed - reviewed))
    if sum(counts.values()) != len(cohort) or not cohort:
        raise ValueError("Incomplete historical cohort")
    print("Historical review", dict(sorted(counts.items())))


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--cache-dir", type=Path)
    cli.add_argument("--validate", action="store_true",
                     help="Require every earlier positive and verify any new negative against both endpoints")
    args = cli.parse_args()
    review(args.cache_dir, validate=args.validate)
