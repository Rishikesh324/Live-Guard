"""Compare Pysa reporting positions and reachable sink arguments side by side."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from datasets.blind import digest, fetch, predict, select, unmask
from datasets.check_sdk import read_cache
from datasets.independent import score
from datasets.pysa_review import paths, REPO, SPLITS


def project(labels, caller_sites, reference):
    """Recover historical booleans from the complete, original direct-label inventory."""
    if digest(labels) != reference["labels_sha256"]:
        raise ValueError("Changed direct labels")
    mismatches = reference["mismatches"]
    if mismatches.keys() - labels.keys() or caller_sites - labels.keys():
        raise ValueError("Unknown observation")
    if any(labels[key] for key in caller_sites):
        raise ValueError("Double-counted direct label")
    predictions = {k: truth != (k in mismatches) for k, truth in labels.items()}
    direct = score([(k, v, predictions[k]) for k, v in labels.items()])
    if any(reference[k] != direct[k] for k in ("tp", "fp", "fn", "tn", "mismatches")):
        raise ValueError("Inconsistent historical counts")
    reachable = score([(k, truth or k in caller_sites, predictions[k]) for k, truth in labels.items()])
    return predictions, reachable


def evidence_for(path, source, snapshot):
    """Construct labels using the upstream graph alone, before consulting any prediction."""
    filename = Path(path).name
    labels, _ = unmask(source, snapshot, filename)
    broad = paths(source, snapshot, filename)
    single = paths(source, snapshot, filename, unique=True)
    if broad.keys() != single.keys() or set(broad) != {point for point, hit in labels.items() if not hit}:
        raise ValueError("Inconsistent probe inventory")
    return labels, {p: locs for p, locs in single.items() if locs}, {
        p for p in broad if broad[p] and not single[p]}


def observations(entries, cache):
    sources = fetch(entries, cache, ".py")
    models = fetch(entries, cache, ".models")
    labels, calls, observed, matched, ambiguous = {}, {}, {}, {}, set()
    for path, source in sources.items():
        model = models[path + ".models"]
        direct, at_callers, multi = evidence_for(path, source, model)
        origins = {}
        predictions = predict({path: source}, origins=origins)[path]
        if predictions.keys() != direct.keys():
            raise ValueError("Changed prediction coverage")
        points = {p: origins[path, p] for p in predictions if (path, p) in origins}
        supported = paths(source, model, Path(path).name, origins=points, unique=True)
        for point, truth in direct.items():
            key = digest(f"{path}#{point[0]}:{point[1]}")
            if key in labels:
                raise ValueError("Duplicate Pysa position")
            labels[key] = truth
            observed[key] = predictions[point]
            if point in multi:
                ambiguous.add(key)
            if point in at_callers:
                calls[key] = digest((path, at_callers[point]))
                if predictions[point] and supported[point]:
                    matched[key] = digest((path, points[point], point, supported[point]))
    return labels, calls, observed, matched, ambiguous


def evaluate(cache_dir=None):
    groups = {}
    for split, prefix in SPLITS.items():
        entries = select(split)
        files = [row for row in entries if row["repo"] == REPO]
        cache = read_cache(cache_dir / f"blind-{split}.json") if cache_dir is not None else None
        labels, callers, live, matched, ambiguous = observations(files, cache)
        sites = set(callers)
        results = {}
        for stage in ("before", "precision", "current"):
            frozen = json.loads((HERE / f"{prefix}-{stage}.json").read_text(encoding="utf8"))
            if frozen["manifest_sha256"] != digest(entries) or frozen["split"] != split:
                raise ValueError("Different project manifest")
            predictions, row = project(labels, sites, frozen["results"][REPO])
            if stage == "current" and predictions != live:
                raise ValueError("Recorded predictions differ from live engine")
            results[stage] = row
        used = {key for key in sites if live[key]}
        if used != matched.keys():
            raise ValueError("Caller attribution requires the same source and sink on one issue")
        # Preserve raw labels and every original threshold. This is a separate
        # check for location disagreements, with the same comparison cohorts.
        current, before = results["current"], results["before"]
        if any(current[key] > before[key] for key in ("fp", "fn")):
            raise ValueError("Increased error count in the reachable-sink comparison")
        if current["mismatches"].items() - results["precision"]["mismatches"].items():
            raise ValueError("New error in the reachable-sink comparison")
        groups[split] = dict(files=len(files), probes=len(labels), manifest_sha256=digest(entries),
                             caller_labels=callers, ambiguous=sorted(ambiguous),
                             endpoint_matches=matched, results=results)
    return groups


def verify(reference, groups):
    if groups.keys() != reference.keys():
        raise ValueError("Missing reconciliation cohort")
    for split, old in reference.items():
        new = groups[split]
        for key in ("files", "probes", "manifest_sha256", "caller_labels", "ambiguous"):
            if old[key] != new[key]:
                raise ValueError(f"Changed {split} evidence")
        if old["endpoint_matches"].items() - new["endpoint_matches"].items():
            raise ValueError("Lost previously matched path")
        for stage in ("before", "precision"):
            if old["results"][stage] != new["results"][stage]:
                raise ValueError("Historical projection changed")
        earlier, current = old["results"]["current"], new["results"]["current"]
        if (earlier["labels_sha256"] != current["labels_sha256"]
                or current["mismatches"].items() - earlier["mismatches"].items()):
            raise ValueError(f"New reachable-sink disagreement in {split}")


def summary(groups):
    for split, group in groups.items():
        row = group["results"]["current"]
        counts = {key: row[key] for key in ("tp", "fp", "fn", "tn")}
        print(split, "reachable sinks", counts, "exact caller paths", len(group["endpoint_matches"]),
              "of", len(group["caller_labels"]), "ambiguous", len(group["ambiguous"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache-dir", type=Path)
    parser.add_argument("--check", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    groups = evaluate(args.cache_dir)
    summary(groups)
    if args.check:
        verify(json.loads(args.check.read_text(encoding="utf8")), groups)
    if args.output:
        args.output.write_text(json.dumps(groups, indent=2, sort_keys=True) + "\n",
                               encoding="utf8", newline="\n")
