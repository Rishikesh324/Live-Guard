"""Evaluate exact issue locations and preserve all original sink witnesses."""
import argparse
import ast
from collections import defaultdict
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from datasets import blind, external, independent, placement
from datasets.check_sdk import read_cache
from datasets.pysa_review import paths, REPO, SPLITS
from datasets.compare import precision_delta


def locate(path, source, prepare=None):
    """Collect every attributed observation before merging request witnesses."""
    events = defaultdict(set)
    previews = defaultdict(set)

    class RecordingFlow(blind.ProbeFlow):
        # Engines before receiver attribution never flagged speculative traces.
        preview_origins = frozenset()

        def record_request(self, filename, node, value, caller):
            super().record_request(filename, node, value, caller)
            if not value.external or blind.call_name(node) != blind.PROBE:
                return
            arg = node.args[0]
            point = arg.lineno, arg.col_offset
            location = (caller.line, caller.column) if caller and caller.path == filename else point
            inventory = previews if value.external[0] in self.preview_origins else events
            inventory[point].add((location, value.external[0][1]))

    direct = blind.predict({path: source}, prepare=prepare, engine=RecordingFlow)[path]
    # A possible external entry remains observable. When the very same
    # source reaches the same sink through concrete callers, use their sites.
    for point, witnesses in previews.items():
        actual = {line for _, line in events[point]}
        events[point].update((site, line) for site, line in witnesses if line not in actual)
    if events.keys() != {p for p, hit in direct.items() if hit}:
        raise ValueError("Lost a request witness")
    return direct, dict(events)


def point_id(path, point):
    return blind.digest(f"{path}#{point[0]}:{point[1]}")


def score(files, models, results, *, positions=None, hits=None):
    expected, predicted, original, links, moves = set(), set(), [], set(), set()
    backed, used, displaced = set(), set(), set()
    for path, source in files.items():
        observed, events = results[path]
        filename = Path(path).name
        model = models[path + ".models"]
        labels, _ = blind.unmask(source, model, filename)
        if observed.keys() != labels.keys() or events.keys() != {p for p, hit in observed.items() if hit}:
            raise ValueError("Changed sink inventory or lost witness")
        issues = blind.issue_positions(model, filename)
        locations = {site for witnesses in events.values() for site, _ in witnesses}
        for p, truth in labels.items():
            original.append((point_id(path, p), truth, observed[p]))
            if truth and observed[p] and not any(site == p for site, _ in events[p]):
                displaced.add(point_id(path, p))
        expected.update(point_id(path, p) for p in issues)
        predicted.update(point_id(path, p) for p in locations)
        triples = set()
        sites = paths(source, model, filename, unique=True, witnesses=triples)
        columns = blind.origin_columns(ast.parse(source))
        for sink, witnesses in events.items():
            if sites.get(sink):
                used.add(point_id(path, sink))
            for site, line in witnesses:
                if sink == site:
                    continue
                origin = line, columns.get(line)
                key = blind.digest((path, sink, site, origin))
                moves.add(key)
                if (sink, site, origin) in triples:
                    links.add(key)
                    backed.add(point_id(path, sink))
    group = dict(files=len(files), direct=independent.score(original),
                 issues=external.edge_scores(expected, predicted),
                 assigned=sorted(moves), verified=sorted(links), displaced=sorted(displaced),
                 corroborated_sinks=sorted(backed), caller_positives=sorted(used))
    if positions is not None:
        positions.update(placement.evaluate(original, predicted, group))
    if hits is not None:
        direct = {point for point, label, hit in original if label and hit}
        matched = expected & predicted
        if not direct <= matched or displaced:
            raise ValueError("Direct issue no longer at its own argument")
        hits.update(direct_hits=sorted(direct), additional_issues=sorted(matched - direct))
    return group


def freeze(files):
    results = {p: locate(p, source) for p, source in files.items()}
    witnesses = [(path, sorted(observed.items()), sorted((p, sorted(hits)) for p, hits in events.items()))
                 for path, (observed, events) in sorted(results.items())]
    return results, blind.digest(witnesses)


def check_history(group, prefix, reachable):
    if group["displaced"]:
        raise ValueError("Lost a direct positive at its original position")
    original = json.loads((HERE / f"{prefix}-current.json").read_text(encoding="utf8"))["results"][REPO]
    if any(original[k] != v for k, v in group["direct"].items()):
        raise ValueError("Raw prediction changed")
    backed = set(group["corroborated_sinks"])
    if backed != set(reachable["endpoint_matches"]) or backed != set(group["caller_positives"]):
        raise ValueError("Missing a historical caller, source or destination")
    if precision_delta(prefix) - backed:
        raise ValueError("Additional direct disagreement without exact issue attribution")


def evaluate(directory=None, *, placements=None, hits=None):
    groups = {}
    reachable = json.loads((HERE / "pysa-reachable-current.json").read_text(encoding="utf8"))
    for split, prefix in SPLITS.items():
        entries = [e for e in blind.select(split) if e["repo"] == REPO]
        blobs = read_cache(directory / f"blind-{split}.json") if directory else None
        files = blind.fetch(entries, blobs, ".py")
        results, fingerprint = freeze(files)
        models = blind.fetch(entries, blobs, ".models")
        positions = {}
        observed = {} if hits is not None else None
        group = score(files, models, results, positions=positions, hits=observed)
        if hits is not None:
            hits[split] = observed
        check_history(group, prefix, reachable[split])
        checked = placement.check(prefix, group, positions)
        limits = checked["constraints"]
        print(split, "attributed probe positions", {k: checked["located"][k] for k in ("tp", "fp", "fn", "tn")},
              "minimum endpoint losses at raw budget", limits["minimum_endpoint_losses"],
              "protected new disagreements", len(limits["protected_new_disagreements"]))
        if placements is not None:
            placements[split] = dict(predictions_sha256=fingerprint, **checked)
        groups[split] = dict(manifest_sha256=blind.digest(entries), predictions_sha256=fingerprint, **group)
    return groups


def verify(reference, groups):
    if reference.keys() != groups.keys():
        raise ValueError("Changed cohorts")
    for split, old in reference.items():
        new = groups[split]
        if any(new[k] != old[k] for k in ("files", "manifest_sha256")):
            raise ValueError("Changed project coverage")
        independent.verify({split: dict(new["direct"], files=new["files"])},
                           {split: dict(old["direct"], files=old["files"])})
        before, after = old["issues"], new["issues"]
        if (before["labels_sha256"] != after["labels_sha256"] or
                after["mismatches"].items() - before["mismatches"].items()):
            raise ValueError("New issue position error")
        if set(new["displaced"]) - set(old["displaced"]):
            raise ValueError("Displaced direct positive")
        if not set(new["verified"]) <= set(new["assigned"]):
            raise ValueError("Verified path missing from observations")
        if set(old["verified"]) - set(new["verified"]):
            raise ValueError("Lost an exact issue path")
        if set(old["corroborated_sinks"]) - set(new["corroborated_sinks"]):
            raise ValueError("Lost a corroborated sink")
        if set(new["assigned"]) - set(new["verified"]) - (set(old["assigned"]) - set(old["verified"])):
            raise ValueError("New uncorroborated attribution")


def summary(groups):
    for split, group in groups.items():
        print(split, "direct", {k: group["direct"][k] for k in ("tp", "fp", "fn", "tn")},
              "all issue positions", {k: group["issues"][k] for k in ("tp", "fp", "fn")},
              "confirmed paths", len(group["verified"]), "of", len(group["assigned"]))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--cache-dir", type=Path)
    cli.add_argument("--output", type=Path)
    cli.add_argument("--check", type=Path)
    cli.add_argument("--placement-output", type=Path)
    cli.add_argument("--placement-check", type=Path)
    args = cli.parse_args()
    placements = {}
    report = evaluate(args.cache_dir, placements=placements)
    summary(report)
    if args.check:
        verify(json.loads(args.check.read_text(encoding="utf8")), report)
    if args.placement_check and json.loads(args.placement_check.read_text(encoding="utf8")) != placements:
        raise SystemExit("Placement report changed. Review location and endpoint differences.")
    if args.placement_output:
        args.placement_output.write_text(json.dumps(placements, indent=2, sort_keys=True) + "\n",
                                         encoding="utf8", newline="\n")
    if args.output:
        args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf8", newline="\n")
