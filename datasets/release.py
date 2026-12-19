"""Release policy for the masked Python projects. Recompute evidence on every run."""
import json
from pathlib import Path

from datasets import blind, locations, reconcile
from datasets.check_sdk import read_cache
from datasets.compare import compare
from datasets.pysa_review import REPO, SPLITS

HERE = Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE / f"{name}.json").read_text(encoding="utf8"))


def verify_retention(floor, groups, hits, reachable):
    """Protect individual identities, even if the current regression reports are refreshed."""
    if any(data.keys() != SPLITS.keys() for data in (floor, groups, hits, reachable)):
        raise ValueError("Missing or unexpected retention cohort")
    for split, old in floor.items():
        group, points = groups[split], hits[split]
        direct = set(points["direct_hits"])
        issues = direct | set(points["additional_issues"])
        verified = set(group["verified"])
        endpoints = reachable[split]["endpoint_matches"]
        if group["manifest_sha256"] != old["manifest_sha256"]:
            raise ValueError(f"{split}: changed retention manifest")
        if (group["displaced"] or len(direct) != group["direct"]["tp"]
                or len(issues) != group["issues"]["tp"]):
            raise ValueError(f"{split}: inconsistent matched positions")
        if set(old["direct_hits"]) - direct:
            raise ValueError(f"{split}: lost a direct hit")
        if set(old["additional_issues"]) - issues:
            raise ValueError(f"{split}: lost an issue position")
        if not set(old["verified_paths"]) <= verified <= set(group["assigned"]):
            raise ValueError(f"{split}: lost a verified source, caller or sink")
        if (old["endpoint_matches"].items() - endpoints.items()
                or endpoints.keys() != set(group["corroborated_sinks"])
                or endpoints.keys() != set(group["caller_positives"])):
            raise ValueError(f"{split}: lost or substituted endpoint evidence")
        print(split, "retained", len(direct), "direct hits,", len(issues), "issue positions,",
              len(verified), "verified paths,", len(endpoints), "supported endpoints")


def scorecard(raw, group, positions):
    """Use the complete probe inventory. Preserve all CodeQL results and raw reports."""
    if group["predictions_sha256"] != positions["predictions_sha256"]:
        raise ValueError("Different placement predictions")
    row = raw["results"][REPO]
    if any(row[k] != v for k, v in group["direct"].items()):
        raise ValueError("Direct report does not match the replay")
    located = positions["located"]
    if located["labels_sha256"] != row["labels_sha256"]:
        raise ValueError("Different placement labels")
    if set(positions["caller_only"]) - set(group["corroborated_sinks"]):
        raise ValueError("Unsupported caller-only placement")
    # Keep the raw predictions separate from the attributed evidence.
    view = dict(raw["results"])
    view[REPO] = {**row, **located}
    return dict(split=raw["split"], manifest_sha256=raw["manifest_sha256"], results=view,
                raw_predictions_sha256=raw["predictions_sha256"],
                placement_predictions_sha256=positions["predictions_sha256"])


def replay(directory):
    """Fail closed on stale reports, missing input, changed labels or lost evidence."""
    raw = {}
    for split, prefix in SPLITS.items():
        cache = read_cache(directory / f"blind-{split}.json") if directory is not None else None
        raw[split] = blind.evaluate(split, cache, audit=True)
        if raw[split] != read(f"{prefix}-current"):
            raise ValueError(f"{split}: raw project report changed")
    reachable = reconcile.evaluate(directory)
    reconcile.verify(read("pysa-reachable-current"), reachable)
    placements, hits = {}, {}
    groups = locations.evaluate(directory, placements=placements, hits=hits)
    locations.verify(read("pysa-locations"), groups)
    if placements != read("pysa-placement"):
        raise ValueError("Placement predictions differ from the recorded comparison")
    verify_retention(read("pysa-retention"), groups, hits, reachable)
    return {split: scorecard(raw[split], groups[split], placements[split]) for split in SPLITS}


def enforce(cards, *, release, guard):
    """Apply historical counts and individual comparisons to the same verified replay."""
    if cards.keys() != SPLITS.keys() or not (release or guard):
        raise ValueError("Incomplete release comparison")
    failures = []
    for split, prefix in SPLITS.items():
        card = cards[split]
        if card["split"] != split:
            raise ValueError("Wrong release cohort")
        for enabled, reference in ((release, "before"), (guard, "precision")):
            if not enabled:
                continue
            for repo, delta in compare(read(f"{prefix}-{reference}"), card).items():
                label = "Pysa positions" if repo == REPO else repo
                print(split, label, reference, json.dumps(delta, sort_keys=True))
                if delta["regression"] or (reference == "precision" and delta["introduced"]):
                    failures.append(f"{split} {repo} against {reference}")
    if failures:
        raise ValueError("Release comparison failed for " + ", ".join(failures))
    print("PASS - verified project comparisons and mandatory Pysa endpoint retention")
