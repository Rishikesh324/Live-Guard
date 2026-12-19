"""Check the original Pysa positions against attributed reports, beside raw reachability."""
import json
from pathlib import Path

from datasets import independent
from datasets.compare import compare
from datasets.pysa_review import REPO

HERE = Path(__file__).resolve().parent


def evaluate(rows, predicted, group):
    """A caller location may coincide with another probe. Score it there too."""
    rows = list(rows)
    located = independent.score((point, label, point in predicted) for point, label, _ in rows)
    moved = {point for point, _, hit in rows if hit and point not in predicted}
    if located["labels_sha256"] != group["direct"]["labels_sha256"]:
        raise ValueError("Changed position labels")
    if group["displaced"] or any(truth and point in moved for point, truth, _ in rows):
        raise ValueError("Lost a direct positive at its original position")
    if moved - set(group["corroborated_sinks"]):
        raise ValueError("Unsupported caller-only placement")
    return dict(located=located, caller_only=sorted(moved))


def diagnose(group, positions, before, precision):
    """Quantify lower bounds on raw disagreements required by the endpoint check."""
    raw = group["direct"]
    located = positions["located"]
    for ref in (before, precision):
        if ref["labels_sha256"] != located["labels_sha256"]:
            raise ValueError("Changed comparison labels")
        if any(located[key] > ref[key] for key in ("fp", "fn")):
            raise ValueError("Increased position errors")
    if located["mismatches"].items() - precision["mismatches"].items():
        raise ValueError("New individual position error")
    protected = set(group["corroborated_sinks"])
    if protected != set(group["caller_positives"]):
        raise ValueError("Caller coverage changed")
    required = {key for key, kind in raw["mismatches"].items() if kind == "fp" and key in protected}
    forbidden = {key for key in required if precision["mismatches"].get(key) != "fp"}
    return dict(raw_fp=raw["fp"], historical_fp_budget=before["fp"],
                protected_negatives=len(required),
                minimum_endpoint_losses=max(0, len(required) - before["fp"]),
                protected_new_disagreements=sorted(forbidden))


def check(prefix, group, positions):
    def load(version):
        return json.loads((HERE / f"{prefix}-{version}.json").read_text(encoding="utf8"))

    current, before, precision = (load(v) for v in ("current", "before", "precision"))
    for ref in before, precision:
        compare(ref, current)
    if any(current["results"][REPO][k] != v for k, v in group["direct"].items()):
        raise ValueError("Raw prediction changed")
    result = diagnose(group, positions, before["results"][REPO], precision["results"][REPO])
    return dict(**positions, constraints=result)
