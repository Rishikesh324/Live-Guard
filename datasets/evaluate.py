"""Evaluate one labeled rule per case in the checked-in review pairs."""
import json
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))
from llm_sast.live import analyze


def evaluate(cases):
    tp = fp = fn = tn = 0
    for case in cases:
        for variant in ("expectedMatch", "expectedClear"):
            result = analyze(case[variant])
            if "pending" in result or "error" in result:
                raise ValueError(f"Incomplete analysis in {case['name']} ({variant})")
            matched = any(item["rule"] == case["rule"] for item in result["items"])
            if variant == "expectedMatch":
                tp += matched
                fn += not matched
            else:
                fp += matched
                tn += not matched
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None}


if __name__ == "__main__":
    print(json.dumps(evaluate(json.loads((root / "datasets/review_pairs.json").read_text())), indent=2))
