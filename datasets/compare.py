"""Compare paired observations. Keep reproducibility distinct from release quality."""
import argparse
from collections import Counter
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def compare(before, after):
    for key in ("manifest_sha256", "split"):
        if before[key] != after[key]:
            raise ValueError(f"Changed {key}")
    if not before["results"] or before["results"].keys() != after["results"].keys():
        raise ValueError("Changed projects")
    outcomes = {}
    for repo, old in before["results"].items():
        new = after["results"][repo]
        for key in ("labels_sha256", "projects", "files", "other_issue_positions", "files_without_probes"):
            if old[key] != new[key]:
                raise ValueError(f"Changed {key} for {repo}")
        for first, second in (("tp", "fn"), ("tn", "fp")):
            if old[first] + old[second] != new[first] + new[second]:
                raise ValueError("Changed label counts")
        for row in old, new:
            counts = Counter(row["mismatches"].values())
            if counts != Counter(fp=row["fp"], fn=row["fn"]):
                raise ValueError("Mismatch details disagree with totals")
        a, b = old["mismatches"].items(), new["mismatches"].items()
        corrected = Counter(kind for _, kind in a - b)
        introduced = Counter(kind for _, kind in b - a)
        outcomes[repo] = {
            "corrected": dict(corrected), "introduced": dict(introduced),
            "fp_change": new["fp"] - old["fp"], "fn_change": new["fn"] - old["fn"],
            "regression": new["fp"] > old["fp"] or new["fn"] > old["fn"],
        }
    return outcomes


def paired(prefix, version="after"):
    def read(suffix):
        return json.loads((HERE / f"{prefix}-{suffix}.json").read_text(encoding="utf8"))
    return compare(read("before"), read(version))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--release", action="store_true",
                        help="Fail when either error count increases in any comparison")
    parser.add_argument("--first", action="store_true", help="Show the original frozen comparison")
    args = parser.parse_args()
    failed = False
    for suite in ("blind", "confirmation", "transfer"):
        for repo, difference in paired(suite, "after" if args.first else "current").items():
            print(suite, repo, json.dumps(difference, sort_keys=True))
            failed |= difference["regression"]
    if failed:
        print("Release hold. Regression in paired evaluation.")
        if args.release:
            raise SystemExit(1)
