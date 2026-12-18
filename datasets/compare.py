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


def paired(prefix, version="after", *, reference="before"):
    def read(suffix):
        return json.loads((HERE / f"{prefix}-{suffix}.json").read_text(encoding="utf8"))
    return compare(read(reference), read(version))


def precision_delta(suite):
    """Keep positive case identities and both error budgets in every group."""
    def read(suffix):
        return json.loads((HERE / f"{suite}-{suffix}.json").read_text(encoding="utf8"))
    reference, current = read("precision"), read("current")
    differences = compare(reference, current)
    new_negatives = set()
    for repo, delta in differences.items():
        if delta["regression"] or delta["introduced"].get("fn"):
            raise ValueError(f"Lost positives or increased errors in {suite} {repo}")
        if delta["introduced"]:
            if repo != "meta/pyre-check":
                raise ValueError(f"New errors in {suite} {repo}")
            old = reference["results"][repo]["mismatches"]
            new = current["results"][repo]["mismatches"]
            new_negatives.update(k for k, v in new.items() if v == "fp" and k not in old)
            if len(new_negatives) != delta["introduced"]["fp"]:
                raise ValueError("Inconsistent observation identity")
    return new_negatives


def require_no_new_errors():
    """Reject substitutions even if an equal number of errors disappeared."""
    failed = False
    for suite in ("blind", "confirmation", "transfer"):
        for repo, delta in paired(suite, "current", reference="precision").items():
            print(suite, repo, "corrected", delta["corrected"], "introduced", delta["introduced"])
            failed |= bool(delta["introduced"])
    if failed:
        raise SystemExit("New observation errors relative to the precision baseline")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--release", action="store_true",
                        help="Fail when either error count increases in any comparison")
    parser.add_argument("--first", action="store_true", help="Show the original frozen comparison")
    parser.add_argument("--guard", action="store_true", help="Reject new individual errors since 8fa2008")
    args = parser.parse_args()
    if args.guard:
        require_no_new_errors()
        if not (args.release or args.first):
            raise SystemExit(0)
    failed = False
    for suite in ("blind", "confirmation", "transfer"):
        for repo, difference in paired(suite, "after" if args.first else "current").items():
            print(suite, repo, json.dumps(difference, sort_keys=True))
            failed |= difference["regression"]
    if failed:
        print("Release hold. Regression in paired evaluation.")
        if args.release:
            raise SystemExit(1)
