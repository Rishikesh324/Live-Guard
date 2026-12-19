"""The Pysa release decision requires location accuracy and retained endpoint identities."""
from copy import deepcopy

import pytest

from datasets import compare, release
from datasets.pysa_review import REPO, SPLITS


def evidence():
    floor = release.read("pysa-retention")
    groups = release.read("pysa-locations")
    reachable = release.read("pysa-reachable-current")
    points = {split: {k: list(row[k]) for k in ("direct_hits", "additional_issues")}
              for split, row in floor.items()}
    return floor, groups, points, reachable


def cards():
    groups = release.read("pysa-locations")
    positions = release.read("pysa-placement")
    return {split: release.scorecard(release.read(f"{prefix}-current"), groups[split], positions[split])
            for split, prefix in SPLITS.items()}


def test_frozen_floor_agrees_with_the_pre_migration_evidence():
    floor, groups, points, reachable = evidence()
    release.verify_retention(floor, groups, points, reachable)
    for split, row in floor.items():
        assert not set(row["direct_hits"]) & set(row["additional_issues"])
        assert set(row["verified_paths"]) <= set(groups[split]["verified"])
        assert row["endpoint_matches"].items() <= reachable[split]["endpoint_matches"].items()
    assert {key: sum(len(row[key]) for row in floor.values()) for key in
            ("direct_hits", "additional_issues", "verified_paths", "endpoint_matches")} == {
                "direct_hits": 68, "additional_issues": 22, "verified_paths": 22, "endpoint_matches": 14}


@pytest.mark.parametrize("change", [
    "missing", "manifest", "direct", "extra", "move", "path", "endpoint", "caller", "unsupported", "drop",
])
def test_retention_rejects_substitutions_even_with_equal_counts(change):
    floor, groups, hits, reachable = evidence()
    group, points = groups["baseline"], hits["baseline"]
    matched = reachable["baseline"]["endpoint_matches"]
    if change == "missing":
        del hits["transfer"]
    if change == "manifest":
        group["manifest_sha256"] = "other"
    if change == "direct":
        points["direct_hits"][0] = "replacement"
    if change == "extra":
        points["additional_issues"][0] = "replacement"
    if change == "move":
        group["displaced"] = [points["direct_hits"][0]]
    if change == "path":
        group["assigned"].remove(group["verified"][0])
        group["verified"][0] = "replacement"
        group["assigned"].append("replacement")
    if change == "endpoint":
        matched[next(iter(matched))] = "different source for the same sink"
    if change == "caller":
        group["caller_positives"][0] = "replacement"
    if change == "unsupported":
        group["corroborated_sinks"].pop()
    if change == "drop":
        key = next(iter(matched))
        del matched[key]
        group["corroborated_sinks"].remove(key)
        group["caller_positives"].remove(key)
    with pytest.raises(ValueError):
        release.verify_retention(floor, groups, hits, reachable)


def test_retention_allows_additional_verified_evidence():
    floor, groups, hits, reachable = evidence()
    row = groups["baseline"]
    hits["baseline"]["additional_issues"].append("new")
    row["issues"]["tp"] += 1
    row["verified"].append("new path")
    row["assigned"].append("new path")
    release.verify_retention(floor, groups, hits, reachable)


def test_scorecard_preserves_raw_reports_and_other_analyzers():
    raw = release.read("blind-current")
    saved = deepcopy(raw)
    group = release.read("pysa-locations")["baseline"]
    positions = release.read("pysa-placement")["baseline"]
    view = release.scorecard(raw, group, positions)
    assert raw == saved
    assert view["results"]["github/codeql"] == raw["results"]["github/codeql"]
    assert positions["located"].items() <= view["results"][REPO].items()
    assert view["raw_predictions_sha256"] == raw["predictions_sha256"]
    assert view["placement_predictions_sha256"] == positions["predictions_sha256"]
    release.enforce(cards(), release=True, guard=True)


@pytest.mark.parametrize("change", ["seal", "labels", "reachability", "unverified"])
def test_placement_must_come_from_the_same_evaluation(change):
    raw = release.read("blind-current")
    group = release.read("pysa-locations")["baseline"]
    positions = release.read("pysa-placement")["baseline"]
    if change == "seal":
        positions["predictions_sha256"] = "old"
    if change == "labels":
        positions["located"]["labels_sha256"] = "other"
    if change == "reachability":
        group["direct"]["tp"] -= 1
    if change == "unverified":
        positions["caller_only"].append("unknown")
    with pytest.raises(ValueError):
        release.scorecard(raw, group, positions)


@pytest.mark.parametrize("repo", [REPO, "github/codeql"])
def test_release_and_precision_checks_apply_to_each_repository(repo):
    reports = cards()
    row = reports["baseline"]["results"][repo]
    row["mismatches"]["substitution"] = "fp"
    row["fp"] += 1
    row["tn"] -= 1
    with pytest.raises(ValueError, match="against precision"):
        release.enforce(reports, release=False, guard=True)
    while row["tn"] > 0:
        row["mismatches"][str(row["tn"])] = "fp"
        row["fp"] += 1
        row["tn"] -= 1
    with pytest.raises(ValueError, match="against before"):
        release.enforce(reports, release=True, guard=False)


@pytest.mark.parametrize("flags", [["--release"], ["--guard"], ["--release", "--guard"]])
def test_cli_never_uses_stored_scores_without_replaying_inputs(flags, tmp_path):
    with pytest.raises(SystemExit, match="blind-baseline.json"):
        compare.main([*flags, "--cache-dir", str(tmp_path)])


def test_tampered_replay_fails_before_comparison(monkeypatch, tmp_path):
    monkeypatch.setattr(release, "read_cache", lambda path: {})
    monkeypatch.setattr(release.blind, "evaluate", lambda *a, **kw: {"predictions_sha256": "different"})
    with pytest.raises(ValueError, match="raw project report changed"):
        release.replay(tmp_path)


def test_legacy_modes_still_fail_on_raw_regressions(monkeypatch):
    difference = {REPO: dict(corrected={}, introduced={"fp": 1}, regression=True)}
    monkeypatch.setattr(compare, "paired", lambda *args, **kwargs: difference)
    for mode in ("counts", "individual"):
        with pytest.raises(SystemExit) as stopped:
            compare.main(["--raw", mode])
        assert stopped.value.code


@pytest.mark.parametrize("flag", ["--release", "--guard"])
@pytest.mark.parametrize("diagnostic", [["--first"], ["--raw"], ["--raw", "counts"], ["--raw", "individual"]])
def test_no_historical_mode_can_replace_a_release_check(flag, diagnostic):
    with pytest.raises(SystemExit) as stopped:
        compare.main([flag, *diagnostic])
    assert stopped.value.code == 2


@pytest.mark.parametrize("flag", ["--release", "--guard"])
def test_lost_direct_identity_blocks_cli_even_if_all_saved_reports_match(monkeypatch, flag, tmp_path):
    _, groups, hits, reachable = evidence()
    hits["transfer"]["direct_hits"][0] = "new match replacing a previous one"

    def collect(directory, **outputs):
        assert directory == tmp_path
        outputs["placements"].update(release.read("pysa-placement"))
        outputs["hits"].update(hits)
        return groups

    monkeypatch.setattr(release, "read_cache", lambda path: {})
    monkeypatch.setattr(release.blind, "evaluate",
                        lambda split, *a, **kw: release.read(f"{SPLITS[split]}-current"))
    monkeypatch.setattr(release.reconcile, "evaluate", lambda directory: reachable)
    monkeypatch.setattr(release.locations, "evaluate", collect)
    with pytest.raises(SystemExit, match="lost a direct hit"):
        compare.main([flag, "--cache-dir", str(tmp_path)])
