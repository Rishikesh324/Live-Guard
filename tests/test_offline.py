"""Offline validation must never silently fetch missing data."""
import hashlib
import json
import subprocess

import pytest

from datasets import check_sdk
from tools import validate


def forbidden(*args, **kwargs):
    pytest.fail("Attempted a network request in offline mode")


@pytest.mark.parametrize("data", [
    b"null", b"false", b"[]", b"{}", b"truncated", b"\xff", b'{"unknown": "fixture"}',
    json.dumps({"2" * 40: None}).encode(),
    ('{"' + "a" * 40 + '": "old", "' + "a" * 40 + '": "new"}').encode(),
])
def test_invalid_cache_never_enables_online_loading(data, tmp_path, monkeypatch):
    monkeypatch.setattr(check_sdk, "urlopen", forbidden)
    path = tmp_path / "fixture.json"
    path.write_bytes(data)
    with pytest.raises(ValueError):
        check_sdk.load({"path": "example.py", "blob": "2" * 40}, check_sdk.read_cache(path))


def test_missing_file_and_missing_blob_fail_closed(tmp_path, monkeypatch):
    monkeypatch.setattr(check_sdk, "urlopen", forbidden)
    with pytest.raises(FileNotFoundError):
        check_sdk.read_cache(tmp_path / "missing.json")
    with pytest.raises(ValueError, match="Missing cached"):
        check_sdk.load({"path": "x.py", "blob": "a" * 40}, {"b" * 40: "data"})


def test_offline_byte_caps_and_integrity(tmp_path, monkeypatch):
    monkeypatch.setattr(check_sdk, "urlopen", forbidden)
    path = tmp_path / "cached.json"
    data = "pi = 'π'\n"
    raw = data.encode("utf8")
    key = hashlib.sha1(b"blob %d\0" % len(raw) + raw, usedforsecurity=False).hexdigest()
    path.write_text(json.dumps({key: data}), encoding="utf8")
    case = {"path": "x.py", "blob": key}
    assert check_sdk.load(case, check_sdk.read_cache(path)) == data
    with pytest.raises(ValueError, match="Unexpected content"):
        check_sdk.load(case, {key: data + " "})
    monkeypatch.setattr(check_sdk, "MAX_BLOB_BYTES", len(raw) - 1)
    with pytest.raises(ValueError, match="byte limit"):
        check_sdk.load(case, check_sdk.read_cache(path))
    monkeypatch.setattr(check_sdk, "MAX_CACHE_BYTES", path.stat().st_size - 1)
    with pytest.raises(ValueError, match="too large"):
        check_sdk.read_cache(path)


def test_combined_command_always_provides_cache_paths(monkeypatch, tmp_path):
    commands = []
    monkeypatch.setattr(validate, "run", lambda *args: commands.append(args))
    validate.validate_cached(tmp_path)
    assert len(commands) == 14
    for command in commands:
        grouped = {"datasets/pysa_review.py", "datasets/reconcile.py", "datasets/contracts.py", "datasets/locations.py"}
        option = "--cache-dir" if command[2] in grouped else "--cache"
        directory = command[command.index(option) + 1]
        assert (directory if option == "--cache-dir" else directory.parent) == tmp_path
    assert len({cmd[cmd.index("--check") + 1] for cmd in commands if "--check" in cmd}) == 12


def test_historical_comparisons_report_both_failures(monkeypatch):
    seen = []

    def fail(*args):
        seen.append(args[-1])
        raise subprocess.CalledProcessError(1, args)

    monkeypatch.setattr(validate, "run", fail)
    with pytest.raises(SystemExit, match="--release, --guard"):
        validate.release_checks()
    assert seen == ["--release", "--guard"]

def test_main_passes_requested_cache_after_syntax_checks(monkeypatch, tmp_path):
    seen = []
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(validate.sys, "argv", ["validate.py", "--cache-dir", "my-cache"])
    monkeypatch.setattr(validate, "run", lambda *args: None)
    monkeypatch.setattr(validate, "validate_package", lambda: None)
    monkeypatch.setattr(validate, "measure", lambda fn, samples: 0)
    monkeypatch.setattr(validate, "validate_cached", seen.append)
    validate.main()
    assert seen == [(tmp_path / "my-cache").resolve()]
