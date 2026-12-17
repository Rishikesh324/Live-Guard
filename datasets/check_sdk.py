"""Check SDK call recognition and explicit budget diagnostics on pinned public samples."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
from time import sleep
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from llm_sast.detector import detect
from llm_sast.flow import ProjectFlow
from llm_sast.parser import parse_source
from llm_sast.rules import is_request


def load(case, cache):
    if cache is None:
        url = "https://raw.githubusercontent.com/{repo}/{sha}/{path}".format(**case)
        for attempt in range(3):
            try:
                with urlopen(url, timeout=20) as response:
                    raw = response.read(262145)
                break
            except (URLError, TimeoutError) as exc:
                if attempt == 2 or (isinstance(exc, HTTPError) and exc.code < 500 and exc.code != 429):
                    raise
                sleep(2 ** attempt)
    else:
        raw = cache[case["blob"]].encode("utf8")
    # Compare with the upstream Git object before passing any text to the parser.
    digest = hashlib.sha1(b"blob %d\0" % len(raw) + raw, usedforsecurity=False)
    if digest.hexdigest() != case["blob"]:
        raise ValueError(f"Unexpected content for {case['path']}")
    return raw.decode("utf8")


def check(group, cache=None):
    cases = json.loads((ROOT / "datasets/sdk_manifest.json").read_text(encoding="utf8"))
    passed = total = calls = 0
    for case in cases:
        if group != case["group"]:
            continue
        total += 1
        path = case["path"]
        parsed = parse_source(load(case, cache), path)
        if not parsed.success:
            raise ValueError(f"Cannot parse {path}")
        result = detect([parsed])
        facts = ProjectFlow({path: parsed.tree}, is_request).facts[path]
        observed = sorted(n.lineno for n in facts.requests)
        limits = sorted(f.line_number for f in result.findings if f.rule_id == "LLM-SEC-009")
        calls += len(case["calls"])
        if result.errors or observed != case["calls"] or limits != case["without_limit"]:
            print(case["repo"], path, "calls", observed, "budget alerts", limits, "errors", result.errors)
        else:
            passed += 1
    print(f"{group}: {passed}/{total} files matched both checks, {calls} labeled calls")
    return total > 0 and total == passed


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cache", type=Path, help="Offline JSON map of Git blob ID to UTF-8 text")
    parser.add_argument("--group", choices=["development", "held-out", "all"], default="all")
    args = parser.parse_args()
    cache = json.loads(args.cache.read_text(encoding="utf8")) if args.cache else None
    groups = ["development", "held-out"] if args.group == "all" else [args.group]
    sys.exit(0 if all([check(g, cache) for g in groups]) else 1)
