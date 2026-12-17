"""Score pinned third-party synthetic fixtures without importing or running them."""
import argparse
import ast
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from datasets.check_sdk import load
from llm_sast.detector import detect
from llm_sast.flow import FIXED, ProjectFlow, Value
from llm_sast.parser import parse_source

LABEL = re.compile(r"^\s*#\s*(ruleid|ok)\s*:", re.I)
SINKS = {"sink", "sink1", "eval", "send_file"}


def probe(call):
    return isinstance(call.func, ast.Name) and call.func.id in SINKS


class FixtureFlow(ProjectFlow):
    """Translate only the upstream test vocabulary, never production rule settings."""

    def expr(self, path, node, env):
        if isinstance(node, ast.Name) and node.id in {"source", "input", "request"}:
            return Value(external=((path, node.lineno),))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id == "source1":
                return Value(external=((path, node.lineno),))
            if node.func.id in {"sanitize", "int"}:
                return FIXED
        return super().expr(path, node, env)


def control_cases(path, source, parsed):
    labels = {i + 1: m[1].lower() == "ruleid" for i, line in enumerate(source.splitlines(), 1)
              if (m := LABEL.match(line))}
    calls = [n.lineno for n in ast.walk(parsed.tree) if isinstance(n, ast.Call) and probe(n)]
    if not calls or sorted(labels) != sorted(calls):
        raise ValueError(f"Unpaired or ambiguous control label in {path}")
    facts = FixtureFlow({path: parsed.tree}, probe).facts[path]
    if facts.error:
        raise ValueError(f"Incomplete flow analysis in {path}")
    observed = {n.lineno for n, value in facts.requests.items() if value.external}
    return [(f"{path}#{line}", truth, line in observed) for line, truth in labels.items()]


def cases(suite, path, source):
    parsed = parse_source(source, path)
    if not parsed.success:
        raise ValueError(f"Incomplete parse in {path}")
    if suite == "control":
        return control_cases(path, source, parsed)
    group = Path(path).parent.name
    if suite != "prompts" or group not in {"positives", "negatives"}:
        raise ValueError(f"Unsupported labels in {path}")
    result = detect([parsed])
    if result.errors or result.files_analyzed != 1:
        raise ValueError(f"Incomplete detection in {path}")
    matched = any(f.rule_id in {"LLM-SEC-002", "LLM-SEC-004"} and f.locations
                  for f in result.findings)
    return [(path, group == "positives", matched)]


def score(rows):
    counts = dict(tp=0, fp=0, fn=0, tn=0)
    seen = {}
    misses = {}
    for key, expected, reported in rows:
        if key in seen:
            raise ValueError(f"Duplicate observation {key}")
        seen[key] = expected
        label = ("t" if expected == reported else "f") + ("p" if reported else "n")
        counts[label] += 1
        if expected != reported:
            misses[key] = label
    if not seen:
        raise ValueError("Empty evaluation")

    def divide(num, den):
        return round(num / den, 4) if den else None

    tp, fp, fn = counts["tp"], counts["fp"], counts["fn"]
    fingerprint = hashlib.sha256(json.dumps(seen, sort_keys=True).encode()).hexdigest()
    return dict(counts, labels_sha256=fingerprint, precision=divide(tp, tp + fp), recall=divide(tp, tp + fn),
                f1=divide(2 * tp, 2 * tp + fp + fn), mismatches=misses)


def evaluate(cache=None):
    suites = json.loads((HERE / "independent.json").read_text(encoding="utf8"))
    result = {}
    seen = set()
    for suite in suites:
        name = suite["suite"]
        if name in result:
            raise ValueError(f"Duplicate suite {name}")
        files = [dict(repo=suite["repo"], sha=suite["commit"], path=p, blob=h)
                 for p, h in suite["files"].items()]
        rows = []
        with ThreadPoolExecutor(max_workers=4) as pool:
            sources = pool.map(lambda f: load(f, cache), files)
            for entry, source in zip(files, sources, strict=True):
                if entry["blob"] in seen:
                    raise ValueError("Duplicate fixture content")
                seen.add(entry["blob"])
                rows.extend(cases(name, entry["path"], source))
        result[name] = dict(files=len(files), **score(rows))
    if set(result) != {"prompts", "control"}:
        raise ValueError("Missing required suite")
    return result


def verify(report, reference):
    """Require full coverage and no newly incorrect labels, even at unchanged F1."""
    if report.keys() != reference.keys():
        raise ValueError("Suite mismatch")
    for name, prior in reference.items():
        current = report[name]
        if current["labels_sha256"] != prior["labels_sha256"]:
            raise ValueError(f"{name} labels changed")
        for keys in (("files",), ("tp", "fn"), ("tn", "fp")):
            if sum(prior[k] for k in keys) != sum(current[k] for k in keys):
                raise ValueError(f"{name} coverage changed")
        if current["mismatches"].items() - prior["mismatches"].items():
            raise ValueError(f"New disagreements in {name}. Review the per-case results.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cache", type=Path, help="Offline UTF-8 JSON map keyed by pinned Git blob ID")
    parser.add_argument("--check", type=Path, help="Fail on new disagreements or changed coverage")
    parser.add_argument("--output", type=Path, help="Save metrics and case IDs without source text")
    args = parser.parse_args()
    report = evaluate(json.loads(args.cache.read_text(encoding="utf8")) if args.cache else None)
    for name, entry in report.items():
        print(name, {k: v for k, v in entry.items() if k != "mismatches"})
    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf8", newline="\n")
    if args.check:
        verify(report, json.loads(args.check.read_text(encoding="utf8")))
