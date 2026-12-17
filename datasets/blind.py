"""Predict on inert, pinned upstream test projects before revealing their labels."""
import argparse
import ast
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from datasets.check_sdk import load
from datasets.independent import score
from llm_sast.flow import ProjectFlow, Value
from llm_sast.parser import parse_source

SOURCES = {"TAINTED_STRING", "TAINTED_BYTES", "TAINTED_LIST", "TAINTED_DICT"}
LABELS = {"ensure_tainted": True, "ensure_not_tainted": False, "_test_sink": None}
PROBE = "__synthetic_observation__"


def call_name(node):
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        return node.func.id
    return None


class Mask(ast.NodeTransformer):
    """Replace both verdict names with the same probe, one per argument."""
    def __init__(self):
        self.points = {}

    def visit_Call(self, node):
        name = call_name(node)
        if name not in LABELS:
            return self.generic_visit(node)
        probes = []
        for arg in [*node.args, *(kw.value for kw in node.keywords)]:
            key = (arg.lineno, arg.col_offset)
            if key in self.points:
                raise ValueError("Ambiguous probe position")
            fn = ast.copy_location(ast.Name(id=PROBE, ctx=ast.Load()), node.func)
            probe = ast.copy_location(ast.Call(func=fn, args=[self.visit(arg)], keywords=[]), node)
            self.points[key] = probe
            probes.append(probe)
        return ast.copy_location(ast.Tuple(elts=probes, ctx=ast.Load()), node)


class ProbeFlow(ProjectFlow):
    """Only model the published test vocabulary, without sink-specific logic."""
    def expr(self, path, node, env):
        if isinstance(node, ast.Name) and node.id in SOURCES:
            return Value(external=((path, node.lineno),))
        name = call_name(node)
        if name in {"_test_source", "taint"}:
            value = Value(external=((path, node.lineno),))
            if name == "taint":
                for arg in node.args:
                    if isinstance(arg, ast.Name):
                        env[arg.id] = value
            return value
        return super().expr(path, node, env)


def predict(files):
    trees, points = {}, {}
    for path, source in files.items():
        parsed = parse_source(source, path)
        if not parsed.success or PROBE in source:
            raise ValueError(f"Cannot prepare {path}")
        mask = Mask()
        trees[path] = ast.Module(body=mask.visit(parsed.tree).body, type_ignores=[])
        points[path] = mask.points
    flow = ProbeFlow(trees, lambda n: call_name(n) == PROBE)
    predictions = {}
    for path, facts in flow.facts.items():
        if facts.error:
            raise ValueError(f"Incomplete prediction in {path}: {facts.error}")
        predictions[path] = {k: bool(facts.requests.get(call, Value()).external)
                             for k, call in points[path].items()}
    return predictions


def issue_positions(text, filename):
    if not text.startswith("@generated"):
        raise ValueError("Unrecognized Pysa snapshot")
    decoder = json.JSONDecoder()
    rest = text[len("@generated"):].lstrip()
    positions = set()
    while rest:
        record, end = decoder.raw_decode(rest)
        rest = rest[end:].lstrip()
        if record["kind"] == "issue" and record["data"]["code"] == 5002:
            data = record["data"]
            if Path(data["filename"]).name != filename:
                raise ValueError("Mismatched Pysa file")
            positions.add((data["line"], data["start"]))
    return positions


def unmask(source, models, filename):
    direct = {}
    for node in ast.walk(ast.parse(source)):
        name = call_name(node)
        if name in LABELS:
            for arg in [*node.args, *(kw.value for kw in node.keywords)]:
                direct[arg.lineno, arg.col_offset] = LABELS[name]
    if models is None:
        if None in direct.values():
            raise ValueError("Missing Pysa snapshot")
        return direct, 0
    if any(v is not None for v in direct.values()):
        raise ValueError("Unexpected label convention")
    issues = issue_positions(models, filename)
    return {point: point in issues for point in direct}, len(issues - direct.keys())


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def fetch(entries, cache, extension):
    requests = [dict(repo=e["repo"], sha=e["commit"], path=p, blob=b)
                for e in entries for p, b in e["files"].items() if p.endswith(extension)]
    with ThreadPoolExecutor(max_workers=4) as pool:
        return dict(zip([r["path"] for r in requests],
                        pool.map(lambda case: load(case, cache), requests), strict=True))


def evaluate(split, cache=None):
    manifest = json.loads((HERE / "blind.json").read_text(encoding="utf8"))
    paths = [path for e in manifest for path in e["files"]]
    blobs = [b for e in manifest for b in e["files"].values()]
    if len(set(blobs)) != len(blobs) or len(set(paths)) != len(paths):
        raise ValueError("Duplicate content or path across splits")
    entries = [e for e in manifest if e["split"] == split]
    sources = fetch(entries, cache, ".py")
    predictions = {}
    for e in entries:
        files = {p: sources[p] for p in e["files"] if p.endswith(".py")}
        predictions.update(predict(files))
    sealed = {f"{p}#{line}:{col}": value for p, points in predictions.items()
              for (line, col), value in points.items()}
    fingerprint = digest(sealed)
    print("Frozen prediction SHA-256", fingerprint, flush=True)

    models = fetch(entries, cache, ".models")
    reports = {}
    for repo in sorted({e["repo"] for e in entries}):
        projects = [e for e in entries if e["repo"] == repo]
        rows = []
        excluded = files = empty = 0
        for e in projects:
            for path in e["files"]:
                if not path.endswith(".py"):
                    continue
                files += 1
                model = models[path + ".models"] if repo == "meta/pyre-check" else None
                labels, outside = unmask(sources[path], model, Path(path).name)
                if labels.keys() != predictions[path].keys():
                    raise ValueError("Observation set changed after prediction")
                excluded += outside
                empty += int(not labels)
                for (line, col), truth in labels.items():
                    key = f"{path}#{line}:{col}"
                    rows.append((digest(key), truth, sealed[key]))
        reports[repo] = dict(projects=len(projects), files=files, files_without_probes=empty,
                             other_issue_positions=excluded, **score(rows))
    if len(reports) != 2:
        raise ValueError("Incomplete benchmark")
    return dict(split=split, manifest_sha256=digest(entries), predictions_sha256=fingerprint,
                results=reports)


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("split", choices=["baseline", "confirmation"])
    cli.add_argument("--cache", type=Path)
    cli.add_argument("--output", type=Path)
    cli.add_argument("--check", type=Path)
    args = cli.parse_args()
    result = evaluate(args.split, json.loads(args.cache.read_text(encoding="utf8")) if args.cache else None)
    for name, metrics in result["results"].items():
        print(name, {k: v for k, v in metrics.items() if k not in {"mismatches", "labels_sha256"}})
    if args.output:
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf8", newline="\n")
    if args.check and result != json.loads(args.check.read_text(encoding="utf8")):
        raise SystemExit("Frozen evaluation differs. Review the change before updating the reference.")
