"""Measure constructor policy sensitivity separately from the ordinary Pysa comparison."""
import argparse
import ast
from collections import Counter
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from datasets import blind, independent
from datasets.check_sdk import read_cache
from datasets.pysa_review import REPO, SPLITS
from llm_sast.dispatch import opaque_body

DECLARATION = re.compile(r"def (\w+)\.(\w+)\.(__init__|__new__)\(([^()]*)\)(.*)")
PORT = re.compile(r"(\w+):\s*TaintInTaintOut(?:\[LocalReturn\])?")


def contracts(text, module):
    """Read only explicit, simple constructor declarations from pinned model *inputs*."""
    matches = {}
    lines = text.splitlines()
    for i, line in enumerate(lines):
        match = DECLARATION.fullmatch(line)
        if not match or match[1] != module:
            continue
        _, cls, method, arguments, suffix = match.groups()
        key = cls, method
        if key in matches:
            matches[key] = None
            continue
        matches[key] = None
        decorators = []
        prior = i - 1
        while prior >= 0 and lines[prior].startswith("@"):
            decorators.append(lines[prior])
            prior -= 1
        if not decorators and not arguments and method == "__init__" and suffix == " -> TaintSource[Test]: ...":
            matches[key] = ("source", ())
            continue
        if decorators not in ([], ["@SkipObscure"]) or suffix != ": ...":
            continue
        receiver, *rest = (p.strip() for p in arguments.split(","))
        if receiver != ("self" if method == "__init__" else "cls") or not rest:
            continue
        ports = [PORT.fullmatch(p) for p in rest]
        if all(ports):
            names = tuple(p[1] for p in ports)
            if receiver not in names and len(set(names)) == len(names):
                matches[key] = ("explicit" if decorators else "additive", names)
    return {key: spec for key, spec in matches.items() if spec}


def model_stub(method, spec):
    """Lower a supported no-op signature to inert AST, keeping original probe positions."""
    mode, ports = spec
    args = method.args
    positional = [a.arg for a in (*args.posonlyargs, *args.args)]
    names = positional[1:] + [a.arg for a in args.kwonlyargs]
    if (method.decorator_list or not positional or args.vararg or args.kwarg
            or not set(ports) <= set(names)):
        return False
    stub = opaque_body(method)
    if stub and mode != "explicit":
        # Incomplete additive contracts cannot replace an unknown body.
        return False
    if not stub and not (len(method.body) == 1 and isinstance(method.body[0], ast.Pass)):
        return False
    if method.name == "__new__" and not (stub and mode == "explicit"):
        return False

    # Use identifiers outside the Python grammar so model storage cannot
    # shadow source names. No lowered tree is compiled or executed.
    receiver = positional[0]
    body = []
    if method.name == "__new__":
        receiver = "$modeled_instance"
        allocate = ast.Call(ast.Attribute(ast.Name("object", ast.Load()), "__new__", ast.Load()),
                            [ast.Name(positional[0], ast.Load())], [])
        body.append(ast.Assign([ast.Name(receiver, ast.Store())], allocate))
    values = [ast.Name(name, ast.Load()) for name in ports]
    if mode == "source":
        values = [ast.Call(ast.Name("_test_source", ast.Load()), [], [])]
    for index, value in enumerate(values):
        field = ast.Attribute(ast.Name(receiver, ast.Load()), f"$payload{index}", ast.Store())
        body.append(ast.Assign([field], value))
    if method.name == "__new__":
        body.append(ast.Return(ast.Name(receiver, ast.Load())))
    method.body = [ast.fix_missing_locations(ast.copy_location(stmt, method)) for stmt in body]
    return True


def apply(tree, specs):
    classes = [n for n in tree.body if isinstance(n, ast.ClassDef)]
    counts = Counter(cls.name for cls in classes)
    applied = []
    for cls in classes:
        if counts[cls.name] != 1 or cls.decorator_list or cls.keywords:
            continue
        methods = [m for m in cls.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef))]
        definitions = Counter(m.name for m in methods)
        for member in methods:
            key = (cls.name, member.name)
            if (key in specs and definitions[member.name] == 1 and isinstance(member, ast.FunctionDef)
                    and model_stub(member, specs[key])):
                applied.append((key, specs[key]))
    return applied


def read(filename):
    return json.loads((HERE / filename).read_text(encoding="utf8"))


def evaluate(cache_dir=None):
    def cache(name):
        return read_cache(cache_dir / name) if cache_dir is not None else None

    manifest = read("pysa-inputs.json")
    inputs = {case["path"]: case["blob"] for case in manifest["files"]}
    projects = {split: [e for e in blind.select(split) if e["repo"] == REPO] for split in SPLITS}
    revisions = {path + ".pysa": e["commit"] for group in projects.values()
                 for e in group for path in e["files"] if path.endswith(".py")}
    if (len(inputs) != len(manifest["files"]) or manifest["repo"] != REPO
            or any(revisions.get(path) != manifest["sha"] for path in inputs)):
        raise ValueError("Unpaired model input")
    pinned = [dict(repo=REPO, commit=manifest["sha"], files=inputs)]
    policies = blind.fetch(pinned, cache("pysa-inputs.json"), ".pysa")
    applied, groups = {}, {}
    for split, entries in projects.items():
        sources = cache("blind-" + split + ".json")
        files = blind.fetch(entries, sources, ".py")
        observed, original = {}, {}
        for path, source in files.items():
            specs = contracts(policies.get(path + ".pysa", ""), Path(path).stem)

            def prepare(filename, tree):
                for key, spec in apply(tree, specs):
                    applied[blind.digest((filename, key))] = blind.digest(spec)

            original[path] = blind.predict({path: source})[path]
            observed[path] = blind.predict({path: source}, prepare=prepare)[path]
        snapshots = blind.fetch(entries, sources, ".models")
        baseline, adapted = [], []
        for path, source in files.items():
            labels, _ = blind.unmask(source, snapshots[path + ".models"], Path(path).name)
            if observed[path].keys() != labels.keys() or original[path].keys() != labels.keys():
                raise ValueError("Changed probe inventory")
            for point, truth in labels.items():
                key = blind.digest(f"{path}#{point[0]}:{point[1]}")
                baseline.append((key, truth, original[path][point]))
                adapted.append((key, truth, observed[path][point]))
        current = read(SPLITS[split] + "-current.json")["results"][REPO]
        if any(current[k] != value for k, value in independent.score(baseline).items()):
            raise ValueError("Unmodified predictions differ from current reference")
        row = independent.score(adapted)
        if row["mismatches"].items() - current["mismatches"].items():
            raise ValueError("A policy introduced an incorrect observation")
        groups[split] = dict(files=len(files), **row)
    return dict(manifest_sha256=blind.digest(manifest), applied=applied, results=groups)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache-dir", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--check", type=Path)
    args = parser.parse_args()
    report = evaluate(args.cache_dir)
    print("Explicit constructor models applied", len(report["applied"]))
    for split, row in report["results"].items():
        print(split, "model sensitivity", {k: row[k] for k in ("tp", "fp", "fn", "tn")})
    if args.check:
        earlier = json.loads(args.check.read_text(encoding="utf8"))
        if any(earlier[k] != report[k] for k in ("manifest_sha256", "applied")):
            raise ValueError("Changed model inputs or coverage")
        independent.verify(report["results"], earlier["results"])
    if args.output:
        args.output.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n",
                               encoding="utf8", newline="\n")
