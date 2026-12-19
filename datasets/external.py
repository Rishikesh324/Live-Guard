"""Compare local call edges and literal propagation on independent public micro-tests."""
import argparse
import ast
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from datasets.blind import digest
from datasets.check_sdk import load, read_cache
from datasets.independent import score
from llm_sast.flow import ProjectFlow, Value
from llm_sast.utils import get_attribute_chain


def local_names(tree):
    names = {}

    def visit(scope, prefix):
        for stmt in scope.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = prefix + "." + stmt.name
                if not isinstance(stmt, ast.ClassDef):
                    names[stmt] = name
                visit(stmt, name)
    visit(tree, "main")
    return names


class CallGraph(ProjectFlow):
    """Record module-rooted calls only, excluding the editor's standalone previews."""

    def __init__(self, tree):
        self.names = local_names(tree)
        self.edges = set()
        self.preview = False
        super().__init__({"main.py": tree}, lambda _: False)
        if self.facts["main.py"].error:
            raise ValueError("Incomplete call graph analysis")

    def invoke(self, path, function, args, keywords, caller=None, site=None, *, closure=None, direct=False):
        previous = self.preview
        self.preview |= caller is None
        try:
            if not self.preview and function in self.names:
                origin = self.names.get(self.frame[0]) if self.frame else "main"
                if origin:
                    self.edges.add((origin, self.names[function]))
            return super().invoke(path, function, args, keywords, caller, site, closure=closure, direct=direct)
        finally:
            self.preview = previous


def local_edges(graph, names):
    if not isinstance(graph, dict) or "main" not in graph:
        raise ValueError("Missing module in call graph")
    local, outside = set(), set()
    for caller, callees in graph.items():
        if not isinstance(callees, list) or not all(isinstance(c, str) for c in callees):
            raise ValueError("Invalid reference graph")
        for callee in callees:
            dest = local if caller in names | {"main"} and callee in names else outside
            dest.add((caller, callee))
    return local, outside


def edge_scores(expected, observed):
    tp = len(expected & observed)
    if not expected:
        raise ValueError("No local reference edges")
    return dict(tp=tp, fp=len(observed - expected), fn=len(expected - observed),
                precision=round(tp / len(observed), 4) if observed else None,
                recall=round(tp / len(expected), 4), labels_sha256=digest(sorted(expected)),
                mismatches={k: "fp" if k in observed else "fn" for k in sorted(expected ^ observed)})


def joern_case(block):
    # Limit the adapter to one constant and an unambiguous single argument.
    body = re.search(r'code\("""\n(.*?)\s*\|"""\.stripMargin\)', block, re.S)
    literal = re.search(r'source\s*=\s*cpg.literal(?:\.code)?\("([^"]+)"\)', block)
    target = re.search(r'sink\s*=\s*cpg.call(?:\.code)?\("([^"]+)"\)([^\n]*)', block)
    if not (body and literal and target) or ".withSemantics(" in block:
        raise ValueError("Unsupported Joern fixture")
    tree = ast.parse(re.sub(r"^[ \t]*\|", "", body[1], flags=re.M))
    token = literal[1].strip(".*")
    sources = [n for n in ast.walk(tree) if isinstance(n, ast.Constant) and str(n.value) == token]
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
             and get_attribute_chain(n.func).split(".")[-1] == target[1].strip(".*")]
    if len(sources) != 1 or len(calls) != 1:
        raise ValueError("Ambiguous Joern endpoints")
    sink = calls[0]
    named = re.search(r'argumentName\("(\w+)"\)', target[2])
    if named:
        sink.args = [kw.value for kw in sink.keywords if kw.arg == named[1]]
        sink.keywords = []
    if len(sink.args) != 1 or sink.keywords:
        raise ValueError("Ambiguous Joern sink")

    class LiteralFlow(ProjectFlow):
        def expr(self, path, node, env):
            if node is sources[0]:
                return Value(external=((path, node.lineno),))
            return super().expr(path, node, env)

    facts = LiteralFlow({"fixture.py": tree}, lambda node: node is sink).facts["fixture.py"]
    if facts.error:
        raise ValueError("Incomplete Joern analysis")
    observed = bool(facts.requests.get(sink, Value()).external)
    positive = re.search(r'(?:reachableByFlows\(source\)|flows)\.size shouldBe 1|'
                         r'(?:flow|flows.map\(flowToResultPairs\)) shouldBe List\(', block)
    negative = re.search(r'reachableByFlows\(source\).* shouldBe empty', block)
    if bool(positive) == bool(negative):
        raise ValueError("Missing or ambiguous Joern assertion")
    return bool(positive), observed


def fetch_graph_inputs(spec, cases, cache, labels):
    name, field = ("callgraph.json", "graph") if labels else ("main.py", "source")

    def fetch_one(case):
        path = f"{spec['prefix']}/{case['group']}/{case['name']}/{name}"
        return load(dict(repo=spec["repo"], sha=spec["commit"], path=path, blob=case[field]), cache)
    with ThreadPoolExecutor(max_workers=4) as pool:
        return list(pool.map(fetch_one, cases))


def predict_edges(spec, cases, cache, *, by_source=None):
    sources = fetch_graph_inputs(spec, cases, cache, False)
    predicted, names = set(), {}
    for case, source in zip(cases, sources, strict=True):
        graph = CallGraph(ast.parse(source))
        names[case["source"]] = set(graph.names.values())
        edges = {digest((case["source"], *edge)) for edge in graph.edges}
        predicted.update(edges)
        if by_source is not None:
            by_source[case["source"]] = edges
    return predicted, names


def score_edges(spec, cases, cache, predicted, names):
    expected = set()
    outside = empty = 0
    labels = fetch_graph_inputs(spec, cases, cache, True)
    for case, raw in zip(cases, labels, strict=True):
        local, ignored = local_edges(json.loads(raw), names[case["source"]])
        empty += int(not local)
        outside += len(ignored)
        expected.update(digest((case["source"], *edge)) for edge in local)
    return dict(files=len(cases), outside=outside, empty=empty, **edge_scores(expected, predicted))


def evaluate(split, cache=None, seal_only=False):
    filename = "external-followup.json" if split == "followup" else "external.json"
    manifest = json.loads((HERE / filename).read_text(encoding="utf8"))
    spec = manifest["pycg"]
    all_cases = spec["cases"]
    if len({c["source"] for c in all_cases}) != len(all_cases):
        raise ValueError("Repeated Python inputs")
    cases = [c for c in all_cases if c["split"] == split]
    if len(cases) != {"initial": 28, "reserved": 18, "followup": 16}[split]:
        raise ValueError("Changed graph coverage")
    predicted, names = predict_edges(spec, cases, cache)
    report = dict(split=split, manifest_sha256=digest(manifest), predictions_sha256=digest(sorted(predicted)))
    print("Local edge fingerprint", report["predictions_sha256"], flush=True)
    if seal_only:
        return report
    results = {"pycg": score_edges(spec, cases, cache, predicted, names)}
    if split == "initial":
        source = manifest["joern"]
        raw = load(dict(repo=source["repo"], sha=source["commit"], path=source["path"],
                        blob=source["blob"]), cache)
        blocks = re.split(r'\n  "[^\n]*?" in \{\n', raw)[1:]
        for group, indices in source["cases"].items():
            rows = [(digest((source["blob"], i)), *joern_case(blocks[i])) for i in indices]
            results["joern-" + group] = dict(cases=len(rows), **score(rows))
    return dict(report, results=results)


def verify(reference, report):
    for key in ("split", "manifest_sha256"):
        if report[key] != reference[key]:
            raise ValueError("Changed external input")
    if reference["results"].keys() != report["results"].keys():
        raise ValueError("Changed external suite")
    for name, earlier in reference["results"].items():
        row = report["results"][name]
        for key in ("labels_sha256", "files", "empty", "outside", "cases"):
            if row.get(key) != earlier.get(key):
                raise ValueError("Changed label or coverage")
        if row["mismatches"].items() - earlier["mismatches"].items():
            raise ValueError(f"New individual disagreement in {name}")


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("split", choices=["initial", "reserved", "followup"])
    cli.add_argument("--cache", type=Path)
    cli.add_argument("--output", type=Path)
    cli.add_argument("--seal-only", action="store_true")
    cli.add_argument("--check", type=Path)
    args = cli.parse_args()
    cache = read_cache(args.cache)
    report = evaluate(args.split, cache, args.seal_only)
    for name, row in report.get("results", {}).items():
        print(name, {k: v for k, v in row.items() if k not in ("mismatches", "labels_sha256")})
    if args.check:
        verify(json.loads(args.check.read_text(encoding="utf8")), report)
    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf8", newline="\n")
