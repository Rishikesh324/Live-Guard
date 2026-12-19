"""Repeatable local workloads, independent of model clients and network access."""
import json
from validate import measure
from llm_sast.live import analyze
from llm_sast.parser import parse_source
from llm_sast.detector import detect


def main():
    cases = {
        "dense": "import openai\n" + "client.responses.create(input='fixed',max_output_tokens=80)\n" * 300,
        "fixes": "api_key='demo-value-only'\n" * 120,
    }
    for name, source in cases.items():
        result = analyze(source)
        print(json.dumps(dict(workload=name, median_ms=measure(lambda: analyze(source), 3),
                              diagnostics=len(result["items"]),
                              previews=sum(bool(i.get("patch")) for i in result["items"]))))
    guard = ("def supported(value): return value in ('short', 'long')\n"
             + ("s = input()\nif supported(s):\n client.responses.create(instructions=s)\n"
                "else:\n client.responses.create(instructions=s)\n") * 100)
    guarded = [parse_source(guard, "guards.py")]
    result = detect(guarded)
    lines = {f.line_number for f in result.findings_by_rule().get("LLM-SEC-002", [])}
    if result.errors or lines != set(range(6, 502, 5)):
        raise SystemExit("Guard branch regression")
    print(json.dumps(dict(workload="100 scalar guards", median_ms=measure(lambda: detect(guarded), 5))))
    exceptions = ("def reject(message): raise ValueError(message)\n"
                  + ("try:\n reject(input())\nexcept ValueError as caught:\n"
                     " client.responses.create(instructions=caught.args[0])\n") * 100)
    handlers = [parse_source(exceptions, "handlers.py")]
    result = detect(handlers)
    lines = {f.line_number for f in result.findings_by_rule().get("LLM-SEC-002", [])}
    if result.errors or lines != set(range(5, 402, 4)):
        raise SystemExit("Exception propagation regression")
    print(json.dumps(dict(workload="100 caught exceptions", median_ms=measure(lambda: detect(handlers), 5))))
    manager = ("class Manager:\n def __enter__(self): return input()\n"
               " def __exit__(self, *args): self.payload = None\n"
               "m = Manager()\n")
    managers = [parse_source(manager + ("with m as data:\n client.responses.create(instructions=data)\n" * 100),
                             "managers.py")]
    result = detect(managers)
    if result.errors or len(result.findings_by_rule().get("LLM-SEC-002", [])) != 100:
        raise SystemExit("Context manager regression")
    print(json.dumps(dict(workload="100 managed blocks", median_ms=measure(lambda: detect(managers), 5))))
    cleanup = ("from contextlib import ExitStack\nclass Buffer:\n def set(self, value): self.data = value\n"
               "b = Buffer()\nwith ExitStack() as stack:\n stack.callback(b.set, input())\n"
               + " stack.callback(b.set, 'fixed')\n" * 99
               + " client.responses.create(instructions=b.data)\nclient.responses.create(instructions=b.data)\n")
    stacks = [parse_source(cleanup, "cleanup.py")]
    result = detect(stacks)
    if result.errors or [f.line_number for f in result.findings_by_rule().get("LLM-SEC-002", [])] != [107]:
        raise SystemExit("Deferred cleanup order regression")
    print(json.dumps(dict(workload="100 deferred calls", median_ms=measure(lambda: detect(stacks), 5))))
    sample = ("match {'parts': ['fixed', input()]}:\n"
              " case {'parts': [first, *others]}:\n"
              "  client.responses.create(instructions=first)\n"
              "  client.responses.create(instructions=others)\n")
    captures = [parse_source(sample * 100, "patterns.py")]
    result = detect(captures)
    lines = {f.line_number for f in result.findings_by_rule().get("LLM-SEC-002", [])}
    if result.errors or lines != set(range(4, 401, 4)):
        raise SystemExit("Pattern capture regression")
    print(json.dumps(dict(workload="100 nested patterns", median_ms=measure(lambda: detect(captures), 5))))
    loop = ("a = b = 'fixed'\nwhile more:\n"
            " client.responses.create(instructions=b)\n b = a\n a = input()\n")
    loops = [parse_source(loop * 100, "loops.py")]
    result = detect(loops)
    hits = result.findings_by_rule().get("LLM-SEC-002", [])
    if result.errors or len(hits) != 100:
        raise SystemExit("Loop convergence regression")
    print(json.dumps(dict(workload="100 loops", median_ms=measure(lambda: detect(loops), 5))))
    exact = ("text = input()\nfor i in range(5):\n"
             " client.responses.create(instructions=text)\n text = None\n"
             "client.responses.create(instructions=text)\n")
    counted = [parse_source(exact * 100, "counted.py")]
    result = detect(counted)
    lines = {f.line_number for f in result.findings_by_rule().get("LLM-SEC-002", [])}
    if result.errors or lines != set(range(3, 501, 5)):
        raise SystemExit("Counted loop regression")
    print(json.dumps(dict(workload="100 five-trip loops", median_ms=measure(lambda: detect(counted), 5))))
    aliases = [parse_source("root = {}\na = root\n" +
                            "".join(f"a[{i}] = [input()]\n" for i in range(100)) +
                            "client.responses.create(instructions=root[99])", "aliases.py")]
    result = detect(aliases)
    if result.errors or len(result.findings_by_rule().get("LLM-SEC-002", [])) != 1:
        raise SystemExit("Object identity regression")
    print(json.dumps(dict(workload="100 aliased fields", median_ms=measure(lambda: detect(aliases), 5))))
    dispatch = ("class Base:\n def choose(self): return 'ok'\n"
                "class Variant(Base):\n def choose(self): return input()\n"
                "reader = Variant() if flag else Base()\n" +
                "client.responses.create(instructions=reader.choose())\n" * 100)
    calls = [parse_source(dispatch, "dispatch.py")]
    result = detect(calls)
    if result.errors or len(result.findings_by_rule().get("LLM-SEC-002", [])) != 100:
        raise SystemExit("Dispatch convergence regression")
    print(json.dumps(dict(workload="100 polymorphic calls", median_ms=measure(lambda: detect(calls), 5))))
    dynamic = ("Handler = type('Handler', (), {'run': lambda obj, value: value})\n"
               "target = Handler()\n" + "client.responses.create(instructions=target.run(input()))\n" * 100)
    anonymous = [parse_source(dynamic, "dynamic.py")]
    result = detect(anonymous)
    if result.errors or len(result.findings_by_rule().get("LLM-SEC-002", [])) != 100:
        raise SystemExit("Dynamic method regression")
    print(json.dumps(dict(workload="100 dynamic methods", median_ms=measure(lambda: detect(anonymous), 5))))
    factory = ("def bind(value):\n"
               " def read(): return value\n"
               " return read\n")
    body = ("read = bind(input())\nclient.responses.create(instructions=read())\n"
            "read = bind('plain')\nclient.responses.create(instructions=read())\n")
    callbacks = [parse_source(factory + body * 50, "closures.py")]
    result = detect(callbacks)
    expected = {len(factory.splitlines()) + 2 + len(body.splitlines()) * i for i in range(50)}
    actual = {f.line_number for f in result.findings_by_rule().get("LLM-SEC-002", [])}
    if result.errors or actual != expected:
        raise SystemExit("Closure isolation regression")
    print(json.dumps(dict(workload="100 returned closures", median_ms=measure(lambda: detect(callbacks), 5))))
    files = [parse_source("def plain():\n return 'fixed'", f"src/mod{i}.py") for i in range(500)]
    result = detect(files)
    if result.errors or result.files_analyzed != len(files) or result.findings:
        raise SystemExit("Unexpected synthetic project result")
    print(json.dumps(dict(workload="500 pre-parsed modules", median_ms=measure(lambda: detect(files), 3))))


if __name__ == "__main__":
    main()
