"""Bounded forward data flow on structured Python statements. No imports or execution."""
import ast
from dataclasses import dataclass, field, replace
from pathlib import Path

from llm_sast.config import DANGEROUS_SINKS, USER_INPUT_SOURCES
from llm_sast.utils import get_attribute_chain, get_string_value

SOURCES = USER_INPUT_SOURCES | {
    "os.getenv", "os.environ.get", "os.environ", "request.values.get",
    "request.query_params", "request.query_params.get", "request.headers.get",
    "request.cookies.get", "request.json", "request.body", "request.GET.get", "request.POST.get",
}
CONTENT = {"messages", "contents", "input", "prompt", "message", "tools", "functions", "config"}
TRUSTED = {"system", "system_instruction", "instructions"}
Trace = tuple[tuple[str, int], ...]


@dataclass(frozen=True, slots=True)
class Value:
    external: Trace = ()
    trusted: Trace = ()
    output: Trace = ()
    fixed: bool = False

    def at(self, path, line):
        if not (self.external or self.trusted or self.output):
            return self
        step = (path, line)

        def extend(trace):
            if not trace or trace[-1] == step:
                return trace
            return (*trace[:63], step)
        return Value(extend(self.external), extend(self.trusted), extend(self.output), self.fixed)


UNKNOWN = Value()
FIXED = Value(fixed=True)


def join(values):
    """Keep a witness for each possible origin. Every path must agree on fixedness."""
    external = trusted = output = ()
    fixed = True
    for value in values:
        external = external or value.external
        trusted = trusted or value.trusted
        output = output or value.output
        fixed &= value.fixed
    if not (external or trusted or output):
        return FIXED if fixed else UNKNOWN
    return Value(external, trusted, output, fixed)


@dataclass
class Facts:
    requests: dict[ast.Call, Value] = field(default_factory=dict)
    sinks: dict[ast.Call, tuple[str, Trace]] = field(default_factory=dict)
    dynamic: dict[ast.Call, str] = field(default_factory=dict)
    error: str = ""


class LimitReached(Exception):
    pass


def split_guard(test, env):
    """Narrow the accepted branch of a literal allowlist, including early returns."""
    yes, no = env.copy(), env.copy()
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.left, ast.Name):
        options = test.comparators[0]
        if isinstance(options, (ast.Tuple, ast.Set, ast.List)) and all(
                isinstance(v, ast.Constant) for v in options.elts):
            if isinstance(test.ops[0], ast.In):
                yes[test.left.id] = FIXED
            if isinstance(test.ops[0], ast.NotIn):
                no[test.left.id] = FIXED
    return yes, no


def merge(env, branches):
    env.clear()
    for key in set().union(*branches):
        env[key] = join(b.get(key, UNKNOWN) for b in branches)


def sink_for(name):
    if name in DANGEROUS_SINKS:
        return DANGEROUS_SINKS[name]
    if name in {"subprocess.run", "subprocess.call", "subprocess.Popen",
                "subprocess.check_call", "subprocess.check_output"}:
        return DANGEROUS_SINKS["subprocess"]
    return None


class ProjectFlow:
    """Resolve unambiguous local imports solely within the supplied snapshots."""

    def __init__(self, files, matches):
        self.matches = matches
        self.facts = {path: Facts() for path in files}
        self.functions = {}
        self.modules = {}
        self.aliases = {}
        self.active = set()
        self.globals = {path: {} for path in files}
        for path, tree in files.items():
            self.functions[path] = {n.name: n for n in tree.body
                                    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
            parts = Path(path).with_suffix("").parts if path else ()
            if parts and parts[-1] == "__init__":
                parts = parts[:-1]
            for depth in range(1, min(12, len(parts)) + 1):
                key = ".".join(parts[-depth:])
                self.modules[key] = None if key in self.modules else path
            self.aliases[path] = self.imports(path, tree)
        for path, tree in files.items():
            self.remaining = 200_000
            try:
                self.block(path, tree.body, self.globals[path], [])
            except (LimitReached, RecursionError):
                self.facts[path].error = "Data-flow work limit reached"

    @staticmethod
    def imports(path, tree):
        aliases = {}
        for node in tree.body:
            if isinstance(node, ast.ImportFrom):
                module = node.module or ""
                if node.level:
                    parent = Path(path).parent
                    for _ in range(node.level - 1):
                        parent = parent.parent
                    module = ".".join(filter(None, (parent.name, module)))
                for alias in node.names:
                    aliases[alias.asname or alias.name] = f"{module}.{alias.name}"
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    first = alias.name.split(".")[0]
                    aliases[alias.asname or first] = alias.name if alias.asname else first
        return aliases

    def resolve(self, path, name):
        head, dot, tail = name.partition(".")
        if not dot and head in self.functions[path]:
            return path, self.functions[path][head]
        if head in self.aliases[path]:
            module, _, symbol = (self.aliases[path][head] + dot + tail).rpartition(".")
            target = self.modules.get(module)
            if target and symbol in self.functions[target]:
                return target, self.functions[target][symbol]
        return None

    def invoke(self, path, function, args, keywords):
        if function in self.active or len(self.active) >= 8:
            self.facts[path].error = "Data-flow call depth limit reached"
            # Preserve evidence and keep checking statements after the call.
            return replace(join([*args, *keywords.values()]), fixed=False)
        self.active.add(function)
        try:
            params = function.args
            names = [p.arg for p in (*params.posonlyargs, *params.args)]
            self.remaining -= len(self.globals[path])
            self.tick()
            local = self.globals[path].copy()
            for name in names + [p.arg for p in params.kwonlyargs]:
                local[name] = UNKNOWN
            local.update(zip(names, args))
            local.update(keywords)
            returns = []
            if self.block(path, function.body, local, returns):
                returns.append(FIXED)
            return join(returns)
        finally:
            self.active.remove(function)

    def block(self, path, body, env, returns):
        """Return whether execution may continue past this block."""
        for stmt in body:
            self.tick()
            if isinstance(stmt, (ast.If, ast.Try, ast.TryStar, ast.For, ast.AsyncFor, ast.While, ast.Match)):
                paths = 2 + len(getattr(stmt, "cases", ())) + len(getattr(stmt, "handlers", ()))
                self.remaining -= paths * len(env)
                self.tick()
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.invoke(path, stmt, [], {})
            elif isinstance(stmt, ast.ClassDef):
                self.block(path, stmt.body, {}, [])
            elif isinstance(stmt, (ast.Return, ast.Raise)):
                if isinstance(stmt, ast.Return):
                    returns.append(self.expr(path, stmt.value, env).at(path, stmt.lineno))
                return False
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                if stmt.value is None:
                    continue
                value = self.expr(path, stmt.value, env).at(path, stmt.lineno)
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                for target in targets:
                    if isinstance(target, ast.Name):
                        if isinstance(stmt, ast.AugAssign):
                            value = join([env.get(target.id, UNKNOWN), value]).at(path, stmt.lineno)
                        env[target.id] = value
            elif isinstance(stmt, ast.If):
                self.expr(path, stmt.test, env)
                yes, no = split_guard(stmt.test, env)
                branches = [branch for branch, suite in ((yes, stmt.body), (no, stmt.orelse))
                            if self.block(path, suite, branch, returns)]
                if not branches:
                    return False
                merge(env, branches)
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                iterator = self.expr(path, stmt.test if isinstance(stmt, ast.While) else stmt.iter, env)
                loop = env.copy()
                if not isinstance(stmt, ast.While) and isinstance(stmt.target, ast.Name):
                    loop[stmt.target.id] = iterator.at(path, stmt.lineno)
                self.block(path, stmt.body, loop, returns)
                merge(env, [env.copy(), loop])
                self.block(path, stmt.orelse, env, returns)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    value = self.expr(path, item.context_expr, env)
                    if isinstance(item.optional_vars, ast.Name):
                        env[item.optional_vars.id] = value
                self.block(path, stmt.body, env, returns)
            elif isinstance(stmt, (ast.Try, ast.TryStar)):
                normal = env.copy()
                self.block(path, stmt.body, normal, returns)
                self.block(path, stmt.orelse, normal, returns)
                branches = [normal]
                for handler in stmt.handlers:
                    other = env.copy()
                    self.block(path, handler.body, other, returns)
                    branches.append(other)
                merge(env, branches)
                self.block(path, stmt.finalbody, env, returns)
            elif isinstance(stmt, ast.Match):
                self.expr(path, stmt.subject, env)
                branches = [env.copy()]
                for case in stmt.cases:
                    other = env.copy()
                    self.block(path, case.body, other, returns)
                    branches.append(other)
                merge(env, branches)
            elif isinstance(stmt, ast.Expr):
                self.expr(path, stmt.value, env)
        return True

    def tick(self):
        self.remaining -= 1
        if self.remaining < 0:
            raise LimitReached

    def expr(self, path, node, env):
        self.tick()
        if node is None or isinstance(node, ast.Constant):
            return FIXED
        if isinstance(node, ast.Name):
            return env.get(node.id, UNKNOWN)
        if isinstance(node, ast.NamedExpr):
            value = self.expr(path, node.value, env).at(path, node.lineno)
            if isinstance(node.target, ast.Name):
                env[node.target.id] = value
            return value
        if isinstance(node, ast.IfExp):
            self.expr(path, node.test, env)
            yes, no = split_guard(node.test, env)
            return join([self.expr(path, node.body, yes), self.expr(path, node.orelse, no)])
        if isinstance(node, ast.Attribute) and get_attribute_chain(node) in SOURCES:
            return Value(external=((path, node.lineno),))
        if isinstance(node, ast.Call):
            return self.call(path, node, env)
        if isinstance(node, ast.Dict):
            fields = {get_string_value(k): v for k, v in zip(node.keys, node.values)}
            values = [self.expr(path, v, env) for v in node.values]
            return self.container(fields, dict(zip(node.values, values)), join(values))
        return join(self.expr(path, child, env) for child in ast.iter_child_nodes(node))

    @staticmethod
    def container(fields, values, combined):
        instruction = fields.get("system_instruction")
        if get_string_value(fields.get("role")) in {"system", "developer"}:
            instruction = fields.get("content")
        if instruction is not None:
            return replace(combined, trusted=values[instruction].external or combined.trusted)
        return combined

    def call(self, path, node, env):
        name = get_attribute_chain(node.func)
        facts = self.facts[path]
        line = node.lineno
        args = [self.expr(path, child, env) for child in node.args]
        keywords = {kw.arg: self.expr(path, kw.value, env) for kw in node.keywords}
        receiver = self.expr(path, node.func.value, env) if isinstance(node.func, ast.Attribute) else UNKNOWN
        resolved = self.resolve(path, name)
        if resolved and name.partition(".")[0] not in env:
            result = self.invoke(*resolved, [v.at(path, line) for v in args],
                                 {k: v.at(path, line) for k, v in keywords.items()})
            return result.at(path, line)
        if name in SOURCES:
            return Value(external=((path, line),))
        if self.matches(node):
            inputs = args.copy()
            for key, value in keywords.items():
                if key in TRUSTED:
                    inputs.append(replace(value, trusted=value.external))
                elif key in CONTENT:
                    inputs.append(value)
            value = join(inputs).at(path, line)
            facts.requests[node] = join([facts.requests[node], value]) if node in facts.requests else value
            if not value.fixed:
                expressions = [*node.args, *(kw.value for kw in node.keywords if kw.arg in CONTENT | TRUSTED)]
                for expr in expressions:
                    for child in ast.walk(expr):
                        if isinstance(child, ast.JoinedStr):
                            facts.dynamic[node] = "f-string"
                        elif isinstance(child, ast.Call) and get_attribute_chain(child.func).split(".")[-1] == "format":
                            facts.dynamic[node] = ".format()"
                        elif isinstance(child, ast.BinOp) and isinstance(child.op, ast.Add):
                            facts.dynamic[node] = "concatenation"
            return Value(output=((path, line),))
        sink = sink_for(name)
        if sink:
            first = args[0] if args else join(v for k, v in keywords.items()
                                             if k in {"args", "source", "command", "stream", "sql", "object"})
            if first.output:
                facts.sinks[node] = sink, first.at(path, line).output
        if isinstance(node.func, ast.Attribute) and node.func.attr in {"append", "extend"}:
            if isinstance(node.func.value, ast.Name):
                env[node.func.value.id] = join([receiver, join(args).at(path, line)])
        values = join([*args, *keywords.values()])
        if name == "dict" or "system_instruction" in keywords:
            fields = {kw.arg: kw.value for kw in node.keywords}
            return self.container(fields, {v: keywords[k] for k, v in fields.items()}, values)
        combined = join([receiver, values])
        # Unsupported transformations may propagate evidence, but cannot prove a constant.
        return combined if name.split(".")[-1] == "format" else replace(combined, fixed=False)
