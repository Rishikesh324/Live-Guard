"""Bounded forward data flow on structured Python statements. No imports or execution."""
import ast
from heapq import heappop, heappush
from dataclasses import dataclass, field, replace
from pathlib import Path

from llm_sast.attribution import boundary
from llm_sast.conditions import Conditions, boolean, literal_case, truth_of
from llm_sast.control import DROP, NORMAL, RAISED, RETURN, STRUCTURED, Graph, LimitReached
from llm_sast.config import DANGEROUS_SINKS
from llm_sast.origins import SOURCES, adapter, canonical, mapping_parameter
from llm_sast.values import FIXED, UNKNOWN, Trace, Value, join, literal_string, sum_value
from llm_sast.dispatch import Dispatch
from llm_sast.exceptions import BUILTINS, Exceptions
from llm_sast.protocols import Protocols
from llm_sast.patterns import Patterns
from llm_sast.managers import Managers
from llm_sast.scopes import Scopes
from llm_sast.heap import ANY, Heap, Site, State, key_of, literal_slice, merge_state
from llm_sast.validation import (checked_branch, checked_call, paired_result, passing_verdict,
                                 remember_assignment, restrict_scalar, validators)
from llm_sast.utils import get_attribute_chain, get_string_value

CONTENT = {"messages", "contents", "input", "prompt", "message", "tools", "functions", "config"}
TRUSTED = {"system", "system_instruction", "instructions"}


@dataclass
class Facts:
    requests: dict[ast.Call, Value] = field(default_factory=dict)
    sinks: dict[ast.Call, tuple[str, Trace]] = field(default_factory=dict)
    dynamic: dict[ast.Call, str] = field(default_factory=dict)
    assumed: set[ast.Call] = field(default_factory=set)
    error: str = ""


def split_guard(test, env, shadowed=(), guards=None):
    """Narrow the accepted branch of a literal allowlist, including early returns."""
    yes, no = env.copy(), env.copy()
    accepted = checked_branch(test, env, guards)
    if accepted:
        name, positive = accepted
        restrict_scalar(yes if positive else no, name)
    decision = passing_verdict(test, env, shadowed)
    if decision:
        name, positive = decision
        accepted = yes if positive else no
        accepted[name] = replace(env[name], screened=True)
    return yes, no


def sink_for(name):
    if name in DANGEROUS_SINKS:
        return DANGEROUS_SINKS[name]
    if name in {"subprocess.run", "subprocess.call", "subprocess.Popen",
                "subprocess.check_call", "subprocess.check_output"}:
        return DANGEROUS_SINKS["subprocess"]
    return None


class ProjectFlow(Heap, Dispatch, Protocols, Patterns, Managers, Conditions, Scopes, Exceptions):
    """Resolve unambiguous local imports solely within the supplied snapshots."""

    def __init__(self, files, matches):
        self.matches = matches
        self.trees = files
        self.calls = []
        self.range_checks = {}
        self.facts = {path: Facts() for path in files}
        self.context = ()
        self.scope_context = ()
        self.functions = {}
        self.methods = {}
        self.slots = {}
        self.preview_initializers = set()
        self.preview_origins = frozenset()
        self.accessors = {}
        self.orders = {}
        self.defining = {}
        self.frame = None
        self.escape = None
        self.halted = None
        self.enclosing = {}
        self.lambdas = {}
        self.runtime_classes = {}
        self.class_sites = {}
        self.local_definitions = {}
        self.local_methods = {}
        self.locals_by_function = {}
        self.declared_globals = {}
        self.free_names = {}
        self.captures = {}
        self.base_values = {}
        self.shadowed = {}
        self.validators = {}
        self.modules = {}
        self.aliases = {}
        self.active = set()
        self.globals = {path: {} for path in files}
        for path, tree in files.items():
            self.functions[path] = {n.name: n for n in tree.body
                                    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
            for cls in tree.body:
                if isinstance(cls, ast.ClassDef):
                    self.functions[path][cls.name] = cls
                    self.index_methods(path, cls)
            parts = Path(path).with_suffix("").parts if path else ()
            if parts and parts[-1] == "__init__":
                parts = parts[:-1]
            for depth in range(1, min(12, len(parts)) + 1):
                key = ".".join(parts[-depth:])
                self.modules[key] = None if key in self.modules else path
            self.validators[path] = validators(tree)
            self.aliases[path] = self.imports(path, tree)
            self.shadowed[path] = self.aliases[path].keys() | self.functions[path].keys()
        for path, tree in self.module_order(files):
            self.current_path = path
            self.graphs = {}
            self.literals = {}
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

    def preview_parameter(self, path, param, env):
        """Use an indexed parameter contract only when there is no caller."""
        annotation = param.annotation
        bindings = self.globals[path]
        if mapping_parameter(annotation, self.aliases[path], self.functions[path], bindings):
            return self.allocate(env, param, "dict", State({ANY: UNKNOWN}, key_data=UNKNOWN))
        if isinstance(annotation, ast.Subscript):
            annotation = annotation.value
        if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
            name = annotation.value if annotation.value.isidentifier() else ""
        elif isinstance(annotation, (ast.Name, ast.Attribute)):
            name = get_attribute_chain(annotation)
        else:
            return UNKNOWN
        if not name or name.partition(".")[0] in env:
            return UNKNOWN
        owner = self.resolve(path, name)
        if not owner or not isinstance(owner[1], ast.ClassDef):
            return UNKNOWN
        if not any(self.lookup(owner, method) for method in ("__getitem__", "__setitem__", "__delitem__")):
            return UNKNOWN
        # The caller already owns this instance. Do not run a constructor
        # with invented arguments or assume that its contents are empty.
        for module, cls in self.hierarchy(owner):
            for base in cls.bases:
                self.tick()
                if mapping_parameter(base, self.aliases[module], self.functions[module], self.globals[module]):
                    return self.allocate(env, param, "dict", State({ANY: UNKNOWN}, key_data=UNKNOWN), owner)
        return self.allocate(env, param, "object", {}, owner)

    def invoke(self, path, function, args, keywords, caller=None, site=None, *, closure=None, direct=False):
        # Wrappers returned by separate factory calls can call one another
        # without recursing into the same captured environment.
        activation = (function, closure[0]) if closure is not None else function
        if activation in self.active or len(self.active) >= 8:
            self.facts[path].error = "Data-flow call depth limit reached"
            # Preserve evidence and keep checking statements after the call.
            return replace(join([*args, *keywords.values()]), fixed=False).without_names()
        self.active.add(activation)
        previous_calls = self.calls
        previous_assumption = self.preview_origins
        calling_path, self.current_path = self.current_path, path
        self.calls = [*self.calls, (calling_path, site, caller, args, keywords)] if caller is not None else []
        previous, previous_scope = self.context, self.scope_context
        outer = self.frame
        outer_captures, self.captures = self.captures, {}
        escape, halted = self.escape, self.halted
        self.escape = None
        self.halted = None
        escaped = False
        if caller is not None and (escape is not None or direct):
            def project(state):
                nonlocal escaped
                escaped = True
                if escape is not None:
                    self.pass_exception(caller, state, outer_captures, escape)

            self.escape = project
        self.frame = (function, args[0] if args else UNKNOWN)
        self.context = self.scope_context = (*previous, site or function)
        try:
            params = function.args
            names = [p.arg for p in (*params.posonlyargs, *params.args)]
            self.remaining -= len(self.globals[path])
            self.tick()
            local = self.globals[path].copy()
            scope = closure[1] if closure is not None else caller
            if scope is not None and scope is not self.globals[path]:
                self.charge(len(scope))
                local.update((k, v) for k, v in scope.items() if isinstance(k, Site))
            if closure is not None:
                self.open_function(local, closure[0])
            if isinstance(site, ast.withitem) and caller is not None and "$raised" in caller:
                local["$active"] = caller["$raised"]
            for param in (*params.posonlyargs, *params.args, *params.kwonlyargs):
                local[param.arg] = UNKNOWN
                if caller is None and param.arg == "self":
                    local[param.arg] = self.preview_receiver(function, param, local)
                elif caller is None and param.annotation is not None:
                    local[param.arg] = self.preview_parameter(path, param, local)
            for param, default in self.default_arguments(params):
                local[param.arg] = local.get(default, UNKNOWN)
            local.update(zip(names, args))
            kw_names = {p.arg for p in (*params.args, *params.kwonlyargs)}
            if ANY in keywords:
                for name in kw_names.difference(names[:len(args)]):
                    local[name] = join((local[name], keywords[ANY]))
            local.update((k, v) for k, v in keywords.items() if k in kw_names)
            if params.vararg:
                extra = args[len(names):]
                local[params.vararg.arg] = self.allocate(
                    local, params.vararg, "list", dict(enumerate(extra)), length=len(extra))
            if params.kwarg:
                extra = {k: v for k, v in keywords.items() if k not in kw_names}
                local[params.kwarg.arg] = self.allocate(local, params.kwarg, "dict", extra)
            if names:
                self.frame = (function, local[names[0]])
            returns = []
            if self.block(path, function.body, local, returns):
                returns.append(FIXED)
            if "$yield" in local:
                stream = self.allocate(local, function, "list", {ANY: local["$yield"]})
                returns = [stream]
            if (direct and escaped and not returns and not function.decorator_list
                    and (isinstance(function, ast.FunctionDef) or isinstance(site, ast.withitem))):
                # Only a definite, directly evaluated call can stop a statement.
                halted = site
            elif caller is not None:
                self.charge(len(local))
                caller.update((k, v) for k, v in local.items() if isinstance(k, Site))
                if outer_captures:
                    self.refresh_bindings(caller, outer_captures)
            if (returns and isinstance(function, ast.FunctionDef) and not function.decorator_list and returns[0].proof
                    and returns[0].proof[0] in {"boolean", "none"}
                    and all(v == returns[0] for v in returns)):
                return returns[0]
            return join(returns)
        finally:
            self.escape, self.halted = escape, halted
            self.frame = outer
            self.captures = outer_captures
            self.context, self.scope_context = previous, previous_scope
            self.active.remove(activation)
            self.current_path, self.calls = calling_path, previous_calls
            self.preview_origins = previous_assumption

    def block(self, path, body, env, returns):
        """Use a straight-line fast path or propagate states to a fixed point."""
        key = id(body)
        if key not in self.graphs:
            graph = None
            if any(isinstance(s, STRUCTURED) for s in body):
                try:
                    graph = Graph(body, specialize=True)
                except LimitReached:
                    # Extra precision must never displace the ordinary graph.
                    graph = Graph(body)
            self.graphs[key] = graph
        graph = self.graphs[key]
        if graph is None:
            for stmt in body:
                self.tick()
                if isinstance(stmt, ast.Return):
                    result = self.expr(path, stmt.value, env).at(path, stmt.lineno)
                    if self.halted is None or self.halted is not stmt.value:
                        returns.append(result)
                    return False
                if isinstance(stmt, ast.Raise):
                    env["$raised"] = self.raise_value(path, stmt, env)
                    if self.escape is not None:
                        self.escape(env)
                    return False
                self.statement(path, stmt, env)
                if self.halted is not None and self.halted is getattr(stmt, "value", None):
                    return False
            return True

        module = env is self.globals[path]
        states = {}
        # The graph is built backwards. Process later indices first so loop
        # feedback is usually merged before visiting the following statements.
        pending = []
        queued = set()

        escape = self.escape

        def send(target, state):
            if target == DROP:
                return
            if target == RAISED:
                if escape is not None and "$raised" in state:
                    escape(state)
                return
            if target >= 0 and graph.nodes[target].kind == "catch":
                # Route before joining so an unrelated implicit failure cannot
                # carry a known exception into the wrong typed handler.
                for destination in self.destinations(path, graph.nodes[target], state):
                    send(destination, self.fork(state))
                return
            if target in states:
                previous = states[target]
                combined = self.merge_env(previous, state)
                if combined == previous:
                    return
                state = combined
            states[target] = state
            if target >= 0 and target not in queued:
                heappush(pending, -target)
                queued.add(target)

        send(graph.entry, env)
        while pending:
            self.tick()
            index = -heappop(pending)
            queued.remove(index)
            # Only join points need a persistent input. A single-predecessor
            # instruction can take ownership of its state without copying it.
            state = self.fork(states[index]) if index in graph.joins else states.pop(index)
            if module:
                self.globals[path] = state
            node = graph.nodes[index]
            self.halted = None
            if node.exception >= 0:
                implicit = self.fork(state)
                implicit.pop("$raised", None)
                send(node.exception, implicit)
                self.escape = lambda failed, trap=node.exception: send(trap, failed)
            elif node.kind == "raise" and node.successors[0] >= 0:
                self.escape = lambda failed, trap=node.successors[0]: send(trap, failed)
            # Fresh allocations from different proven trips have distinct
            # identities. Captured locals still belong to the same frame.
            context = self.context
            if node.trip is not None:
                self.context = (*context, node.trip)
            try:
                self.transfer(path, node, state, send)
            finally:
                self.context = context
                self.escape = escape

        if RETURN in states:
            returns.append(states[RETURN]["$return"])
        if module:
            self.globals[path] = states.get(NORMAL, {})
        elif NORMAL in states or RETURN in states:
            final = states.get(NORMAL, states.get(RETURN))
            if NORMAL in states and RETURN in states:
                final = self.merge_env(states[NORMAL], states[RETURN])
            if env is not final:
                env.clear()
                env.update(final)
        return NORMAL in states

    def charge(self, size):
        self.remaining -= size
        self.tick()

    def fork(self, env):
        self.charge(len(env))
        return env.copy()

    def builtin_range(self, path, env):
        if "range" in env or "range" in self.shadowed[path]:
            return False
        if path not in self.range_checks:
            # Local imports, alternate definitions and wildcard imports can
            # replace the builtin even when the flow has no value for them.
            safe = True
            for node in ast.walk(self.trees[path]):
                self.tick()
                if ((isinstance(node, ast.alias) and (node.asname or node.name.split(".")[0]) in {"range", "*"})
                        or (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                            and node.name == "range")
                        or (isinstance(node, ast.Name) and node.id == "range" and isinstance(node.ctx, ast.Store))):
                    safe = False
                    break
            self.range_checks[path] = safe
        return self.range_checks[path]

    def transfer(self, path, node, env, send):
        stmt, edges = node.syntax, node.successors
        kind = node.kind
        if kind == "test":
            condition = self.expr(path, stmt, env)
            if self.halted is stmt:
                return
            # For general while loops keep both successors until convergence.
            # First-pass bindings cannot stand in for loop-carried state.
            truth = None if node.loop_mode == "header" else truth_of(condition)
            if truth is not None:
                send(edges[0] if truth else edges[1], env)
                return
            self.charge(2 * len(env))
            yes, no = split_guard(stmt, env, self.shadowed[path], self.validators[path])
            send(edges[0], yes)
            send(edges[1], no)
            return
        if kind == "dispatch":
            for handler in edges:
                if handler != DROP:
                    send(handler, self.fork(env))
            return
        if kind == "handler":
            env[stmt] = env.get("$active", UNKNOWN)
            env["$active"] = env.pop("$raised", UNKNOWN)
            if isinstance(stmt, ast.ExceptHandler) and stmt.name:
                self.bind_local(env, stmt.name, env["$active"])
        elif kind in {"leave", "resume"}:
            if kind == "resume":
                env["$raised"] = env["$active"]
            env["$active"] = env.pop(stmt, UNKNOWN)
            if isinstance(stmt, ast.ExceptHandler) and stmt.name:
                if stmt.name in self.captures:
                    self.bind_local(env, stmt.name, UNKNOWN)
                env.pop(stmt.name, None)
        elif kind == "return":
            env["$return"] = self.expr(path, stmt.value, env).at(path, stmt.lineno)
        elif kind == "raise":
            env["$raised"] = self.raise_value(path, stmt, env)
        elif kind == "iterator":
            items = self.expr(path, stmt.iter, env)
            known = node.loop_mode and (not isinstance(stmt.iter, ast.Call) or self.builtin_range(path, env))
            if known and node.loop_mode == "empty":
                send(edges[1], env)
                return
            if known and node.loop_mode == "exact":
                env[stmt] = items
                send(edges[1], env)
                return
            env[stmt] = self.iteration(env, items, stmt).at(path, stmt.lineno)
            send(edges[1] if known else edges[0], env)
            return
        elif kind == "exhausted":
            env.pop(stmt, None)
        elif kind == "iterate":
            empty = isinstance(stmt.iter, (ast.Tuple, ast.List, ast.Set)) and not stmt.iter.elts
            if not empty:
                send(edges[0], self.fork(env))
            env.pop(stmt, None)
            send(edges[1], env)
            return
        elif kind == "bind":
            item = env[stmt]
            if node.trip is not None:
                position = node.trip[1]
                if isinstance(stmt.iter, ast.Call):
                    item = Value(fixed=True, proof=("integer", position))
                else:
                    item = self.read(env, item, position).at(path, stmt.lineno)
            self.bind(stmt.target, item, env, path)
        elif kind in {"enter", "aenter"}:
            if not self.enter_manager(path, stmt, env, kind == "aenter"):
                return
        elif kind == "with_bind":
            self.bind(stmt.optional_vars, env.pop(stmt.optional_vars), env, path)
        elif kind in {"exit", "exception_exit"}:
            self.exit_manager(stmt, env, edges, send)
            return
        elif kind == "subject":
            value = self.expr(path, stmt.subject, env)
            for case in stmt.cases:
                env[case.pattern] = value
        elif kind == "pattern":
            decision = literal_case(stmt, env[stmt])
            if decision is False and len(edges) > 1:
                send(edges[1], env)
                return
            if decision is None and len(edges) > 1:
                send(edges[1], self.fork(env))
            self.bind_pattern(env, stmt, env[stmt])
        elif kind == "statement":
            self.statement(path, stmt, env)
        if self.halted is not None and self.halted is getattr(stmt, "value", None):
            return
        send(edges[0], env)

    @staticmethod
    def default_arguments(params):
        positional = (*params.posonlyargs, *params.args)
        yield from zip(reversed(positional), reversed(params.defaults))
        yield from ((p, d) for p, d in zip(params.kwonlyargs, params.kw_defaults) if d is not None)

    def statement(self, path, stmt, env):
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for _, default in self.default_arguments(stmt.args):
                env[default] = self.expr(path, default, env)
            if stmt not in self.defining:
                if self.frame is not None:
                    cell = self.close_function(path, stmt, env)
                    self.invoke(path, stmt, [], {}, closure=(cell, env))
                else:
                    self.invoke(path, stmt, [], {})
        elif isinstance(stmt, ast.ClassDef):
            self.record_bases(path, stmt, env)
            local = self.fork(env)
            self.block(path, stmt.body, local, [])
            self.charge(len(local))
            env.update((k, v) for k, v in local.items() if not isinstance(k, str))
            declared = set()
            for member in stmt.body:
                if isinstance(member, (ast.AnnAssign, ast.Assign)):
                    targets = member.targets if isinstance(member, ast.Assign) else [member.target]
                    declared.update(n.id for n in targets if isinstance(n, ast.Name))
            fields = {k: local[k] for k in declared if k in local}
            if self.frame is not None:
                self.local_class(path, stmt, env, local, fields)
                return
            env[stmt] = self.allocate(env, stmt, "class", fields, (path, stmt))
            # Class attributes and default values must exist before methods
            # are analyzed as possible standalone entry points.
            for member in stmt.body:
                if member in self.defining:
                    self.invoke(path, member, [], {})
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            if stmt.value is None:
                return
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            target = targets[0]
            if (len(targets) == 1 and isinstance(target, (ast.Tuple, ast.List))
                    and isinstance(stmt.value, (ast.Tuple, ast.List))
                    and len(target.elts) == len(stmt.value.elts)
                    and not any(isinstance(v, ast.Starred) for v in (*target.elts, *stmt.value.elts))):
                # Read the entire right-hand side before updating any binding.
                items = [self.expr(path, n, env).at(path, stmt.lineno) for n in stmt.value.elts]
                for element, item in zip(target.elts, items):
                    self.bind(element, item, env, path)
                return
            location = None
            if isinstance(stmt, ast.AugAssign):
                old, location = self.load_target(path, target, env)
            value = self.expr(path, stmt.value, env).at(path, stmt.lineno)
            if (isinstance(stmt.value, ast.Name) and value.proof
                    and value.proof[0] in {"scanners", "verdict"}):
                # A mutable alias may change the policy or verdict later.
                value = replace(value, proof=())
                env[stmt.value.id] = value
            if isinstance(stmt, ast.AugAssign):
                kinds = {r.kind for r in old.refs}
                if kinds == {"list"} and isinstance(stmt.op, ast.Add):
                    self.operation(env, path, stmt, old, "extend", [value], {})
                    value = old
                elif kinds == {"list"} and isinstance(stmt.op, ast.Mult) and not old.uncertain:
                    value = self.sequence_result(env, stmt, old, value, inplace=True)
                elif kinds == {"dict"} and isinstance(stmt.op, ast.BitOr):
                    self.operation(env, path, stmt, old, "update", [value], {})
                    value = old
                else:
                    value = (sum_value(old, value) if isinstance(stmt.op, ast.Add)
                             else join([old, value]).without_names()).at(path, stmt.lineno)
            for target in targets:
                if not paired_result(target, value, env):
                    self.bind(target, value, env, path, location)
            if len(targets) == 1 and not isinstance(stmt, ast.AugAssign):
                remember_assignment(env, target, stmt.value, self.validators[path])
        elif isinstance(stmt, ast.Delete):
            for item in stmt.targets:
                if isinstance(item, ast.Name):
                    if item.id in self.captures:
                        self.bind_local(env, item.id, UNKNOWN)
                    else:
                        env.pop(item.id, None)
                elif isinstance(item, (ast.Subscript, ast.Attribute)):
                    owner = self.expr(path, item.value, env)
                    key = item.attr if isinstance(item, ast.Attribute) else key_of(item.slice)
                    if isinstance(item, ast.Attribute) and self.descriptor_write(env, owner, key, item):
                        continue
                    if isinstance(item, ast.Subscript):
                        offset = self.expr(path, item.slice, env)
                        if self.index_call(env, owner, "__delitem__", item, [offset]) is not None:
                            continue
                        self.mapping_access(env, owner, offset, item)
                        if (isinstance(item.slice, ast.Slice) and owner.refs
                                and all(r.kind == "list" for r in owner.refs)):
                            self.sequence_edit(env, owner, "delete", literal_slice(item.slice))
                            continue
                    if isinstance(item, ast.Subscript) and key is ANY and offset.selectors:
                        self.selected_write(env, owner, offset, FIXED, delete=True)
                    else:
                        self.write(env, owner, key, FIXED, delete=True)
                    if isinstance(item.value, ast.Name) and owner.proof:
                        env[item.value.id] = replace(owner, proof=())
        elif isinstance(stmt, ast.Expr):
            self.expr(path, stmt.value, env)
            check = checked_call(stmt.value, env, self.validators[path], "require")
            if check:
                restrict_scalar(env, check[0])

    def load_target(self, path, target, env):
        """Capture an augmented assignment's location once, before its RHS."""
        if isinstance(target, ast.Attribute):
            owner = self.expr(path, target.value, env)
            current = self.attribute(env, owner, target.attr, target) if owner.refs else owner
            return current, (owner, None)
        if isinstance(target, ast.Subscript):
            owner = self.expr(path, target.value, env)
            offset = self.expr(path, target.slice, env)
            return self.subscript(env, owner, offset, target), (owner, offset)
        return self.expr(path, target, env), None

    def subscript(self, env, owner, offset, node):
        result = self.index_call(env, owner, "__getitem__", node, [offset])
        if result is not None:
            return result
        self.mapping_access(env, owner, offset, node)
        key = key_of(node.slice)
        # A known argument can select a read. Keep indirect mutation weak
        # until we can also establish the destination across aliases.
        if isinstance(node.slice, ast.Name) and offset.proof and offset.proof[0] == "integer":
            key = offset.proof[1]
        if owner.exact_names:
            index = literal_slice(node.slice) if isinstance(node.slice, ast.Slice) else key
            if isinstance(index, slice) or (isinstance(index, int) and
                                            all(-len(s) <= index < len(s) for s in owner.selectors)):
                return join(literal_string(s[index]) for s in owner.selectors)
            return owner.without_names()
        if isinstance(node.slice, ast.Slice) and owner.refs:
            return self.slice_read(env, owner, node)
        if key is ANY and offset.selectors:
            return self.selected(env, key, offset, lambda local, k: self.read(local, owner, k))
        return self.read(env, owner, key)

    def selected_write(self, env, owner, offset, value, *, delete=False):
        def apply(local, key):
            self.write(local, owner, key, value, delete=delete, key_data=offset)
            return FIXED
        self.selected(env, ANY, offset, apply)

    def bind(self, target, value, env, path="", location=None):
        if isinstance(target, ast.Name):
            self.bind_local(env, target.id, value)
        elif isinstance(target, (ast.Subscript, ast.Attribute)):
            owner = location[0] if location else self.expr(path, target.value, env)
            key = target.attr if isinstance(target, ast.Attribute) else key_of(target.slice)
            if isinstance(target, ast.Subscript):
                offset = location[1] if location else self.expr(path, target.slice, env)
                if self.index_call(env, owner, "__setitem__", target, [offset, value]) is not None:
                    return
                self.mapping_access(env, owner, offset, target)
            if owner.refs:
                if isinstance(target, ast.Attribute) and self.descriptor_write(env, owner, key, target, value):
                    return
                if (isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Slice)
                        and all(r.kind == "list" for r in owner.refs)):
                    self.sequence_edit(env, owner, "replace", literal_slice(target.slice), value)
                    return
                key_data = offset if isinstance(target, ast.Subscript) else FIXED
                if key is ANY and key_data.selectors:
                    self.selected_write(env, owner, key_data, value)
                else:
                    self.write(env, owner, key, value, key_data=key_data)
            elif isinstance(target.value, ast.Name):
                env[target.value.id] = join((owner, value))
        elif isinstance(target, ast.Starred):
            self.bind(target.value, value, env, path)
        elif isinstance(target, (ast.Tuple, ast.List)):
            # Unpack the entire sequence before an earlier target can mutate it.
            items = self.unpack(env, target, value)
            for child, item in zip(target.elts, items, strict=True):
                self.tick()
                self.bind(child, item, env, path)

    def record_request(self, path, node, value, caller):
        if caller:
            trace = caller.extend(value.external)
            if trace is not value.external:
                trusted = trace if value.trusted == value.external else value.trusted
                value = replace(value, external=trace, trusted=trusted)
        assumed = value.external and value.external[0] in self.preview_origins
        facts = self.facts[path]
        previous = facts.requests.get(node)
        if previous is None:
            combined = value
        elif node in facts.assumed and not assumed and value.external:
            # Prefer evidence from a concrete invocation over a hypothetical
            # default instance. Retain the union of risks from both paths.
            combined = join((value, previous))
        else:
            combined = join((previous, value))
        if value.external and combined.external == value.external:
            if not assumed:
                facts.assumed.discard(node)
            elif previous is None or combined.external != previous.external:
                facts.assumed.add(node)
        facts.requests[node] = combined

    def tick(self):
        self.remaining -= 1
        if self.remaining < 0:
            raise LimitReached

    def expr(self, path, node, env):
        self.tick()
        if isinstance(node, ast.BoolOp):
            return self.short_circuit(path, node, env)
        if isinstance(node, ast.Constant):
            if type(node.value) is bool:
                return boolean(node.value)
            if node.value is None:
                return Value(fixed=True, proof=("none", None))
        if isinstance(node, (ast.Constant, ast.UnaryOp)):
            number = key_of(node)
            if type(number) is int and number.bit_length() <= 64:
                return Value(fixed=True, proof=("integer", number))
        if node is None or isinstance(node, ast.Constant):
            if node is not None and isinstance(node.value, str):
                # Keep reuse local to this module analysis and bound the memo.
                if node.value in self.literals:
                    return self.literals[node.value]
                literal = literal_string(node.value)
                if literal is not FIXED and len(self.literals) < 512:
                    self.literals[node.value] = literal
                return literal
            return FIXED
        if isinstance(node, ast.Name):
            if node.id in env:
                return env[node.id]
            symbol = self.resolve(path, node.id)
            if symbol:
                if isinstance(symbol[1], ast.ClassDef):
                    return self.class_value(symbol, env)
                return Value(fixed=True, targets=((*symbol, None),))
            return UNKNOWN
        if isinstance(node, ast.Lambda):
            return self.lambda_value(path, node, env)
        if isinstance(node, ast.Compare):
            return self.comparison(path, node, env)
        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            value = self.expr(path, node.value, env)
            if isinstance(node, ast.YieldFrom):
                value = self.iteration(env, value, node)
            env["$yield"] = join((env["$yield"], value)) if "$yield" in env else value
            return UNKNOWN
        if isinstance(node, ast.JoinedStr):
            # Only simple string substitutions have exact names. Format specs
            # and conversions still evaluate their inputs and propagate evidence.
            result = literal_string("")
            for part in node.values:
                if isinstance(part, ast.FormattedValue):
                    raw = self.expr(path, part.value, env)
                    spec = self.expr(path, part.format_spec, env) if part.format_spec else None
                    value = self.render(env, part, raw, part.conversion, spec)
                    if value is None:
                        value = raw if part.conversion in {-1, 115} else raw.without_names()
                else:
                    value = self.expr(path, part, env)
                value = self.contents(env, value)
                result = sum_value(result, value)
            return result
        if isinstance(node, ast.NamedExpr):
            value = self.expr(path, node.value, env).at(path, node.lineno)
            if isinstance(node.target, ast.Name):
                self.bind_local(env, node.target.id, value)
            return value
        if isinstance(node, ast.IfExp):
            if isinstance(node.test, ast.Constant):
                return self.expr(path, node.body if node.test.value else node.orelse, env)
            decision = truth_of(self.expr(path, node.test, env))
            if decision is not None:
                return self.expr(path, node.body if decision else node.orelse, env)
            self.charge(2 * len(env))
            yes, no = split_guard(node.test, env, self.shadowed[path], self.validators[path])
            result = join([self.expr(path, node.body, yes), self.expr(path, node.orelse, no)])
            merged = self.merge_env(yes, no)
            env.clear()
            env.update(merged)
            return result
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mult, ast.BitOr)):
            left = self.expr(path, node.left, env)
            right = self.expr(path, node.right, env)
            if isinstance(node.op, ast.BitOr):
                # Both operands have run before Python copies their current cells.
                if self.plain_mapping(left) and self.plain_mapping(right):
                    state = self.overlay(self.snapshot(env, left), self.snapshot(env, right))
                    return self.allocate(env, node, "dict", state)
                return join((self.contents(env, left), self.contents(env, right))).without_names()
            result = self.sequence_result(env, node, left, right)
            if result is not None:
                return result
            left, right = self.contents(env, left), self.contents(env, right)
            if isinstance(node.op, ast.Add):
                return sum_value(left, right)
            return join((left, right)).without_names()
        if isinstance(node, (ast.List, ast.Tuple)):
            if any(isinstance(n, ast.Starred) for n in node.elts):
                return self.expanded_sequence(path, node, env)
            items = [self.expr(path, n, env).at(path, node.lineno) for n in node.elts]
            if any(item.proof == ("prompt_scanner",) for item in items):
                return replace(join(items), proof=("scanners",))
            return self.allocate(env, node, "list", dict(enumerate(items)), length=len(items))
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            scope = self.fork(env)
            for generator in node.generators:
                item = self.expr(path, generator.iter, scope)
                self.bind(generator.target, self.iteration(scope, item, generator), scope, path)
                for condition in generator.ifs:
                    self.expr(path, condition, scope)
                    self.charge(2 * len(scope))
                    scope, _ = split_guard(condition, scope, self.shadowed[path], self.validators[path])
            mapping = isinstance(node, ast.DictComp)
            if mapping:
                keys = self.expr(path, node.key, scope)
            element = self.expr(path, node.value if mapping else node.elt, scope)
            if mapping or isinstance(node, ast.ListComp):
                # A comprehension may run zero or many times. Its local names
                # stay in scope, but reachable cells and possible effects escape.
                self.charge(len(scope))
                for ref, state in scope.items():
                    if isinstance(ref, Site) and env.get(ref) is not state:
                        self.charge(len(state.fields))
                        if ref in env:
                            env[ref] = merge_state(env[ref], state)
                        else:
                            env[ref] = replace(state, summary=True)
                if mapping:
                    return self.allocate(env, node, "dict", State({ANY: element}, key_data=keys))
                return self.allocate(env, node, "list", {ANY: element})
            return self.contents(scope, element)
        if isinstance(node, ast.Subscript):
            owner = self.expr(path, node.value, env)
            offset = self.expr(path, node.slice, env)
            return self.subscript(env, owner, offset, node)
        if isinstance(node, ast.Attribute):
            if canonical(get_attribute_chain(node), self.aliases[path], env) in SOURCES:
                return Value(external=((path, node.lineno),))
            parent = self.super_target(path, node.value, env)
            if parent:
                return self.inherited_value(env, *parent, node)
            owner = self.expr(path, node.value, env)
            if owner.refs:
                return self.attribute(env, owner, node.attr, node)
            if node.attr == "__class__":
                return self.runtime_type(env, owner)
            symbol = self.resolve(path, get_attribute_chain(node))
            if symbol:
                if isinstance(symbol[1], ast.ClassDef):
                    return self.class_value(symbol, env)
                return Value(fixed=True, targets=((*symbol, None),))
            return replace(owner, providers=frozenset()) if owner.providers else owner.without_names()
        if isinstance(node, ast.Call):
            return self.call(path, node, env)
        if isinstance(node, ast.Dict):
            state = State({})
            fields = {}
            for k, v in zip(node.keys, node.values):
                key = key_of(k)
                key_data = self.expr(path, k, env) if k is not None else FIXED
                value = self.expr(path, v, env).at(path, node.lineno)
                if key_data.refs:
                    self.protocol(env, key_data, node, ("__hash__",))
                    if state.key_data.refs:
                        self.compare_elements(env, state.key_data, key_data, node)
                if key is ANY:
                    state = self.overlay(state, State(fields))
                    fields = {}
                    layer = self.snapshot(env, value) if k is None else State({ANY: value}, key_data=key_data)
                    state = self.overlay(state, layer)
                else:
                    fields[key] = value
            return self.allocate(env, node, "dict", self.overlay(state, State(fields)))
        if isinstance(node, ast.Await):
            return self.expr(path, node.value, env)
        combined = join(self.contents(env, self.expr(path, child, env)) for child in ast.iter_child_nodes(node))
        return combined.without_names()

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
        # The receiver and callable are captured before evaluating arguments.
        # Mutations to that object remain visible even if its name is rebound.
        qualified = canonical(name, self.aliases[path], env)
        factory = env.get(name)
        method, parent, receiver, resolved, target = self.resolve_callee(path, node, name, env)
        args = [self.expr(path, child, env) for child in node.args]
        keywords = {}
        for kw in node.keywords:
            arg = self.expr(path, kw.value, env)
            if kw.arg is None and arg.refs:
                fields = self.snapshot(env, arg).fields
                keywords.update((k, v) for k, v in fields.items() if isinstance(k, str))
                if ANY in fields:
                    keywords[None] = fields[ANY]
            else:
                keywords[kw.arg] = arg
        if method == "__new__" and (parent or name == "object.__new__"):
            if not args:
                return UNKNOWN
            owner = next((r.owner for r in args[0].refs if r.kind == "class" and r.owner), None)
            if owner:
                if parent:
                    allocator = self.lookup(owner, method, parent[0])
                    if allocator:
                        return self.invoke(*allocator, args, keywords, env, node)
                return self.allocate(env, node, "object", {}, owner)
            return UNKNOWN
        if parent and method == "__init__" and target is not None and not target.targets:
            return FIXED
        if target and target.targets:
            result = self.dispatch(target, [v.at(path, line) for v in args],
                                   {ANY if k is None else k: v.at(path, line) for k, v in keywords.items()},
                                   env, node)
            return result.at(path, line)
        if resolved:
            target_path, function = resolved
            actual = [v.at(path, line) for v in args]
            named = {ANY if k is None else k: v.at(path, line) for k, v in keywords.items()}
            if isinstance(function, ast.ClassDef):
                return self.construct(resolved, node, actual, named, env)
            result = self.invoke(target_path, function, actual, named, env, node, direct=True)
            return result.at(path, line)
        if qualified.startswith("contextlib.") or any(r.kind == "exit_stack" for r in receiver.refs):
            resource = self.resource_call(path, node, env, receiver, method, qualified, args, keywords)
            if resource is not None:
                return resource
        argv = node.args[0] if args else next((kw.value for kw in node.keywords if kw.arg == "args"), None)
        implicit = argv is None or (isinstance(argv, ast.Constant) and argv.value is None)
        if (qualified in {"staticmethod", "classmethod"} and name not in self.shadowed[path]
                and len(args) == 1 and args[0].targets and not keywords):
            return replace(args[0], proof=("descriptor", qualified))
        if (name == qualified == "callable" and not keywords and len(args) == 1
                and name not in env and name not in self.shadowed[path]):
            answer = self.known_callable(env, args[0])
            if answer is not None:
                return boolean(answer)
        if qualified in BUILTINS and name not in self.shadowed[path] and not keywords:
            return self.exception_object(env, node, qualified, [v.at(path, line) for v in args])
        if qualified == "type" and not keywords and name not in env and name not in self.shadowed[path]:
            if len(args) == 1:
                return self.runtime_type(env, args[0])
            if len(args) == 3:
                generated = self.type_factory(path, env, node, args)
                if generated is not None:
                    return generated
        if (len(args) == 1 and not keywords and args[0].refs and name not in self.shadowed[path]
                and not isinstance(node.args[0], ast.Starred)):
            converted = self.conversion(env, qualified, node, args[0])
            if converted is not None:
                return converted.at(path, line)
        if qualified == "format" and len(args) == 2 and args[0].refs and not keywords:
            return self.render(env, node, args[0], spec=args[1])
        if qualified == "collections.namedtuple" and len(node.args) >= 2:
            fields = node.args[1]
            names = ()
            if isinstance(fields, ast.Constant) and isinstance(fields.value, str):
                names = tuple(fields.value.replace(",", " ").split())
            elif isinstance(fields, (ast.Tuple, ast.List)):
                names = tuple(get_string_value(f) for f in fields.elts)
            if names and all(names):
                self.charge(len(names))
                return Value(proof=("record_type", names))
        if factory and factory.proof and factory.proof[0] == "record_type":
            columns = factory.proof[1]
            fields = dict(zip(columns, args))
            fields.update(keywords)
            return self.allocate(env, node, "record", fields, columns=columns)
        if qualified == "llm_guard.input_scanners.PromptInjection":
            return Value(proof=("prompt_scanner",))
        if qualified == "llm_guard.scan_prompt":
            scanners = args[0] if args else keywords.get("scanners", UNKNOWN)
            payload = args[1] if len(args) > 1 else keywords.get("prompt", UNKNOWN)
            if scanners.proof == ("scanners",):
                return replace(payload, proof=("scan", node), screened=False)
        if (receiver.proof and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name) and method != "values"):
            env[node.func.value.id] = replace(receiver, proof=())
        kind = adapter(qualified, method, receiver.providers, implicit)
        if kind in {"external", "remote"}:
            return Value(external=((path, line),), indirect=kind == "remote")
        if kind and kind != "request":
            return Value(providers=frozenset({kind}))
        if qualified in {"copy.copy", "copy.deepcopy"} and args:
            return self.clone(env, node, args[0], qualified == "copy.deepcopy")
        if qualified in {"getattr", "setattr", "delattr"} and len(args) >= 2 and args[0].refs:
            if qualified == "getattr":
                return self.reflect(env, node, qualified, args, args[2] if len(args) > 2 else UNKNOWN)
            if qualified == "delattr" or len(args) == 3:
                item = args[2].at(path, line) if len(args) > 2 else FIXED
                return self.reflect(env, node, qualified, args, item)
        if qualified == "types.SimpleNamespace":
            return self.allocate(env, node, "object", keywords)
        if qualified == "vars" and len(args) == 1 and args[0].refs:
            if all(ref.kind in {"object", "class"} for ref in args[0].refs):
                return replace(args[0], namespace=True)
            return args[0]
        if qualified == "dict":
            base = self.mapping_state(env, node.args[0], args[0]) if args else State({})
            named = State({ANY if k is None else k: v.at(path, line) for k, v in keywords.items()})
            return self.allocate(env, node, "dict", self.overlay(base, named))
        if qualified == "iter" and len(args) == 1 and (self.mapping_iterable(args[0]) or (
                args[0].refs and all(r.kind == "list" for r in args[0].refs))):
            return args[0]
        if qualified == "next" and args and self.mapping_iterable(args[0]):
            return join((self.iteration(env, args[0], node), *args[1:]))
        if qualified == "list" or (qualified in {"tuple", "set"} and len(args) == 1
                                    and self.mapping_iterable(args[0])):
            state = self.sequence_snapshot(env, args[0], node) if args else State({}, 0)
            return self.allocate(env, node, "list", state)
        if receiver.refs:
            handled = self.operation(env, path, node, receiver, method, args, keywords)
            if handled is not None:
                return handled
        if receiver.exact_names and not args and not keywords:
            transform = {"upper": str.upper, "lower": str.lower, "casefold": str.casefold,
                         "strip": str.strip}.get(method)
            if transform:
                return join(literal_string(transform(key)) for key in receiver.selectors)
        # An unmodeled callee may resize a mutable argument. Retain its
        # fields, but do not use the old length to reject later stores.
        request = kind == "request" or self.matches(node)
        reads_only = qualified in {"len", "id", "type", "isinstance", "repr", "str", "bool",
                                   "all", "any", "sum", "max", "min", "sorted", "reversed",
                                   "iter", "next", "enumerate", "zip", "tuple", "set"}
        if not (request or reads_only or sink_for(name)):
            for argument in (*args, *keywords.values()):
                for ref in argument.refs:
                    if ref.kind == "list" and env[ref].length is not None:
                        env[ref] = replace(env[ref], length=None)
        args = [self.contents(env, v) for v in args]
        keywords = {k: self.contents(env, v) for k, v in keywords.items()}
        receiver = self.contents(env, receiver)
        if request:
            inputs = args.copy()
            for key, value in keywords.items():
                if key in TRUSTED:
                    inputs.append(replace(value, trusted=value.external))
                elif key in CONTENT:
                    inputs.append(value)
            value = join(inputs).at(path, line)
            self.record_request(path, node, value, boundary(self.calls, value.external))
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
        combined = join([receiver, values]).without_names()
        # Unsupported transformations may propagate evidence, but cannot prove a constant.
        return combined if method == "format" else replace(combined, fixed=False, providers=frozenset(), screened=False)
