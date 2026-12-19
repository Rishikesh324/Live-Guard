"""Bounded Python control-flow graphs. Only the analysis layer evaluates expressions."""
import ast
from collections import Counter
from dataclasses import dataclass, replace

DROP, NORMAL, RETURN, RAISED = -1, -2, -3, -4
MAX_GRAPH_NODES = 8192
MAX_EXACT_TRIPS = 8
MAX_EXTRA_LOOP_NODES = 512
STRUCTURED = (ast.If, ast.While, ast.For, ast.AsyncFor, ast.Try, ast.TryStar,
              ast.With, ast.AsyncWith, ast.Match, ast.Assert)


class LimitReached(Exception):
    pass


@dataclass(frozen=True, slots=True)
class Targets:
    raised: int = RAISED
    returned: int = RETURN
    broken: int = DROP
    continued: int = DROP


@dataclass(slots=True)
class Node:
    kind: str
    syntax: ast.AST
    successors: tuple[int, ...]
    exception: int = DROP
    loop_mode: str = ""
    trip: tuple[ast.For, int] | None = None


def literal_trips(expr):
    """Return a constant-space progression of positions or builtin range values."""
    if isinstance(expr, (ast.List, ast.Tuple)):
        if not any(isinstance(n, ast.Starred) for n in expr.elts):
            return range(len(expr.elts))
    if (not isinstance(expr, ast.Call) or not isinstance(expr.func, ast.Name)
            or expr.func.id != "range" or expr.keywords or not 1 <= len(expr.args) <= 3):
        return None
    arguments = []
    for node in expr.args:
        negative = isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub)
        literal = node.operand if negative else node
        if (not isinstance(literal, ast.Constant) or type(literal.value) is not int
                or literal.value.bit_length() > 64):
            return None
        arguments.append(-literal.value if negative else literal.value)
    if len(arguments) == 3 and not arguments[-1]:
        return None
    return range(*arguments)


def literal_match(pattern, subject):
    """Prove structural success only from container syntax, before any alias can mutate it."""
    if isinstance(pattern, ast.MatchAs):
        return pattern.pattern is None or literal_match(pattern.pattern, subject)
    if isinstance(pattern, ast.MatchSequence) and isinstance(subject, (ast.List, ast.Tuple)):
        parts = pattern.patterns
        values = subject.elts
        star = next((i for i, item in enumerate(parts) if isinstance(item, ast.MatchStar)), None)
        if star is None and len(parts) != len(values):
            return False
        if len(values) < len(parts) - 1 or any(isinstance(item, ast.Starred) for item in values):
            return False
        for i, part in enumerate(parts):
            if i != star:
                index = i if star is None or i < star else i - len(parts)
                if not literal_match(part, values[index]):
                    return False
        return True
    if isinstance(pattern, ast.MatchMapping) and isinstance(subject, ast.Dict):
        if len(subject.keys) > 32 or len(pattern.keys) > 32:
            return False
        # A dynamic key or unpacking can replace an earlier entry.
        if not all(isinstance(k, ast.Constant) and type(k.value) in (str, bytes, int)
                   for k in (*subject.keys, *pattern.keys)):
            return False
        entries = {k.value: v for k, v in zip(subject.keys, subject.values, strict=True)}
        return all(k.value in entries and literal_match(part, entries[k.value])
                   for k, part in zip(pattern.keys, pattern.patterns, strict=True))
    return False


def may_raise(node):
    """Model potential exceptions at operations, before assigning their result."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return bool(node.decorator_list)
    if isinstance(node, (ast.Import, ast.ImportFrom, ast.Delete, ast.AugAssign)):
        return True
    return any(isinstance(n, (ast.Call, ast.Await, ast.Subscript, ast.Attribute,
                              ast.BinOp, ast.Compare, ast.YieldFrom, ast.UnaryOp))
               for n in ast.walk(node))


class Graph:
    """Build backwards from continuations. Cycles use explicit loop headers."""

    def __init__(self, body, *, specialize=False):
        self.nodes = []
        self.specialize = specialize
        self.extra_nodes = MAX_EXTRA_LOOP_NODES
        # Folded branches and jumps also consume work. Nested cleanup paths
        # can revisit syntax many times without emitting a single graph node.
        self.remaining = 4 * MAX_GRAPH_NODES
        self.entry = self.suite(body, NORMAL, Targets())
        incoming = Counter([self.entry])
        for node in self.nodes:
            incoming.update(node.successors)
            incoming[node.exception] += 1
        self.joins = {i for i, count in incoming.items() if count > 1}

    def add(self, kind, syntax, *edges, trap=DROP):
        if len(self.nodes) >= MAX_GRAPH_NODES:
            raise LimitReached
        self.nodes.append(Node(kind, syntax, edges, trap))
        return len(self.nodes) - 1

    def suite(self, body, after, exits):
        self.remaining -= len(body)
        if self.remaining < 0:
            raise LimitReached
        for statement in reversed(body):
            after = self.statement(statement, after, exits)
        return after

    def condition(self, test, yes, no, trap, *, repeated=False):
        self.remaining -= 1
        if self.remaining < 0:
            raise LimitReached
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self.condition(test.operand, no, yes, trap, repeated=repeated)
        if isinstance(test, ast.BoolOp):
            entry = self.condition(test.values[-1], yes, no, trap, repeated=repeated)
            for value in reversed(test.values[:-1]):
                arms = (entry, no) if isinstance(test.op, ast.And) else (yes, entry)
                entry = self.condition(value, *arms, trap, repeated=repeated)
            return entry
        if isinstance(test, ast.Constant):
            return yes if test.value else no
        index = self.add("test", test, yes, no, trap=trap if trap >= 0 and may_raise(test) else DROP)
        if repeated:
            self.nodes[index].loop_mode = "header"
        return index

    def statement(self, stmt, after, exits):
        trap = exits.raised
        if isinstance(stmt, ast.Break):
            return exits.broken
        if isinstance(stmt, ast.Continue):
            return exits.continued
        if isinstance(stmt, ast.Raise):
            return self.add("raise", stmt, trap)
        if isinstance(stmt, ast.Return):
            return self.add("return", stmt, exits.returned,
                            trap=trap if trap >= 0 and may_raise(stmt) else DROP)
        if isinstance(stmt, ast.Assert):
            # Optimized Python can omit assertions. Never rely on an assert
            # alone to narrow a security-sensitive value on all paths.
            checked = self.condition(stmt.test, after, trap, trap)
            return self.add("dispatch", stmt, after, checked)
        if isinstance(stmt, ast.If):
            return self.condition(stmt.test, self.suite(stmt.body, after, exits),
                                  self.suite(stmt.orelse, after, exits), trap)
        if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            exhausted = self.suite(stmt.orelse, after, exits)
            head = self.add("jump", stmt)
            loop = replace(exits, broken=after, continued=head)
            body = self.suite(stmt.body, head, loop)
            if isinstance(stmt, ast.While):
                self.nodes[head].successors = (self.condition(stmt.test, body, exhausted, trap, repeated=True),)
                return head
            binding = self.add("bind", stmt, body)
            self.nodes[head] = Node("iterate", stmt, (binding, exhausted), trap)
            if self.specialize and isinstance(stmt, ast.For):
                trips = literal_trips(stmt.iter)
                if trips is not None:
                    return self.counted(stmt, head, binding, exhausted, trap, trips)
            return self.add("iterator", stmt, head, trap=trap)
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            return self.managed(stmt, after, exits)
        if isinstance(stmt, (ast.Try, ast.TryStar)):
            return self.protected(stmt, after, exits)
        if isinstance(stmt, ast.Match):
            following = after
            for case in reversed(stmt.cases):
                body = self.suite(case.body, after, exits)
                if case.guard:
                    body = self.condition(case.guard, body, following, trap)
                unconditional = isinstance(case.pattern, ast.MatchAs) and case.pattern.pattern is None
                if self.specialize and case is stmt.cases[0]:
                    # A preceding guard could have mutated the subject.
                    unconditional |= literal_match(case.pattern, stmt.subject)
                arms = (body,) if unconditional else (body, following)
                following = self.add("pattern", case.pattern, *arms)
            return self.add("subject", stmt, following, trap=trap)
        return self.add("statement", stmt, after,
                        trap=trap if trap >= 0 and may_raise(stmt) else DROP)

    def managed(self, stmt, after, exits):
        """A successful entry installs cleanup for all subsequent exits."""
        starts = []
        normal = after
        for item in stmt.items:
            trap = exits.raised
            failure = self.add("exception_exit", item, trap, normal, trap=trap)
            starts.append((item, trap, failure))
            normal = self.add("exit", item, normal, trap=trap)
            exits = Targets(failure, *(self.add("exit", item, edge, trap=trap)
                                       if edge != DROP else DROP for edge in (
                                           exits.returned, exits.broken, exits.continued)))
        entry = self.suite(stmt.body, normal, exits)
        for item, trap, failure in reversed(starts):
            if item.optional_vars:
                entry = self.add("with_bind", item, entry,
                                 trap=failure if may_raise(item.optional_vars) else DROP)
            kind = "aenter" if isinstance(stmt, ast.AsyncWith) else "enter"
            entry = self.add(kind, item, entry, trap=trap)
        return entry

    def counted(self, stmt, head, binding, exhausted, trap, trips):
        """Keep the ordinary loop for shadowed range calls and unknown iterators."""
        entry = exhausted
        mode = "empty"
        if trips:
            # A guaranteed first iteration can skip the initial exhaustion edge.
            # Only a back edge can reach exhaustion after that.
            entry, mode = binding, "first"
            width = binding - head
            count = len(trips[:MAX_EXACT_TRIPS + 1])
            cost = width * count + 1
            if (count <= MAX_EXACT_TRIPS and cost <= self.extra_nodes
                    and len(self.nodes) + cost + 1 <= MAX_GRAPH_NODES
                    and not any(n.kind in {"iterator", "jump"} for n in self.nodes[head + 1:binding])):
                self.extra_nodes -= cost
                entry = self.add("exhausted", stmt, exhausted)
                mode = "exact"
                # Clone bounded graph instructions, never syntax. Continuing
                # advances to the next copy. Break/return/raise keep their exits.
                for position in reversed(trips):
                    shift = len(self.nodes) - head - 1

                    def redirect(edge):
                        if edge == head:
                            return entry
                        if head < edge <= binding:
                            return edge + shift
                        return edge

                    for index in range(head + 1, binding + 1):
                        node = self.nodes[index]
                        successors = tuple(redirect(edge) for edge in node.successors)
                        self.nodes.append(replace(node, successors=successors, exception=redirect(node.exception),
                                                  trip=(stmt, position)))
                    entry = binding + shift
        start = self.add("iterator", stmt, head, entry, trap=trap)
        self.nodes[start].loop_mode = mode
        return start

    def protected(self, stmt, after, exits):
        # Keep distinct pending destinations through cleanup. A new return, raise
        # or loop exit inside finally replaces the previous continuation.
        cleanup = {}

        def through(destination):
            if not stmt.finalbody:
                return destination
            if destination not in cleanup:
                cleanup[destination] = self.suite(stmt.finalbody, destination, exits)
            return cleanup[destination]

        def restore(scope, destinations):
            return Targets(*(self.add("leave", scope, edge) for edge in (
                destinations.raised, destinations.returned, destinations.broken, destinations.continued)))

        normal = through(after)
        failure = exits.raised
        if stmt.finalbody:
            # A caught exception inside finally must not replace the one
            # pending on entry. Only a jump out of the cleanup supersedes it.
            resume = self.add("resume", stmt, failure)
            final = self.suite(stmt.finalbody, resume, restore(stmt, exits))
            failure = self.add("handler", stmt, final)
        routed = Targets(failure, through(exits.returned), through(exits.broken), through(exits.continued))
        success = self.suite(stmt.orelse, normal, routed)
        handlers = []
        for handler in stmt.handlers:
            # Python removes the alias and restores the outer exception on
            # every way out of a handler, including a break or a new raise.
            leave = self.add("leave", handler, normal)
            entry = self.suite(handler.body, leave, restore(handler, routed))
            handlers.append(self.add("handler", handler, entry))
        if not handlers:
            failure = routed.raised
        else:
            if all(h.type is not None for h in stmt.handlers):
                handlers.append(routed.raised)
            failure = self.add("catch", stmt, *handlers)
        return self.suite(stmt.body, success, replace(routed, raised=failure))


def evaluated_expressions(node):
    """Parts executed at this instruction, excluding nested suites."""
    stmt = node.syntax
    if node.kind == "iterator":
        yield stmt.iter
    elif node.kind in {"enter", "aenter"}:
        yield stmt.context_expr
    elif node.kind == "subject":
        yield stmt.subject
    elif node.kind in {"test", "return", "raise", "statement"} and not isinstance(
            stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        yield stmt


def repeated_call(loop, matches):
    """Check whether an executed call and this header share a cycle.

    Isolate the loop so a break followed by an outer loop's back edge cannot
    make a one-shot inner request look like an unbounded inner loop.
    """
    graph = Graph([loop])
    predecessors = {}
    reachable = set()
    stack = [graph.entry]
    while stack:
        current = stack.pop()
        if current in reachable:
            continue
        reachable.add(current)
        node = graph.nodes[current]
        for target in (*node.successors, node.exception):
            if target >= 0:
                predecessors.setdefault(target, []).append(current)
                stack.append(target)

    # Reverse reachability from the header within the forward-reachable graph.
    stack = [graph.entry]
    while stack:
        current = stack.pop()
        if current not in reachable:
            continue
        reachable.remove(current)
        stack.extend(predecessors.get(current, ()))
        for expr in evaluated_expressions(graph.nodes[current]):
            pending = [expr]
            while pending:
                child = pending.pop()
                if isinstance(child, ast.Call) and matches(child):
                    return True
                if not isinstance(child, (ast.Lambda, ast.GeneratorExp)):
                    pending.extend(ast.iter_child_nodes(child))
    return False
