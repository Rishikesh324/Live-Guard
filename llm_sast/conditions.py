"""Decide only comparisons and truth values supported by bounded scalar facts."""
import ast
import operator

from llm_sast.values import Value, join

MISSING = object()
OPERATORS = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt,
             ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge}


def scalar(value):
    if not value.fixed or value.uncertain or value.refs or value.external or value.output:
        return MISSING
    if value.proof and value.proof[0] in {"integer", "boolean", "none"}:
        return value.proof[1]
    if value.exact_names and len(value.selectors) == 1:
        return value.selectors[0]
    return MISSING


def boolean(truth):
    return Value(fixed=True, proof=("boolean", truth))


def truth_of(value):
    item = scalar(value)
    return None if item is MISSING else bool(item)


def comparison_result(left, op, right):
    if isinstance(op, (ast.Is, ast.IsNot)):
        # Only unbound, undecorated function identities are stable. Repeated
        # descriptor access, lambda evaluation and closure creation are not.
        def plain(value):
            if value.external or value.output or value.uncertain or value.refs or len(value.targets) != 1:
                return None
            _, fn, ref = value.targets[0]
            if (ref is None and isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and not fn.decorator_list and fn.name != "<lambda>"):
                return fn
            return None
        a, b = plain(left), plain(right)
        if a is not None and b is not None:
            return (a is b) == isinstance(op, ast.Is)
    a, b = scalar(left), scalar(right)
    if a is MISSING or b is MISSING:
        return None
    if isinstance(op, (ast.Is, ast.IsNot)) and (a is None or b is None or type(a) is bool or type(b) is bool):
        return (a is b) == isinstance(op, ast.Is)
    compare = OPERATORS.get(type(op))
    if compare is None:
        return None
    try:
        return compare(a, b)
    except TypeError:
        return None


def literal_case(pattern, value):
    actual = scalar(value)
    if actual is MISSING:
        return None
    if isinstance(pattern, ast.MatchSingleton):
        return actual is pattern.value
    if isinstance(pattern, ast.MatchValue) and isinstance(pattern.value, ast.Constant):
        return actual == pattern.value.value
    return None


class Conditions:
    def known_callable(self, env, value):
        if value.uncertain or value.external or value.output:
            return None
        if value.targets and not value.refs:
            return True
        if not value.refs or value.targets:
            return None
        answers = set()
        for ref in value.refs:
            if ref.kind != "object" or not ref.owner:
                return None
            order = self.hierarchy(ref.owner)
            for path, cls in order:
                if cls.decorator_list or cls.keywords:
                    return None
                for base in cls.bases:
                    if not isinstance(base, ast.Name) or self.resolve(path, base.id) not in order:
                        return None
            overrides = []
            member = self.lookup(ref.owner, "__call__", env=env, overrides=overrides)
            if overrides:
                return None
            answers.add(bool(member))
        return answers.pop() if len(answers) == 1 else None

    def short_circuit(self, path, node, env):
        """Preserve both the value and the heap of each possible stopping point."""
        stop = isinstance(node.op, ast.Or)
        states = None
        outcomes = []
        for index, part in enumerate(node.values):
            value = self.expr(path, part, env)
            if self.halted is part:
                if states is None:
                    self.halted = node
                    return value
                self.halted = None
                break
            decision = truth_of(value)
            if index == len(node.values) - 1 or decision == stop:
                outcomes.append(value)
                if states is None:
                    return value
                states = self.merge_env(states, env)
                break
            if decision is None:
                outcomes.append(value)
                states = self.fork(env) if states is None else self.merge_env(states, env)
        env.clear()
        env.update(states)
        return join(outcomes) if len(outcomes) > 1 else outcomes[0]
