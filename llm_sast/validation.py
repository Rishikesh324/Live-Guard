"""Structural checks for explicit validation branches.

Keep source evidence. Narrow only the missing-validation diagnostic for a
specific returned value on paths where its own verdict was checked.
"""
import ast
from dataclasses import replace

from llm_sast.values import FIXED, Value


def paired_result(target, value, env):
    if (not value.proof or value.proof[0] != "scan" or
            not isinstance(target, (ast.Tuple, ast.List)) or len(target.elts) != 3 or
            not all(isinstance(n, ast.Name) for n in target.elts)):
        return False
    output, verdict, scores = (n.id for n in target.elts)
    if len({output, verdict, scores}) != 3:
        return False
    token = value.proof[1]
    env[output] = replace(value, proof=("output", token))
    env[verdict] = type(value)(proof=("verdict", token, output))
    env[scores] = type(value)()
    return True


def passing_verdict(test, env, shadowed):
    """Recognize all(flags.values()) and any(not ok for ok in flags.values())."""
    if not (isinstance(test, ast.Call) and isinstance(test.func, ast.Name)
            and test.func.id not in shadowed and len(test.args) == 1 and not test.keywords and test.func.id not in env):
        return None
    flags = test.args[0]
    positive = test.func.id == "all"
    if test.func.id == "any" and isinstance(flags, ast.GeneratorExp) and len(flags.generators) == 1:
        gen = flags.generators[0]
        if (gen.ifs or gen.is_async or not isinstance(gen.target, ast.Name)
                or not isinstance(flags.elt, ast.UnaryOp) or not isinstance(flags.elt.op, ast.Not)
                or not isinstance(flags.elt.operand, ast.Name) or flags.elt.operand.id != gen.target.id):
            return None
        flags = gen.iter
    elif not positive:
        return None
    if not (isinstance(flags, ast.Call) and not flags.args and not flags.keywords
            and isinstance(flags.func, ast.Attribute) and flags.func.attr == "values"
            and isinstance(flags.func.value, ast.Name)):
        return None
    verdict = env.get(flags.func.value.id)
    if not verdict or not verdict.proof or verdict.proof[0] != "verdict":
        return None
    _, token, name = verdict.proof
    if name in env and env[name].proof == ("output", token):
        return name, positive
    return None

def literal_guard(test):
    """Which outcome restricts a single name to literal choices?"""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        inner = literal_guard(test.operand)
        return (inner[0], not inner[1]) if inner else None
    if isinstance(test, ast.BoolOp):
        # Every way to pass an OR (or fail an AND) must constrain the same name.
        first = literal_guard(test.values[0])
        if first and first[1] == isinstance(test.op, ast.Or) and all(
                literal_guard(t) == first for t in test.values[1:]):
            return first
        return None
    if not isinstance(test, ast.Compare) or len(test.ops) != 1:
        return None
    left, right, op = test.left, test.comparators[0], test.ops[0]
    if isinstance(left, ast.Constant) and isinstance(right, ast.Name):
        if not isinstance(op, (ast.Eq, ast.NotEq, ast.Is, ast.IsNot)):
            return None
        left, right = right, left
    if not isinstance(left, ast.Name):
        return None
    if isinstance(op, (ast.In, ast.NotIn)) and isinstance(right, (ast.Tuple, ast.Set, ast.List)):
        if right.elts and all(isinstance(v, ast.Constant) for v in right.elts):
            return left.id, isinstance(op, ast.In)
    if isinstance(right, ast.Constant):
        if isinstance(op, (ast.Eq, ast.NotEq)):
            return left.id, isinstance(op, ast.Eq)
        if isinstance(op, (ast.Is, ast.IsNot)) and right.value is None:
            return left.id, isinstance(op, ast.Is)
    return None


def validator_summary(function):
    """Recognize narrow, synchronous predicates and validators that raise on rejection."""
    if not isinstance(function, ast.FunctionDef) or function.decorator_list:
        return None
    args = function.args
    params = [*args.posonlyargs, *args.args, *args.kwonlyargs]
    if len(params) != 1 or args.vararg or args.kwarg:
        return None
    body = function.body
    if ast.get_docstring(function, clean=False) is not None:
        body = body[1:]
    if not body:
        return None
    first = body[0]
    if len(body) == 1 and isinstance(first, ast.Return):
        result = literal_guard(first.value)
        mode = "predicate"
    elif (len(body) == 1 and isinstance(first, ast.If) and not first.orelse
          and len(first.body) == 1 and isinstance(first.body[0], ast.Raise)
          and not any(isinstance(n, (ast.Yield, ast.YieldFrom)) for n in ast.walk(first.body[0]))):
        result = literal_guard(first.test)
        mode = "require"
    else:
        return None
    if not result or result[0] != params[0].arg or (mode == "require" and result[1]):
        return None
    return mode, result[1], params[0].arg, not args.kwonlyargs, not args.posonlyargs


def validators(tree):
    """Exclude ambiguous definitions and imports that can replace a predicate."""
    known, ambiguous = {}, set()
    for stmt in tree.body:
        if isinstance(stmt, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if stmt.name in known:
                ambiguous.add(stmt.name)
            known[stmt.name] = validator_summary(stmt)
        elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
            for item in stmt.names:
                if item.name == "*":
                    ambiguous.update(known)
                else:
                    ambiguous.add(item.asname or item.name.split(".")[0])
    candidates = {name: entry for name, entry in known.items() if entry and name not in ambiguous}
    if candidates:
        # A conditional definition, a local import or a global rebinding may
        # hide the apparent helper even when it has no current value in env.
        top = set(tree.body)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef)) and node not in top:
                candidates.pop(node.name, None)
            elif isinstance(node, ast.alias):
                candidates.pop(node.asname or node.name.split(".")[0], None)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                candidates.pop(node.id, None)
    return candidates


def checked_call(node, env, guards, mode):
    if not (guards and isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id not in env and node.func.id in guards):
        return None
    kind, positive, parameter, positional, keyword = guards[node.func.id]
    if kind != mode:
        return None
    if positional and len(node.args) == 1 and not node.keywords:
        arg = node.args[0]
    elif (keyword and not node.args and len(node.keywords) == 1
          and node.keywords[0].arg == parameter):
        arg = node.keywords[0].value
    else:
        return None
    if isinstance(arg, ast.Name):
        return arg.id, positive
    return None


LINKS = "$validation_links"
MAX_LINKS = 16


def scalar(value):
    return (value is not None and value.external and not
            (value.refs or value.uncertain or value.targets or value.output
             or value.trusted or value.proof or value.providers))


def links(env):
    """Facts hold only for the exact two bindings observed at assignment."""
    if LINKS in env:
        for left, right, first, second, polarity in env[LINKS].proof:
            if env.get(left) is first and env.get(right) is second:
                yield left, right, first, second, polarity


def remember_assignment(env, target, expr, guards):
    """Keep direct scalar copies and Boolean verdicts out of propagated value traces."""
    if not isinstance(target, ast.Name):
        return
    if isinstance(expr, ast.Name):
        right, polarity = expr.id, None
    else:
        decision = checked_call(expr, env, guards, "predicate")
        if not decision:
            return
        right, polarity = decision
    left = target.id
    if left == right or not scalar(env.get(right)) or not scalar(env.get(left)):
        return
    retained = [link for link in links(env) if left not in link[:2]]
    retained.append((left, right, env[left], env[right], polarity))
    env[LINKS] = Value(proof=tuple(retained[-MAX_LINKS:]))


def checked_branch(test, env, guards):
    """A Boolean wrapper can invert the accepted outcome of a known predicate."""
    if isinstance(test, ast.Name):
        for left, right, _, _, positive in links(env):
            if left == test.id and positive is not None:
                return right, positive
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        inner = checked_branch(test.operand, env, guards)
        return (inner[0], not inner[1]) if inner else None
    if (isinstance(test, ast.Compare) and len(test.ops) == 1
            and isinstance(test.ops[0], (ast.Eq, ast.NotEq, ast.Is, ast.IsNot))):
        left, right = test.left, test.comparators[0]
        if isinstance(left, ast.Constant):
            left, right = right, left
        if isinstance(right, ast.Constant) and isinstance(right.value, bool):
            check = checked_call(left, env, guards, "predicate")
            if check:
                same = isinstance(test.ops[0], (ast.Eq, ast.Is)) == right.value
                return check[0], check[1] == same
    return checked_call(test, env, guards, "predicate") or literal_guard(test)


def restrict_scalar(env, name):
    """Do not infer scalar equality for references with overloaded comparisons."""
    if not scalar(env.get(name)):
        return
    copies = set()
    for left, right, _, _, polarity in links(env):
        if polarity is None and name in (left, right):
            copies.add(right if name == left else left)
    env[name] = FIXED
    for copy in copies:
        env[copy] = FIXED
