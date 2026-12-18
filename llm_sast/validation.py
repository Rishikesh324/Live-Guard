"""Structural checks for explicit validation branches.

Keep source evidence. Narrow only the missing-validation diagnostic for a
specific returned value on paths where its own verdict was checked.
"""
import ast
from dataclasses import replace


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
