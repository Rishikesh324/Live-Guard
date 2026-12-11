"""Single-block provenance for values passed to model instructions and messages."""
import ast
from dataclasses import dataclass

from llm_sast.config import USER_INPUT_SOURCES
from llm_sast.utils import get_attribute_chain, get_string_value

INPUT_SOURCES = USER_INPUT_SOURCES | {"os.getenv", "os.environ.get", "os.environ", "request.values.get"}


@dataclass(frozen=True)
class Evidence:
    input: tuple = ()
    instruction: tuple = ()

    def at(self, line):
        def extend(path):
            return (*path, line) if path and path[-1] != line else path
        return Evidence(extend(self.input), extend(self.instruction))


def combine(values):
    first_input = first_instruction = ()
    for value in values:
        first_input = first_input or value.input
        first_instruction = first_instruction or value.instruction
    return Evidence(first_input, first_instruction)


def provenance(node, names):
    if isinstance(node, ast.Name):
        return names.get(node.id, Evidence())
    if isinstance(node, (ast.Call, ast.Attribute)) and get_attribute_chain(node) in INPUT_SOURCES:
        return Evidence((node.lineno,))
    if isinstance(node, ast.IfExp):
        # Only the selected values reach the prompt. A condition can select between fixed choices.
        test = node.test
        if (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.In)
                and isinstance(test.left, ast.Name) and isinstance(node.body, ast.Name)
                and test.left.id == node.body.id and isinstance(test.comparators[0], (ast.Tuple, ast.Set, ast.List))
                and all(isinstance(item, ast.Constant) for item in test.comparators[0].elts)):
            return provenance(node.orelse, names)
        return combine(provenance(part, names) for part in (node.body, node.orelse))
    if isinstance(node, ast.Dict):
        fields = {get_string_value(k): v for k, v in zip(node.keys, node.values)}
    elif isinstance(node, ast.Call) and get_attribute_chain(node.func) == "dict":
        fields = {kw.arg: kw.value for kw in node.keywords}
    else:
        fields = {}
    if "system_instruction" in fields:
        trace = provenance(fields["system_instruction"], names)
        return Evidence(trace.input, trace.input)
    if isinstance(node, ast.Call):
        for kw in node.keywords:
            if kw.arg == "system_instruction":
                trace = provenance(kw.value, names)
                return Evidence(trace.input, trace.input)
    if get_string_value(fields.get("role")) in {"system", "developer"} and "content" in fields:
        value = provenance(fields["content"], names)
        return Evidence(value.input, value.input)
    return combine(provenance(child, names) for child in ast.iter_child_nodes(node))


def model_flows(tree, matches_call):
    """Yield a request line and strongest available trace, with its trust boundary."""
    for block in ast.walk(tree):
        for field in ("body", "orelse", "finalbody"):
            body = getattr(block, field, None)
            if not isinstance(body, list):
                continue
            names = {}
            for statement in body:
                if not isinstance(statement, (ast.Assign, ast.AnnAssign, ast.Expr, ast.Return)):
                    names.clear()
                    continue
                value = statement.value
                if value is None:
                    continue
                for call in ast.walk(value):
                    if not isinstance(call, ast.Call) or not matches_call(call):
                        continue
                    args = list(provenance(arg, names) for arg in call.args)
                    for kw in call.keywords:
                        if kw.arg in {"messages", "contents", "input", "prompt", "message", "tools", "functions", "config"}:
                            args.append(provenance(kw.value, names))
                        if kw.arg in {"system", "system_instruction", "instructions"}:
                            trace = provenance(kw.value, names)
                            args.append(Evidence(trace.input, trace.input))
                    result = combine(args).at(call.lineno)
                    if result.input:
                        yield call.lineno, result.instruction or result.input, bool(result.instruction)
                if isinstance(statement, (ast.Assign, ast.AnnAssign)):
                    result = provenance(value, names).at(statement.lineno)
                    targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                    for target in targets:
                        if isinstance(target, ast.Name):
                            names[target.id] = result
                elif isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute):
                    receiver = value.func.value
                    if isinstance(receiver, ast.Name) and value.func.attr in {"append", "extend"}:
                        addition = combine(provenance(arg, names) for arg in value.args).at(statement.lineno)
                        names[receiver.id] = combine([names.get(receiver.id, Evidence()), addition])
