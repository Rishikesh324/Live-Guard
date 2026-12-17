"""Local checks for Python database calls and tool-enabled agents."""
import ast
import re

from llm_sast.utils import get_attribute_chain, indexed_nodes


def sqlite_fix(source, call, query):
    """Bind one simple comparison value. Leave identifiers and SQL fragments for review."""
    if len(call.args) != 1 or call.keywords or len(query.values) not in (2, 3):
        return None
    before, value = query.values[:2]
    after = query.values[2] if len(query.values) == 3 else ast.Constant(value="")
    if not (isinstance(before, ast.Constant) and isinstance(after, ast.Constant)
            and isinstance(value, ast.FormattedValue)):
        return None
    if value.conversion != -1 or value.format_spec is not None:
        return None
    prefix, suffix = before.value, after.value
    if prefix.endswith("'") and suffix.startswith("'"):
        prefix, suffix = prefix[:-1], suffix[1:]
    if not re.search(r"\bWHERE\s+[\w.]+\s*=\s*$", prefix, re.I):
        return None
    if suffix.strip() not in ("", ";"):
        return None
    if any(mark in prefix for mark in ("'", '"', "?", "--", "/*")):
        return None
    sql = prefix + "?" + suffix
    replacement = f"{sql!r}, ({ast.unparse(value.value)},)"
    rows = source.encode().split(b"\n")
    rows[query.lineno-1:query.end_lineno] = [
        rows[query.lineno-1][:query.col_offset] + replacement.encode()
        + rows[query.end_lineno-1][query.end_col_offset:]]
    updated = b"\n".join(rows).decode()
    try:
        ast.parse(updated)
    except SyntaxError:
        return None
    return dict(code=updated, preview="Bind the value as a SQLite parameter. Confirm this cursor uses SQLite.")


def database_findings(tree, source, patch_limit=8):
    sqlite = any(isinstance(n, ast.Import) and any(a.name == "sqlite3" for a in n.names)
                 or isinstance(n, ast.ImportFrom) and n.module == "sqlite3" for n in indexed_nodes(tree))
    for call in indexed_nodes(tree):
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                and call.func.attr == "execute" and call.args):
            continue
        query = call.args[0]
        if not isinstance(query, ast.JoinedStr) or not any(isinstance(v, ast.FormattedValue) for v in query.values):
            continue
        first = query.values[0]
        if not isinstance(first, ast.Constant) or not re.match(r"\s*(SELECT|UPDATE|DELETE|INSERT|WITH)\b", first.value, re.I):
            continue
        patch = None
        if sqlite and patch_limit > 0:
            patch_limit -= 1
            patch = sqlite_fix(source, call, query)
        yield dict(rule="SQL-001", line=call.lineno, severity="HIGH", title="Interpolated SQL",
                   detail="Python inserts a value into the SQL text before the database parses it.",
                   advice="Bind values using the database driver's parameters. Allowlist dynamic identifiers. Check access to the requested records separately.",
                   patch=patch)


def agent_findings(tree):
    """Follow chat input through assignments, conditional input and context managers."""
    imports = [n for n in indexed_nodes(tree) if isinstance(n, ast.ImportFrom)]
    factories = {a.asname or a.name for n in imports if (n.module or "").startswith("langchain")
                 for a in n.names if a.name in {"AgentExecutor", "initialize_agent", "create_agent"}}
    if not factories:
        return
    streamlit = {a.asname or a.name for n in indexed_nodes(tree) if isinstance(n, ast.Import)
                 for a in n.names if a.name == "streamlit"}

    def trace(expression, inputs):
        for part in ast.walk(expression):
            if isinstance(part, ast.Name) and part.id in inputs:
                return inputs[part.id]
            if isinstance(part, ast.Call):
                name = get_attribute_chain(part.func)
                if name == "input" or name in {alias + ".chat_input" for alias in streamlit}:
                    return [part.lineno]
        return []

    def walk(body, inputs, agents):
        for statement in body:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                yield from walk(statement.body, {}, set())
                continue
            if isinstance(statement, ast.If):
                branch = inputs.copy()
                if isinstance(statement.test, ast.NamedExpr):
                    branch[statement.test.target.id] = trace(statement.test.value, inputs)
                yield from walk(statement.body, branch, agents.copy())
                yield from walk(statement.orelse, inputs.copy(), agents.copy())
                continue
            if isinstance(statement, (ast.With, ast.AsyncWith)):
                yield from walk(statement.body, inputs, agents)
                continue
            if not isinstance(statement, (ast.Assign, ast.AnnAssign, ast.Expr, ast.Return)) or statement.value is None:
                continue
            for call in ast.walk(statement.value):
                if not isinstance(call, ast.Call):
                    continue
                name = get_attribute_chain(call.func).split(".")
                if name[0] not in agents or name[1:] not in ([], ["invoke"], ["ainvoke"], ["run"]):
                    continue
                arguments = list(call.args) + [kw.value for kw in call.keywords if kw.arg in {"input", "inputs", "messages"}]
                for argument in arguments:
                    path = trace(argument, inputs)
                    if path:
                        yield dict(rule="AGENT-001", line=call.lineno, severity="REVIEW",
                                   title="Chat input reaches an agent", flow=list(dict.fromkeys(path + [call.lineno])),
                                   detail="A user message reaches an agent that may choose tools and arguments.",
                                   advice="Check authorization inside each tool. Derive account identity from the authenticated session and validate requested operations independently of model output.",
                                   patch=None)
                        break
            targets = statement.targets if isinstance(statement, ast.Assign) else [getattr(statement, "target", None)]
            path = trace(statement.value, inputs)
            factory = get_attribute_chain(statement.value.func).split(".")[0] if isinstance(statement.value, ast.Call) else ""
            for target in targets:
                if isinstance(target, ast.Name):
                    inputs[target.id] = path + [statement.lineno] if path else []
                    agents.discard(target.id)
                    if factory in factories:
                        agents.add(target.id)

    yield from walk(tree.body, {}, set())
