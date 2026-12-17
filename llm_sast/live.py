"""In-memory diagnostics shared by editor integrations."""
import ast
import re

from llm_sast.owasp import OWASPCategory

from llm_sast.rules import _is_llm_api_call
from llm_sast.detector import detect
from llm_sast.parser import parse_source
from llm_sast.utils import get_attribute_chain, indexed_nodes
from llm_sast.integrations import agent_findings, database_findings

# Only offer replacements where we can identify a single literal credential.
def key_patch(tree, source, line):
    candidates = []
    for node in indexed_nodes(tree):
        # Avoid inserting os.environ when an existing binding could intercept it.
        if ((isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and node.id == "os")
                or (isinstance(node, ast.arg) and node.arg == "os")
                or (isinstance(node, ast.alias) and node.asname == "os")
                or (isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "os")):
            return None
        if getattr(node, "lineno", None) != line:
            continue
        if isinstance(node, ast.AnnAssign) or (isinstance(node, ast.Assign) and len(node.targets) == 1):
            target = node.target if isinstance(node, ast.AnnAssign) else node.targets[0]
            if not isinstance(target, ast.Name):
                continue
            name = target.id.upper()
            if name.endswith("API_KEY"):
                candidates.append((node.value, name))
        if isinstance(node, ast.Call):
            provider = get_attribute_chain(node.func).split(".")[-1]
            env = {"OpenAI": "OPENAI_API_KEY", "Anthropic": "ANTHROPIC_API_KEY",
                   "Client": "GEMINI_API_KEY"}.get(provider, "API_KEY")
            candidates.extend((kw.value, env) for kw in node.keywords if kw.arg == "api_key")
    if len(candidates) != 1:
        return None
    value, name = candidates[0]
    if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
        return None
    if not re.fullmatch("[A-Z_][A-Z_0-9]*", name):
        return None
    lines = source.encode().split(b"\n")
    lines[value.lineno-1:value.end_lineno] = [
        lines[value.lineno-1][:value.col_offset] + f'os.environ["{name}"]'.encode()
        + lines[value.end_lineno-1][value.end_col_offset:]]
    if not any(isinstance(n, ast.Import) and any(a.name == "os" and not a.asname
               for a in n.names) for n in tree.body):
        first = tree.body[0]
        pos = first.lineno - 1
        if isinstance(first, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and first.decorator_list:
            pos = first.decorator_list[0].lineno - 1
        if ast.get_docstring(tree) is not None:
            pos = first.end_lineno
        for n in tree.body:
            if isinstance(n, ast.ImportFrom) and n.module == "__future__":
                pos = n.end_lineno
        lines.insert(pos, b"import os")
    updated = b"\n".join(lines).decode()
    try:
        ast.parse(updated)
    except SyntaxError:
        return None
    return {"code": updated, "preview": f'Use os.environ["{name}"] and import os. Set {name} before running. Rotate any exposed key.'}


def prompt_paths(result):
    for _, path in result.review_paths:
        if path:
            line = path[-1]
            yield dict(line=line, title="External input reaches a model request",
                       severity="REVIEW", patch=None, flow=list(path), rule="FLOW",
                       detail="Follow lines " + " \u2192 ".join(map(str, path)) + ". Review the boundary around user content.",
                       advice="Keep trusted instructions separate and check permissions in each tool.")


def token_patch(tree, source, line):
    calls = [node for node in indexed_nodes(tree) if isinstance(node, ast.Call)
             and node.lineno == line and _is_llm_api_call(node)]
    if len(calls) != 1:
        return None
    call = calls[0]
    method = get_attribute_chain(call.func)
    if method.endswith((".messages.create", ".messages.stream")):
        parameter = "max_tokens"
    elif method.endswith((".responses.create", ".responses.stream")):
        parameter = "max_output_tokens"
    elif method.endswith(".chat.completions.create"):
        parameter = "max_completion_tokens"
    else:
        return None
    if any(k.arg in (None, "max_tokens", "max_completion_tokens", "max_output_tokens") for k in call.keywords):
        return None
    if call.args or not call.keywords:
        return None
    first = call.keywords[0]
    lines = source.encode().split(b"\n")
    row = lines[first.lineno-1]
    lines[first.lineno-1] = row[:first.col_offset] + f"{parameter}=512, ".encode() + row[first.col_offset:]
    updated = b"\n".join(lines).decode()
    try:
        ast.parse(updated)
    except SyntaxError:
        return None
    return {"code": updated,
            "preview": f"Set {parameter}=512. Check model support and adjust the limit to your budget."}


MAX_DIAGNOSTICS = 500
MAX_PREVIEWS = 8


def analyze(source):
    parsed = parse_source(source)
    if parsed.pending:
        return {"pending": parsed.pending, "items": []}
    if not parsed.success:
        return {"error": parsed.error, "items": []}
    tree = parsed.tree
    result = detect([parsed])
    items = []
    try:
        items.extend(prompt_paths(result))
        items.extend(agent_findings(tree))
        items.extend(database_findings(tree, source, MAX_PREVIEWS))
    except (ValueError, RecursionError, OverflowError):
        result.errors.append(("", "Supplementary checks incomplete"))
    attempts = MAX_PREVIEWS - sum(bool(item["patch"]) for item in items)
    for finding in result.findings:
        line = finding.line_number
        patch = None
        if attempts and finding.rule_id == "LLM-SEC-001":
            attempts -= 1
            patch = key_patch(tree, source, line)
        elif attempts and finding.rule_id == "LLM-SEC-009" and "without max_tokens" in finding.description:
            attempts -= 1
            patch = token_patch(tree, source, line)
        items.append(dict(line=line, rule=finding.rule_id, title=finding.vulnerability,
                          severity=finding.severity.name, owasp=finding.owasp_category.value,
                          owasp_2025=finding.owasp_category.label_2025, flow=finding.flow or None,
                          detail=finding.description, advice=finding.recommendation, patch=patch))
    categories = {"FLOW": OWASPCategory.LLM01, "AGENT-001": OWASPCategory.LLM03}
    for item in items:
        if item["rule"] in categories:
            category = categories[item["rule"]]
            item["owasp"] = category.value
            item["owasp_2025"] = category.label_2025
        elif item["rule"] == "SQL-001":
            item["owasp"] = "CWE-89 (supplementary SQL check)"
    truncated = len(items) > MAX_DIAGNOSTICS
    if truncated:
        ranking = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "REVIEW": 4}
        items = sorted(items, key=lambda i: ranking[i["severity"]])[:MAX_DIAGNOSTICS]
    output = {"items": sorted(items, key=lambda item: item["line"])}
    if truncated:
        output["error"] = "Showing 500 findings. Use a project scan for all core rules."
    if result.errors:
        output["error"] = "Incomplete analysis. One or more checks failed."
    return output


