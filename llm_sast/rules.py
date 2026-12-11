"""
Rule engine for LLM-SAST.

Contains the base Rule class, all 9 concrete rule implementations for
detecting LLM API security misconfigurations, and the RULES registry.

Each rule walks the AST of a parsed Python file and emits Finding objects
for detected vulnerabilities.
"""

import ast
import re
import logging
from abc import ABC, abstractmethod
from typing import List, Optional, Set

from llm_sast.config import (
    ALL_CLIENT_CLASSES,
    ALL_LLM_MODULES,
    API_KEY_PATTERNS,
    API_KEY_VARIABLE_NAMES,
    DANGEROUS_SINKS,
    DANGEROUS_TOOL_PATTERNS,
    LLM_PROVIDERS,
    SENSITIVE_DATA_REGEX_PATTERNS,
    SENSITIVE_VARIABLE_NAMES,
    UNSAFE_SYSTEM_PROMPT_KEYWORDS,
    USER_INPUT_SOURCES,
)
from llm_sast.flow import model_flows
from llm_sast.owasp import OWASPCategory
from llm_sast.severity import SeverityLevel
from llm_sast.utils import (
    Finding,
    get_attribute_chain,
    get_source_line,
    get_string_value,
    is_fstring,
    is_format_call,
    is_string_concat,
    find_keyword_arg,
    node_contains_name,
)

logger = logging.getLogger("llm_sast")


# ---------------------------------------------------------------------------
# Base Rule class
# ---------------------------------------------------------------------------

class Rule(ABC):
    """Abstract base class for all security detection rules.

    Subclasses must implement the `check` method which receives an AST
    tree and filename, and returns a list of Finding objects.
    """

    rule_id: str = ""
    name: str = ""
    description: str = ""
    severity: SeverityLevel = SeverityLevel.MEDIUM
    owasp_category: OWASPCategory = OWASPCategory.LLM01

    @abstractmethod
    def check(self, ast_tree: ast.Module, filename: str) -> List[Finding]:
        """Run this rule against a parsed AST.

        Args:
            ast_tree: The parsed AST module.
            filename: Path to the source file (for line retrieval).

        Returns:
            List of Finding objects for detected issues.
        """
        ...

    def _make_finding(
        self,
        filename: str,
        line_number: int,
        description: str,
        recommendation: str,
        code_snippet: str = "",
        severity: Optional[SeverityLevel] = None,
        owasp_category: Optional[OWASPCategory] = None,
    ) -> Finding:
        """Helper to create a Finding pre-filled with this rule's metadata."""
        if self.rule_id in {"LLM-SEC-001", "LLM-SEC-006"}:
            code_snippet = "[sensitive source omitted]"
        elif not code_snippet:
            code_snippet = get_source_line(filename, line_number)
        return Finding(
            filename=filename,
            line_number=line_number,
            vulnerability=self.name,
            description=description,
            severity=severity or self.severity,
            owasp_category=owasp_category or self.owasp_category,
            recommendation=recommendation,
            rule_id=self.rule_id,
            code_snippet=code_snippet,
        )


# ---------------------------------------------------------------------------
# Helper: detect if the current file uses any LLM API
# ---------------------------------------------------------------------------

def _file_imports_llm(tree: ast.Module) -> bool:
    """Check whether an AST imports any known LLM provider module."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if any(alias.name.startswith(m) for m in ALL_LLM_MODULES):
                    return True
        elif isinstance(node, ast.ImportFrom):
            if node.module == "google" and any(alias.name in {"genai", "generativeai"} for alias in node.names):
                return True
            if node.module and any(
                node.module.startswith(m) for m in ALL_LLM_MODULES
            ):
                return True
    return False


def _get_all_call_nodes(tree: ast.Module) -> List[ast.Call]:
    """Return all Call nodes in the AST."""
    return [n for n in ast.walk(tree) if isinstance(n, ast.Call)]


def _is_llm_api_call(node: ast.Call) -> bool:
    """Check if a Call node looks like an LLM API invocation."""
    chain = get_attribute_chain(node.func) if hasattr(node, 'func') else ""
    chain_lower = chain.lower()
    for provider in LLM_PROVIDERS:
        for method in provider.chat_methods:
            if chain_lower == method.lower() or chain_lower.endswith("." + method.lower()):
                return True
    # Also check if calling a known client class constructor
    if isinstance(node.func, ast.Attribute):
        if node.func.attr in ALL_CLIENT_CLASSES:
            return True
    elif isinstance(node.func, ast.Name):
        if node.func.id in ALL_CLIENT_CLASSES:
            return True
    return False


def _is_llm_constructor(node: ast.Call) -> bool:
    """Check if a Call node is a client constructor (not an API method call).

    Constructors like OpenAI(), Anthropic(), GenerativeModel() should not
    be treated as API invocations for rules like cost abuse.
    """
    if isinstance(node.func, ast.Name):
        return node.func.id in ALL_CLIENT_CLASSES
    if isinstance(node.func, ast.Attribute):
        return node.func.attr in ALL_CLIENT_CLASSES
    return False


# ---------------------------------------------------------------------------
# Rule 1: Hardcoded API Keys
# ---------------------------------------------------------------------------

class HardcodedAPIKeyRule(Rule):
    """Detects hardcoded API keys in source code.

    Checks for:
    - String literals matching known API key patterns (sk-, AIza, sk-ant-)
    - Direct string assignment to api_key variables
    - API keys passed as literal strings to client constructors
    """

    rule_id = "LLM-SEC-001"
    name = "Hardcoded API Key"
    description = "Detects API keys embedded directly in source code."
    severity = SeverityLevel.CRITICAL
    owasp_category = OWASPCategory.LLM02

    def check(self, ast_tree: ast.Module, filename: str) -> List[Finding]:
        findings: List[Finding] = []
        seen_lines: Set[int] = set()

        for node in ast.walk(ast_tree):
            # Check string assignments: api_key = "sk-..."
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    target_name = ""
                    if isinstance(target, ast.Name):
                        target_name = target.id.lower()
                    elif isinstance(target, ast.Attribute):
                        target_name = target.attr.lower()

                    if target_name in {n.lower() for n in API_KEY_VARIABLE_NAMES}:
                        str_val = get_string_value(node.value)
                        if str_val and len(str_val) > 8:
                            line = node.lineno
                            if line not in seen_lines:
                                seen_lines.add(line)
                                findings.append(self._make_finding(
                                    filename, line,
                                    f"API key variable '{target_name}' is assigned "
                                    f"a hardcoded string value.",
                                    "Use environment variables or a secrets manager. "
                                    "Example: os.environ.get('API_KEY')",
                                ))

            # Check string literals matching API key patterns
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                for pattern_name, pattern in API_KEY_PATTERNS.items():
                    if re.search(pattern, node.value):
                        line = node.lineno
                        if line not in seen_lines:
                            seen_lines.add(line)
                            findings.append(self._make_finding(
                                filename, line,
                                f"String literal matches {pattern_name} pattern.",
                                "Never hardcode API keys. Use environment "
                                "variables: os.environ['OPENAI_API_KEY']",
                            ))
                        break

            # Check api_key="..." in function calls
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg and kw.arg.lower() in {"api_key", "apikey"}:
                        str_val = get_string_value(kw.value)
                        if str_val and len(str_val) > 8:
                            line = node.lineno
                            if line not in seen_lines:
                                seen_lines.add(line)
                                findings.append(self._make_finding(
                                    filename, line,
                                    f"API key passed as hardcoded string to "
                                    f"'{kw.arg}' parameter.",
                                    "Pass API keys via environment variables: "
                                    "api_key=os.environ['API_KEY']",
                                ))

        return findings


# ---------------------------------------------------------------------------
# Rule 2: Prompt Injection Risk
# ---------------------------------------------------------------------------

class PromptInjectionRule(Rule):
    """Detects potential prompt injection vulnerabilities.

    Checks for:
    - f-strings containing variables in prompt/message arguments
    - .format() calls in prompt construction
    - String concatenation with variables in prompts
    """

    rule_id = "LLM-SEC-002"
    name = "Prompt Injection Risk"
    description = "Detects unsanitized user input in LLM prompts."
    severity = SeverityLevel.HIGH
    owasp_category = OWASPCategory.LLM01

    def check(self, ast_tree: ast.Module, filename: str) -> List[Finding]:
        findings: List[Finding] = []

        for line, path, trusted in model_flows(ast_tree, _is_llm_api_call):
            if trusted:
                finding = self._make_finding(
                    filename, line,
                    "External input reaches trusted model instructions along lines " + " -> ".join(map(str, path)) + ".",
                    "Select instructions from fixed application-controlled values. Keep free-form user content in the user role.",
                )
                finding.flow = list(path)
                findings.append(finding)

        for node in ast.walk(ast_tree):
            if not isinstance(node, ast.Call):
                continue

            if not _is_llm_api_call(node):
                continue

            # Check all arguments and keyword values for dynamic strings
            all_arg_nodes = list(node.args)
            for kw in node.keywords:
                all_arg_nodes.append(kw.value)

            for arg_node in all_arg_nodes:
                self._check_dynamic_string(arg_node, filename, findings)

            # Also check if any argument is a list containing dicts with
            # dynamic content values (common messages pattern)
            for arg_node in all_arg_nodes:
                if isinstance(arg_node, ast.List):
                    for elt in arg_node.elts:
                        if isinstance(elt, ast.Dict):
                            for val in elt.values:
                                if val is not None:
                                    self._check_dynamic_string(
                                        val, filename, findings
                                    )

        return findings

    def _check_dynamic_string(
        self,
        node: ast.AST,
        filename: str,
        findings: List[Finding],
    ) -> None:
        """Check if a node contains a dynamically constructed string."""
        if is_fstring(node):
            # f-string with interpolated values
            has_variable = any(
                isinstance(v, ast.FormattedValue)
                for v in ast.walk(node)
            )
            if has_variable:
                findings.append(self._make_finding(
                    filename, node.lineno,
                    "f-string with interpolated variables used in LLM API "
                    "call. User-controlled input may be injected into the "
                    "prompt without sanitization.",
                    "Validate and sanitize all user inputs before including "
                    "them in prompts. Use parameterized prompt templates "
                    "with explicit input boundaries.",
                ))
        elif is_format_call(node):
            findings.append(self._make_finding(
                filename, node.lineno,
                ".format() used to construct prompt string. This may allow "
                "user-controlled content to manipulate the prompt.",
                "Sanitize inputs before formatting. Separate system "
                "instructions from user content in the messages array.",
            ))
        elif is_string_concat(node):
            # Check if either side could be a variable (not a literal)
            if not (isinstance(node.left, ast.Constant) and  # type: ignore
                    isinstance(node.right, ast.Constant)):   # type: ignore
                findings.append(self._make_finding(
                    filename, node.lineno,  # type: ignore
                    "String concatenation used to build prompt. Variable "
                    "content may be injected without sanitization.",
                    "Use structured message formats and sanitize all "
                    "user-supplied content before inclusion in prompts.",
                ))


# ---------------------------------------------------------------------------
# Rule 3: Unsafe System Prompt
# ---------------------------------------------------------------------------

class UnsafeSystemPromptRule(Rule):
    """Detects missing or overly permissive system prompts.

    Checks for:
    - LLM API calls without a system role message
    - System prompts containing dangerous keywords
    """

    rule_id = "LLM-SEC-003"
    name = "Unsafe System Prompt"
    description = "Detects missing or overly permissive system prompts."
    severity = SeverityLevel.MEDIUM
    owasp_category = OWASPCategory.LLM01

    def check(self, ast_tree: ast.Module, filename: str) -> List[Finding]:
        findings: List[Finding] = []

        if not _file_imports_llm(ast_tree):
            return findings

        for node in ast.walk(ast_tree):
            if not isinstance(node, ast.Call):
                continue

            if not _is_llm_api_call(node):
                continue

            # Check for system= keyword argument (Anthropic pattern)
            system_kwarg = find_keyword_arg(node, "system")
            has_system_kwarg = system_kwarg is not None

            # Check system= keyword content for unsafe patterns
            if has_system_kwarg:
                sys_str = get_string_value(system_kwarg)
                if sys_str:
                    for keyword in UNSAFE_SYSTEM_PROMPT_KEYWORDS:
                        if keyword.lower() in sys_str.lower():
                            findings.append(self._make_finding(
                                filename, node.lineno,
                                f"System prompt contains unsafe "
                                f"keyword: '{keyword}'. This may "
                                f"disable safety guardrails.",
                                "Review system prompts for "
                                "overly permissive instructions. "
                                "Define strict behavioral "
                                "boundaries.",
                                severity=SeverityLevel.HIGH,
                            ))

            # Look for messages argument
            messages_node = find_keyword_arg(node, "messages")
            if messages_node is None and node.args:
                # First positional arg might be messages/content
                messages_node = node.args[0]

            if isinstance(messages_node, ast.List):
                has_system = has_system_kwarg
                for elt in messages_node.elts:
                    if isinstance(elt, ast.Dict):
                        for key, val in zip(elt.keys, elt.values):
                            key_str = get_string_value(key) if key else None
                            val_str = get_string_value(val) if val else None
                            if key_str == "role" and val_str in {"system", "developer"}:
                                has_system = True
                            # Check for dangerous system prompt content
                            if key_str == "content" and val_str and any(
                                get_string_value(k) == "role" and get_string_value(v) in {"system", "developer"}
                                for k, v in zip(elt.keys, elt.values)
                            ):
                                for keyword in UNSAFE_SYSTEM_PROMPT_KEYWORDS:
                                    if keyword.lower() in val_str.lower():
                                        findings.append(self._make_finding(
                                            filename, elt.lineno,
                                            f"System prompt contains unsafe "
                                            f"keyword: '{keyword}'. This may "
                                            f"disable safety guardrails.",
                                            "Review system prompts for "
                                            "overly permissive instructions. "
                                            "Define strict behavioral "
                                            "boundaries.",
                                            severity=SeverityLevel.HIGH,
                                        ))

                if not has_system:
                    findings.append(self._make_finding(
                        filename, node.lineno,
                        "LLM API call with messages list but no system "
                        "role message. Without a system prompt, the model "
                        "has no behavioral constraints.",
                        "Always include a system message defining the "
                        "model's role, boundaries, and safety guidelines.",
                    ))

            # Check system_instruction for Gemini
            system_instr = find_keyword_arg(node, "system_instruction")
            if system_instr:
                sys_str = get_string_value(system_instr)
                if sys_str:
                    for keyword in UNSAFE_SYSTEM_PROMPT_KEYWORDS:
                        if keyword.lower() in sys_str.lower():
                            findings.append(self._make_finding(
                                filename, node.lineno,
                                f"System instruction contains unsafe "
                                f"keyword: '{keyword}'.",
                                "Define strict behavioral constraints "
                                "in system instructions.",
                                severity=SeverityLevel.HIGH,
                            ))

        return findings


# ---------------------------------------------------------------------------
# Rule 4: Missing Input Validation
# ---------------------------------------------------------------------------

class MissingInputValidationRule(Rule):
    """Detects user input passed directly to LLM APIs without validation.

    Checks for:
    - input() / request.* values used directly in API call arguments
    - Variables from user input sources flowing into prompts
    """

    rule_id = "LLM-SEC-004"
    name = "Missing Input Validation"
    description = "Detects unvalidated user input passed to LLM APIs."
    severity = SeverityLevel.HIGH
    owasp_category = OWASPCategory.LLM01

    def check(self, ast_tree: ast.Module, filename: str) -> List[Finding]:
        findings: List[Finding] = []

        # Collect variables assigned from user input sources
        user_input_vars: Set[str] = set()
        for node in ast.walk(ast_tree):
            if isinstance(node, ast.Assign):
                if isinstance(node.value, ast.Call):
                    call_chain = get_attribute_chain(node.value.func) if hasattr(node.value, 'func') else ""
                    if call_chain in USER_INPUT_SOURCES or any(
                        src in call_chain for src in USER_INPUT_SOURCES
                    ):
                        for target in node.targets:
                            if isinstance(target, ast.Name):
                                user_input_vars.add(target.id)

        # Check LLM API calls for direct use of user input
        for node in ast.walk(ast_tree):
            if not isinstance(node, ast.Call):
                continue

            if not _is_llm_api_call(node):
                continue

            # Check all arguments
            all_values: List[ast.AST] = list(node.args)
            for kw in node.keywords:
                all_values.append(kw.value)

            for val in all_values:
                # Direct call to input() or request.*
                if isinstance(val, ast.Call):
                    call_chain = get_attribute_chain(val.func) if hasattr(val, 'func') else ""
                    if call_chain in USER_INPUT_SOURCES or any(
                        src in call_chain for src in USER_INPUT_SOURCES
                    ):
                        findings.append(self._make_finding(
                            filename, val.lineno,
                            f"User input from '{call_chain}' is passed "
                            f"directly to LLM API without validation.",
                            "Validate, sanitize, and constrain user input "
                            "before passing to the LLM. Implement allow-lists "
                            "and length limits.",
                        ))

                # Variable from user input used in API call
                if node_contains_name(val, user_input_vars):
                    for child in ast.walk(val):
                        if isinstance(child, ast.Name) and child.id in user_input_vars:
                            findings.append(self._make_finding(
                                filename, child.lineno,
                                f"Variable '{child.id}' originates from user "
                                f"input and is used in LLM API call without "
                                f"apparent validation.",
                                "Add input validation before using user-supplied "
                                "data in LLM calls. Check length, format, and "
                                "content.",
                            ))

        return findings


# ---------------------------------------------------------------------------
# Rule 5: Missing Output Validation
# ---------------------------------------------------------------------------

class MissingOutputValidationRule(Rule):
    """Detects LLM output used in dangerous sinks without validation.

    Checks for:
    - LLM response passed to eval(), exec(), subprocess, os.system
    - LLM response used in SQL queries
    - LLM response rendered as HTML without escaping
    """

    rule_id = "LLM-SEC-005"
    name = "Missing Output Validation"
    description = "Detects LLM output used in dangerous operations."
    severity = SeverityLevel.CRITICAL
    owasp_category = OWASPCategory.LLM05

    def check(self, ast_tree: ast.Module, filename: str) -> List[Finding]:
        findings: List[Finding] = []

        if not _file_imports_llm(ast_tree):
            return findings

        # Collect variables that store LLM responses
        llm_response_vars: Set[str] = set()
        for node in ast.walk(ast_tree):
            if isinstance(node, ast.Assign):
                if isinstance(node.value, ast.Call) and _is_llm_api_call(node.value):
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            llm_response_vars.add(target.id)

                # Also track attribute access on response objects
                # e.g., result = response.choices[0].message.content
                if isinstance(node.value, ast.Attribute):
                    chain = get_attribute_chain(node.value)
                    if any(rv in chain for rv in llm_response_vars):
                        for target in node.targets:
                            if isinstance(target, ast.Name):
                                llm_response_vars.add(target.id)

                if isinstance(node.value, ast.Subscript):
                    if isinstance(node.value.value, ast.Attribute):
                        chain = get_attribute_chain(node.value.value)
                        if any(rv in chain for rv in llm_response_vars):
                            for target in node.targets:
                                if isinstance(target, ast.Name):
                                    llm_response_vars.add(target.id)

        # Also add common response variable patterns
        for node in ast.walk(ast_tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        name_lower = target.id.lower()
                        if any(kw in name_lower for kw in [
                            "response", "completion", "result", "output",
                            "answer", "reply", "generated",
                        ]):
                            # Check if the value chain references LLM patterns
                            val_chain = ""
                            if isinstance(node.value, ast.Attribute):
                                val_chain = get_attribute_chain(node.value)
                            elif isinstance(node.value, ast.Call):
                                val_chain = get_attribute_chain(node.value.func) if hasattr(node.value, 'func') else ""
                            if any(rv in val_chain for rv in llm_response_vars) or \
                               any(kw in val_chain.lower() for kw in ["choice", "content", "text", "message"]):
                                llm_response_vars.add(target.id)

        if not llm_response_vars:
            return findings

        # Check for dangerous sinks using LLM response variables
        for node in ast.walk(ast_tree):
            if not isinstance(node, ast.Call):
                continue

            call_chain = get_attribute_chain(node.func) if hasattr(node, 'func') else ""

            for sink_name, sink_desc in DANGEROUS_SINKS.items():
                if sink_name in call_chain:
                    # Check if any argument references an LLM response var
                    for arg in node.args:
                        if node_contains_name(arg, llm_response_vars):
                            findings.append(self._make_finding(
                                filename, node.lineno,
                                f"LLM output passed to dangerous sink: "
                                f"{sink_desc}. An attacker could manipulate "
                                f"the LLM output to execute arbitrary code.",
                                "Never pass LLM output directly to code "
                                "execution functions. Validate, sanitize, "
                                "and constrain all LLM outputs before use.",
                            ))
                            break

        return findings


# ---------------------------------------------------------------------------
# Rule 6: Sensitive Data Leakage
# ---------------------------------------------------------------------------

class SensitiveDataLeakageRule(Rule):
    """Detects sensitive data being passed to LLM prompts.

    Checks for:
    - Variables with sensitive names used in prompt arguments
    - String literals containing PII patterns in prompts
    """

    rule_id = "LLM-SEC-006"
    name = "Sensitive Data Leakage"
    description = "Detects sensitive data exposure in LLM prompts."
    severity = SeverityLevel.HIGH
    owasp_category = OWASPCategory.LLM02

    def check(self, ast_tree: ast.Module, filename: str) -> List[Finding]:
        findings: List[Finding] = []

        for node in ast.walk(ast_tree):
            if not isinstance(node, ast.Call):
                continue

            if not _is_llm_api_call(node):
                continue

            instructions = [kw.value for kw in node.keywords if kw.arg in {"system", "instructions", "system_instruction"}]
            for message in ast.walk(node):
                if isinstance(message, ast.Dict):
                    fields = {get_string_value(k): v for k, v in zip(message.keys, message.values)}
                    if get_string_value(fields.get("role")) in {"system", "developer"} and "content" in fields:
                        instructions.append(fields["content"])
            for instruction in instructions:
                if any(isinstance(part, ast.Name) and part.id.lower() in SENSITIVE_VARIABLE_NAMES
                       for part in ast.walk(instruction)):
                    findings.append(self._make_finding(
                        filename, instruction.lineno, "A sensitive value is referenced in trusted model instructions.",
                        "Move credentials and access checks into application code. Treat system instructions as disclosable.",
                        owasp_category=OWASPCategory.LLM07,
                    ))

            # Check all arguments and keyword values
            all_values: List[ast.AST] = list(node.args)
            for kw in node.keywords:
                all_values.append(kw.value)

            for val in all_values:
                # Check for sensitive variable names in the arguments
                for child in ast.walk(val):
                    if isinstance(child, ast.Name):
                        name_lower = child.id.lower()
                        if name_lower in SENSITIVE_VARIABLE_NAMES:
                            findings.append(self._make_finding(
                                filename, child.lineno,
                                f"Variable '{child.id}' with sensitive name "
                                f"is included in LLM API call. This may leak "
                                f"PII or credentials to the LLM provider.",
                                "Remove sensitive data from prompts. If "
                                "necessary, anonymize or redact PII before "
                                "sending to LLM APIs.",
                            ))

                    # Check string literals for PII patterns
                    if isinstance(child, ast.Constant) and isinstance(child.value, str):
                        for pii_type, pattern in SENSITIVE_DATA_REGEX_PATTERNS.items():
                            if re.search(pattern, child.value):
                                findings.append(self._make_finding(
                                    filename, child.lineno,
                                    f"String literal in LLM call contains a "
                                    f"potential {pii_type} pattern. Sensitive "
                                    f"data may be sent to the LLM provider.",
                                    f"Remove {pii_type} data from prompts. "
                                    f"Use data masking or tokenization.",
                                ))
                                break

                # Check f-strings for sensitive variables
                if is_fstring(val):
                    for child in ast.walk(val):
                        if isinstance(child, ast.FormattedValue):
                            if isinstance(child.value, ast.Name):
                                name_lower = child.value.id.lower()
                                if name_lower in SENSITIVE_VARIABLE_NAMES:
                                    findings.append(self._make_finding(
                                        filename, val.lineno,
                                        f"Sensitive variable '{child.value.id}' "
                                        f"interpolated in f-string prompt.",
                                        "Do not include sensitive data in "
                                        "prompts. Anonymize data before "
                                        "sending to LLM APIs.",
                                    ))

        return findings


# ---------------------------------------------------------------------------
# Rule 7: Excessive Tool Permissions
# ---------------------------------------------------------------------------

class ExcessiveToolPermissionsRule(Rule):
    """Detects overly broad tool/function permissions in LLM calls.

    Checks for:
    - Tool definitions with dangerous capabilities (file, exec, network)
    - Unrestricted function calling configurations
    """

    rule_id = "LLM-SEC-007"
    name = "Excessive Tool Permissions"
    description = "Detects overly broad tool permissions in LLM integrations."
    severity = SeverityLevel.HIGH
    owasp_category = OWASPCategory.LLM06

    def check(self, ast_tree: ast.Module, filename: str) -> List[Finding]:
        findings: List[Finding] = []

        for node in ast.walk(ast_tree):
            if not isinstance(node, ast.Call):
                continue

            if not _is_llm_api_call(node):
                continue

            # Check tools/functions keyword arguments
            for kw in node.keywords:
                if kw.arg in {"tools", "functions", "function_declarations"}:
                    self._check_tool_definitions(
                        kw.value, filename, findings, node.lineno
                    )

                # Check for "auto" tool choice (unrestricted)
                if kw.arg in {"tool_choice", "function_call"}:
                    val_str = get_string_value(kw.value)
                    if val_str and val_str.lower() == "auto":
                        findings.append(self._make_finding(
                            filename, node.lineno,
                            "Tool choice set to 'auto' allows the LLM to "
                            "invoke any available tool without restriction.",
                            "Restrict tool choice to specific functions. "
                            "Use 'none' or specify exact tool names.",
                            severity=SeverityLevel.MEDIUM,
                        ))

        return findings

    def _check_tool_definitions(
        self,
        node: ast.AST,
        filename: str,
        findings: List[Finding],
        call_line: int,
    ) -> None:
        """Inspect tool/function definitions for dangerous capabilities."""
        # Walk all string literals in the tools structure
        for child in ast.walk(node):
            if isinstance(child, ast.Constant) and isinstance(child.value, str):
                val_lower = child.value.lower()
                for pattern in DANGEROUS_TOOL_PATTERNS:
                    if pattern in val_lower:
                        findings.append(self._make_finding(
                            filename, child.lineno or call_line,
                            f"Tool definition contains dangerous capability "
                            f"keyword: '{pattern}'. This grants the LLM "
                            f"access to potentially harmful operations.",
                            "Apply principle of least privilege to tool "
                            "definitions. Restrict file, network, and "
                            "execution capabilities.",
                        ))
                        break  # One finding per string


# ---------------------------------------------------------------------------
# Rule 8: Prompt Logging
# ---------------------------------------------------------------------------

class PromptLoggingRule(Rule):
    """Detects prompts or LLM responses being logged without redaction.

    Checks for:
    - logging.* / print() calls containing prompt/response variables
    - Writing prompts to files
    """

    rule_id = "LLM-SEC-008"
    name = "Prompt Logging"
    description = "Detects unredacted logging of prompts and responses."
    severity = SeverityLevel.MEDIUM
    owasp_category = OWASPCategory.LLM02

    # Variable name patterns that suggest prompt/response content
    PROMPT_VAR_PATTERNS: Set[str] = {
        "prompt", "system_prompt", "user_prompt", "message",
        "messages", "content", "user_message", "system_message",
        "instruction", "query", "completion",
    }

    RESPONSE_VAR_PATTERNS: Set[str] = {
        "response", "result", "output", "answer", "reply",
        "completion", "generated_text", "llm_output",
    }

    LOGGING_FUNCTIONS: Set[str] = {
        "print", "logging.info", "logging.debug", "logging.warning",
        "logging.error", "logging.critical", "logger.info",
        "logger.debug", "logger.warning", "logger.error",
        "logger.critical", "log.info", "log.debug",
    }

    def check(self, ast_tree: ast.Module, filename: str) -> List[Finding]:
        findings: List[Finding] = []

        if not _file_imports_llm(ast_tree):
            return findings

        all_patterns = self.PROMPT_VAR_PATTERNS | self.RESPONSE_VAR_PATTERNS

        for node in ast.walk(ast_tree):
            if not isinstance(node, ast.Call):
                continue

            call_chain = get_attribute_chain(node.func) if hasattr(node, 'func') else ""

            is_logging = False
            if call_chain in self.LOGGING_FUNCTIONS:
                is_logging = True
            elif isinstance(node.func, ast.Name) and node.func.id == "print":
                is_logging = True
            elif isinstance(node.func, ast.Attribute) and node.func.attr in {
                "info", "debug", "warning", "error", "critical", "write",
            }:
                is_logging = True

            if not is_logging:
                continue

            # Check if any argument directly references prompt/response variables
            # Skip cases where variable is only used in utility calls like len()
            for arg in node.args:
                if self._has_direct_name_ref(arg, all_patterns):
                    findings.append(self._make_finding(
                        filename, node.lineno,
                        "Prompt or LLM response data is being logged. "
                        "This may expose sensitive user inputs or model "
                        "outputs in log files.",
                        "Redact or mask sensitive content before logging. "
                        "Use structured logging with PII filtering.",
                    ))
                    break

            # Check f-strings in logging for prompt variables
            for arg in node.args:
                if is_fstring(arg):
                    for child in ast.walk(arg):
                        if isinstance(child, ast.FormattedValue):
                            if isinstance(child.value, ast.Name):
                                if child.value.id.lower() in all_patterns:
                                    findings.append(self._make_finding(
                                        filename, node.lineno,
                                        f"Variable '{child.value.id}' logged "
                                        f"in f-string without redaction.",
                                        "Implement a logging sanitizer that "
                                        "redacts prompt content and PII.",
                                    ))
                                    break

        return findings

    @staticmethod
    def _has_direct_name_ref(node: ast.AST, names: Set[str]) -> bool:
        """Check if a node directly references any of the given names.

        Returns True if a Name node with matching id is found as a direct
        child or as a direct argument, but NOT if it's only nested inside
        a function call like len(output) where the value isn't exposed.
        """
        # Direct Name reference
        if isinstance(node, ast.Name) and node.id.lower() in names:
            return True
        # f-string with formatted value referencing a name
        if is_fstring(node):
            for child in ast.walk(node):
                if isinstance(child, ast.FormattedValue):
                    if isinstance(child.value, ast.Name):
                        if child.value.id.lower() in names:
                            return True
        # BinOp (concatenation) — check both sides directly
        if isinstance(node, ast.BinOp):
            return (PromptLoggingRule._has_direct_name_ref(node.left, names) or
                    PromptLoggingRule._has_direct_name_ref(node.right, names))
        # For Call nodes like len(output), the value is NOT exposed in logs
        # so we intentionally do NOT recurse into Call arguments
        return False



# ---------------------------------------------------------------------------
# Rule 9: Cost Abuse Patterns
# ---------------------------------------------------------------------------

class CostAbuseRule(Rule):
    """Detects patterns that could lead to excessive API costs.

    Checks for:
    - Missing max_tokens parameter in API calls
    - LLM API calls inside unbounded loops (while True)
    - Missing rate limiting around API calls
    """

    rule_id = "LLM-SEC-009"
    name = "Cost Abuse Pattern"
    description = "Detects patterns that may lead to excessive LLM API costs."
    severity = SeverityLevel.MEDIUM
    owasp_category = OWASPCategory.LLM10

    def check(self, ast_tree: ast.Module, filename: str) -> List[Finding]:
        findings: List[Finding] = []

        if not _file_imports_llm(ast_tree):
            return findings

        for node in ast.walk(ast_tree):
            if not isinstance(node, ast.Call):
                continue

            if not _is_llm_api_call(node):
                continue

            # Skip constructor calls (e.g., OpenAI(), Anthropic())
            if _is_llm_constructor(node):
                continue

            # Check for missing max_tokens
            has_max_tokens = False
            for kw in node.keywords:
                if kw.arg in {"max_tokens", "max_output_tokens", "max_completion_tokens"}:
                    has_max_tokens = True
                    break
                if kw.arg in {"config", "generation_config"} and any(
                    (isinstance(part, ast.keyword) and part.arg == "max_output_tokens")
                    or (isinstance(part, ast.Dict) and any(get_string_value(k) == "max_output_tokens" for k in part.keys))
                    for part in ast.walk(kw.value)
                ):
                    has_max_tokens = True
                    break

            if not has_max_tokens:
                findings.append(self._make_finding(
                    filename, node.lineno,
                    "LLM API call without max_tokens or another recognized "
                    "output limit. Check provider defaults and any shared configuration.",
                    "Choose an output limit supported by your model and SDK. "
                    "Also limit request frequency and total spending.",
                    severity=SeverityLevel.MEDIUM,
                ))

        # Check for LLM calls in unbounded loops
        self._check_unbounded_loops(ast_tree, filename, findings)

        return findings

    def _check_unbounded_loops(
        self,
        tree: ast.Module,
        filename: str,
        findings: List[Finding],
    ) -> None:
        """Detect LLM API calls inside while-True or unbounded loops."""
        for node in ast.walk(tree):
            is_unbounded = False
            loop_line = 0

            if isinstance(node, ast.While):
                # while True: or while 1:
                if isinstance(node.test, ast.Constant):
                    if node.test.value in (True, 1):
                        is_unbounded = True
                        loop_line = node.lineno

            if is_unbounded:
                # Check if the loop body contains an LLM API call
                for child in ast.walk(node):
                    if isinstance(child, ast.Call) and _is_llm_api_call(child):
                        findings.append(self._make_finding(
                            filename, loop_line,
                            "LLM API call inside an unbounded loop "
                            "(while True). This could result in runaway "
                            "costs if the loop does not terminate.",
                            "Add explicit iteration limits, cost tracking, "
                            "and circuit breakers around LLM API loops.",
                            severity=SeverityLevel.HIGH,
                        ))
                        break


# ---------------------------------------------------------------------------
# Rule registry
# ---------------------------------------------------------------------------

RULES: List[Rule] = [
    HardcodedAPIKeyRule(),
    PromptInjectionRule(),
    UnsafeSystemPromptRule(),
    MissingInputValidationRule(),
    MissingOutputValidationRule(),
    SensitiveDataLeakageRule(),
    ExcessiveToolPermissionsRule(),
    PromptLoggingRule(),
    CostAbuseRule(),
]
