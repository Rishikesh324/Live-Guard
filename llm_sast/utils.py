"""
Utility functions for LLM-SAST.

Provides the Finding dataclass, file discovery, AST helper functions,
and logging configuration used across all modules.
"""

import ast
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from llm_sast.severity import SeverityLevel
from llm_sast.owasp import OWASPCategory


# ---------------------------------------------------------------------------
# Finding data model
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    """Represents a single security finding detected by the scanner.

    Attributes:
        filename: Path to the file where the finding was detected.
        line_number: Line number (1-indexed) of the finding.
        vulnerability: Short name of the vulnerability type.
        description: Human-readable explanation of the issue.
        severity: Severity level of the finding.
        owasp_category: Mapped OWASP Top 10 for LLM category.
        recommendation: Actionable remediation guidance.
        rule_id: Unique identifier for the rule that triggered this finding.
        code_snippet: The offending line of source code.
    """

    filename: str
    line_number: int
    vulnerability: str
    description: str
    severity: SeverityLevel
    owasp_category: OWASPCategory
    recommendation: str
    rule_id: str
    code_snippet: str = ""
    flow: List[int] = field(default_factory=list)
    locations: List[tuple[str, int]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the finding to a plain dictionary for JSON output."""
        return {
            "filename": self.filename,
            "line_number": self.line_number,
            "vulnerability": self.vulnerability,
            "description": self.description,
            "severity": self.severity.value,
            "owasp_category": self.owasp_category.value,
            "owasp_category_2025": self.owasp_category.label_2025,
            "recommendation": self.recommendation,
            "rule_id": self.rule_id,
            "code_snippet": self.code_snippet,
            "flow": self.flow,
            "locations": [{"file": path, "line": line} for path, line in self.locations],
        }


# ---------------------------------------------------------------------------
# File discovery
# ---------------------------------------------------------------------------

DEFAULT_EXCLUDE_DIRS: Set[str] = {
    "__pycache__", ".git", ".venv", "venv", "env",
    "node_modules", ".tox", ".mypy_cache", ".pytest_cache",
    "dist", "build", ".egg-info", ".eggs",
}


def discover_python_files(
    target_path: str,
    exclude_dirs: Optional[Set[str]] = None,
    *, errors: Optional[List[str]] = None,
) -> List[str]:
    """Recursively discover all Python files under the target path.

    Args:
        target_path: Root directory or single file to scan.
        exclude_dirs: Directory names to skip during traversal.

    Returns:
        Sorted list of absolute paths to Python files.
    """
    if exclude_dirs is None:
        exclude_dirs = DEFAULT_EXCLUDE_DIRS

    target = Path(target_path).resolve()

    if target.is_file():
        if target.suffix.lower() == ".py":
            return [str(target)]
        return []

    if not target.is_dir():
        return []

    python_files: List[str] = []

    def failed(exc):
        if errors is not None:
            errors.append(exc.filename or str(target))

    for root, dirs, files in os.walk(target, onerror=failed):
        # Filter out excluded directories in-place to prevent traversal
        dirs[:] = [
            d for d in sorted(dirs)
            if d not in exclude_dirs and not d.endswith(".egg-info")
            and not (Path(root) / d).is_symlink()
            and not getattr(os.path, "isjunction", lambda p: False)(Path(root) / d)
        ]

        for filename in sorted(files):
            if filename.lower().endswith(".py") and not (Path(root) / filename).is_symlink():
                python_files.append(str(Path(root) / filename))

    return sorted(python_files)


# ---------------------------------------------------------------------------
# AST helper functions
# ---------------------------------------------------------------------------

def get_source_line(filepath: str, line_number: int) -> str:
    """Read a specific line from a source file.

    Args:
        filepath: Path to the source file.
        line_number: 1-indexed line number to retrieve.

    Returns:
        The stripped source line, or empty string if unreadable.
    """
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
            if 1 <= line_number <= len(lines):
                return lines[line_number - 1].rstrip()
    except (OSError, IOError):
        pass
    return ""


def indexed_nodes(tree):
    """Return the parse-time index or walk caller-supplied ASTs directly."""
    nodes = getattr(tree, "_guard_nodes", None)
    return nodes if nodes is not None else ast.walk(tree)


def get_attribute_chain(node: ast.AST) -> str:
    """Extract the full dotted attribute chain from an AST node.

    For example, `client.chat.completions.create` returns
    'client.chat.completions.create'.

    Args:
        node: An AST Attribute or Name node.

    Returns:
        Dotted string representation of the attribute chain.
    """
    if isinstance(node, ast.Attribute):
        parent = get_attribute_chain(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    elif isinstance(node, ast.Name):
        return node.id
    elif isinstance(node, ast.Call):
        return get_attribute_chain(node.func)
    return ""


def get_string_value(node: ast.AST) -> Optional[str]:
    """Extract a string literal value from an AST node.

    Handles ast.Constant (Python 3.8+) for string values.

    Args:
        node: An AST node potentially containing a string.

    Returns:
        The string value if the node is a string literal, else None.
    """
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def get_name_id(node: ast.AST) -> Optional[str]:
    """Extract the identifier from an ast.Name node.

    Args:
        node: An AST node.

    Returns:
        The identifier string if the node is a Name, else None.
    """
    if isinstance(node, ast.Name):
        return node.id
    return None


def is_fstring(node: ast.AST) -> bool:
    """Check if an AST node is an f-string (JoinedStr).

    Args:
        node: An AST node to check.

    Returns:
        True if the node is a JoinedStr (f-string).
    """
    return isinstance(node, ast.JoinedStr)


def is_format_call(node: ast.AST) -> bool:
    """Check if an AST node is a str.format() call.

    Args:
        node: An AST node to check.

    Returns:
        True if the node is a .format() method call on a string.
    """
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute):
            if node.func.attr == "format":
                return True
    return False


def is_string_concat(node: ast.AST) -> bool:
    """Check if an AST node is a string concatenation using +.

    Args:
        node: An AST node to check.

    Returns:
        True if the node is a BinOp with Add operator.
    """
    return isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add)


def find_keyword_arg(
    call_node: ast.Call, keyword_name: str
) -> Optional[ast.AST]:
    """Find a keyword argument by name in an AST Call node.

    Args:
        call_node: An ast.Call node.
        keyword_name: Name of the keyword argument to find.

    Returns:
        The AST node of the keyword value if found, else None.
    """
    for kw in call_node.keywords:
        if kw.arg == keyword_name:
            return kw.value
    return None


def node_contains_name(node: ast.AST, names: Set[str]) -> bool:
    """Check if an AST node or its children contain any of the given names.

    Args:
        node: Root AST node to search.
        names: Set of identifier names to look for.

    Returns:
        True if any Name node with an id in `names` is found.
    """
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and child.id in names:
            return True
    return False


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

def setup_logging(verbose: bool = False) -> logging.Logger:
    """Configure and return the LLM-SAST logger.

    Args:
        verbose: If True, set level to DEBUG; otherwise INFO.

    Returns:
        Configured Logger instance.
    """
    logger = logging.getLogger("llm_sast")
    if not logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            "%(asctime)s [%(levelname)s] %(message)s",
            datefmt="%H:%M:%S",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    return logger
