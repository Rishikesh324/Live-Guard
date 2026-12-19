"""
AST parser module for LLM-SAST.

Parses Python source files into Abstract Syntax Trees using the
standard library `ast` module. Handles encoding detection and
graceful error recovery for unparseable files.
"""

import ast
import logging
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional
from io import BytesIO
from tokenize import detect_encoding

from llm_sast.utils import discover_python_files

logger = logging.getLogger("llm_sast")


@dataclass
class ParseResult:
    """Result of parsing a single Python file.

    Attributes:
        filepath: Absolute path to the parsed file.
        tree: The parsed AST, or None if parsing failed.
        source_lines: The raw source lines of the file.
        error: Error message if parsing failed, else None.
    """

    filepath: str
    tree: Optional[ast.Module] = None
    source_lines: List[str] = field(default_factory=list)
    error: Optional[str] = None
    pending: int | None = None
    byte_count: int = 0

    @property
    def success(self) -> bool:
        """True if the file was parsed successfully."""
        return self.tree is not None


MAX_FILE_BYTES = 1024 * 1024
MAX_LIVE_BYTES = 256 * 1024
MAX_NODES = 100_000
MAX_DEPTH = 160
MAX_PROJECT_NODES = 750_000
MAX_PROJECT_BYTES = 32 * 1024 * 1024
MAX_PROJECT_FILES = 5000


def parse_source(source: str, filename: str = "", *, limit: int = MAX_LIVE_BYTES) -> ParseResult:
    """Parse inert text once. Bound work on the resulting tree before rules run."""
    result = ParseResult(filename)
    try:
        result.byte_count = len(source.encode("utf8"))
        if result.byte_count > limit:
            result.error = "Source exceeds analysis size limit"
            return result
        tree = ast.parse(source, filename=filename or "<editor>")
        stack = deque([(tree, 0)])
        nodes = []
        while stack:
            node, depth = stack.popleft()
            if node is not tree:
                nodes.append(node)
            if depth > MAX_DEPTH or len(nodes) >= MAX_NODES:
                result.error = "Source exceeds analysis complexity limit"
                return result
            stack.extend((child, depth + 1) for child in ast.iter_child_nodes(node))
        # Immutable scan snapshots share one breadth-first index across rules.
        tree._guard_nodes = nodes
        tree._guard_imports = tuple(n for n in nodes if isinstance(n, (ast.Import, ast.ImportFrom)))
        result.tree = tree
        result.source_lines = source.splitlines()
    except SyntaxError as exc:
        result.pending = exc.lineno or 1
        result.error = f"Syntax error at line {result.pending}"
    except (ValueError, RecursionError, OverflowError, MemoryError):
        result.error = "Unable to parse source within resource limits"
    return result


def parse_file(filepath: str) -> ParseResult:
    """Only read regular Python files. Respect Python encoding declarations."""
    path = Path(filepath).resolve()
    if not path.is_file():
        return ParseResult(str(path), error="File not found or not a regular file")
    if path.suffix.lower() != ".py":
        return ParseResult(str(path), error="Not a Python file")
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_FILE_BYTES + 1)
    except OSError:
        return ParseResult(str(path), error="Could not read file")
    return parse_bytes(raw, str(path))


def parse_bytes(raw, path):
    if len(raw) > MAX_FILE_BYTES:
        return ParseResult(str(path), error="Source exceeds analysis size limit")
    try:
        encoding, _ = detect_encoding(BytesIO(raw).readline)
        source = raw.decode(encoding)
    except (SyntaxError, LookupError, UnicodeError, ValueError):
        return ParseResult(str(path), error="Invalid Python source encoding")
    return parse_source(source, str(path), limit=MAX_FILE_BYTES)


def parse_directory(
    target_path: str,
    exclude_dirs: Optional[set] = None,
) -> List[ParseResult]:
    """Parse all Python files in a directory tree.

    Discovers Python files, parses each one, and returns a list of
    ParseResult objects. Parse errors are logged but do not halt
    processing.

    Args:
        target_path: Root directory or single file to parse.
        exclude_dirs: Optional set of directory names to skip.

    Returns:
        List of ParseResult objects (one per discovered file).
    """
    errors = []
    files = discover_python_files(target_path, exclude_dirs, errors=errors)
    return parse_files(files) + [ParseResult(str(p), error="Directory could not be read") for p in errors]


def parse_files(files):
    """Share ceilings between folder and selected-file scans. Never silently truncate."""
    results = []
    nodes = size = 0
    for index, filepath in enumerate(files):
        if index >= MAX_PROJECT_FILES:
            results.append(ParseResult(str(filepath), error=f"File limit reached. {len(files)-index} files skipped"))
            break
        result = parse_file(filepath)
        if result.success:
            nodes += len(result.tree._guard_nodes)
            size += result.byte_count
            if nodes > MAX_PROJECT_NODES or size > MAX_PROJECT_BYTES:
                results.append(ParseResult(str(filepath), error=f"Project limit reached. {len(files)-index} files skipped"))
                break
        if result.success:
            logger.debug("Parsed: %s", filepath)
        else:
            logger.warning("Parse failed: %s — %s", filepath, result.error)
        results.append(result)

    logger.info(
        "Parsed %d/%d files successfully",
        sum(1 for r in results if r.success),
        len(results),
    )
    return results
