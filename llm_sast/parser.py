"""
AST parser module for LLM-SAST.

Parses Python source files into Abstract Syntax Trees using the
standard library `ast` module. Handles encoding detection and
graceful error recovery for unparseable files.
"""

import ast
import logging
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

    @property
    def success(self) -> bool:
        """True if the file was parsed successfully."""
        return self.tree is not None


MAX_FILE_BYTES = 1024 * 1024
MAX_LIVE_BYTES = 256 * 1024
MAX_NODES = 100_000
MAX_DEPTH = 160


def parse_source(source: str, filename: str = "", *, limit: int = MAX_LIVE_BYTES) -> ParseResult:
    """Parse inert text once. Bound work on the resulting tree before rules run."""
    result = ParseResult(filename)
    try:
        if len(source.encode("utf8")) > limit:
            result.error = "Source exceeds analysis size limit"
            return result
        tree = ast.parse(source, filename=filename or "<editor>")
        stack = [(tree, 0)]
        count = 0
        while stack:
            node, depth = stack.pop()
            count += 1
            if depth > MAX_DEPTH or count > MAX_NODES:
                result.error = "Source exceeds analysis complexity limit"
                return result
            stack.extend((child, depth + 1) for child in ast.iter_child_nodes(node))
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
        if len(raw) > MAX_FILE_BYTES:
            return ParseResult(str(path), error="Source exceeds analysis size limit")
        encoding, _ = detect_encoding(BytesIO(raw).readline)
        source = raw.decode(encoding)
    except (SyntaxError, LookupError, UnicodeError, ValueError):
        return ParseResult(str(path), error="Invalid Python source encoding")
    except OSError:
        return ParseResult(str(path), error="Could not read file")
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
    files = discover_python_files(target_path, exclude_dirs)
    results: List[ParseResult] = []

    for filepath in files:
        result = parse_file(filepath)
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
