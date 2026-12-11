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
from typing import Dict, List, Optional, Tuple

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

    @property
    def success(self) -> bool:
        """True if the file was parsed successfully."""
        return self.tree is not None


def parse_file(filepath: str) -> ParseResult:
    """Parse a single Python file into an AST.

    Reads the file with UTF-8 encoding (falling back to latin-1),
    parses it with `ast.parse`, and returns a ParseResult.

    Args:
        filepath: Path to the Python source file.

    Returns:
        ParseResult containing the AST tree or an error message.
    """
    path = Path(filepath).resolve()

    if not path.exists():
        return ParseResult(
            filepath=str(path),
            error=f"File not found: {path}",
        )

    if path.suffix.lower() != ".py":
        return ParseResult(
            filepath=str(path),
            error=f"Not a Python file: {path}",
        )

    # Read source code
    source_code = ""
    try:
        source_code = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        try:
            source_code = path.read_text(encoding="latin-1")
            logger.debug("Fell back to latin-1 encoding for %s", path)
        except Exception as e:
            return ParseResult(
                filepath=str(path),
                error=f"Encoding error: {e}",
            )
    except OSError as e:
        return ParseResult(
            filepath=str(path),
            error=f"IO error: {e}",
        )

    source_lines = source_code.splitlines()

    # Parse AST
    try:
        tree = ast.parse(source_code, filename=str(path))
        return ParseResult(
            filepath=str(path),
            tree=tree,
            source_lines=source_lines,
        )
    except SyntaxError as e:
        return ParseResult(
            filepath=str(path),
            source_lines=source_lines,
            error=f"Syntax error at line {e.lineno}: {e.msg}",
        )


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
