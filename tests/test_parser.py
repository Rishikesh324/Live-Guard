"""Tests for the parser module."""

import ast
import pytest

from llm_sast.parser import ParseResult, parse_file, parse_directory


class TestParseResult:
    """Tests for the ParseResult dataclass."""

    def test_success_property_true(self) -> None:
        """Success should be True when tree is present."""
        r = ParseResult(filepath="test.py", tree=ast.parse("x = 1"))
        assert r.success is True

    def test_success_property_false(self) -> None:
        """Success should be False when tree is None."""
        r = ParseResult(filepath="test.py", error="syntax error")
        assert r.success is False


class TestParseFile:
    """Tests for single-file parsing."""

    def test_parse_valid_file(self, tmp_path) -> None:
        """Should parse a valid Python file successfully."""
        f = tmp_path / "valid.py"
        f.write_text("x = 1\ny = 2\n")
        result = parse_file(str(f))
        assert result.success is True
        assert result.tree is not None
        assert len(result.source_lines) == 2

    def test_parse_uppercase_python_extension(self, tmp_path) -> None:
        """Python source extensions should be handled case-insensitively."""
        f = tmp_path / "valid.PY"
        f.write_text("x = 1")

        result = parse_file(str(f))

        assert result.success is True

    def test_parse_syntax_error(self, tmp_path) -> None:
        """Should handle syntax errors gracefully."""
        f = tmp_path / "bad.py"
        f.write_text("def foo(\n")
        result = parse_file(str(f))
        assert result.success is False
        assert "Syntax error" in result.error

    def test_parse_nonexistent_file(self) -> None:
        """Should handle missing files gracefully."""
        result = parse_file("/nonexistent/file.py")
        assert result.success is False
        assert "not found" in result.error.lower()

    def test_parse_non_python_file(self, tmp_path) -> None:
        """Should reject non-.py files."""
        f = tmp_path / "readme.txt"
        f.write_text("hello")
        result = parse_file(str(f))
        assert result.success is False
        assert "Not a Python file" in result.error

    def test_parse_empty_file(self, tmp_path) -> None:
        """Empty Python files should parse successfully."""
        f = tmp_path / "empty.py"
        f.write_text("")
        result = parse_file(str(f))
        assert result.success is True

    def test_parse_complex_file(self, tmp_path) -> None:
        """Should parse files with imports, classes, functions."""
        code = '''
import os
from pathlib import Path

class Foo:
    def bar(self, x: int) -> str:
        return str(x)

def main():
    f = Foo()
    print(f.bar(42))
'''
        f = tmp_path / "complex.py"
        f.write_text(code)
        result = parse_file(str(f))
        assert result.success is True


class TestParseDirectory:
    """Tests for directory-wide parsing."""

    def test_parse_directory(self, tmp_path) -> None:
        """Should parse all .py files in a directory."""
        (tmp_path / "a.py").write_text("x = 1")
        (tmp_path / "b.py").write_text("y = 2")
        (tmp_path / "c.txt").write_text("not python")
        results = parse_directory(str(tmp_path))
        assert len(results) == 2
        assert all(r.success for r in results)

    def test_parse_nested_directory(self, tmp_path) -> None:
        """Should recursively discover files in subdirectories."""
        sub = tmp_path / "sub"
        sub.mkdir()
        (tmp_path / "a.py").write_text("x = 1")
        (sub / "b.py").write_text("y = 2")
        results = parse_directory(str(tmp_path))
        assert len(results) == 2

    def test_parse_with_errors(self, tmp_path) -> None:
        """Should include failed parses in results."""
        (tmp_path / "good.py").write_text("x = 1")
        (tmp_path / "bad.py").write_text("def foo(\n")
        results = parse_directory(str(tmp_path))
        assert len(results) == 2
        successes = [r for r in results if r.success]
        failures = [r for r in results if not r.success]
        assert len(successes) == 1
        assert len(failures) == 1
