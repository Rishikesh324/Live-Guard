"""Tests for the utils module."""

import ast
import os
import tempfile

import pytest
from llm_sast.owasp import OWASPCategory
from llm_sast.severity import SeverityLevel
from llm_sast.utils import (
    Finding,
    discover_python_files,
    find_keyword_arg,
    get_attribute_chain,
    get_name_id,
    get_source_line,
    get_string_value,
    is_format_call,
    is_fstring,
    is_string_concat,
    node_contains_name,
    setup_logging,
)


class TestFinding:
    """Tests for the Finding dataclass."""

    def _make_finding(self) -> Finding:
        return Finding(
            filename="test.py",
            line_number=10,
            vulnerability="Test Vuln",
            description="A test vulnerability.",
            severity=SeverityLevel.HIGH,
            owasp_category=OWASPCategory.LLM01,
            recommendation="Fix it.",
            rule_id="TEST-001",
            code_snippet="x = 1",
        )

    def test_creation(self) -> None:
        """Finding should be created with all fields."""
        f = self._make_finding()
        assert f.filename == "test.py"
        assert f.line_number == 10
        assert f.severity == SeverityLevel.HIGH

    def test_to_dict(self) -> None:
        """to_dict should serialize all fields to plain types."""
        d = self._make_finding().to_dict()
        assert d["filename"] == "test.py"
        assert d["severity"] == "HIGH"
        assert d["owasp_category"] == OWASPCategory.LLM01.value
        assert isinstance(d["line_number"], int)


class TestDiscoverPythonFiles:
    """Tests for file discovery."""

    def test_discover_single_file(self, tmp_path) -> None:
        """Should return a single .py file."""
        py_file = tmp_path / "test.py"
        py_file.write_text("x = 1")
        result = discover_python_files(str(py_file))
        assert len(result) == 1
        assert result[0].endswith("test.py")

    def test_discover_directory(self, tmp_path) -> None:
        """Should find all .py files in a directory."""
        (tmp_path / "a.py").write_text("x = 1")
        (tmp_path / "b.py").write_text("y = 2")
        (tmp_path / "c.txt").write_text("not python")
        result = discover_python_files(str(tmp_path))
        assert len(result) == 2

    def test_discovers_uppercase_python_extension(self, tmp_path) -> None:
        """Python extensions should be recognized case-insensitively."""
        (tmp_path / "api.PY").write_text("x = 1")

        result = discover_python_files(str(tmp_path))

        assert len(result) == 1
        assert result[0].endswith("api.PY")

    def test_exclude_directories(self, tmp_path) -> None:
        """Should skip excluded directories."""
        sub = tmp_path / "__pycache__"
        sub.mkdir()
        (sub / "cached.py").write_text("x = 1")
        (tmp_path / "main.py").write_text("y = 2")
        result = discover_python_files(str(tmp_path))
        assert len(result) == 1

    def test_non_existent_path(self) -> None:
        """Non-existent path should return empty list."""
        result = discover_python_files("/nonexistent/path")
        assert result == []

    def test_non_python_file(self, tmp_path) -> None:
        """Non-Python file should return empty list."""
        txt_file = tmp_path / "readme.txt"
        txt_file.write_text("hello")
        result = discover_python_files(str(txt_file))
        assert result == []


class TestGetSourceLine:
    """Tests for source line retrieval."""

    def test_valid_line(self, tmp_path) -> None:
        """Should return the correct line content."""
        f = tmp_path / "test.py"
        f.write_text("line1\nline2\nline3\n")
        assert get_source_line(str(f), 2) == "line2"

    def test_out_of_range(self, tmp_path) -> None:
        """Out-of-range line should return empty string."""
        f = tmp_path / "test.py"
        f.write_text("line1\n")
        assert get_source_line(str(f), 99) == ""

    def test_nonexistent_file(self) -> None:
        """Non-existent file should return empty string."""
        assert get_source_line("/nonexistent.py", 1) == ""


class TestASTHelpers:
    """Tests for AST utility functions."""

    def test_get_attribute_chain_simple(self) -> None:
        """Should extract a.b.c from attribute chain."""
        tree = ast.parse("a.b.c")
        expr = tree.body[0].value  # type: ignore
        assert get_attribute_chain(expr) == "a.b.c"

    def test_get_attribute_chain_name(self) -> None:
        """Should return name from ast.Name node."""
        tree = ast.parse("x")
        expr = tree.body[0].value  # type: ignore
        assert get_attribute_chain(expr) == "x"

    def test_get_string_value_constant(self) -> None:
        """Should extract string from Constant node."""
        tree = ast.parse("'hello'")
        expr = tree.body[0].value  # type: ignore
        assert get_string_value(expr) == "hello"

    def test_get_string_value_non_string(self) -> None:
        """Should return None for non-string constants."""
        tree = ast.parse("42")
        expr = tree.body[0].value  # type: ignore
        assert get_string_value(expr) is None

    def test_get_name_id(self) -> None:
        """Should extract id from Name node."""
        tree = ast.parse("x")
        expr = tree.body[0].value  # type: ignore
        assert get_name_id(expr) == "x"

    def test_is_fstring(self) -> None:
        """Should detect f-strings."""
        tree = ast.parse('f"hello {x}"')
        expr = tree.body[0].value  # type: ignore
        assert is_fstring(expr) is True

    def test_is_not_fstring(self) -> None:
        """Regular strings should not be f-strings."""
        tree = ast.parse('"hello"')
        expr = tree.body[0].value  # type: ignore
        assert is_fstring(expr) is False

    def test_is_format_call(self) -> None:
        """Should detect .format() calls."""
        tree = ast.parse('"hello {}".format(x)')
        expr = tree.body[0].value  # type: ignore
        assert is_format_call(expr) is True

    def test_is_string_concat(self) -> None:
        """Should detect string concatenation."""
        tree = ast.parse('"hello " + x')
        expr = tree.body[0].value  # type: ignore
        assert is_string_concat(expr) is True

    def test_find_keyword_arg(self) -> None:
        """Should find a keyword argument by name."""
        tree = ast.parse("func(a=1, b=2)")
        call = tree.body[0].value  # type: ignore
        result = find_keyword_arg(call, "b")
        assert result is not None
        assert isinstance(result, ast.Constant)

    def test_find_keyword_arg_missing(self) -> None:
        """Should return None for missing keyword."""
        tree = ast.parse("func(a=1)")
        call = tree.body[0].value  # type: ignore
        assert find_keyword_arg(call, "z") is None

    def test_node_contains_name(self) -> None:
        """Should find named variables in AST subtree."""
        tree = ast.parse("a + b + c")
        expr = tree.body[0].value  # type: ignore
        assert node_contains_name(expr, {"b"}) is True
        assert node_contains_name(expr, {"z"}) is False


class TestSetupLogging:
    """Tests for logging configuration."""

    def test_returns_logger(self) -> None:
        """Should return a Logger instance."""
        import logging
        logger = setup_logging(verbose=False)
        assert isinstance(logger, logging.Logger)
        assert logger.name == "llm_sast"

    def test_verbose_sets_debug(self) -> None:
        """Verbose mode should set DEBUG level."""
        import logging
        logger = setup_logging(verbose=True)
        assert logger.level == logging.DEBUG
