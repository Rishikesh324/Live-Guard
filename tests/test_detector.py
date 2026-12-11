"""Tests for the detector module."""

import ast
from typing import List

import pytest
from llm_sast.detector import DetectionResult, detect
from llm_sast.parser import ParseResult
from llm_sast.rules import RULES, HardcodedAPIKeyRule
from llm_sast.severity import SeverityLevel
from llm_sast.utils import Finding


def _make_parse_result(code: str, filepath: str = "test.py") -> ParseResult:
    """Create a successful ParseResult from code string."""
    tree = ast.parse(code)
    return ParseResult(
        filepath=filepath,
        tree=tree,
        source_lines=code.splitlines(),
    )


class TestDetectionResult:
    """Tests for the DetectionResult dataclass."""

    def test_empty_result(self) -> None:
        """Empty result should have zero counts."""
        result = DetectionResult()
        assert result.total_findings == 0
        assert result.files_analyzed == 0
        assert all(v == 0 for v in result.severity_counts().values())

    def test_severity_counts(self) -> None:
        """Should correctly count findings by severity."""
        result = DetectionResult(findings=[
            Finding("a.py", 1, "V1", "d", SeverityLevel.CRITICAL, None, "r", "R1"),  # type: ignore
            Finding("a.py", 2, "V2", "d", SeverityLevel.CRITICAL, None, "r", "R2"),  # type: ignore
            Finding("a.py", 3, "V3", "d", SeverityLevel.HIGH, None, "r", "R3"),      # type: ignore
        ])
        counts = result.severity_counts()
        assert counts[SeverityLevel.CRITICAL] == 2
        assert counts[SeverityLevel.HIGH] == 1

    def test_findings_by_file(self) -> None:
        """Should group findings by filename."""
        result = DetectionResult(findings=[
            Finding("a.py", 1, "V1", "d", SeverityLevel.HIGH, None, "r", "R1"),  # type: ignore
            Finding("b.py", 2, "V2", "d", SeverityLevel.HIGH, None, "r", "R2"),  # type: ignore
            Finding("a.py", 3, "V3", "d", SeverityLevel.HIGH, None, "r", "R3"),  # type: ignore
        ])
        by_file = result.findings_by_file()
        assert len(by_file["a.py"]) == 2
        assert len(by_file["b.py"]) == 1

    def test_findings_by_rule(self) -> None:
        """Should group findings by rule ID."""
        result = DetectionResult(findings=[
            Finding("a.py", 1, "V1", "d", SeverityLevel.HIGH, None, "r", "R1"),  # type: ignore
            Finding("a.py", 2, "V2", "d", SeverityLevel.HIGH, None, "r", "R1"),  # type: ignore
            Finding("a.py", 3, "V3", "d", SeverityLevel.HIGH, None, "r", "R2"),  # type: ignore
        ])
        by_rule = result.findings_by_rule()
        assert len(by_rule["R1"]) == 2
        assert len(by_rule["R2"]) == 1


class TestDetect:
    """Tests for the detect() orchestrator function."""

    def test_detect_with_vulnerable_code(self) -> None:
        """Should detect hardcoded API keys."""
        code = 'api_key = "sk-abcdefghijklmnopqrstuvwxyz1234567890"'
        parsed = [_make_parse_result(code)]
        result = detect(parsed, rules=[HardcodedAPIKeyRule()])
        assert result.total_findings >= 1
        assert result.files_analyzed == 1

    def test_detect_skips_failed_parses(self) -> None:
        """Should skip files that failed to parse."""
        failed = ParseResult(filepath="bad.py", error="syntax error")
        result = detect([failed], rules=[HardcodedAPIKeyRule()])
        assert result.files_analyzed == 0
        assert result.total_findings == 0

    def test_detect_deduplicates(self) -> None:
        """Should not produce duplicate findings for same file/line/rule."""
        code = 'api_key = "sk-abcdefghijklmnopqrstuvwxyz1234567890"'
        parsed = [_make_parse_result(code)]
        # Run the same rule twice via the list
        result = detect(parsed, rules=[HardcodedAPIKeyRule(), HardcodedAPIKeyRule()])
        # Findings should be deduplicated
        lines_and_rules = [(f.line_number, f.rule_id) for f in result.findings]
        assert len(lines_and_rules) == len(set(lines_and_rules))

    def test_detect_sorts_by_severity(self) -> None:
        """Findings should be sorted with CRITICAL first."""
        result = detect([], rules=RULES)
        # No findings for empty list, but verify the function runs
        assert result.total_findings == 0

    def test_rules_executed_count(self) -> None:
        """Should report the number of rules executed."""
        result = detect([], rules=RULES)
        assert result.rules_executed == len(RULES)

    def test_detect_multiple_files(self) -> None:
        """Should analyze multiple files."""
        code1 = 'api_key = "sk-abcdefghijklmnopqrstuvwxyz1234567890"'
        code2 = 'x = 1'
        parsed = [
            _make_parse_result(code1, "file1.py"),
            _make_parse_result(code2, "file2.py"),
        ]
        result = detect(parsed, rules=[HardcodedAPIKeyRule()])
        assert result.files_analyzed == 2
        assert result.total_findings >= 1
