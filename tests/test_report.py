"""Tests for the report module."""

import json
import os
import pytest

from llm_sast.detector import DetectionResult
from llm_sast.owasp import OWASPCategory
from llm_sast.report import (
    generate_console_report,
    generate_html_report,
    generate_json_report,
)
from llm_sast.scanner import ScanResult
from llm_sast.severity import SeverityLevel
from llm_sast.utils import Finding


def _make_scan_result(findings: list | None = None) -> ScanResult:
    """Create a ScanResult with optional findings for testing."""
    if findings is None:
        findings = []
    return ScanResult(
        target_path="/test/project",
        files_scanned=10,
        files_parsed=9,
        parse_errors=1,
        detection_result=DetectionResult(
            findings=findings,
            files_analyzed=9,
            rules_executed=9,
        ),
        duration_seconds=1.5,
    )


def _make_finding(
    severity: SeverityLevel = SeverityLevel.HIGH,
    vuln: str = "Test Vuln",
) -> Finding:
    """Create a test finding."""
    return Finding(
        filename="/test/file.py",
        line_number=10,
        vulnerability=vuln,
        description="A test vulnerability was found.",
        severity=severity,
        owasp_category=OWASPCategory.LLM01,
        recommendation="Fix the issue.",
        rule_id="TEST-001",
        code_snippet="x = insecure()",
    )


class TestConsoleReport:
    """Tests for console report generation."""

    def test_console_report_no_findings(self, capsys) -> None:
        """Should print 'no findings' for clean scans."""
        result = _make_scan_result()
        generate_console_report(result)
        captured = capsys.readouterr()
        assert "No security findings" in captured.out

    def test_console_report_with_findings(self, capsys) -> None:
        """Should print finding details."""
        findings = [_make_finding(), _make_finding(SeverityLevel.CRITICAL)]
        result = _make_scan_result(findings)
        generate_console_report(result)
        captured = capsys.readouterr()
        assert "Test Vuln" in captured.out
        assert "Files Scanned" in captured.out
        assert "10" in captured.out

    def test_console_report_summary_counts(self, capsys) -> None:
        """Should include severity count summary."""
        findings = [
            _make_finding(SeverityLevel.CRITICAL),
            _make_finding(SeverityLevel.HIGH),
            _make_finding(SeverityLevel.MEDIUM),
        ]
        result = _make_scan_result(findings)
        generate_console_report(result)
        captured = capsys.readouterr()
        assert "CRITICAL" in captured.out
        assert "HIGH" in captured.out


class TestJSONReport:
    """Tests for JSON report generation."""

    def test_generates_valid_json(self, tmp_path) -> None:
        """Should write valid JSON to the output path."""
        result = _make_scan_result([_make_finding()])
        path = str(tmp_path / "report.json")
        output = generate_json_report(result, path)
        assert os.path.exists(output)
        with open(output) as f:
            data = json.load(f)
        assert "findings" in data
        assert len(data["findings"]) == 1

    def test_json_structure(self, tmp_path) -> None:
        """JSON should contain scan_metadata and findings."""
        result = _make_scan_result()
        path = str(tmp_path / "report.json")
        generate_json_report(result, path)
        with open(path) as f:
            data = json.load(f)
        assert "scan_metadata" in data
        assert "report_format" in data
        assert data["scan_metadata"]["files_scanned"] == 10

    def test_json_finding_fields(self, tmp_path) -> None:
        """Each finding in JSON should have all required fields."""
        result = _make_scan_result([_make_finding()])
        path = str(tmp_path / "report.json")
        generate_json_report(result, path)
        with open(path) as f:
            data = json.load(f)
        finding = data["findings"][0]
        required_fields = [
            "filename", "line_number", "vulnerability", "description",
            "severity", "owasp_category", "recommendation", "rule_id",
        ]
        for field in required_fields:
            assert field in finding, f"Missing field: {field}"


class TestHTMLReport:
    """Tests for HTML report generation."""

    def test_generates_html_file(self, tmp_path) -> None:
        """Should write an HTML file."""
        result = _make_scan_result([_make_finding()])
        path = str(tmp_path / "report.html")
        output = generate_html_report(result, path)
        assert os.path.exists(output)
        content = open(output).read()
        assert "<!DOCTYPE html>" in content
        assert "LLM-SAST" in content

    def test_html_contains_findings(self, tmp_path) -> None:
        """HTML should contain finding details."""
        result = _make_scan_result([_make_finding()])
        path = str(tmp_path / "report.html")
        generate_html_report(result, path)
        content = open(path).read()
        assert "Test Vuln" in content
        assert "TEST-001" in content

    def test_html_no_findings(self, tmp_path) -> None:
        """HTML with no findings should show success message."""
        result = _make_scan_result()
        path = str(tmp_path / "report.html")
        generate_html_report(result, path)
        content = open(path).read()
        assert "No security findings" in content

    def test_html_escapes_special_chars(self, tmp_path) -> None:
        """HTML should escape special characters in findings."""
        finding = Finding(
            filename="test.py",
            line_number=1,
            vulnerability="XSS <script>alert('x')</script>",
            description="Contains <html> tags",
            severity=SeverityLevel.HIGH,
            owasp_category=OWASPCategory.LLM02,
            recommendation="Escape & sanitize",
            rule_id="TEST-002",
            code_snippet='x = "<script>"',
        )
        result = _make_scan_result([finding])
        path = str(tmp_path / "report.html")
        generate_html_report(result, path)
        content = open(path).read()
        # Raw HTML tags should be escaped
        assert "<script>alert" not in content
        assert "&lt;script&gt;" in content
