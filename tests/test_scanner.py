"""Tests for the scanner module."""

import os
import pytest

from llm_sast.config import ScanConfig
from llm_sast.scanner import Scanner, ScanResult
from llm_sast.severity import SeverityLevel


class TestScanResult:
    """Tests for the ScanResult dataclass."""

    def test_empty_result(self) -> None:
        """Empty ScanResult should have zero counts."""
        result = ScanResult()
        assert result.total_findings == 0
        assert result.files_scanned == 0

    def test_to_dict(self) -> None:
        """to_dict should produce a serializable dictionary."""
        result = ScanResult(
            target_path="/test",
            files_scanned=5,
            files_parsed=4,
            parse_errors=1,
            duration_seconds=1.234,
        )
        d = result.to_dict()
        assert d["scan_metadata"]["files_scanned"] == 5
        assert d["scan_metadata"]["duration_seconds"] == 1.234
        assert isinstance(d["findings"], list)


class TestScanner:
    """Tests for the Scanner class."""

    def test_scan_empty_directory(self, tmp_path) -> None:
        """Scanning an empty directory should produce no findings."""
        config = ScanConfig(target_path=str(tmp_path))
        scanner = Scanner(config)
        result = scanner.run()
        assert result.files_scanned == 0
        assert result.total_findings == 0

    def test_scan_single_clean_file(self, tmp_path) -> None:
        """Scanning a clean file should produce no findings."""
        f = tmp_path / "clean.py"
        f.write_text("x = 1\ny = 2\n")
        config = ScanConfig(target_path=str(tmp_path))
        scanner = Scanner(config)
        result = scanner.run()
        assert result.files_scanned == 1
        assert result.files_parsed == 1

    def test_scan_vulnerable_file(self, tmp_path) -> None:
        """Scanning a file with hardcoded key should find it."""
        f = tmp_path / "vuln.py"
        f.write_text('api_key = "sk-abcdefghijklmnopqrstuvwxyz1234567890"\n')
        config = ScanConfig(target_path=str(tmp_path))
        scanner = Scanner(config)
        result = scanner.run()
        assert result.total_findings >= 1

    def test_scan_generates_json(self, tmp_path) -> None:
        """Should generate a JSON report when configured."""
        f = tmp_path / "test.py"
        f.write_text("x = 1\n")
        output_dir = tmp_path / "reports"
        config = ScanConfig(
            target_path=str(tmp_path),
            output_dir=str(output_dir),
            generate_json=True,
        )
        scanner = Scanner(config)
        scanner.run()
        json_file = output_dir / "llm_sast_report.json"
        assert json_file.exists()
        # Verify it's valid JSON
        import json
        with open(json_file) as fh:
            data = json.load(fh)
        assert "findings" in data

    def test_scan_generates_html(self, tmp_path) -> None:
        """Should generate an HTML report when configured."""
        f = tmp_path / "test.py"
        f.write_text("x = 1\n")
        output_dir = tmp_path / "reports"
        config = ScanConfig(
            target_path=str(tmp_path),
            output_dir=str(output_dir),
            generate_html=True,
        )
        scanner = Scanner(config)
        scanner.run()
        html_file = output_dir / "llm_sast_report.html"
        assert html_file.exists()
        content = html_file.read_text()
        assert "<html" in content
        assert "LLM-SAST" in content

    def test_scan_duration_tracked(self, tmp_path) -> None:
        """Duration should be a positive number."""
        f = tmp_path / "test.py"
        f.write_text("x = 1\n")
        config = ScanConfig(target_path=str(tmp_path))
        scanner = Scanner(config)
        result = scanner.run()
        assert result.duration_seconds > 0
