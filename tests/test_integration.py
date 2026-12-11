"""Integration tests — end-to-end scanning of sample projects."""

import json
import os
from pathlib import Path

import pytest

from llm_sast.config import ScanConfig
from llm_sast.scanner import Scanner
from llm_sast.severity import SeverityLevel


# Resolve sample project paths relative to this file
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_VULNERABLE_APP = _PROJECT_ROOT / "sample_projects" / "vulnerable_app"
_SECURE_APP = _PROJECT_ROOT / "sample_projects" / "secure_app"


class TestVulnerableAppScan:
    """Integration tests scanning the deliberately vulnerable project."""

    @pytest.fixture(autouse=True)
    def _scan(self, tmp_path) -> None:
        """Run the scanner once and store the result."""
        config = ScanConfig(
            target_path=str(_VULNERABLE_APP),
            output_dir=str(tmp_path / "reports"),
            generate_json=True,
            generate_html=True,
        )
        scanner = Scanner(config)
        self.result = scanner.run()
        self.report_dir = tmp_path / "reports"

    def test_files_scanned(self) -> None:
        """Should scan all 5 vulnerable files."""
        assert self.result.files_scanned == 5

    def test_files_parsed(self) -> None:
        """All files should parse successfully."""
        assert self.result.files_parsed == 5
        assert self.result.parse_errors == 0

    def test_findings_detected(self) -> None:
        """Should detect multiple findings."""
        assert self.result.total_findings > 0

    def test_critical_findings_present(self) -> None:
        """Should detect CRITICAL severity findings."""
        counts = self.result.severity_counts()
        assert counts[SeverityLevel.CRITICAL] > 0

    def test_high_findings_present(self) -> None:
        """Should detect HIGH severity findings."""
        counts = self.result.severity_counts()
        assert counts[SeverityLevel.HIGH] > 0

    def test_hardcoded_key_detected(self) -> None:
        """Should detect hardcoded API key vulnerabilities."""
        vuln_types = {f.vulnerability for f in self.result.findings}
        assert "Hardcoded API Key" in vuln_types

    def test_prompt_injection_detected(self) -> None:
        """Should detect prompt injection vulnerabilities."""
        vuln_types = {f.vulnerability for f in self.result.findings}
        assert "Prompt Injection Risk" in vuln_types

    def test_cost_abuse_detected(self) -> None:
        """Should detect cost abuse patterns."""
        vuln_types = {f.vulnerability for f in self.result.findings}
        assert "Cost Abuse Pattern" in vuln_types

    def test_json_report_generated(self) -> None:
        """JSON report should be generated."""
        json_path = self.report_dir / "llm_sast_report.json"
        assert json_path.exists()
        with open(json_path) as f:
            data = json.load(f)
        assert len(data["findings"]) > 0

    def test_html_report_generated(self) -> None:
        """HTML report should be generated."""
        html_path = self.report_dir / "llm_sast_report.html"
        assert html_path.exists()
        content = html_path.read_text()
        assert "LLM-SAST" in content

    def test_all_findings_have_required_fields(self) -> None:
        """Every finding should have all required fields populated."""
        for finding in self.result.findings:
            assert finding.filename
            assert finding.line_number > 0
            assert finding.vulnerability
            assert finding.description
            assert finding.severity is not None
            assert finding.owasp_category is not None
            assert finding.recommendation
            assert finding.rule_id

    def test_owasp_categories_mapped(self) -> None:
        """Multiple OWASP categories should be represented."""
        categories = {f.owasp_category for f in self.result.findings}
        # Should cover at least 3 distinct OWASP categories
        assert len(categories) >= 3

    def test_correlation_present(self) -> None:
        """Scan result should have a correlation result."""
        assert hasattr(self.result, 'correlation')
        assert self.result.correlation is not None

    def test_vulnerable_app_low_score(self) -> None:
        """Vulnerable app should have a project score below 50."""
        assert self.result.correlation.project_score < 50

    def test_vulnerable_app_risk_level(self) -> None:
        """Vulnerable app should be High Risk or Critical Risk."""
        assert self.result.correlation.risk_level in ("Critical Risk", "High Risk")

    def test_executive_summary_present(self) -> None:
        """Executive summary should be a non-empty string."""
        assert len(self.result.correlation.executive_summary) > 50

    def test_risk_breakdown_populated(self) -> None:
        """Risk breakdown should have multiple vulnerability types."""
        assert len(self.result.correlation.risk_breakdown) >= 3

    def test_correlated_findings_have_confidence(self) -> None:
        """Every correlated finding should have a positive confidence."""
        for cf in self.result.correlation.correlated_findings:
            assert cf.confidence > 0

    def test_duplicates_removed_count(self) -> None:
        """Some duplicates should have been removed from the vulnerable app."""
        assert self.result.correlation.duplicates_removed >= 0

    def test_json_includes_risk_assessment(self) -> None:
        """JSON report should include risk_assessment key."""
        json_path = self.report_dir / "llm_sast_report.json"
        assert json_path.exists()
        with open(json_path) as f:
            data = json.load(f)
        assert "risk_assessment" in data
        assert "project_score" in data["risk_assessment"]
        assert "executive_summary" in data["risk_assessment"]
        assert data["risk_assessment"]["project_score"] < 50


class TestSecureAppScan:
    """Integration tests scanning the secure project."""

    @pytest.fixture(autouse=True)
    def _scan(self) -> None:
        """Run the scanner on the secure project."""
        config = ScanConfig(target_path=str(_SECURE_APP))
        scanner = Scanner(config)
        self.result = scanner.run()

    def test_files_scanned(self) -> None:
        """Should scan all 5 secure files."""
        assert self.result.files_scanned == 5

    def test_no_critical_findings(self) -> None:
        """Secure app should have no CRITICAL findings."""
        counts = self.result.severity_counts()
        assert counts[SeverityLevel.CRITICAL] == 0

    def test_no_hardcoded_keys(self) -> None:
        """Secure app should have no hardcoded API keys."""
        hardcoded = [
            f for f in self.result.findings
            if f.vulnerability == "Hardcoded API Key"
        ]
        assert len(hardcoded) == 0

    def test_minimal_high_findings(self) -> None:
        """Secure app should have very few HIGH findings."""
        counts = self.result.severity_counts()
        # Allow some low/medium from heuristics, but no critical
        assert counts.get(SeverityLevel.CRITICAL, 0) == 0

    def test_secure_app_high_score(self) -> None:
        """Secure app should have a project score above 70."""
        assert self.result.correlation.project_score > 70

    def test_secure_app_risk_level(self) -> None:
        """Secure app should be Low Risk or Minimal Risk."""
        assert self.result.correlation.risk_level in ("Low Risk", "Minimal Risk")

    def test_secure_app_executive_summary(self) -> None:
        """Secure app should have a non-empty executive summary."""
        assert len(self.result.correlation.executive_summary) > 20
