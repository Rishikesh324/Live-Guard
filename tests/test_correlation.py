"""Tests for the correlation module — Risk Correlation Engine."""

import pytest

from llm_sast.correlation import (
    CorrelatedFinding,
    CorrelationResult,
    correlate,
    _compute_confidence,
    _compute_project_score,
    _generate_executive_summary,
    _get_risk_level,
    _semantic_dedup,
)
from llm_sast.owasp import OWASPCategory
from llm_sast.severity import SeverityLevel
from llm_sast.utils import Finding


def _make_finding(
    filename: str = "test.py",
    line_number: int = 10,
    vulnerability: str = "Test Vuln",
    severity: SeverityLevel = SeverityLevel.HIGH,
    rule_id: str = "LLM-SEC-001",
) -> Finding:
    """Create a test Finding with sane defaults."""
    return Finding(
        filename=filename,
        line_number=line_number,
        vulnerability=vulnerability,
        description="A test vulnerability.",
        severity=severity,
        owasp_category=OWASPCategory.LLM01,
        recommendation="Fix the issue.",
        rule_id=rule_id,
        code_snippet="x = insecure()",
    )


# ---------------------------------------------------------------------------
# CorrelatedFinding
# ---------------------------------------------------------------------------

class TestCorrelatedFinding:
    """Tests for the CorrelatedFinding dataclass."""

    def test_defaults(self) -> None:
        """CorrelatedFinding should have valid defaults."""
        f = _make_finding()
        cf = CorrelatedFinding(finding=f)
        assert cf.confidence == 0.0
        assert cf.duplicate_count == 1
        assert cf.impact_score == 0.0

    def test_to_dict_includes_confidence(self) -> None:
        """to_dict should include confidence and impact_score."""
        f = _make_finding()
        cf = CorrelatedFinding(finding=f, confidence=0.85, duplicate_count=3, impact_score=12.5)
        d = cf.to_dict()
        assert d["confidence"] == 0.85
        assert d["duplicate_count"] == 3
        assert d["impact_score"] == 12.5
        assert "filename" in d  # inherited from Finding

    def test_confidence_rounding(self) -> None:
        """Confidence should be rounded to 3 decimal places."""
        f = _make_finding()
        cf = CorrelatedFinding(finding=f, confidence=0.12345678)
        d = cf.to_dict()
        assert d["confidence"] == 0.123


# ---------------------------------------------------------------------------
# CorrelationResult
# ---------------------------------------------------------------------------

class TestCorrelationResult:
    """Tests for the CorrelationResult dataclass."""

    def test_empty_result(self) -> None:
        """Empty result should have score 100 and zero findings."""
        result = CorrelationResult()
        assert result.project_score == 100
        assert result.risk_level == "Minimal Risk"
        assert result.total_correlated == 0
        assert result.duplicates_removed == 0

    def test_to_dict_structure(self) -> None:
        """to_dict should have all expected keys."""
        result = CorrelationResult(
            project_score=72,
            risk_level="Low Risk",
            executive_summary="Test summary.",
        )
        d = result.to_dict()
        assert d["project_score"] == 72
        assert d["risk_level"] == "Low Risk"
        assert d["executive_summary"] == "Test summary."
        assert "correlated_findings" in d
        assert "risk_breakdown" in d


# ---------------------------------------------------------------------------
# Semantic Dedup
# ---------------------------------------------------------------------------

class TestSemanticDedup:
    """Tests for the semantic deduplication step."""

    def test_no_duplicates(self) -> None:
        """Unique findings should remain unchanged."""
        findings = [
            _make_finding(filename="a.py", line_number=10),
            _make_finding(filename="b.py", line_number=20),
        ]
        deduped, removed = _semantic_dedup(findings)
        assert len(deduped) == 2
        assert removed == 0

    def test_adjacent_lines_merged(self) -> None:
        """Findings on adjacent lines in the same file with same vuln type should merge."""
        findings = [
            _make_finding(filename="a.py", line_number=10, vulnerability="X"),
            _make_finding(filename="a.py", line_number=11, vulnerability="X"),
            _make_finding(filename="a.py", line_number=12, vulnerability="X"),
        ]
        deduped, removed = _semantic_dedup(findings)
        assert len(deduped) == 1
        assert removed == 2
        assert deduped[0][1] == 3  # duplicate_count

    def test_non_adjacent_lines_kept(self) -> None:
        """Findings far apart in the same file should NOT merge."""
        findings = [
            _make_finding(filename="a.py", line_number=10, vulnerability="X"),
            _make_finding(filename="a.py", line_number=100, vulnerability="X"),
        ]
        deduped, removed = _semantic_dedup(findings)
        assert len(deduped) == 2
        assert removed == 0

    def test_different_vuln_types_separate(self) -> None:
        """Different vulnerability types on the same line should NOT merge."""
        findings = [
            _make_finding(filename="a.py", line_number=10, vulnerability="X"),
            _make_finding(filename="a.py", line_number=11, vulnerability="Y"),
        ]
        deduped, removed = _semantic_dedup(findings)
        assert len(deduped) == 2
        assert removed == 0

    def test_different_files_separate(self) -> None:
        """Same vuln type but different files should NOT merge."""
        findings = [
            _make_finding(filename="a.py", line_number=10, vulnerability="X"),
            _make_finding(filename="b.py", line_number=10, vulnerability="X"),
        ]
        deduped, removed = _semantic_dedup(findings)
        assert len(deduped) == 2
        assert removed == 0

    def test_keeps_earliest_line(self) -> None:
        """Representative finding should be the one with the earliest line."""
        findings = [
            _make_finding(filename="a.py", line_number=12, vulnerability="X"),
            _make_finding(filename="a.py", line_number=10, vulnerability="X"),
            _make_finding(filename="a.py", line_number=11, vulnerability="X"),
        ]
        deduped, _ = _semantic_dedup(findings)
        assert len(deduped) == 1
        assert deduped[0][0].line_number == 10


# ---------------------------------------------------------------------------
# Confidence Scoring
# ---------------------------------------------------------------------------

class TestConfidenceScoring:
    """Tests for the confidence scoring function."""

    def test_critical_high_confidence(self) -> None:
        """CRITICAL + highly specific rule should score near 1.0."""
        f = _make_finding(severity=SeverityLevel.CRITICAL, rule_id="LLM-SEC-001")
        corroboration_map = {"test.py": 5}
        conf = _compute_confidence(f, corroboration_map)
        assert conf >= 0.8
        assert conf <= 1.0

    def test_info_low_confidence(self) -> None:
        """INFO + heuristic rule should score low."""
        f = _make_finding(severity=SeverityLevel.INFO, rule_id="LLM-SEC-009")
        corroboration_map = {"test.py": 1}
        conf = _compute_confidence(f, corroboration_map)
        assert conf >= 0.0
        assert conf <= 0.5

    def test_corroboration_boost(self) -> None:
        """More rules flagging the same file should increase confidence."""
        f = _make_finding(severity=SeverityLevel.MEDIUM, rule_id="LLM-SEC-003")
        low_corr = _compute_confidence(f, {"test.py": 1})
        high_corr = _compute_confidence(f, {"test.py": 8})
        assert high_corr > low_corr

    def test_confidence_bounded(self) -> None:
        """Confidence should always be between 0 and 1."""
        f = _make_finding(severity=SeverityLevel.CRITICAL, rule_id="LLM-SEC-001")
        conf = _compute_confidence(f, {"test.py": 100})
        assert 0.0 <= conf <= 1.0


# ---------------------------------------------------------------------------
# Project Score
# ---------------------------------------------------------------------------

class TestProjectScore:
    """Tests for the project score computation."""

    def test_perfect_score_no_findings(self) -> None:
        """No findings should yield score 100."""
        score, breakdown = _compute_project_score([], 10)
        assert score == 100
        assert len(breakdown) == 0

    def test_critical_findings_reduce_score(self) -> None:
        """CRITICAL findings should cause a large penalty."""
        f = _make_finding(severity=SeverityLevel.CRITICAL, rule_id="LLM-SEC-001")
        cf = CorrelatedFinding(finding=f, confidence=0.9, duplicate_count=1)
        score, _ = _compute_project_score([cf], 5)
        assert score < 100

    def test_score_cannot_go_below_zero(self) -> None:
        """Score should be capped at 0, never negative."""
        findings = [
            CorrelatedFinding(
                finding=_make_finding(severity=SeverityLevel.CRITICAL, rule_id="LLM-SEC-001"),
                confidence=1.0,
                duplicate_count=10,
            )
            for _ in range(50)
        ]
        score, _ = _compute_project_score(findings, 2)
        assert score == 0

    def test_larger_project_gentler_penalty(self) -> None:
        """Same finding should hurt less in a larger project."""
        cf = CorrelatedFinding(
            finding=_make_finding(severity=SeverityLevel.HIGH),
            confidence=0.8,
            duplicate_count=1,
        )
        score_small, _ = _compute_project_score([cf], 2)
        score_large, _ = _compute_project_score([cf], 500)
        assert score_large >= score_small

    def test_risk_breakdown_populated(self) -> None:
        """Risk breakdown should map vulnerability names to penalties."""
        cf1 = CorrelatedFinding(
            finding=_make_finding(vulnerability="VulnA", severity=SeverityLevel.HIGH),
            confidence=0.8,
        )
        cf2 = CorrelatedFinding(
            finding=_make_finding(vulnerability="VulnB", severity=SeverityLevel.MEDIUM),
            confidence=0.6,
        )
        _, breakdown = _compute_project_score([cf1, cf2], 5)
        assert "VulnA" in breakdown
        assert "VulnB" in breakdown
        assert breakdown["VulnA"] > 0
        assert breakdown["VulnB"] > 0


# ---------------------------------------------------------------------------
# Risk Level
# ---------------------------------------------------------------------------

class TestRiskLevel:
    """Tests for the score → risk level mapping."""

    @pytest.mark.parametrize("score,expected", [
        (0, "Critical Risk"),
        (20, "Critical Risk"),
        (21, "High Risk"),
        (40, "High Risk"),
        (41, "Medium Risk"),
        (60, "Medium Risk"),
        (61, "Low Risk"),
        (80, "Low Risk"),
        (81, "Minimal Risk"),
        (100, "Minimal Risk"),
    ])
    def test_boundaries(self, score: int, expected: str) -> None:
        """Score boundaries should map to correct risk levels."""
        assert _get_risk_level(score) == expected


# ---------------------------------------------------------------------------
# Executive Summary
# ---------------------------------------------------------------------------

class TestExecutiveSummary:
    """Tests for the executive summary generation."""

    def test_no_findings_summary(self) -> None:
        """Summary with no findings should indicate safety."""
        summary = _generate_executive_summary(
            [], 100, "Minimal Risk", 10, 0, {},
        )
        assert "100/100" in summary
        assert "Minimal Risk" in summary
        assert "No security findings" in summary

    def test_summary_contains_score(self) -> None:
        """Summary should mention the project score."""
        cf = CorrelatedFinding(
            finding=_make_finding(severity=SeverityLevel.CRITICAL),
            confidence=0.9,
        )
        summary = _generate_executive_summary(
            [cf], 35, "High Risk", 10, 2, {"Test Vuln": 15.0},
        )
        assert "35/100" in summary
        assert "High Risk" in summary

    def test_summary_contains_top_vulns(self) -> None:
        """Summary should list the top vulnerability types."""
        cf = CorrelatedFinding(
            finding=_make_finding(vulnerability="Hardcoded API Key"),
            confidence=0.9,
        )
        summary = _generate_executive_summary(
            [cf], 50, "Medium Risk", 5, 0,
            {"Hardcoded API Key": 20.0, "Prompt Injection": 10.0},
        )
        assert "Hardcoded API Key" in summary

    def test_summary_mentions_dedup(self) -> None:
        """Summary should mention deduplication when duplicates were removed."""
        cf = CorrelatedFinding(
            finding=_make_finding(),
            confidence=0.8,
        )
        summary = _generate_executive_summary(
            [cf], 60, "Medium Risk", 10, 5, {"Test Vuln": 10.0},
        )
        assert "5 duplicate" in summary

    def test_summary_has_action_recommendation(self) -> None:
        """Summary should end with an action recommendation."""
        cf = CorrelatedFinding(
            finding=_make_finding(severity=SeverityLevel.CRITICAL),
            confidence=0.9,
        )
        summary = _generate_executive_summary(
            [cf], 15, "Critical Risk", 5, 0, {"Test Vuln": 30.0},
        )
        assert "remediation" in summary.lower()


# ---------------------------------------------------------------------------
# correlate() — End-to-End
# ---------------------------------------------------------------------------

class TestCorrelateEndToEnd:
    """End-to-end tests for the correlate() function."""

    def test_empty_findings(self) -> None:
        """No findings should produce a perfect score."""
        result = correlate([], 10)
        assert result.project_score == 100
        assert result.risk_level == "Minimal Risk"
        assert result.total_correlated == 0
        assert result.duplicates_removed == 0
        assert "No security findings" in result.executive_summary

    def test_single_finding(self) -> None:
        """Single finding should be scored and summarised."""
        findings = [_make_finding(severity=SeverityLevel.HIGH)]
        result = correlate(findings, 10)
        assert result.total_correlated == 1
        assert result.project_score < 100
        assert result.duplicates_removed == 0
        assert result.correlated_findings[0].confidence > 0

    def test_duplicates_removed(self) -> None:
        """Adjacent-line duplicates should be collapsed."""
        findings = [
            _make_finding(line_number=10, vulnerability="X"),
            _make_finding(line_number=11, vulnerability="X"),
            _make_finding(line_number=12, vulnerability="X"),
        ]
        result = correlate(findings, 5)
        assert result.total_correlated == 1
        assert result.duplicates_removed == 2
        assert result.correlated_findings[0].duplicate_count == 3

    def test_multiple_vuln_types(self) -> None:
        """Multiple vulnerability types should produce risk breakdown."""
        findings = [
            _make_finding(vulnerability="Hardcoded API Key", severity=SeverityLevel.CRITICAL, rule_id="LLM-SEC-001"),
            _make_finding(vulnerability="Prompt Injection", severity=SeverityLevel.HIGH, rule_id="LLM-SEC-002", line_number=20),
            _make_finding(vulnerability="Cost Abuse", severity=SeverityLevel.MEDIUM, rule_id="LLM-SEC-009", line_number=30),
        ]
        result = correlate(findings, 5)
        assert result.total_correlated == 3
        assert "Hardcoded API Key" in result.risk_breakdown
        assert "Prompt Injection" in result.risk_breakdown
        assert "Cost Abuse" in result.risk_breakdown

    def test_high_volume_findings_low_score(self) -> None:
        """Many critical findings should produce a very low score."""
        findings = [
            _make_finding(
                vulnerability="Critical Bug",
                severity=SeverityLevel.CRITICAL,
                rule_id="LLM-SEC-005",
                line_number=i * 100,
            )
            for i in range(20)
        ]
        result = correlate(findings, 3)
        assert result.project_score <= 20
        assert "Critical Risk" in result.risk_level or "High Risk" in result.risk_level

    def test_executive_summary_present(self) -> None:
        """correlate() should always produce a non-empty executive summary."""
        result = correlate([_make_finding()], 5)
        assert len(result.executive_summary) > 50

    def test_correlation_result_serializable(self) -> None:
        """to_dict should produce a valid dictionary."""
        findings = [_make_finding()]
        result = correlate(findings, 5)
        d = result.to_dict()
        assert isinstance(d["project_score"], int)
        assert isinstance(d["risk_level"], str)
        assert isinstance(d["correlated_findings"], list)
        assert len(d["correlated_findings"]) == 1
        assert "confidence" in d["correlated_findings"][0]
