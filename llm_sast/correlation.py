"""
Risk Correlation Engine for LLM-SAST.

Provides semantic deduplication, confidence scoring, project-wide security
scoring, and executive summary generation.  This module sits between
detection and reporting — it takes raw findings and produces a
CorrelationResult that enriches every finding with analytics.
"""

import logging
import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from llm_sast.severity import SeverityLevel, SEVERITY_WEIGHTS
from llm_sast.utils import Finding

logger = logging.getLogger("llm_sast")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Penalty multipliers per severity when computing the project score.
# A single CRITICAL finding should materially impact the score.
_PENALTY_MULTIPLIERS: Dict[SeverityLevel, float] = {
    SeverityLevel.CRITICAL: 15.0,
    SeverityLevel.HIGH: 8.0,
    SeverityLevel.MEDIUM: 3.0,
    SeverityLevel.LOW: 1.0,
    SeverityLevel.INFO: 0.5,
}

# Maximum number of adjacent lines that collapse into one finding
# during semantic deduplication (e.g., lines 10, 11, 12 → keep line 10).
_ADJACENT_LINE_THRESHOLD: int = 5

# Score → risk label boundaries (upper-inclusive)
_RISK_LEVELS: List[Tuple[int, str]] = [
    (20, "Critical Risk"),
    (40, "High Risk"),
    (60, "Medium Risk"),
    (80, "Low Risk"),
    (100, "Minimal Risk"),
]

# Confidence component weights (must sum to 1.0)
_W_SEVERITY: float = 0.40
_W_SPECIFICITY: float = 0.30
_W_CORROBORATION: float = 0.30

# Rule IDs considered highly specific (pattern-match + regex evidence)
_HIGHLY_SPECIFIC_RULES: Set[str] = {
    "LLM-SEC-001",  # Hardcoded API Key — regex match
    "LLM-SEC-005",  # Missing Output Validation — dangerous sink detected
    "LLM-SEC-007",  # Excessive Tool Permissions — tool keyword match
}

_MODERATELY_SPECIFIC_RULES: Set[str] = {
    "LLM-SEC-002",  # Prompt Injection — f-string / format detection
    "LLM-SEC-004",  # Missing Input Validation — input() tracking
    "LLM-SEC-006",  # Sensitive Data Leakage — PII pattern
}

# Remaining rules (LLM-SEC-003, 008, 009) are heuristic-based


# ---------------------------------------------------------------------------
# Correlated Finding
# ---------------------------------------------------------------------------

@dataclass
class CorrelatedFinding:
    """A Finding enriched with correlation analytics.

    Attributes:
        finding: The original Finding object.
        confidence: Confidence score 0.0–1.0 indicating detection certainty.
        duplicate_count: Number of raw findings that were merged into this one.
        impact_score: How much this finding penalised the project score.
    """

    finding: Finding
    confidence: float = 0.0
    duplicate_count: int = 1
    impact_score: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to a dictionary for JSON output."""
        d = self.finding.to_dict()
        d["confidence"] = round(self.confidence, 3)
        d["duplicate_count"] = self.duplicate_count
        d["impact_score"] = round(self.impact_score, 3)
        return d


# ---------------------------------------------------------------------------
# Correlation Result
# ---------------------------------------------------------------------------

@dataclass
class CorrelationResult:
    """Aggregated output of the Risk Correlation Engine.

    Attributes:
        correlated_findings: Deduplicated and scored findings.
        duplicates_removed: How many raw findings were collapsed.
        project_score: Integer 0–100 (higher = more secure).
        risk_level: Human-readable risk label.
        executive_summary: Multi-sentence prose for executives.
        risk_breakdown: Mapping of vulnerability type → total penalty.
    """

    correlated_findings: List[CorrelatedFinding] = field(default_factory=list)
    duplicates_removed: int = 0
    project_score: int = 100
    risk_level: str = "Minimal Risk"
    executive_summary: str = ""
    risk_breakdown: Dict[str, float] = field(default_factory=dict)

    @property
    def total_correlated(self) -> int:
        """Number of correlated (deduplicated) findings."""
        return len(self.correlated_findings)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the full result for JSON reports."""
        return {
            "project_score": self.project_score,
            "risk_level": self.risk_level,
            "duplicates_removed": self.duplicates_removed,
            "total_correlated_findings": self.total_correlated,
            "executive_summary": self.executive_summary,
            "risk_breakdown": {
                k: round(v, 2) for k, v in self.risk_breakdown.items()
            },
            "correlated_findings": [
                cf.to_dict() for cf in self.correlated_findings
            ],
        }


# ---------------------------------------------------------------------------
# Step 1: Semantic Deduplication
# ---------------------------------------------------------------------------

def _semantic_dedup(findings: List[Finding]) -> Tuple[List[Tuple[Finding, int]], int]:
    """Collapse related findings into representative entries.

    Groups by (vulnerability, filename) and then merges findings that
    are on adjacent lines (within ``_ADJACENT_LINE_THRESHOLD``).

    Returns:
        Tuple of:
        - List of (representative_finding, duplicate_count) pairs.
        - Total number of duplicates removed.
    """
    # Group by (vulnerability type, filename)
    groups: Dict[Tuple[str, str], List[Finding]] = {}
    for f in findings:
        key = (f.vulnerability, f.filename)
        groups.setdefault(key, []).append(f)

    deduped: List[Tuple[Finding, int]] = []
    total_removed = 0

    for _key, group in groups.items():
        # Sort by line number to detect adjacent runs
        group.sort(key=lambda f: f.line_number)

        # Walk through sorted group and merge adjacent findings
        current = group[0]
        current_count = 1
        current_max_line = current.line_number

        for f in group[1:]:
            if f.line_number - current_max_line <= _ADJACENT_LINE_THRESHOLD:
                # Same cluster — merge into the current representative
                current_count += 1
                current_max_line = f.line_number
                total_removed += 1
            else:
                # New cluster — emit the previous one
                deduped.append((current, current_count))
                current = f
                current_count = 1
                current_max_line = f.line_number

        # Emit last cluster
        deduped.append((current, current_count))

    return deduped, total_removed


# ---------------------------------------------------------------------------
# Step 2: Confidence Scoring
# ---------------------------------------------------------------------------

def _compute_confidence(
    finding: Finding,
    corroboration_map: Dict[str, int],
) -> float:
    """Compute a confidence score (0.0–1.0) for a single finding.

    Three components:
    - **Severity component** (40%): higher severity → higher confidence
      (the rule author already judged it to be serious).
    - **Specificity component** (30%): regex/pattern rules score higher
      than heuristic-only rules.
    - **Corroboration component** (30%): files flagged by multiple
      distinct rules get a boost.

    Args:
        finding: The Finding to score.
        corroboration_map: Dict mapping filename → number of distinct rules
            that produced findings for that file.

    Returns:
        Confidence float clamped to [0.0, 1.0].
    """
    # --- severity component ---
    weight = SEVERITY_WEIGHTS.get(finding.severity, 1)
    severity_score = weight / 5.0  # normalize 1-5 → 0.2-1.0

    # --- specificity component ---
    if finding.rule_id in _HIGHLY_SPECIFIC_RULES:
        specificity_score = 1.0
    elif finding.rule_id in _MODERATELY_SPECIFIC_RULES:
        specificity_score = 0.7
    else:
        specificity_score = 0.4  # heuristic-based rules

    # --- corroboration component ---
    distinct_rules = corroboration_map.get(finding.filename, 1)
    # More rules flagging the same file → more likely real issues exist.
    # Logarithmic scaling so diminishing returns past ~5 rules.
    corroboration_score = min(1.0, math.log2(distinct_rules + 1) / math.log2(10))

    confidence = (
        _W_SEVERITY * severity_score
        + _W_SPECIFICITY * specificity_score
        + _W_CORROBORATION * corroboration_score
    )

    return max(0.0, min(1.0, confidence))


# ---------------------------------------------------------------------------
# Step 3: Project Score
# ---------------------------------------------------------------------------

def _compute_project_score(
    correlated: List[CorrelatedFinding],
    files_scanned: int,
) -> Tuple[int, Dict[str, float]]:
    """Compute an overall project security score (0–100).

    The score starts at 100 and is reduced by a penalty for each
    correlated finding.  The penalty is:

        penalty_i = severity_multiplier × confidence × (1 + log2(dup_count))

    Then normalised by the project size so a single finding in a large
    project hurts less than in a tiny one:

        total_penalty = Σ penalty_i  ÷  max(1, log2(files_scanned + 1))

    Args:
        correlated: List of CorrelatedFinding objects.
        files_scanned: Total Python files in the project.

    Returns:
        Tuple of (integer score 0-100, risk_breakdown dict).
    """
    risk_breakdown: Dict[str, float] = {}
    total_penalty = 0.0

    for cf in correlated:
        multiplier = _PENALTY_MULTIPLIERS.get(cf.finding.severity, 1.0)
        dup_factor = 1.0 + math.log2(max(1, cf.duplicate_count))
        penalty = multiplier * cf.confidence * dup_factor

        cf.impact_score = penalty

        vuln = cf.finding.vulnerability
        risk_breakdown[vuln] = risk_breakdown.get(vuln, 0.0) + penalty
        total_penalty += penalty

    # Normalise by project size (larger projects get a gentler curve)
    size_factor = max(1.0, math.log2(files_scanned + 1))
    normalised_penalty = total_penalty / size_factor

    score = max(0, int(round(100 - normalised_penalty)))
    return score, risk_breakdown


# ---------------------------------------------------------------------------
# Step 4: Risk Level
# ---------------------------------------------------------------------------

def _get_risk_level(score: int) -> str:
    """Map a project score to a human-readable risk label.

    Args:
        score: Integer 0–100.

    Returns:
        Risk level string.
    """
    for threshold, label in _RISK_LEVELS:
        if score <= threshold:
            return label
    return "Minimal Risk"


# ---------------------------------------------------------------------------
# Step 5: Executive Summary
# ---------------------------------------------------------------------------

def _generate_executive_summary(
    correlated: List[CorrelatedFinding],
    score: int,
    risk_level: str,
    files_scanned: int,
    duplicates_removed: int,
    risk_breakdown: Dict[str, float],
) -> str:
    """Generate a multi-sentence executive summary.

    Written for a non-technical audience (CTO, CISO, project manager).

    Args:
        correlated: The correlated findings list.
        score: The project security score.
        risk_level: The risk level label.
        files_scanned: Number of files scanned.
        duplicates_removed: Number of duplicates removed.
        risk_breakdown: Vulnerability type → penalty mapping.

    Returns:
        A multi-sentence executive summary string.
    """
    if not correlated:
        return (
            f"Project Security Score: {score}/100 ({risk_level}). "
            f"No security findings were detected across {files_scanned} "
            "scanned files. This score covers enabled checks only. "
            "Review unsupported flows and runtime controls separately."
        )

    # Count affected files
    affected_files = len({cf.finding.filename for cf in correlated})

    # Severity counts
    sev_counts: Dict[SeverityLevel, int] = {}
    for cf in correlated:
        sev_counts[cf.finding.severity] = sev_counts.get(cf.finding.severity, 0) + 1

    # Top 3 most impactful vulnerability types
    sorted_vulns = sorted(risk_breakdown.items(), key=lambda x: x[1], reverse=True)
    top_vulns = sorted_vulns[:3]

    # Build summary
    parts: List[str] = []

    # Opening
    parts.append(
        f"Project Security Score: {score}/100 ({risk_level}). "
        f"Analysis of {files_scanned} Python files identified "
        f"{len(correlated)} unique security findings across "
        f"{affected_files} file{'s' if affected_files != 1 else ''}."
    )

    # Dedup note
    if duplicates_removed > 0:
        parts.append(
            f"{duplicates_removed} duplicate finding{'s' if duplicates_removed != 1 else ''} "
            f"{'were' if duplicates_removed != 1 else 'was'} "
            f"consolidated during correlation analysis."
        )

    # Severity highlight
    critical = sev_counts.get(SeverityLevel.CRITICAL, 0)
    high = sev_counts.get(SeverityLevel.HIGH, 0)
    if critical > 0 or high > 0:
        severity_parts = []
        if critical > 0:
            severity_parts.append(f"{critical} critical")
        if high > 0:
            severity_parts.append(f"{high} high-severity")
        parts.append(
            f"Of these, {' and '.join(severity_parts)} "
            f"finding{'s require' if (critical + high) != 1 else ' requires'} "
            f"immediate attention."
        )

    # Top vulnerabilities
    if top_vulns:
        vuln_list = ", ".join(f"{v[0]}" for v in top_vulns)
        parts.append(
            f"The highest-impact vulnerability types are: {vuln_list}."
        )

    # Action recommendation
    if score <= 20:
        parts.append(
            "Immediate remediation is strongly recommended before "
            "deployment. Critical vulnerabilities pose a direct risk "
            "of data breach or system compromise."
        )
    elif score <= 40:
        parts.append(
            "Significant security improvements are needed. Prioritise "
            "addressing critical and high-severity findings before "
            "the next release cycle."
        )
    elif score <= 60:
        parts.append(
            "The project has moderate security gaps. Address high-severity "
            "findings first, then work through medium-severity items "
            "as part of regular development."
        )
    elif score <= 80:
        parts.append(
            "The project follows generally good security practices. "
            "Resolve remaining findings to strengthen the security posture."
        )
    else:
        parts.append(
            "The project demonstrates strong security practices. "
            "Consider addressing remaining informational findings "
            "for defence-in-depth."
        )

    return " ".join(parts)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def correlate(
    findings: List[Finding],
    files_scanned: int,
) -> CorrelationResult:
    """Run the full Risk Correlation Engine pipeline.

    Pipeline steps:
    1. Semantic deduplication (adjacent-line and same-type collapse)
    2. Confidence scoring (severity + specificity + corroboration)
    3. Project score computation (weighted penalty model)
    4. Risk level classification
    5. Executive summary generation

    Args:
        findings: Raw findings from the detection phase.
        files_scanned: Total number of Python files in the project.

    Returns:
        CorrelationResult with enriched findings and analytics.
    """
    if not findings:
        summary = _generate_executive_summary(
            [], 100, "Minimal Risk", files_scanned, 0, {},
        )
        return CorrelationResult(
            project_score=100,
            risk_level="Minimal Risk",
            executive_summary=summary,
        )

    # Step 1: Deduplicate
    deduped, duplicates_removed = _semantic_dedup(findings)

    logger.info(
        "Correlation: %d raw findings -> %d unique (%d duplicates removed)",
        len(findings), len(deduped), duplicates_removed,
    )

    # Build corroboration map: filename → number of distinct rules
    file_rules: Dict[str, Set[str]] = {}
    for f in findings:
        file_rules.setdefault(f.filename, set()).add(f.rule_id)
    corroboration_map = {fn: len(rules) for fn, rules in file_rules.items()}

    # Step 2: Score each finding
    correlated: List[CorrelatedFinding] = []
    for finding, dup_count in deduped:
        confidence = _compute_confidence(finding, corroboration_map)
        correlated.append(CorrelatedFinding(
            finding=finding,
            confidence=confidence,
            duplicate_count=dup_count,
        ))

    # Step 3: Project score
    score, risk_breakdown = _compute_project_score(correlated, files_scanned)

    # Step 4: Risk level
    risk_level = _get_risk_level(score)

    # Step 5: Executive summary
    executive_summary = _generate_executive_summary(
        correlated, score, risk_level,
        files_scanned, duplicates_removed, risk_breakdown,
    )

    logger.info(
        "Risk Assessment: %d/100 (%s) — %d correlated findings",
        score, risk_level, len(correlated),
    )

    return CorrelationResult(
        correlated_findings=correlated,
        duplicates_removed=duplicates_removed,
        project_score=score,
        risk_level=risk_level,
        executive_summary=executive_summary,
        risk_breakdown=risk_breakdown,
    )
