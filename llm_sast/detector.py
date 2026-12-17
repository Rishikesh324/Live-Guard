"""
Detection orchestrator for LLM-SAST.

Runs all registered rules against parsed AST trees and aggregates
findings with deduplication and statistics.
"""

import logging
from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple

from llm_sast.parser import ParseResult
from llm_sast.rules import RULES, Rule, FlowRule, is_request
from llm_sast.flow import ProjectFlow
from llm_sast.severity import SeverityLevel
from llm_sast.utils import Finding

logger = logging.getLogger("llm_sast")


@dataclass
class DetectionResult:
    """Aggregated detection results from running all rules.

    Attributes:
        findings: All detected security findings.
        files_analyzed: Number of files that were successfully analyzed.
        rules_executed: Number of rules that were executed.
        errors: List of (filename, error_message) tuples for failures.
    """

    findings: List[Finding] = field(default_factory=list)
    files_analyzed: int = 0
    rules_executed: int = 0
    errors: List[Tuple[str, str]] = field(default_factory=list)
    review_paths: list[tuple[str, list[int]]] = field(default_factory=list)

    @property
    def total_findings(self) -> int:
        """Total number of findings."""
        return len(self.findings)

    def severity_counts(self) -> Dict[SeverityLevel, int]:
        """Count findings grouped by severity level.

        Returns:
            Dictionary mapping SeverityLevel to count.
        """
        counts: Dict[SeverityLevel, int] = {s: 0 for s in SeverityLevel}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def findings_by_file(self) -> Dict[str, List[Finding]]:
        """Group findings by filename.

        Returns:
            Dictionary mapping filename to list of findings.
        """
        by_file: Dict[str, List[Finding]] = {}
        for f in self.findings:
            by_file.setdefault(f.filename, []).append(f)
        return by_file

    def findings_by_rule(self) -> Dict[str, List[Finding]]:
        """Group findings by rule ID.

        Returns:
            Dictionary mapping rule_id to list of findings.
        """
        by_rule: Dict[str, List[Finding]] = {}
        for f in self.findings:
            by_rule.setdefault(f.rule_id, []).append(f)
        return by_rule


def detect(
    parsed_files: List[ParseResult],
    rules: List[Rule] | None = None,
) -> DetectionResult:
    """Run all security rules against parsed files and return findings.

    Iterates through every rule for every successfully parsed file,
    collects findings, deduplicates by (filename, line, rule_id),
    and returns an aggregated DetectionResult.

    Args:
        parsed_files: List of ParseResult from the parser module.
        rules: Optional override list of rules; defaults to RULES registry.

    Returns:
        DetectionResult with all findings and statistics.
    """
    if rules is None:
        rules = RULES

    result = DetectionResult()
    result.rules_executed = len(rules)

    # Deduplication key: (filename, line_number, rule_id)
    seen: Set[Tuple[str, int, str]] = set()

    project = None
    if any(isinstance(rule, FlowRule) for rule in rules):
        trees = {item.filepath: item.tree for item in parsed_files if item.success}
        try:
            project = ProjectFlow(trees, is_request)
        except Exception as exc:
            result.errors.append(("", f"Data-flow analysis failed ({type(exc).__name__})"))

    for parse_result in parsed_files:
        if not parse_result.success:
            logger.debug(
                "Skipping %s (parse error: %s)",
                parse_result.filepath,
                parse_result.error,
            )
            continue

        result.files_analyzed += 1

        path = parse_result.filepath
        if project:
            facts = project.facts[path]
            if facts.error:
                result.errors.append((path, facts.error))
            for value in facts.requests.values():
                if value.external and not value.trusted:
                    result.review_paths.append((path, [line for file, line in value.external if file == path]))

        for rule in rules:
            try:
                if isinstance(rule, FlowRule):
                    if not project:
                        continue
                    findings = rule.check_flow(project.facts[path], path)
                else:
                    findings = rule.check(parse_result.tree, path)
                for finding in findings:
                    key = (finding.filename, finding.line_number, finding.rule_id)
                    if key not in seen:
                        seen.add(key)
                        result.findings.append(finding)
            except Exception as e:
                error_msg = (
                    f"Rule {rule.rule_id} ({rule.name}) failed on "
                    f"{parse_result.filepath}: {type(e).__name__}"
                )
                logger.error(error_msg)
                result.errors.append((parse_result.filepath, error_msg))

    sensitive_lines = {(f.filename, f.line_number) for f in result.findings
                       if f.rule_id in {"LLM-SEC-001", "LLM-SEC-006"}}
    for finding in result.findings:
        if (finding.filename, finding.line_number) in sensitive_lines:
            finding.code_snippet = "[sensitive source omitted]"

    # Sort findings: by severity (most severe first), then by file and line
    severity_order = {
        SeverityLevel.CRITICAL: 0,
        SeverityLevel.HIGH: 1,
        SeverityLevel.MEDIUM: 2,
        SeverityLevel.LOW: 3,
        SeverityLevel.INFO: 4,
    }
    result.findings.sort(
        key=lambda f: (severity_order.get(f.severity, 99), f.filename, f.line_number)
    )

    logger.info(
        "Detection complete: %d findings across %d files (%d rules)",
        result.total_findings,
        result.files_analyzed,
        result.rules_executed,
    )

    return result
