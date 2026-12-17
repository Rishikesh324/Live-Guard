"""
Scanner pipeline for LLM-SAST.

Orchestrates the full scan workflow: file discovery → AST parsing →
detection → report generation. This is the primary public API for
programmatic use of the framework.
"""

import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from llm_sast.config import ScanConfig
from llm_sast.correlation import CorrelationResult, correlate
from llm_sast.detector import DetectionResult, detect
from llm_sast.parser import ParseResult, parse_directory, parse_files
from llm_sast.report import generate_console_report, generate_html_report, generate_json_report
from llm_sast.owasp import OWASP_EDITION
from llm_sast.severity import SeverityLevel
from llm_sast.sarif import generate_sarif_report
from llm_sast.utils import Finding, setup_logging

logger = logging.getLogger("llm_sast")


@dataclass
class ScanResult:
    """Complete results of a scan operation.

    Attributes:
        target_path: The scanned directory or file path.
        files_scanned: Total number of Python files found.
        files_parsed: Number of files successfully parsed.
        parse_errors: Number of files that failed to parse.
        detection_result: The aggregated detection results.
        correlation: Risk correlation results (dedup, scoring, summary).
        duration_seconds: Wall-clock time of the scan in seconds.
        parse_results: Individual parse results for each file.
    """

    target_path: str = ""
    files_scanned: int = 0
    files_parsed: int = 0
    parse_errors: int = 0
    detection_result: DetectionResult = field(default_factory=DetectionResult)
    correlation: CorrelationResult = field(default_factory=CorrelationResult)
    duration_seconds: float = 0.0
    parse_results: List[ParseResult] = field(default_factory=list)

    @property
    def findings(self) -> List[Finding]:
        """Shortcut to access findings from the detection result."""
        return self.detection_result.findings

    @property
    def total_findings(self) -> int:
        """Total number of security findings."""
        return self.detection_result.total_findings

    @property
    def complete(self) -> bool:
        return bool(self.files_parsed and not self.parse_errors and not self.detection_result.errors)

    def severity_counts(self) -> Dict[SeverityLevel, int]:
        """Count findings by severity level."""
        return self.detection_result.severity_counts()

    def to_dict(self) -> dict:
        """Serialize the scan result to a dictionary for JSON output."""
        counts = self.severity_counts()
        return {
            "scan_metadata": {
                "target_path": self.target_path,
                "complete": self.complete,
                "files_scanned": self.files_scanned,
                "files_parsed": self.files_parsed,
                "parse_errors": self.parse_errors,
                "analysis_errors": len(self.detection_result.errors),
                "owasp_edition": OWASP_EDITION,
                "total_findings": self.total_findings,
                "duration_seconds": round(self.duration_seconds, 3),
                "severity_summary": {
                    s.value: counts.get(s, 0) for s in SeverityLevel
                },
            },
            "errors": [{"file": r.filepath, "message": r.error} for r in self.parse_results if r.error]
                      + [{"file": f, "message": msg} for f, msg in self.detection_result.errors],
            "files": [r.filepath for r in self.parse_results],
            "risk_assessment": self.correlation.to_dict() if self.complete else None,
            "findings": [f.to_dict() for f in self.findings],
        }


class Scanner:
    """Main scanner class orchestrating the LLM-SAST pipeline.

    Usage:
        config = ScanConfig(target_path="./my_project")
        scanner = Scanner(config)
        result = scanner.run()
    """

    def __init__(self, config: Optional[ScanConfig] = None) -> None:
        """Initialize the scanner with configuration.

        Args:
            config: Scan configuration. Uses defaults if not provided.
        """
        self.config = config or ScanConfig()
        self.logger = setup_logging(self.config.verbose)

    def run(self, *, selected_files: Optional[List[str]] = None) -> ScanResult:
        """Execute the full scan pipeline.

        Performs:
        1. Parse all Python files in the target path
        2. Run detection rules against parsed ASTs
        3. Generate requested reports (JSON, HTML, console)

        Returns:
            ScanResult containing all findings and metadata.
        """
        start_time = time.time()
        target = Path(self.config.target_path).resolve() if selected_files is None else "Selected Python files"

        self.logger.info("Starting LLM-SAST scan on: %s", target)

        # Phase 1: Parse
        if selected_files is None:
            parse_results = parse_directory(
                str(target),
                exclude_dirs=set(self.config.exclude_dirs) if self.config.exclude_dirs else None,
            )
        else:
            paths = dict.fromkeys(Path(name).resolve() for name in selected_files)
            parse_results = parse_files(list(paths))

        return self.analyze_snapshots(parse_results, str(target), start_time)

    def analyze_snapshots(self, parse_results, target, start_time):
        """Run core checks on disk or upload snapshots with identical coverage semantics."""
        files_scanned = len(parse_results)
        files_parsed = sum(1 for r in parse_results if r.success)
        parse_errors = files_scanned - files_parsed

        self.logger.info(
            "Parsed %d/%d files (%d errors)",
            files_parsed, files_scanned, parse_errors,
        )

        # Phase 2: Detect
        detection_result = detect(parse_results)

        # Phase 2.5: Correlate
        correlation_result = correlate(
            detection_result.findings, files_scanned,
        )

        # Build ScanResult
        duration = time.time() - start_time
        scan_result = ScanResult(
            target_path=str(target),
            files_scanned=files_scanned,
            files_parsed=files_parsed,
            parse_errors=parse_errors,
            detection_result=detection_result,
            correlation=correlation_result,
            duration_seconds=duration,
            parse_results=parse_results,
        )

        # Phase 3: Report
        self._generate_reports(scan_result)

        self.logger.info(
            "Scan complete in %.2fs: %d findings",
            duration, scan_result.total_findings,
        )

        return scan_result

    def _generate_reports(self, scan_result: ScanResult) -> None:
        """Generate requested reports based on configuration.

        Args:
            scan_result: The completed scan result to report on.
        """
        # Always generate console summary
        generate_console_report(scan_result)

        if self.config.generate_sarif:
            generate_sarif_report(scan_result, Path(self.config.output_dir) / "llm_sast_report.sarif")

        # Optional JSON report
        if self.config.generate_json:
            output_dir = Path(self.config.output_dir)
            output_dir.mkdir(parents=True, exist_ok=True)
            json_path = output_dir / "llm_sast_report.json"
            generate_json_report(scan_result, str(json_path))
            self.logger.info("JSON report saved: %s", json_path)

        # Optional HTML report
        if self.config.generate_html:
            output_dir = Path(self.config.output_dir)
            output_dir.mkdir(parents=True, exist_ok=True)
            html_path = output_dir / "llm_sast_report.html"
            generate_html_report(scan_result, str(html_path))
            self.logger.info("HTML report saved: %s", html_path)
