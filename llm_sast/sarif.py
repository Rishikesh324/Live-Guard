"""Portable SARIF 2.1.0 for CI consumers. Export relative locations and no source text."""
import json
from pathlib import Path
from urllib.parse import quote

from llm_sast import __version__
from llm_sast.report import write_report
from llm_sast.rules import RULES


def sarif(scan):
    root = Path(scan.target_path).resolve()
    if root.is_file():
        root = root.parent

    def location(path, line):
        relative = Path(path).resolve().relative_to(root).as_posix()
        return {"physicalLocation": {
            "artifactLocation": {"uri": quote(relative), "uriBaseId": "%SRCROOT%"},
            "region": {"startLine": line},
        }}

    rules = [{"id": r.rule_id, "shortDescription": {"text": r.name},
              "fullDescription": {"text": r.description}} for r in RULES]
    results = []
    for finding in scan.findings:
        severity = finding.severity.name
        entry = {
            "ruleId": finding.rule_id,
            "level": "error" if severity in {"CRITICAL", "HIGH"} else "warning" if severity == "MEDIUM" else "note",
            "message": {"text": f"{finding.description} {finding.recommendation}"},
            "locations": [location(finding.filename, finding.line_number)],
            "properties": {"severity": severity, "owasp": finding.owasp_category.value},
        }
        if finding.locations:
            steps = [{"location": location(p, n)} for p, n in finding.locations]
            entry["codeFlows"] = [{"threadFlows": [{"locations": steps}]}]
        results.append(entry)
    invocation = {"executionSuccessful": scan.complete}
    if not scan.complete:
        invocation["toolExecutionNotifications"] = [{
            "level": "error",
            "message": {"text": "Incomplete analysis. Check scan coverage, syntax and resource limits."},
        }]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Live Guard", "semanticVersion": __version__, "rules": rules}},
            "originalUriBaseIds": {"%SRCROOT%": {"uri": "file:///", "description": {"text": "Project root"}}},
            "invocations": [invocation],
            "results": results,
        }],
    }


def generate_sarif_report(scan, output_path):
    return write_report(output_path, json.dumps(sarif(scan), indent=2))
