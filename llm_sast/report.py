"""
Report generation module for LLM-SAST.

Generates three report formats:
- Console summary with ANSI-colored output
- JSON structured report
- Standalone HTML report with embedded CSS
"""

import html
import json
import os
import tempfile
from pathlib import Path
from typing import Any, Dict

from llm_sast.owasp import OWASP_EDITION
from llm_sast.severity import (
    RESET_COLOR,
    SEVERITY_COLORS,
    SEVERITY_HTML_COLORS,
    SeverityLevel,
    colorize_severity,
)

# Type alias — ScanResult is imported lazily to avoid circular imports
ScanResultType = Any


# ---------------------------------------------------------------------------
# Console report
# ---------------------------------------------------------------------------

def generate_console_report(scan_result: ScanResultType) -> None:
    """Print a formatted console summary of the scan results.

    Displays a summary banner followed by detailed findings grouped
    by severity, with ANSI color coding.

    Args:
        scan_result: A ScanResult object from the scanner module.
    """
    counts = scan_result.severity_counts()
    findings = scan_result.findings

    # Banner
    separator = "=" * 52
    print(f"\n{separator}")
    print("  LLM-SAST - Scan complete" if scan_result.complete else "  LLM-SAST - Incomplete analysis")
    print(separator)
    print(f"  Files Scanned  : {scan_result.files_scanned}")
    print(f"  Files Parsed   : {scan_result.files_parsed}")
    print(f"  Total Findings : {scan_result.total_findings}")
    print(f"  Duration       : {scan_result.duration_seconds:.2f}s")
    print(separator)

    # Severity summary
    for severity in SeverityLevel:
        count = counts.get(severity, 0)
        if count > 0:
            colored = colorize_severity(severity)
            print(f"  {colored}  {count}")
        else:
            print(f"  {severity.value:10s}  {count}")

    print(separator)

    # Risk Assessment section
    if scan_result.complete:
        corr = scan_result.correlation
        print()
        print(f"  +-- Risk Assessment -------------------------+")
        print(f"  |  Project Score : {corr.project_score}/100")
        print(f"  |  Risk Level   : {corr.risk_level}")
        if corr.duplicates_removed > 0:
            print(f"  |  Deduplicated  : {corr.duplicates_removed} duplicate(s) removed")
        print(f"  +--------------------------------------------+")
        print()
        # Executive summary (word-wrapped)
        if corr.executive_summary:
            print(f"  Executive Summary:")
            words = corr.executive_summary.split()
            line = "    "
            for word in words:
                if len(line) + len(word) + 1 > 72:
                    print(line)
                    line = "    " + word
                else:
                    line += (" " if line.strip() else "") + word
            if line.strip():
                print(line)
        print()
        print(separator)

    if not findings:
        print("No security findings in analyzed files." if scan_result.complete else
              "No security findings reported. Analysis incomplete.")
        return

    # Detailed findings
    print(f"\n  Detailed Findings ({len(findings)}):")
    print(f"  {'-' * 48}\n")

    for i, finding in enumerate(findings, 1):
        fg, bg = SEVERITY_COLORS.get(finding.severity, ("\033[0m", "\033[0m"))
        severity_badge = f"{bg}{fg}[{finding.severity.value}]{RESET_COLOR}"

        # Use basename for cleaner display
        basename = os.path.basename(finding.filename)

        print(f"  [{i}] {severity_badge} {finding.vulnerability}")
        print(f"      Rule   : {finding.rule_id}")
        print(f"      File   : {basename}:{finding.line_number}")
        print(f"      OWASP  : {finding.owasp_category.value}")
        print(f"      Legacy : {finding.owasp_category.label_2025}")
        print(f"      Detail : {finding.description}")
        if finding.code_snippet:
            # Truncate long snippets
            snippet = finding.code_snippet.strip()
            if len(snippet) > 100:
                snippet = snippet[:97] + "..."
            print(f"      Code   : {snippet}")
        print(f"      Fix    : {finding.recommendation}")
        print()

    print(separator)
    print()


# ---------------------------------------------------------------------------
# JSON report
# ---------------------------------------------------------------------------

def generate_json_report(
    scan_result: ScanResultType,
    output_path: str,
) -> str:
    """Generate a structured JSON report and write it to a file.

    Args:
        scan_result: A ScanResult object from the scanner module.
        output_path: File path to write the JSON report.

    Returns:
        The absolute path to the generated JSON file.
    """
    report_data = scan_result.to_dict()
    report_data["report_format"] = "LLM-SAST JSON Report v1.0"

    return write_report(output_path, json.dumps(report_data, indent=2, ensure_ascii=False))


def write_report(output_path, content):
    """Publish a complete UTF-8 file. Replacing a symlink must not write through it."""
    path = Path(output_path).absolute()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = tempfile.NamedTemporaryFile(mode="w", dir=path.parent, encoding="utf8", delete=False)
    try:
        with temporary:
            temporary.write(content)
        os.replace(temporary.name, path)
    finally:
        Path(temporary.name).unlink(missing_ok=True)
    return str(path)


# ---------------------------------------------------------------------------
# HTML report
# ---------------------------------------------------------------------------

_HTML_TEMPLATE = """\
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>LLM-SAST Security Report</title>
    <style>
        :root {{
            --bg-primary: #0f172a;
            --bg-secondary: #1e293b;
            --bg-card: #1e293b;
            --text-primary: #f1f5f9;
            --text-secondary: #94a3b8;
            --border-color: #334155;
            --accent: #6366f1;
            --accent-glow: rgba(99, 102, 241, 0.3);
        }}

        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}

        body {{
            font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
            background: var(--bg-primary);
            color: var(--text-primary);
            line-height: 1.6;
            min-height: 100vh;
        }}

        .container {{
            max-width: 1200px;
            margin: 0 auto;
            padding: 2rem;
        }}

        .header {{
            text-align: center;
            padding: 2rem 0;
            border-bottom: 1px solid var(--border-color);
            margin-bottom: 2rem;
        }}

        .header h1 {{
            font-size: 2rem;
            background: linear-gradient(135deg, #6366f1, #a855f7);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
            margin-bottom: 0.5rem;
        }}

        .header p {{
            color: var(--text-secondary);
            font-size: 0.95rem;
        }}

        /* Summary Cards */
        .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 1rem;
            margin-bottom: 2rem;
        }}

        .summary-card {{
            background: var(--bg-card);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            padding: 1.25rem;
            text-align: center;
            transition: transform 0.2s, box-shadow 0.2s;
        }}

        .summary-card:hover {{
            transform: translateY(-2px);
            box-shadow: 0 4px 20px rgba(0,0,0,0.3);
        }}

        .summary-card .label {{
            font-size: 0.8rem;
            color: var(--text-secondary);
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }}

        .summary-card .value {{
            font-size: 2rem;
            font-weight: 700;
            margin-top: 0.25rem;
        }}

        /* Severity Bars */
        .severity-bar {{
            background: var(--bg-card);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            padding: 1.25rem;
            margin-bottom: 2rem;
        }}

        .severity-bar h3 {{
            margin-bottom: 1rem;
            color: var(--text-secondary);
            font-size: 0.9rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }}

        .severity-row {{
            display: flex;
            align-items: center;
            margin-bottom: 0.5rem;
            gap: 0.75rem;
        }}

        .severity-label {{
            width: 80px;
            font-size: 0.8rem;
            font-weight: 600;
        }}

        .severity-fill {{
            height: 24px;
            border-radius: 4px;
            min-width: 4px;
            transition: width 0.5s ease;
        }}

        .severity-count {{
            font-size: 0.85rem;
            color: var(--text-secondary);
            min-width: 30px;
        }}

        /* Severity badge */
        .badge {{
            display: inline-block;
            padding: 0.2rem 0.6rem;
            border-radius: 6px;
            font-size: 0.7rem;
            font-weight: 700;
            text-transform: uppercase;
            color: #fff;
        }}

        /* Findings List */
        .findings-section {{
            margin-top: 1.5rem;
        }}

        .findings-section h2 {{
            font-size: 1.3rem;
            margin-bottom: 1rem;
            color: var(--text-primary);
        }}

        .finding-card {{
            background: var(--bg-card);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            padding: 1.25rem;
            margin-bottom: 1rem;
            border-left: 4px solid var(--accent);
            transition: box-shadow 0.2s;
        }}

        .finding-card:hover {{
            box-shadow: 0 0 20px var(--accent-glow);
        }}

        .finding-header {{
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            margin-bottom: 0.75rem;
            flex-wrap: wrap;
            gap: 0.5rem;
        }}

        .finding-title {{
            font-size: 1rem;
            font-weight: 600;
        }}

        .finding-meta {{
            display: grid;
            grid-template-columns: auto 1fr;
            gap: 0.25rem 1rem;
            font-size: 0.85rem;
            color: var(--text-secondary);
            margin-bottom: 0.75rem;
        }}

        .finding-meta dt {{
            font-weight: 600;
            color: var(--text-secondary);
        }}

        .finding-meta dd {{
            color: var(--text-primary);
        }}

        .code-snippet {{
            background: #0d1117;
            border: 1px solid #21262d;
            border-radius: 8px;
            padding: 0.75rem 1rem;
            font-family: 'Cascadia Code', 'Fira Code', 'Consolas', monospace;
            font-size: 0.82rem;
            overflow-x: auto;
            color: #c9d1d9;
            margin: 0.5rem 0;
        }}

        .recommendation {{
            background: rgba(99, 102, 241, 0.08);
            border: 1px solid rgba(99, 102, 241, 0.2);
            border-radius: 8px;
            padding: 0.75rem 1rem;
            font-size: 0.85rem;
            color: #a5b4fc;
            margin-top: 0.5rem;
        }}

        .recommendation::before {{
            content: "💡 ";
        }}

        .footer {{
            text-align: center;
            padding: 2rem 0;
            color: var(--text-secondary);
            font-size: 0.8rem;
            border-top: 1px solid var(--border-color);
            margin-top: 2rem;
        }}

        /* Collapsible */
        details {{
            cursor: pointer;
        }}

        details summary {{
            list-style: none;
            user-select: none;
        }}

        details summary::-webkit-details-marker {{
            display: none;
        }}

        /* Score Gauge */
        .risk-assessment {{
            display: flex;
            align-items: center;
            gap: 2rem;
            background: var(--bg-card);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            padding: 1.5rem 2rem;
            margin-bottom: 2rem;
        }}

        .score-gauge {{
            position: relative;
            width: 120px;
            height: 120px;
            flex-shrink: 0;
        }}

        .score-gauge svg {{
            transform: rotate(-90deg);
        }}

        .score-gauge .bg-circle {{
            fill: none;
            stroke: #1e293b;
            stroke-width: 10;
        }}

        .score-gauge .fg-circle {{
            fill: none;
            stroke-width: 10;
            stroke-linecap: round;
            transition: stroke-dashoffset 1s ease;
        }}

        .score-gauge .score-text {{
            position: absolute;
            top: 50%;
            left: 50%;
            transform: translate(-50%, -50%);
            text-align: center;
        }}

        .score-gauge .score-number {{
            font-size: 1.8rem;
            font-weight: 800;
            line-height: 1;
        }}

        .score-gauge .score-label {{
            font-size: 0.65rem;
            color: var(--text-secondary);
            text-transform: uppercase;
            letter-spacing: 0.08em;
        }}

        .risk-details {{
            flex: 1;
        }}

        .risk-level-badge {{
            display: inline-block;
            padding: 0.3rem 0.8rem;
            border-radius: 6px;
            font-size: 0.8rem;
            font-weight: 700;
            text-transform: uppercase;
            color: #fff;
            margin-bottom: 0.75rem;
        }}

        .executive-summary {{
            font-size: 0.9rem;
            color: var(--text-secondary);
            line-height: 1.7;
        }}

        .dedup-note {{
            font-size: 0.8rem;
            color: var(--text-secondary);
            margin-top: 0.5rem;
            font-style: italic;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔒 LLM-SAST Security Report</h1>
            <p>Static Analysis for LLM API Security Misconfigurations</p>
            <p style="margin-top: 0.5rem; font-size: 0.85rem;">
                Target: <strong>{target_path}</strong> &nbsp;|&nbsp;
                Duration: <strong>{duration}s</strong>
            </p>
        </div>

        <!-- Summary Cards -->
        <div class="summary-grid">
            <div class="summary-card">
                <div class="label">Files Scanned</div>
                <div class="value">{files_scanned}</div>
            </div>
            <div class="summary-card">
                <div class="label">Files Parsed</div>
                <div class="value">{files_parsed}</div>
            </div>
            <div class="summary-card">
                <div class="label">Total Findings</div>
                <div class="value" style="color: {findings_color};">{total_findings}</div>
            </div>
            <div class="summary-card">
                <div class="label">Critical</div>
                <div class="value" style="color: #dc2626;">{critical_count}</div>
            </div>
            <div class="summary-card">
                <div class="label">High</div>
                <div class="value" style="color: #ea580c;">{high_count}</div>
            </div>
        </div>

        <!-- Risk Assessment Gauge -->
        {analysis_notice}
        {file_inventory}
        {risk_assessment_html}

        <!-- Severity Breakdown -->
        <div class="severity-bar">
            <h3>Severity Distribution</h3>
            {severity_bars}
        </div>

        <!-- Findings -->
        <div class="findings-section">
            <h2>Findings ({total_findings})</h2>
            {findings_html}
        </div>

        <div class="footer">
            LLM-SAST &mdash; OWASP {owasp_edition} &mdash; Static Analysis Framework for LLM API Security
        </div>
    </div>
</body>
</html>
"""


def generate_html_report(
    scan_result: ScanResultType,
    output_path: str,
) -> str:
    """Generate a standalone HTML report with embedded CSS.

    Args:
        scan_result: A ScanResult object from the scanner module.
        output_path: File path to write the HTML report.

    Returns:
        The absolute path to the generated HTML file.
    """
    counts = scan_result.severity_counts()
    findings = scan_result.findings
    max_count = max(counts.values()) if counts.values() else 1

    # Severity bars HTML
    severity_bars_parts = []
    for severity in SeverityLevel:
        count = counts.get(severity, 0)
        color = SEVERITY_HTML_COLORS.get(severity, "#6b7280")
        width_pct = (count / max_count * 100) if max_count > 0 else 0
        severity_bars_parts.append(
            f'<div class="severity-row">'
            f'<span class="severity-label" style="color:{color};">{severity.value}</span>'
            f'<div class="severity-fill" style="width:{max(width_pct, 2)}%;background:{color};"></div>'
            f'<span class="severity-count">{count}</span>'
            f'</div>'
        )
    severity_bars_html = "\n".join(severity_bars_parts)

    # Findings HTML
    findings_parts = []
    for i, finding in enumerate(findings, 1):
        color = SEVERITY_HTML_COLORS.get(finding.severity, "#6b7280")
        escaped_desc = html.escape(finding.description)
        escaped_snippet = html.escape(finding.code_snippet) if finding.code_snippet else ""
        escaped_rec = html.escape(finding.recommendation)
        filename = finding.filename

        trace = " &rarr; ".join(f"{html.escape(path)}:{line}" for path, line in finding.locations)
        snippet_html = f'<p>Flow: {trace}</p>' if trace else ""
        if escaped_snippet:
            snippet_html += f'<div class="code-snippet">{escaped_snippet}</div>'

        findings_parts.append(
            f'<div class="finding-card" style="border-left-color:{color};">'
            f'  <div class="finding-header">'
            f'    <span class="finding-title">#{i} {html.escape(finding.vulnerability)}</span>'
            f'    <span class="badge" style="background:{color};">{finding.severity.value}</span>'
            f'  </div>'
            f'  <dl class="finding-meta">'
            f'    <dt>Rule</dt><dd>{html.escape(finding.rule_id)}</dd>'
            f'    <dt>File</dt><dd>{html.escape(filename)}:{finding.line_number}</dd>'
            f'    <dt>OWASP</dt><dd>{html.escape(finding.owasp_category.value)}</dd>'
            f'    <dt>Legacy</dt><dd>{html.escape(finding.owasp_category.label_2025)}</dd>'
            f'    <dt>Description</dt><dd>{escaped_desc}</dd>'
            f'  </dl>'
            f'  {snippet_html}'
            f'  <div class="recommendation">{escaped_rec}</div>'
            f'</div>'
        )
    findings_html = "\n".join(findings_parts) if findings_parts else (
        '<p style="text-align:center;color:var(--text-secondary);padding:2rem;">'
        '✅ No security findings detected.</p>'
    )

    if not findings and not scan_result.complete:
        findings_html = "<p>No security findings reported. Analysis incomplete.</p>"

    # Target path — use basename for display
    target_display = os.path.basename(scan_result.target_path) or scan_result.target_path

    # Findings color
    total = scan_result.total_findings
    findings_color = "#22c55e" if total == 0 else "#dc2626" if total > 5 else "#ca8a04"

    # Risk Assessment HTML
    risk_assessment_html = ""
    if scan_result.complete:
        corr = scan_result.correlation
        score = corr.project_score
        risk = html.escape(corr.risk_level)
        summary_text = html.escape(corr.executive_summary)
        dedup = corr.duplicates_removed

        # Gauge color based on score
        if score <= 20:
            gauge_color = "#dc2626"
        elif score <= 40:
            gauge_color = "#ea580c"
        elif score <= 60:
            gauge_color = "#ca8a04"
        elif score <= 80:
            gauge_color = "#22c55e"
        else:
            gauge_color = "#10b981"

        # SVG circle math: circumference = 2π × r
        radius = 50
        circumference = 2 * 3.14159 * radius
        offset = circumference * (1 - score / 100)

        dedup_note = ""
        if dedup > 0:
            dedup_note = (
                f'<div class="dedup-note">'
                f'{dedup} duplicate finding{"s" if dedup != 1 else ""} '
                f'consolidated during analysis.</div>'
            )

        risk_assessment_html = (
            f'<div class="risk-assessment">'
            f'  <div class="score-gauge">'
            f'    <svg width="120" height="120" viewBox="0 0 120 120">'
            f'      <circle class="bg-circle" cx="60" cy="60" r="{radius}"/>'
            f'      <circle class="fg-circle" cx="60" cy="60" r="{radius}" '
            f'        stroke="{gauge_color}" '
            f'        stroke-dasharray="{circumference:.1f}" '
            f'        stroke-dashoffset="{offset:.1f}"/>'
            f'    </svg>'
            f'    <div class="score-text">'
            f'      <div class="score-number" style="color:{gauge_color};">{score}</div>'
            f'      <div class="score-label">/ 100</div>'
            f'    </div>'
            f'  </div>'
            f'  <div class="risk-details">'
            f'    <div class="risk-level-badge" style="background:{gauge_color};">{risk}</div>'
            f'    <div class="executive-summary">{summary_text}</div>'
            f'    {dedup_note}'
            f'  </div>'
            f'</div>'
        )

    errors = [f"{r.filepath}: {r.error}" for r in scan_result.parse_results if r.error]
    errors.extend(msg for _, msg in scan_result.detection_result.errors)
    analysis_notice = ""
    if not scan_result.complete and not errors:
        errors.append("No Python files analyzed or scan coverage incomplete.")
    if errors:
        analysis_notice = "<details open><summary>Incomplete analysis</summary><ul>" + "".join(
            "<li>" + html.escape(error) + "</li>" for error in errors) + "</ul></details>"
    elif not scan_result.files_scanned:
        analysis_notice = "<p>No Python files were found in the selected folder.</p>"
    if not scan_result.files_parsed:
        risk_assessment_html = ""

    # Render template
    html_content = _HTML_TEMPLATE.format(
        owasp_edition=OWASP_EDITION,
        target_path=html.escape(target_display),
        duration=f"{scan_result.duration_seconds:.2f}",
        files_scanned=scan_result.files_scanned,
        files_parsed=scan_result.files_parsed,
        total_findings=total,
        findings_color=findings_color,
        critical_count=counts.get(SeverityLevel.CRITICAL, 0),
        high_count=counts.get(SeverityLevel.HIGH, 0),
        severity_bars=severity_bars_html,
        findings_html=findings_html,
        analysis_notice=analysis_notice,
        file_inventory=("<details><summary>Scanned files</summary><ul>" +
                        "".join("<li>" + html.escape(r.filepath) + "</li>" for r in scan_result.parse_results)
                        + "</ul></details>") if scan_result.parse_results else "",
        risk_assessment_html=risk_assessment_html,
    )

    return write_report(output_path, html_content)
