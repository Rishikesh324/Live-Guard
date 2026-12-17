"""
LLM-SAST Web Dashboard — Flask Application.

Serves a web interface for uploading Python files and scanning them
for LLM API security misconfigurations using the llm_sast engine.
"""

import os
import sys
import shutil
import tempfile
import logging
from pathlib import Path

# Ensure the project root is on sys.path so llm_sast is importable
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from flask import Flask, render_template, request, jsonify

from llm_sast.config import ScanConfig
from llm_sast.scanner import Scanner
from llm_sast.owasp import OWASP_EDITION
from llm_sast.severity import SeverityLevel

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50 MB max upload
logger = logging.getLogger(__name__)


@app.route("/")
def index():
    """Serve the main dashboard page."""
    return render_template("index.html")


@app.route("/api/scan", methods=["POST"])
def scan_files():
    """Accept uploaded Python files, scan them, and return JSON results.

    Expects multipart/form-data with one or more files under the key
    'files'.  Each file must be a .py file.

    Returns:
        JSON response with scan results, correlation data, and findings.
    """
    pasted_code = request.form.get("code", "").strip()
    uploaded_files = request.files.getlist("files")
    has_uploads = any(f.filename for f in uploaded_files)
    if not pasted_code and not has_uploads:
        return jsonify({"error": "Paste Python code or choose a Python file."}), 400

    # Filter to only Python source files.  A case-insensitive suffix check
    # keeps the API consistent with the browser's file picker.
    py_files = [
        f for f in uploaded_files
        if f.filename and f.filename.lower().endswith(".py")
    ]
    if has_uploads and not py_files:
        return jsonify({"error": "No Python (.py) files found in upload."}), 400

    # Files are deliberately saved under their basename to prevent path
    # traversal.  Reject collisions instead of silently overwriting a file.
    basenames = [os.path.basename(f.filename) for f in py_files]
    if pasted_code:
        basenames.append("pasted_code.py")
    if len(set(map(os.path.normcase, basenames))) != len(basenames):
        return jsonify({
            "error": "Uploaded files must have unique file names."
        }), 400

    # Create a temporary directory and save uploaded files
    tmp_dir = tempfile.mkdtemp(prefix="llm_sast_scan_")
    try:
        saved_files = []
        if pasted_code:
            # The pasted source never leaves this temporary local directory.
            pasted_path = os.path.join(tmp_dir, "pasted_code.py")
            with open(pasted_path, "w", encoding="utf-8", newline="\n") as source:
                source.write(pasted_code)
            saved_files.append("pasted_code.py")

        for f in py_files:
            # Sanitize filename — keep only the basename
            safe_name = os.path.basename(f.filename)
            if not safe_name:
                continue
            dest = os.path.join(tmp_dir, safe_name)
            f.save(dest)
            saved_files.append(safe_name)

        if not saved_files:
            return jsonify({"error": "Failed to save uploaded files."}), 500

        # Run the LLM-SAST scanner
        config = ScanConfig(
            target_path=tmp_dir,
            generate_json=False,
            generate_html=False,
            verbose=False,
        )
        scanner = Scanner(config)
        result = scanner.run()
        if not result.complete:
            return jsonify(error="Incomplete analysis. Check Python syntax, encoding and size.",
                           files_parsed=result.files_parsed, parse_errors=result.parse_errors,
                           analysis_errors=len(result.detection_result.errors)), 422

        # Build the response
        counts = result.severity_counts()
        correlation = result.correlation

        # Findings grouped by file
        by_file = {}
        for finding in result.findings:
            basename = os.path.basename(finding.filename)
            by_file.setdefault(basename, []).append(finding.to_dict())

        # Findings grouped by OWASP category
        by_owasp = {}
        for finding in result.findings:
            cat = finding.owasp_category.value
            by_owasp[cat] = by_owasp.get(cat, 0) + 1

        # Risk breakdown with rounded values
        risk_breakdown = {
            k: round(v, 2)
            for k, v in correlation.risk_breakdown.items()
        }

        # Correlated findings with confidence
        correlated_list = []
        for cf in correlation.correlated_findings:
            d = cf.finding.to_dict()
            d["confidence"] = round(cf.confidence, 3)
            d["duplicate_count"] = cf.duplicate_count
            d["impact_score"] = round(cf.impact_score, 3)
            d["filename"] = os.path.basename(cf.finding.filename)
            correlated_list.append(d)

        response = {
            "success": True,
            "scan_metadata": {
                "owasp_edition": OWASP_EDITION,
                "files_scanned": result.files_scanned,
                "files_parsed": result.files_parsed,
                "parse_errors": result.parse_errors,
                "total_findings": result.total_findings,
                "duration_seconds": round(result.duration_seconds, 3),
            },
            "severity_counts": {
                s.value: counts.get(s, 0) for s in SeverityLevel
            },
            "risk_assessment": {
                "project_score": correlation.project_score,
                "risk_level": correlation.risk_level,
                "executive_summary": correlation.executive_summary,
                "duplicates_removed": correlation.duplicates_removed,
                "total_correlated": correlation.total_correlated,
            },
            "risk_breakdown": risk_breakdown,
            "owasp_breakdown": by_owasp,
            "findings_by_file": by_file,
            "correlated_findings": correlated_list,
            "uploaded_files": saved_files,
        }

        return jsonify(response)

    except Exception:
        # Do not expose internal paths or parser details to browser clients.
        logger.exception("LLM-SAST scan failed")
        return jsonify({"error": "Scan failed. Please try again."}), 500

    finally:
        # Cleanup temp directory
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    print("\n  LLM-SAST Web Dashboard")
    print("  Open http://localhost:5000 in your browser\n")
    # Keep Flask's debugger off by default: it can execute arbitrary code
    # when accidentally exposed outside a local development environment.
    debug = os.environ.get("FLASK_DEBUG", "").lower() in {"1", "true", "yes"}
    app.run(debug=debug, host="127.0.0.1", port=5000)
