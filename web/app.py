"""
LLM-SAST Web Dashboard — Flask Application.

Serves a web interface for uploading Python files and scanning them
for LLM API security misconfigurations using the llm_sast engine.
"""

import os
import sys
import time
import logging
from pathlib import Path

# Ensure the project root is on sys.path so llm_sast is importable
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from flask import Flask, render_template, request, jsonify

from llm_sast import __version__
from llm_sast.parser import parse_bytes, parse_source, MAX_FILE_BYTES
from llm_sast.scanner import Scanner
from llm_sast.owasp import OWASP_EDITION
from llm_sast.severity import SeverityLevel

app = Flask(__name__)
app.config.update(MAX_CONTENT_LENGTH=4 * 1024 * 1024, MAX_FORM_PARTS=32,
                  MAX_FORM_MEMORY_SIZE=MAX_FILE_BYTES, TRUSTED_HOSTS=["localhost", "127.0.0.1"])
logger = logging.getLogger(__name__)


@app.before_request
def same_origin():
    if request.method == "POST":
        origin = request.headers.get("Origin")
        if (origin and origin != request.host_url.rstrip("/")) or request.headers.get("Sec-Fetch-Site") == "cross-site":
            return jsonify(error="Open the local dashboard to submit a scan."), 403


@app.after_request
def local_policy(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    return response


@app.errorhandler(413)
def too_large(error):
    return jsonify(error="Scan fewer files. Maximum 4 MiB per upload and 32 form parts."), 413


@app.route("/")
def index():
    """Serve the main dashboard page."""
    return render_template("index.html", version=__version__)


@app.route("/api/scan", methods=["POST"])
def scan_files():
    """Accept uploaded Python files, scan them, and return JSON results.

    Expects multipart/form-data with one or more files under the key
    'files'.  Each file must be a .py file.

    Returns:
        JSON response with scan results, correlation data, and findings.
    """
    started = time.perf_counter()
    pasted_code = request.form.get("code", "")
    if not pasted_code.strip():
        pasted_code = ""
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
    if has_uploads and len(py_files) != sum(bool(f.filename) for f in uploaded_files):
        return jsonify({"error": "No Python scan performed. Choose only .py files."}), 400

    # Upload names are labels only. Never pass them to file APIs.
    basenames = [f.filename.replace(chr(92), "/").split("/")[-1] for f in py_files]
    if any(len(name) > 200 or ":" in name or not name.isprintable() for name in basenames):
        return jsonify(error="Invalid upload name."), 400
    if pasted_code:
        basenames.append("pasted_code.py")
    if len(set(map(str.casefold, basenames))) != len(basenames):
        return jsonify({
            "error": "Uploaded files must have unique file names."
        }), 400

    try:
        snapshots = []
        nodes = 0
        for upload, name in zip(py_files, basenames):
            parsed = parse_bytes(upload.stream.read(MAX_FILE_BYTES + 1), name)
            nodes += len(getattr(parsed.tree, "_guard_nodes", ()))
            if nodes > 200_000:
                return jsonify(error="Scan fewer files per request."), 413
            snapshots.append(parsed)
        if pasted_code:
            snapshots.append(parse_source(pasted_code, "pasted_code.py", limit=MAX_FILE_BYTES))
        result = Scanner().analyze_snapshots(snapshots, "Local upload", started)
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
            "uploaded_files": basenames,
        }

        return jsonify(response)

    except Exception:
        # Do not expose internal paths or parser details to browser clients.
        logger.exception("LLM-SAST scan failed")
        return jsonify({"error": "Scan failed. Please try again."}), 500


if __name__ == "__main__":
    app.run(debug=False, host="127.0.0.1", port=5000)
