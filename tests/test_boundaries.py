"""Check editor and batch behavior on boundary cases and partial failures."""
import json

from llm_sast.detector import detect
from llm_sast.live import analyze
from llm_sast.main import main
from llm_sast.parser import MAX_FILE_BYTES, parse_file, parse_source
from llm_sast.rules import RULES
from web.app import app


def test_parity_and_snapshot(tmp_path):
    path = tmp_path / "app.py"
    source = "import openai\nclient.responses.create(input='fixed')\n"
    path.write_text(source)
    parsed = parse_file(str(path))
    path.write_text("pass\n# changed after parsing")
    result = detect([parsed])
    assert [(i["rule"], i["line"]) for i in analyze(source)["items"]] == [
        (f.rule_id, f.line_number) for f in result.findings]
    assert result.findings and not result.findings[0].code_snippet


def test_rule_failure_is_incomplete(monkeypatch):
    def fail(*args):
        raise RuntimeError("private input")
    monkeypatch.setattr(RULES[0], "check", fail)
    assert "Incomplete" in analyze("pass")["error"]
    result = detect([parse_source("pass")])
    assert result.errors and "private input" not in str(result.errors)


def test_oversize_and_incomplete_reports(tmp_path):
    (tmp_path / "large.py").write_bytes(b"#" * (MAX_FILE_BYTES + 1))
    assert main([str(tmp_path), "--json", "--html", "--output-dir", str(tmp_path)]) == 2
    result = json.loads((tmp_path / "llm_sast_report.json").read_text(encoding="utf8"))
    assert not result["scan_metadata"]["complete"]
    assert result["risk_assessment"] is None
    html = (tmp_path / "llm_sast_report.html").read_text(encoding="utf8")
    assert "Incomplete analysis" in html and "Minimal Risk" not in html
    assert analyze("#" * 262145)["error"]


def test_declared_encoding(tmp_path):
    path = tmp_path / "encoding.py"
    path.write_bytes(b"# coding: latin-1\nname = 'caf\xe9'")
    assert parse_file(str(path)).success
    path.write_bytes(b"# coding: not-a-codec\npass")
    assert not parse_file(str(path)).success


def test_dashboard_cannot_claim_clean_on_parse_failure():
    result = app.test_client().post("/api/scan", data={"code": "def unfinished("})
    assert result.status_code == 422 and result.json["parse_errors"] == 1
