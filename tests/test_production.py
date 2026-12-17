"""Production boundary checks use synthetic files and loopback-only Flask clients."""
from io import BytesIO
import json

import pytest

from llm_sast.main import main
from llm_sast.report import write_report
from web.app import app


def test_portable_sarif_flow_and_exit(tmp_path):
    (tmp_path / "helper.py").write_text("def get():\n return input()")
    (tmp_path / "a #1.py").write_text(
        "from helper import get\nclient.responses.create(instructions=get(), input='private-text')")
    args = [str(tmp_path), "--sarif", "--output-dir", str(tmp_path)]
    assert main(args) == 1
    output = tmp_path / "llm_sast_report.sarif"
    text = output.read_text(encoding="utf8")
    assert tmp_path.name not in text and "private-text" not in text
    data = json.loads(text)
    assert data["version"] == "2.1.0"
    run = data["runs"][0]
    assert len(run["tool"]["driver"]["rules"]) == 9
    assert run["invocations"][0]["executionSuccessful"]
    result = run["results"][0]
    assert result["level"] == "error" and result["ruleId"] == "LLM-SEC-002"
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "a%20%231.py"
    steps = result["codeFlows"][0]["threadFlows"][0]["locations"]
    assert steps[0]["location"]["physicalLocation"]["artifactLocation"]["uri"] == "helper.py"
    (tmp_path / "broken.py").write_text("def incomplete(")
    assert main(args) == 2
    incomplete = json.loads(output.read_text(encoding="utf8"))["runs"][0]
    assert not incomplete["invocations"][0]["executionSuccessful"]
    assert incomplete["invocations"][0]["toolExecutionNotifications"]


def test_atomic_failure_preserves_previous_report(tmp_path, monkeypatch):
    path = tmp_path / "out.json"
    path.write_text("prior")
    def interrupted(*args):
        raise OSError("write interrupted")
    monkeypatch.setattr("llm_sast.report.os.replace", interrupted)
    with pytest.raises(OSError):
        write_report(path, "new")
    assert path.read_text() == "prior" and list(tmp_path.iterdir()) == [path]


def test_web_privacy_and_policy():
    client = app.test_client()
    home = client.get("/")
    assert b"https://" not in home.data and b"onclick=" not in home.data
    assert home.headers["Cache-Control"] == "no-store"
    assert "frame-ancestors 'none'" in home.headers["Content-Security-Policy"]
    assert client.get("/", headers={"Host": "example.org"}).status_code == 400
    result = client.post("/api/scan", data={"code": "pass"}, headers={"Origin": "https://example.org"})
    assert result.status_code == 403
    result = client.post("/api/scan", data={"files": (BytesIO(b"api_key='private-demo-only'"), "../ok.py")})
    assert result.json["findings_by_file"]["ok.py"][0]["filename"] == "ok.py"
    assert b"private-demo-only" not in result.data
    assert client.post("/api/scan", data={"code": "\n\napi_key='private-demo-only'"}).json[
        "correlated_findings"][0]["line_number"] == 3


def test_web_oversize_is_json():
    result = app.test_client().post("/api/scan", data={"code": "x" * (4 * 1024 * 1024 + 1)})
    assert result.status_code == 413 and result.json["error"]


def test_web_no_directory_collisions_or_hidden_non_python():
    client = app.test_client()
    for first, second in [("a/App.py", "b/app.py"), ("test.py", "ignored.txt")]:
        result = client.post("/api/scan", data={"files": [
            (BytesIO(b"pass"), first), (BytesIO(b"pass"), second)]})
        assert result.status_code == 400
