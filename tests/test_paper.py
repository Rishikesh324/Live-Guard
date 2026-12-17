"""Paper case study, provider equivalents, and reports from the release entry point."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

from llm_sast.live import analyze
from llm_sast.main import main


@pytest.mark.parametrize("call", [
    "client.chat.completions.create(messages=history)",
    "client.responses.create(instructions=instruction, input='question')",
    "client.messages.create(system=instruction, messages=[])",
    "client.models.generate_content(contents='question', config={'system_instruction': instruction})",
], ids=["openai-chat", "openai-responses", "anthropic", "gemini"])
def test_trusted_instruction_flow(call):
    source = ("style = request.args.get('style')\n"
              "instruction = f'Answer in this style: {style}'\n"
              "history = []\n"
              "history.append({'role':'system','content':instruction})\n" + call)
    found = next(i for i in analyze(source)["items"] if i.get("flow") and i["severity"] == "HIGH")
    assert found["flow"][0] == 1 and found["flow"][-1] == 5
    assert found["owasp"].startswith("LLM01:2026")
    assert found["owasp_2025"].startswith("LLM01:2025")
    safe = source.replace("f'Answer in this style: {style}'",
                          "style if style in ('formal', 'casual') else 'formal'")
    assert not any(i.get("flow") for i in analyze(safe)["items"])


def test_gemini_limit_and_system_disclosure():
    source = ("from google import genai\n"
              "client.models.generate_content(contents='question', config={'max_output_tokens': 50})")
    assert not any(i["rule"] == "LLM-SEC-009" for i in analyze(source)["items"])
    source = "client.messages.create(system=password, messages=[])"
    assert any(item["owasp"] == "LLM08:2026 Hidden Context Exposure"
               and item["owasp_2025"] == "LLM07:2025 System Prompt Leakage"
               for item in analyze(source)["items"])


def test_project_reports_and_incomplete_scan(tmp_path):
    (tmp_path / "broken.py").write_text("def unfinished(")
    (tmp_path / "support.py").write_text(
        "style = request.args['style']\n"
        "client.responses.create(instructions=style)\n"
        "api_key = 'fictional-release-test'\n")
    assert main([str(tmp_path)]) == 2
    worker = Path(__file__).resolve().parents[1] / "vscode/report.py"
    for ext in ("json", "html"):
        output = tmp_path / ("report." + ext)
        run = subprocess.run([sys.executable, "-I", "-B", "-S", str(worker), str(tmp_path), str(output)],
                             capture_output=True, text=True, check=True)
        assert json.loads(run.stdout)["errors"] == 1
        report = output.read_text(encoding="utf8")
        assert "fictional-release-test" not in report
        assert "broken.py" in report and "LLM01:2026" in report and "LLM01:2025" in report
        if ext == "json":
            payload = json.loads(report)
            assert payload["scan_metadata"]["owasp_edition"] == 2026
            assert any(f["flow"] == [1, 2] for f in payload["findings"])


def test_selected_files_report_preserves_paths_and_skips_neighbors(tmp_path):
    first = tmp_path / "a" / "client.py"
    second = tmp_path / "b" / "client.py"
    for path in [first, second]:
        path.parent.mkdir()
    first.write_text("api_key = 'fictional-release-test'")
    second.write_text("pass")
    (tmp_path / "unselected.py").write_text("def unfinished(")
    missing = tmp_path / "removed.py"
    selection = tmp_path / "selection.json"
    selection.write_text(json.dumps([str(p) for p in (first, second, first, missing)]))
    html = tmp_path / "report.html"
    worker = Path(__file__).resolve().parents[1] / "vscode/report.py"
    result = subprocess.run([sys.executable, "-I", "-B", "-S", str(worker), str(selection), str(html), "--selected"],
                            capture_output=True, text=True, check=True)
    assert json.loads(result.stdout) == {"files": 2, "findings": 1, "errors": 1}
    data = json.loads(html.with_suffix(".json").read_text(encoding="utf8"))
    assert data["files"] == [str(first), str(second), str(missing)]
    assert data["findings"][0]["filename"] == str(first)
    rendered = html.read_text(encoding="utf8")
    assert all(str(p) in rendered for p in (first, second, missing))
    assert "unselected.py" not in rendered


def test_benchmark_owasp_editions(tmp_path):
    """Changing identifier editions must not multiply benchmark findings."""
    from collections import Counter

    root = Path(__file__).resolve().parents[1]
    report = tmp_path / "benchmark.json"
    subprocess.run([sys.executable, "-I", "-B", "-S", str(root / "vscode/report.py"),
                    str(root / "sample_projects/vulnerable_app"), str(report)], check=True)
    data = json.loads(report.read_text(encoding="utf8"))
    assert data["scan_metadata"]["owasp_edition"] == 2026
    pairs = Counter((item["owasp_category"].split()[0], item["owasp_category_2025"].split()[0])
                    for item in data["findings"])
    assert pairs == {
        # A fixed interpolation is no longer a prompt risk. External user
        # content receives one input review instead of a second injection alert.
        ("LLM01:2026", "LLM01:2025"): 9,
        ("LLM02:2026", "LLM02:2025"): 18,
        ("LLM03:2026", "LLM06:2025"): 1,
        ("LLM06:2026", "LLM10:2025"): 7,
        ("LLM10:2026", "LLM05:2025"): 4,
    }
