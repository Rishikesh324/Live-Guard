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
    assert found["owasp"].startswith("LLM01:2025")
    safe = source.replace("f'Answer in this style: {style}'",
                          "style if style in ('formal', 'casual') else 'formal'")
    assert not any(i.get("flow") for i in analyze(safe)["items"])


def test_gemini_limit_and_system_disclosure():
    source = ("from google import genai\n"
              "client.models.generate_content(contents='question', config={'max_output_tokens': 50})")
    assert not any(i["rule"] == "LLM-SEC-009" for i in analyze(source)["items"])
    source = "client.messages.create(system=password, messages=[])"
    assert any(i['owasp'].startswith('LLM07:2025') for i in analyze(source)['items'])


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
        assert "broken.py" in report and "LLM01:2025" in report
        if ext == "json":
            assert any(f["flow"] == [1, 2] for f in json.loads(report)["findings"])
