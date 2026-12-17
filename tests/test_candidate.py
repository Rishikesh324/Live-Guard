"""Candidate release checks based on user-visible invariants."""
import ast
import json
from pathlib import Path
from zipfile import ZipFile

from llm_sast import __version__
from llm_sast.live import analyze


def test_versioned_bundle_has_only_runtime_sources():
    with ZipFile(Path(__file__).parents[1] / "LiveGuard.vsix") as package:
        manifest = json.loads(package.read("extension/package.json"))
        assert manifest["version"] == __version__
        assert f'Version="{__version__}"' in package.read("extension.vsixmanifest").decode()
        assert "extension/llm_sast/sarif.py" in package.namelist()
        assert all("tests/" not in name and "datasets/" not in name for name in package.namelist())


def test_typed_key_fix_respects_shadowing():
    source = "api_key: str = 'example-value-only'"
    item = analyze(source)["items"][0]
    updated = item["patch"]["code"]
    assert not analyze(updated)["items"]
    shadowed = analyze("def build(os):\n " + source)["items"][0]
    assert shadowed["patch"] is None


def test_responses_fix_round_trip():
    for method in ["create", "stream"]:
        source = f"import openai\nclient.responses.{method}(input='plain')"
        patch = analyze(source)["items"][0]["patch"]["code"]
        ast.parse(patch)
        assert "max_output_tokens=512" in patch
        assert analyze(patch) == {"items": []}


def test_global_values_do_not_override_local_parameters():
    source = "question = input()\ndef send():\n client.responses.create(instructions=question)"
    assert any(i["rule"] == "LLM-SEC-002" for i in analyze(source)["items"])
    assert not analyze(source.replace("send()", "send(question)"))["items"]


def test_limited_helper_does_not_hide_later_diagnostics():
    source = "def f(x):\n return f(x)\nclient.responses.create(instructions=input())"
    result = analyze(source)
    assert result["error"] and any(i["rule"] == "LLM-SEC-002" for i in result["items"])
