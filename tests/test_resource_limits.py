from llm_sast import parser
from llm_sast.config import ScanConfig
from llm_sast.live import MAX_DIAGNOSTICS, MAX_PREVIEWS, analyze
from llm_sast.scanner import Scanner

import pytest


@pytest.mark.parametrize("setting", ["MAX_PROJECT_FILES", "MAX_PROJECT_NODES", "MAX_PROJECT_BYTES"])
@pytest.mark.parametrize("selected", [True, False])
def test_limits_do_not_silently_skip(monkeypatch, tmp_path, setting, selected):
    files = [tmp_path / f"{i}.py" for i in range(3)]
    for path in files:
        path.write_text("flag = True")
    monkeypatch.setattr(parser, setting, 1)
    scan = Scanner(ScanConfig(target_path=str(tmp_path)))
    result = scan.run(selected_files=list(map(str, files)) if selected else None)
    assert not result.complete and result.parse_errors
    assert "skipped" in result.parse_results[-1].error


def test_live_preview_budget_and_truncation():
    code = "api_key = 'example-value-only'\n"
    data = analyze(code * 50)
    assert len(data["items"]) == 50 and "error" not in data
    assert sum(bool(item["patch"]) for item in data["items"]) == MAX_PREVIEWS
    data = analyze(code * (MAX_DIAGNOSTICS + 1))
    assert data["error"] and len(data["items"]) == MAX_DIAGNOSTICS


def test_parsed_tree_and_direct_ast_match():
    import ast
    from llm_sast.rules import RULES
    source = "import openai\nclient.responses.create(instructions=input())"
    indexed = parser.parse_source(source).tree
    raw = ast.parse(source)
    for rule in RULES:
        assert rule.check(raw, "") == rule.check(indexed, "")
