"""Metamorphic and hostile-input tests. They do not estimate real-world recall."""
from concurrent.futures import ThreadPoolExecutor
from itertools import product
import json
from pathlib import Path

import pytest

from llm_sast.live import analyze
from llm_sast.detector import detect
from llm_sast.parser import parse_source
from datasets.evaluate import evaluate


def test_distinct_signal_survives_equivalent_rewrites():
    calls = [
        "client.responses.create(instructions=VALUE, input='fixed')",
        "client.messages.create(system=VALUE, messages=[])",
        "model.generate_content('fixed', config={'system_instruction': VALUE})",
        "client.chat.completions.create(messages=[dict(role='developer', content=VALUE)])",
    ]
    for name, call, rhs, layout in product(
            ["note", "style_4", "mode", "π"], calls,
            ["input()", "request.args.get('q')", "'formal'"],
            ["VALUE", "VALUE.strip()", "f'Answer: {VALUE}'", "('Tone: ' + VALUE)"]):
        content = layout.replace("VALUE", name)
        source = f"{name} = {rhs}\n# unrelated statement\nother = 7\n" + call.replace("VALUE", content)
        result = analyze(source)
        assert "error" not in result and "pending" not in result
        high = [i for i in result["items"] if i["rule"] == "LLM-SEC-002" and i["severity"] == "HIGH"]
        assert bool(high) == (rhs != "'formal'"), source
        if high:
            assert high[0]["flow"] == [1, 4]


def test_deterministic_order_and_no_cross_request_state():
    def scan(n):
        source = "q = input()" if n % 2 else "q = 'fixed'"
        project = [parse_source(source + "\nclient.responses.create(instructions=q)", "app.py")]
        return detect(project).total_findings
    with ThreadPoolExecutor(max_workers=4) as pool:
        assert list(pool.map(scan, range(48))) == [0, 1] * 24


def test_non_execution_and_invalid_inputs(tmp_path):
    marker = tmp_path / "no-write"
    sample = f"from pathlib import Path\nPath({str(marker)!r}).touch()"
    assert analyze(sample) == {"items": []} and not marker.exists()
    assert analyze("v=" + "+".join(["0"] * 240)).get("error")
    assert analyze("def broken(").get("pending")
    with pytest.raises(ValueError):
        evaluate([dict(name="invalid", expectedMatch="x=" + "+".join(["1"] * 240))])


def test_sdk_manifest_groups_do_not_share_blobs():
    entries = json.loads((Path(__file__).parents[1] / "datasets/sdk_manifest.json").read_text())
    assert len({case["blob"] for case in entries}) == len(entries)
    assert {case["group"] for case in entries} == {"development", "held-out"}
    for case in entries:
        assert len(case["sha"]) == 40 and case["calls"]
        assert set(case["without_limit"]) <= set(case["calls"])


@pytest.mark.parametrize("suffix", [
    "responses.stream", "chat.completions.stream", "messages.stream",
    "chat.completions.with_raw_response.create", "responses.with_streaming_response.create",
])
def test_streaming_and_wrapper_budget_pairs(suffix):
    source = f"import openai\nclient.{suffix}(messages=[]"
    assert any(i["rule"] == "LLM-SEC-009" for i in analyze(source + ")")["items"])
    assert not any(i["rule"] == "LLM-SEC-009" for i in analyze(source + ", max_tokens=42)")["items"])
