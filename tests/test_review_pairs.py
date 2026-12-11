"""Each pair labels one specific rule. Other findings may legitimately coexist."""
import json
from pathlib import Path

import pytest

from llm_sast.live import analyze


cases = json.loads((Path(__file__).parents[1] / "datasets/review_pairs.json").read_text())


@pytest.mark.parametrize("case", cases, ids=[case["name"] for case in cases])
@pytest.mark.parametrize("variant", ["expectedMatch", "expectedClear"])
def test_review_pair(case, variant):
    result = analyze(case[variant])
    assert "pending" not in result
    matched = any(item["rule"] == case["rule"] for item in result["items"])
    assert matched == (variant == "expectedMatch")
