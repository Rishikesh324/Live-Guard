"""Positive, boundary and collision tests for content from indirect sources."""
import pytest
from llm_sast.detector import detect
from llm_sast.parser import parse_source


def scan(setup, expression="text", role="input"):
    source = f"{setup}\nclient.responses.create({role}={expression})"
    result = detect([parse_source(source, "example.py")])
    assert not result.errors
    return result


@pytest.mark.parametrize("setup", [
    "import httpx as h\ntext = h.get(url).json()['body']",
    "from requests import Session as S\ns = S()\ntext = s.post(url).text",
    "import aiohttp\ns = aiohttp.ClientSession()\ntext = s.get(url)",
    "from urllib.request import urlopen as read\ntext = read(url).read()",
    "import argparse as a\ncli = a.ArgumentParser()\ntext = cli.parse_known_args()[0].mode",
    "from flask import request as incoming\ntext = incoming.files['report'].read()",
    "text = request.FILES.get('form').read()",
    "import sqlite3\ncursor = sqlite3.connect(path).cursor()\ncursor.execute(stmt)\nkey, text = cursor.fetchone()",
    "import sqlalchemy as db\nwith db.create_engine(uri).connect() as c:\n key, *text = c.execute(stmt).first()",
    "from langchain_qdrant import QdrantVectorStore as Index\nstore=Index()\ntext=store.as_retriever().invoke(query)",
    "import mcp as api\nsession = api.ClientSession()\ntext = session.read_resource(uri)",
    "from tavily import AsyncTavilyClient\ns = AsyncTavilyClient()\ntext = [item['title'] for item in s.search(q)]",
    "import requests\ns = requests.Session()\ndef fetch(c):\n return c.get(url).text\ntext = fetch(s)",
    "import httpx\nif flag:\n s = httpx.Client()\nelse:\n s = other\ntext = s.get(url).text",
    "data={}\ndata['field'] = input()\ntext = data['field']",
])
def test_external_data_requires_evidence(setup):
    data = scan(setup)
    assert "LLM-SEC-004" in data.findings_by_rule()
    findings = scan(setup, role="instructions").findings_by_rule()
    assert findings["LLM-SEC-002"][0].locations[0][0] == "example.py"


@pytest.mark.parametrize("setup", [
    "text = cache.get(key)",
    "text = store.similarity_search(term)",
    "text = service.call_tool('x')",
    "text = other.execute(query).fetchone()",
    "from local import request\ntext = request.files['x']",
    "import httpx\nhttpx = local\ntext = httpx.get(key)",
    "import requests\nconn = requests.Session()\nconn = {}\ntext = conn.get(key)",
    "from argparse import ArgumentParser\ntext = ArgumentParser().parse_args(['--flag'])",
    "a, text = input(), 'fixed'",
    "text = 'fixed'\nvalues = [text for text in request.args]",
    "text = [0 for _ in request.args]",
    "text = [item for item in request.args if item in ('a', 'b')]",
    "text = input()\ntext, other = 'safe', text",
])
def test_clean_and_unrelated_methods(setup):
    assert "LLM-SEC-004" not in scan(setup).findings_by_rule()


def test_model_invoke_needs_known_receiver():
    code = "from langchain_anthropic import ChatAnthropic as Chat\nchat=Chat()\nchat.invoke(input())"
    for src, expected in [(code, True), (code.replace("Chat()", "object()"), False)]:
        result = detect([parse_source(src)])
        assert not result.errors
        assert ("LLM-SEC-004" in result.findings_by_rule()) == expected


CHECK = """from llm_guard import scan_prompt as check
from llm_guard.input_scanners import PromptInjection as Screen
policy = [Screen()]
raw = input()
text, flags, scores = check(policy, raw)
"""
REJECT = "if not all(flags.values()):\n raise ValueError()"


@pytest.mark.parametrize("decision", [REJECT, "if any(not valid for valid in flags.values()):\n raise RuntimeError"])
def test_accepted_output_retains_trace_and_instruction_warning(decision):
    reviewed = scan(CHECK + decision)
    assert "LLM-SEC-004" not in reviewed.findings_by_rule()
    assert reviewed.review_paths
    assert "LLM-SEC-002" in scan(CHECK + decision, role="instructions").findings_by_rule()
    assert "LLM-SEC-004" in scan(CHECK + decision, expression="raw").findings_by_rule()


@pytest.mark.parametrize("decision", [
    "", "if not all(flags.values()):\n log()",
    "if all(flags.values()):\n raise ValueError",
    "if not all(other.values()):\n raise ValueError",
    "if not all(scores.values()):\n raise ValueError",
    "if skip or all(flags.values()):\n pass\nelse:\n raise ValueError",
    "flags = {}\n" + REJECT, "flags.clear()\n" + REJECT,
    "text = input()\n" + REJECT, REJECT + "\ntext += input()",
    "del flags[key]\n" + REJECT, "copy = flags\ncopy.clear()\n" + REJECT,
    "assert all(flags.values())", "from internal import all\n" + REJECT,
    "all = custom\n" + REJECT, "if active:\n flags = other\n" + REJECT,
    "if any(not v for v in flags.values() if enabled):\n raise ValueError",
])
def test_ignored_or_conflicting_decision(decision):
    assert "LLM-SEC-004" in scan(CHECK + decision).findings_by_rule()


@pytest.mark.parametrize("setup", [
    CHECK.replace("[Screen()]", "[]"),
    CHECK.replace("from llm_guard import", "from internal import"),
    CHECK.replace("from llm_guard.input_scanners import", "from internal import"),
    CHECK.replace("raw = input()", "policy.clear()\nraw = input()"),
])
def test_unconfirmed_policy(setup):
    assert "LLM-SEC-004" in scan(setup + REJECT).findings_by_rule()
