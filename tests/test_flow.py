"""Flow regressions use inert snippets. Never run a model or evaluate sample code."""
import pytest

from llm_sast.detector import detect
from llm_sast.live import analyze
from llm_sast.parser import parse_source

REQUEST = "client.responses.create(instructions=style, input='question')"
PROMPT = "LLM-SEC-002"
INPUT = "LLM-SEC-004"
OUTPUT = "LLM-SEC-005"


def rules(source):
    result = analyze(source)
    assert not result.get("error") and "pending" not in result
    return {i["rule"] for i in result["items"]}


@pytest.mark.parametrize("setup", [
    "style = 'weather'",
    "style = input()\nstyle = 'weather'",
    "style = input()\nif flag:\n style = 'a'\nelse:\n style = 'b'",
    "style = input()\nif style not in ('a', 'b'):\n raise ValueError()",
    "def other():\n style = input()\nstyle = 'weather'",
    "def choose(arg):\n return 'plain'\nstyle = choose(input())",
])
def test_fixed_values(setup):
    result = rules(setup + "\nclient.responses.create(input=f'Explain {style}')")
    assert {PROMPT, INPUT, "FLOW"}.isdisjoint(result)


@pytest.mark.parametrize("setup", [
    "style = 'plain'\nif flag:\n style = input()",
    "style = input()\nif flag:\n style = 'plain'",
    "style = input()\nif flag:\n print('review')",
    "style = 'plain'\nfor value in request.args:\n style = value",
    "style = 'plain'\ntry:\n style = input()\nexcept ValueError:\n pass",
    "def choose(value):\n return value.strip()\nstyle = choose(value=input())",
    "def send(style):\n " + REQUEST + "\nsend(input())\nstyle = 'fixed'",
    "style = request.query_params.get('mode')",
])
def test_possible_instruction_change(setup):
    assert PROMPT in rules(setup + "\n" + REQUEST)


def test_evidence_distinguishes_roles():
    for role in ["system", "developer", "user"]:
        source = ("raw = input()\nmessages = []\n"
                  f"messages.append(dict(role='{role}', content=raw))\n"
                  "client.chat.completions.create(messages=messages)")
        result = rules(source)
        assert (PROMPT in result) == (role != "user")
        assert (INPUT in result) == (role == "user")


def test_output_reassignment_and_exact_operation():
    source = "reply = client.responses.create(input='demo')\ntext = reply.output_text\n"
    assert OUTPUT in rules(source + "render_template_string(text)")
    assert OUTPUT not in rules(source + "text = 'hello'\nrender_template_string(text)")
    assert OUTPUT not in rules(source + "render_template_string_preview(text)")
    assert OUTPUT not in rules(source + "cursor.execute('SELECT ?', (text,))")


def test_multi_module_return_and_parameter_paths():
    files = {
        "app.py": "from lib.io import read as read_style\nimport prompts as p\np.send(read_style())",
        "lib/io.py": "def read():\n text = input()\n return text",
        "prompts.py": "def send(style):\n " + REQUEST,
    }
    parsed = [parse_source(code, path) for path, code in files.items()]
    result = detect(parsed)
    assert not result.errors
    trace = result.findings_by_rule()[PROMPT][0].locations
    assert trace == [("lib/io.py", 2), ("lib/io.py", 3), ("app.py", 3), ("prompts.py", 2)]
    assert PROMPT not in detect(parsed[1:]).findings_by_rule()
    parsed[1] = parse_source("def read():\n return 'plain'", "lib/io.py")
    assert PROMPT not in detect(parsed).findings_by_rule()


def test_relative_import_and_unrelated_module_names():
    source = "from .style import choose\nstyle = choose()\n" + REQUEST
    parsed = [parse_source(source, "a/app.py"),
              parse_source("def choose():\n return input()", "a/style.py"),
              parse_source("def choose():\n return 'fixed'", "b/style.py")]
    assert PROMPT in detect(parsed).findings_by_rule()
    parsed[0] = parse_source(source.replace(".style", "style"), "a/app.py")
    assert PROMPT not in detect(parsed).findings_by_rule()


def test_recursive_summary_is_incomplete():
    result = detect([parse_source("def f(x):\n return f(x)\nf('fixed')")])
    assert result.errors and "limit" in result.errors[0][1]
