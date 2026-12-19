"""Scalar guard inference uses code structure and exact branch-local bindings."""
from textwrap import dedent

import pytest

from llm_sast.detector import detect
from llm_sast.parser import parse_source


def flags(source):
    parsed = parse_source(dedent(source).strip())
    assert parsed.success
    report = detect([parsed])
    assert not report.errors
    return sorted(f.line_number for f in report.findings_by_rule().get("LLM-SEC-002", ()))


@pytest.mark.parametrize("expr", [
    "arg == 'short'", "'short' == arg", "not arg != 2", "arg is None",
    "arg in ('red', 'blue')", "arg == 'yes' or arg == 'no'",
    "not (arg != 'a' and arg != 'b')",
])
def test_literal_acceptance_is_specific_to_the_branch(expr):
    assert flags(f"""
        def choose(arg): return {expr}
        text = input()
        if choose(arg=text):
            client.responses.create(instructions=text)
        else:
            client.responses.create(instructions=text)
        client.responses.create(instructions=text)
    """) == [6, 7]


@pytest.mark.parametrize("expr, hit", [
    ("valid(text) is False", 4), ("True == valid(text)", 6),
    ("valid(text) != False", 6), ("valid(text) is not True", 4),
    ("not valid(text)", 4), ("valid(text) and enabled", 6),
])
def test_conditional_wrappers(expr, hit):
    assert flags(f"""
        def valid(arg): return arg in ['a', 'b']
        text = input()
        if {expr}:
            client.responses.create(instructions=text)
        else:
            client.responses.create(instructions=text)
    """) == [hit]


@pytest.mark.parametrize("expr", [
    "True", "len(arg) < 20", "arg == other", "arg == arg",
    "arg.replace(' ', '') == 'a'", "arg in ['a', dynamic]",
    "arg == 'a' or admin", "arg != 'a'", "arg is not None",
])
def test_partial_or_unknown_checks_do_not_clear_input(expr):
    assert flags(f"""
        def sanitize(arg): return {expr}
        text = input()
        if sanitize(text):
            client.responses.create(instructions=text)
    """) == [4]


@pytest.mark.parametrize("definition", [
    "@other\ndef gate(x): return x == 'on'",
    "async def gate(x): return x == 'on'",
    "def gate(x): return True\ndef gate(x): return x == 'on'",
    "def gate(x): return x == 'on'\nif debug:\n    def gate(x): return True",
    "def gate(x): return x == 'on'\ngate = replacement",
    "def gate(x):\n    if debug: return True\n    return x == 'on'",
    "def gate(x): return False if x == 'on' else True",
])
def test_ambiguous_and_unsupported_helpers_keep_the_warning(definition):
    program = definition + "\ns = input()\nif gate(s): client.responses.create(instructions=s)"
    assert flags(program) == [len(program.splitlines())]


def test_alias_copies_are_narrowed_but_not_transformed_values():
    assert flags("""
        def allow(x): return x == 'formal'
        source = input()
        alias = source
        changed = source + input()
        decision = allow(source)
        if decision:
            client.responses.create(instructions=source)
            client.responses.create(instructions=alias)
            client.responses.create(instructions=changed)
        client.responses.create(instructions=alias)
    """) == [9, 10]


@pytest.mark.parametrize("rebind", [
    "text = input()", "text += input()", "ok = input()",
    "if cond: text = input()", "if cond: ok = True",
])
def test_saved_verdict_does_not_outlive_a_binding(rebind):
    assert flags(f"""
        def allow(x): return x == 'formal'
        text = input()
        ok = allow(text)
        {rebind}
        if ok:
            client.responses.create(instructions=text)
    """) == [6]


def test_a_rebound_copy_and_an_independent_read_stay_external():
    assert flags("""
        def allow(x): return x == 'formal'
        text = input()
        copy = text
        copy = input()
        other = input()
        if allow(text):
            client.responses.create(instructions=copy)
            client.responses.create(instructions=other)
        if allow(text) or override:
            client.responses.create(instructions=text)
    """) == [7, 8, 10]


def test_raising_validator_narrows_only_normal_completion():
    assert flags("""
        def require(mode):
            if mode not in ('one', 'two'): raise ValueError()
        text = input()
        try:
            require(text)
            client.responses.create(instructions=text)
        except ValueError:
            client.responses.create(instructions=text)
        client.responses.create(instructions=text)
    """) == [8, 9]


def test_overloaded_equality_is_not_a_scalar_proof():
    assert flags("""
        class Wrapper:
            def __eq__(self, other): return True
        obj = Wrapper()
        obj.data = input()
        if obj == 'a':
            client.responses.create(instructions=obj)
    """) == [6]


def test_validation_does_not_remove_model_output_evidence():
    result = detect([parse_source(dedent("""
        def allow(x): return x == 'approved'
        result = client.responses.create(input='hi')
        if allow(result):
            eval(result)
    """))])
    assert not result.errors and result.findings_by_rule().get("LLM-SEC-005")
