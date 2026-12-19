"""Reachability, joins and bounds on inert Python programs."""
import ast
from textwrap import dedent

import pytest

from llm_sast import control
from llm_sast.detector import detect
from llm_sast.flow import ProjectFlow
from llm_sast.parser import parse_source


def observed(source):
    tree = ast.parse(dedent(source))
    facts = ProjectFlow({"a.py": tree}, lambda n: isinstance(n.func, ast.Name)
                        and n.func.id == "observe").facts["a.py"]
    assert not facts.error
    return {call.args[0].value: bool(value.external) for call, value in facts.requests.items()}


def test_back_edges_propagate_and_kill():
    assert observed("""
        current = previous = 'ok'
        while more:
            observe(1, previous)
            previous = current
            current = input()
            previous_fixed = 'safe'
            observe(2, previous_fixed)
            continue
            observe(3, current)
        observe(4, previous)
    """) == {1: True, 2: False, 4: True}


@pytest.mark.parametrize("loop", ["while active:", "for v in records:"])
def test_break_skips_else_but_exhaustion_does_not(loop):
    assert observed(f"""
        v = 'ok'
        {loop}
            v = input()
            break
            observe(1, v)
        else:
            observe(2, v)
            v = 'safe'
        observe(3, v)
    """) == {2: False, 3: True}


def test_unreachable_and_short_circuit():
    assert observed("""
        for i in []:
            observe(0, input())
        if False and observe(1, input()):
            observe(2, input())
        if True or observe(3, input()):
            observe(4, 'ok')
        while True:
            continue
        observe(5, input())
    """) == {4: False}


def test_join_after_loop_guard_and_nested_break():
    assert observed("""
        s = input()
        while s not in ['a', 'b']:
            for i in range(n):
                break
            s = input()
        observe(1, s)
        if not (s in ('a', 'b') and accepted):
            raise ValueError
        observe(2, s)
    """) == {1: False, 2: False}


def test_exception_state_precedes_assignment_and_else():
    assert observed("""
        x = 'fixed'
        try:
            x = input()
            x = transform()
        except ValueError:
            observe(1, x)
        else:
            observe(2, x)
        finally:
            observe(3, x)
            x = 'reset'
        observe(4, x)
    """) == {1: True, 2: False, 3: True, 4: False}


def test_unhandled_exception_propagates_through_both_finalizers():
    assert observed("""
        try:
            try:
                raise ValueError
            finally:
                text = input()
                observe(1, text)
        finally:
            observe(2, text)
        observe(3, text)
    """) == {1: True, 2: True}


def test_finally_can_replace_pending_return_or_break():
    assert observed("""
        def get():
            try:
                return input()
            finally:
                return 'safe'
        observe(1, get())
        while True:
            try:
                break
            finally:
                if flag:
                    continue
                text = input()
        else:
            observe(2, input())
        observe(3, text)
    """) == {1: False, 3: True}


def test_exception_does_not_execute_else_or_unrelated_handler():
    assert observed("""
        try:
            pass
        except Exception:
            observe(1, input())
        try:
            raise LookupError
        except:
            observe(2, input())
            raise
        else:
            observe(3, input())
        observe(4, input())
    """) == {2: True}


def test_async_context_and_match_capture():
    assert observed("""
        async def run():
            async with resource() as handle:
                async for text in request.args:
                    match text:
                        case 'deny':
                            continue
                        case payload:
                            observe(1, payload)
                    break
                return
            observe(2, input())
    """) == {1: True}


def test_cfg_budget_surfaces_incomplete_scan(monkeypatch):
    monkeypatch.setattr(control, "MAX_GRAPH_NODES", 2)
    result = detect([parse_source("while active:\n x = input()\n observe(x)", "example.py")])
    assert result.errors and "limit" in result.errors[0][1]


def test_loop_output_has_one_stable_trace():
    source = """
        first = second = ''
        while advance:
            client.responses.create(instructions=second)
            second = first
            first = input()
    """
    result = detect([parse_source(dedent(source), "a.py")])
    assert not result.errors
    hits = result.findings_by_rule()["LLM-SEC-002"]
    assert len(hits) == 1
    assert hits[0].locations == [("a.py", 6), ("a.py", 5), ("a.py", 4)]


@pytest.mark.parametrize("body, repeated", [
    ("CALL\nbreak", False),
    ("break\nCALL", False),
    ("if ready:\n CALL\n break\nelse:\n continue", False),
    ("if False:\n CALL", False),
    ("def later():\n CALL", False),
    ("try:\n CALL\nfinally:\n break", False),
    ("CALL\nraise ValueError", False),
    ("if ready:\n break\nCALL", True),
    ("CALL\ncontinue", True),
    ("try:\n CALL\nexcept Exception:\n continue\nelse:\n break", True),
    ("try:\n break\nfinally:\n CALL\n continue", True),
])
def test_cost_warning_requires_a_request_on_a_cycle(body, repeated):
    from textwrap import indent
    body = body.replace("CALL", "client.responses.create(input='q', max_output_tokens=100)")
    source = "import openai\nwhile True:\n" + indent(body, " ")
    result = detect([parse_source(source)])
    assert not result.errors
    assert ("LLM-SEC-009" in result.findings_by_rule()) == repeated


def test_one_shot_inner_loop_cannot_borrow_outer_back_edge():
    source = """
        import openai
        while True:
            while True:
                client.responses.create(input='q', max_output_tokens=100)
                break
    """
    result = detect([parse_source(dedent(source))])
    assert not result.errors
    assert [hit.line_number for hit in result.findings_by_rule()["LLM-SEC-009"]] == [3]


def test_graph_build_budget_includes_folded_syntax(monkeypatch):
    monkeypatch.setattr(control, "MAX_GRAPH_NODES", 4)
    body = ast.parse("while True:\n" + " break\n" * 20).body
    with pytest.raises(control.LimitReached):
        control.Graph(body)
