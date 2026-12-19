"""Control-flow regressions on inert snippets with synthetic probes."""
import ast
from textwrap import dedent

import pytest

from llm_sast.flow import ProjectFlow


def hits(code):
    project = ProjectFlow({"f": ast.parse(dedent(code))},
                          lambda n: isinstance(n.func, ast.Name) and n.func.id == "see")
    facts = project.facts["f"]
    assert not facts.error
    return {n.args[0].value for n, value in facts.requests.items() if value.external}


@pytest.mark.parametrize("test", ["False", "0", "''", "None", "'x' == 'y'", "0 > 10", "1 is None"])
def test_proven_false_skips_right_side_and_its_writes(test):
    assert hits(f"""
        pending = None
        value = {test} and (pending := input())
        see(1,pending)
        see(2,value)
        see(3,{test} or input())
    """) == {3}


@pytest.mark.parametrize("test", ["True", "1", "'a'", "'a' != 'b'", "20 > -1", "None is None"])
def test_proven_true_uses_right_side_and_its_writes(test):
    assert hits(f"""
        pending = None
        value = {test} and (pending := input())
        see(1,pending)
        see(2,value)
        see(3,{test} or input())
    """) == {1, 2}


@pytest.mark.parametrize("expression", ["flag and clear()", "flag or clear()", "flag and other and clear()"])
def test_optional_side_effect_does_not_erase_a_path(expression):
    assert hits(f"""
        values = [input()]
        def clear(): values.clear()
        {expression}
        see(1,values)
    """) == {1}


def test_short_circuit_masks_an_unreachable_nested_comparison():
    assert hits("""
        3 < 2 < see(1,input())
        2 < 3 < see(2,input())
        unknown < 2 < see(3,input())
        def no(): return False
        def yes(): return True
        no() and see(4,input())
        yes() or see(5,input())
        yes() and see(6,input())
    """) == {2, 3, 6}


def test_scalar_match_with_guard_and_alternative():
    assert hits("""
        command = 'stop'
        match command:
            case 'play': see(1,input())
            case 'stop' if guard: see(2,input())
            case 'stop': see(3,input())
            case _: see(4,input())
    """) == {2, 3}


def test_method_argument_guards_do_not_drop_uncertain_calls():
    assert hits("""
        class Work:
            def __call__(self): pass
        class Closed: pass
        class Open(External): pass
        if callable(Closed()): see(1,input())
        if callable(Work()): see(2,input())
        if callable(Open()): see(3,input())
        item = Work() if ready else Closed()
        if callable(item): see(4,input())
        if not callable(item): see(5,input())
    """) == {2, 3, 4, 5}


def test_unknown_branch_and_loop_carried_state():
    assert hits("""
        mode = 'fixed'
        if flag: mode = input()
        if mode == 'other': see(1,mode)
        value = None
        while more:
            if value: see(2,value)
            value = input()
        see(3, value)
    """) == {2, 3}


def test_choice_join_and_literal_condition():
    assert hits("""
        mode = 'fixed'
        see(1,input() if mode == 'other' else 'ok')
        if ready: mode = 'other'
        see(2,input() if mode == 'other' else 'ok')
    """) == {2}


def test_source_survives_alternative_exception():
    assert hits("""
        def stop(): raise ValueError()
        def run():
            value = input() or stop()
            see(1, value)
    """) == {1}


def test_coroutine_truth_cannot_use_the_unawaited_result():
    assert hits("""
        async def later(): return False
        if later(): see(1, input())
    """) == {1}
