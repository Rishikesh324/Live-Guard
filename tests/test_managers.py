"""Context protocol controls use authored, inert Python examples."""
import ast
from textwrap import dedent

import pytest

from llm_sast.flow import ProjectFlow


def observe(code):
    facts = ProjectFlow({"m.py": ast.parse(dedent(code))},
                        lambda call: isinstance(call.func, ast.Name) and call.func.id == "see").facts["m.py"]
    assert not facts.error
    return {node.args[0].value: bool(value.external) for node, value in facts.requests.items()}


@pytest.mark.parametrize("prefix,mark", [("", ""), ("async ", "a")])
def test_entry_exit_and_bound_result_are_distinct(prefix, mark):
    assert observe(f"""
        class Parent:
            def __init__(self): self.old = input()
            {prefix}def __{mark}enter__(self):
                self.ready = input()
                return ['fixed', input()]
            {prefix}def __{mark}exit__(self, *error):
                self.ready = None
                self.done = input()
        class Child(Parent): pass
        {prefix}def run():
            cm = Child()
            {prefix}with cm as (first, second):
                see(1, cm.ready)
                see(2, first)
                see(3, second)
                see(4, cm.done)
            see(5, cm.ready)
            see(6, cm.done)
    """) == {1: True, 2: False, 3: True, 4: False, 5: False, 6: True}


def test_multiple_entries_and_reverse_cleanup_on_return():
    assert observe("""
        class Scope:
            def __init__(self, shared, value):
                self.shared = shared
                self.value = value
            def __enter__(self):
                self.shared['state'] = self.value
                return self.shared
            def __exit__(self, *error):
                self.shared['state'] = self.value
        def run(record):
            with Scope(record, input()) as x, Scope(x, None) as y:
                see(0, y['state'])
                return y
        record = {}
        result = run(record)
        see(1, result['state'])
        see(2, record['state'])
    """) == {0: False, 1: True, 2: True}


@pytest.mark.parametrize("jump", ["break", "continue", "pass"])
def test_exit_runs_on_loop_edges(jump):
    assert observe(f"""
        class Session:
            def __enter__(self): return self
            def __exit__(self, *args): self.result = input()
        obj = Session()
        for i in range(2):
            with obj:
                {jump}
        see(1, obj.result)
    """) == {1: True}


@pytest.mark.parametrize("answer, before, after", [
    ("True", False, True), ("False", True, False), ("None", True, False), ("flag", True, True)
])
def test_exception_payload_and_suppression(answer, before, after):
    code = f"""
        class Capture:
            def __enter__(self): pass
            def __exit__(self, typ, value, trace):
                self.log = value.args[0]
                return {answer}
        def run():
            c = Capture()
            try:
                with c:
                    raise ValueError(input())
            except ValueError:
                see(2, c.log)
            else:
                see(1, c.log)
    """
    result = observe(code)
    assert result.get(1, False) == after
    assert result.get(2, False) == before


def test_inner_entry_failure_exits_only_successful_managers():
    assert observe("""
        class A:
            def __enter__(self): pass
            def __exit__(self, *exc): self.closed = input()
        class B(A):
            def __enter__(self): raise LookupError(input())
        a, b = A(), B()
        try:
            with a, b:
                see(0, input())
        except LookupError as exc:
            see(1, a.closed)
            see(2, b.closed)
            see(3, exc.args[0])
    """) == {1: True, 2: False, 3: True}


def test_manager_instance_override_does_not_replace_protocol():
    assert observe("""
        class CM:
            def __enter__(self): return input()
            def __exit__(self, *exc): self.stored = input()
        obj = CM()
        obj.__enter__ = lambda: None
        with obj as x:
            CM.__exit__ = lambda *args: None
            see(1, x)
        see(2, obj.stored)
    """) == {1: True, 2: True}


def test_exception_from_exit_replaces_return_and_preserves_state():
    assert observe("""
        class A:
            def __enter__(self): return self
            def __exit__(self, *exc):
                self.result = input()
                raise LookupError(self.result)
        def f(a):
            with a: return 'done'
        a = A()
        try:
            f(a)
        except LookupError as err:
            see(1, err.args[0])
            see(2, a.result)
    """) == {1: True, 2: True}


def test_opaque_and_external_entries_keep_reachable_inputs():
    assert observe("""
        class Unknown:
            def __enter__(self): ...
            def __exit__(self, *exc): ...
        a = Unknown()
        a.saved = input()
        with a as opaque: see(1, opaque.saved)
        with external(input()) as value: see(2, value)
    """) == {1: True, 2: True}


@pytest.mark.parametrize("inside, after", [(True, False), (False, True), (True, True), (False, False)])
def test_local_python_witness_for_entry_and_exit_updates(inside, after):
    # Reference execution is limited to this local, authored boolean model.
    class Model:
        def __enter__(self):
            self.flag = inside
            return self
        def __exit__(self, *args):
            self.flag = after
    with Model() as value:
        expected = {1: value.flag}
    expected[2] = value.flag
    assert observe(f"""
        class Model:
            def __enter__(self):
                self.flag = {"input()" if inside else "None"}
                return self
            def __exit__(self, *args):
                self.flag = {"input()" if after else "None"}
        with Model() as value:
            see(1, value.flag)
        see(2, value.flag)
    """) == expected
