"""Data-flow checks for lexical scope, escaped callbacks and base factories."""
from textwrap import dedent

import pytest

from llm_sast.detector import detect
from llm_sast.parser import parse_source


def flags(text, *probes):
    source = dedent(text).strip().splitlines()
    start = len(source) + 1
    source.extend(f"client.responses.create(instructions={expr})" for expr in probes)
    report = detect([parse_source("\n".join(source))])
    assert not report.errors
    hits = {f.line_number for f in report.findings_by_rule().get("LLM-SEC-002", [])}
    return [start + i in hits for i in range(len(probes))]


def test_separate_closures_keep_values_from_their_own_invocation():
    assert flags("""
        def factory(raw):
            def show(): return raw
            return show
        a = factory(input())
        b = factory('safe')
        raw = 'safe'
    """, "a()", "b()") == [True, False]


def test_literal_defaults_and_captures_have_different_binding_times():
    assert flags("""
        def factory(raw):
            def show(saved=raw): return [raw, saved]
            raw = 'updated'
            return show
        a = factory(input())
        result = a()
    """, "result[0]", "result[1]") == [False, True]


def test_capture_reassigned_on_one_path():
    assert flags("""
        def factory(data):
            def display(): return data
            if flag:
                data = input()
            return display
        read = factory('plain')
    """, "read()") == [True]


def test_callback_does_not_use_callers_local_binding():
    assert flags("""
        def use(fn, name): return fn()
        def parent(name):
            def read(): return name
            return use(read, input())
    """, "parent('safe')", "parent(input())") == [False, True]


def test_mutation_through_nested_callback_and_alias():
    assert flags("""
        def make(store):
            def put(field, data):
                setattr(store, field, data)
            return put
        class Holder: pass
        obj = Holder()
        write = make(obj)
        write('x', input())
        value = obj.x
        write('x', 'changed')
    """, "value", "obj.x", "obj.y") == [True, False, False]


def test_sibling_defined_after_caller():
    assert flags("""
        def prepare(raw):
            def read(): return later()
            def later(): return raw
            return read
        fn = prepare(input())
    """, "fn()") == [True]


def test_multiple_enclosing_levels_and_shadowing():
    assert flags("""
        def first(text):
            def second():
                def third(): return text
                return third
            return second
        def other(text):
            def second():
                def third(text): return text
                return third('fixed')
            return second
        a = first(input())()
        b = other(input())
    """, "a()", "b()") == [True, False]


def test_nested_helper_named_like_a_constructor_is_not_a_source():
    assert flags("""
        def wrap(raw):
            def list(value): return ['constant']
            return list(raw)
    """, "wrap(input())") == [False]


def test_preview_does_not_read_shadowed_global():
    source = """value = input()
def parent():
    value = 'public'
    def send():
        client.responses.create(instructions=value)
    send()
parent()"""
    result = detect([parse_source(source)])
    assert not result.errors
    assert not result.findings_by_rule().get("LLM-SEC-002")


@pytest.mark.parametrize("call", ["forward(self)", "forward(receiver=self)"])
def test_parent_delegation_in_nested_callback(call):
    assert flags(f"""
        class Base:
            def read(self): return self.value
        class Derived(Base):
            def render(self):
                def forward(receiver):
                    return super().read()
                return {call}
        obj = Derived()
        obj.value = input()
    """, "obj.render()") == [True]


@pytest.mark.parametrize("base", ["resolve()", "alias", "aliases['shared']"])
def test_class_expression_supplies_concrete_parent(base):
    assert flags(f"""
        class Record:
            def __init__(self, value): self.item = value
            def read(self): return self.item
            def safe(self): return 'public'
        def resolve(): return Record
        alias = Record
        aliases = {{'shared': Record}}
        class Derived({base}): pass
        x = Derived(input())
        y = Derived('local')
    """, "x.read()", "y.read()", "x.safe()") == [True, False, False]


def test_factory_effects_run_once_before_class_body():
    assert flags("""
        state = []
        class Parent: pass
        def choose():
            state.append(input())
            return Parent
        class Child(choose()):
            note = state[0]
        a, b = Child(), Child()
    """, "a.note", "b.note", "state[1]") == [True, True, False]

def test_escaped_siblings_share_nonlocal_writes_and_replacements():
    assert flags("""
        def build():
            current = ''
            def write(v):
                nonlocal current
                current = v
            def read(): return current
            return write, read
        write, read = build()
        other_write, other_read = build()
        write(input())
        old = read()
        write('fixed')
    """, "old", "read()", "other_read()") == [True, False, False]


def test_nonlocal_assignment_reaches_active_parent_through_a_helper():
    assert flags("""
        def run(action): action()
        def outer():
            current = ''
            def update():
                nonlocal current
                current = input()
            run(update)
            return current
    """, "outer()") == [True]


def test_transitive_lexical_capture_sees_late_update():
    assert flags("""
        def factory():
            data = ''
            def level():
                def show(): return data
                return show
            show = level()
            data = input()
            return show
        fn = factory()
    """, "fn()") == [True]


def test_local_and_outer_names_do_not_share_a_slot():
    assert flags("""
        def outer():
            text = input()
            def clear():
                text = ''
                return text
            def read(): return text
            return clear, read
        a, b = outer()
    """, "a()", "b()") == [False, True]
