"""Controls for implicit calls, including side effects and non-calls."""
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


@pytest.mark.parametrize("expression, expected", [
    ("str(obj)", False), ("repr(obj)", True), ("ascii(obj)", True),
    ("f'{obj}'", False), ("f'{obj!r}'", True), ("f'{obj!s}'", False),
    ("format(obj, 's')", False), ("f'{obj:{input()}}'", True),
])
def test_conversion_uses_actual_fields_and_format_arguments(expression, expected):
    assert flags("""
        class Base:
            def __repr__(self): return self.hidden
            def __str__(self): return 'public'
            def __format__(self, spec): return spec
        class Child(Base): pass
        obj = Child()
        obj.hidden = input()
    """, expression) == [expected]


@pytest.mark.parametrize("expression, special, value", [
    ("len(x)", "__len__", "1"), ("bool(x)", "__len__", "1"), ("int(x)", "__index__", "2"),
    ("bool(x)", "__bool__", "True"), ("float(x)", "__float__", "1.0"),
    ("hash(x)", "__hash__", "123"), ("str(x)", "__repr__", "'x'"),
])
def test_conversion_invokes_type_method_without_using_instance_override(expression, special, value):
    assert flags(f"""
        class Tracker:
            def {special}(self):
                self.marker = input()
                return {value}
        def fake(): return {value}
        x = Tracker()
        x.{special} = fake
        result = {expression}
    """, "x.marker", "result") == [True, False]


def test_local_builtin_shadow_does_not_invoke_protocol():
    assert flags("""
        class Item:
            def __len__(self):
                self.seen = input()
                return 1
        def len(obj): return 3
        x = Item()
        len(x)
    """, "x.seen") == [False]


def test_alternative_receivers_start_with_independent_state():
    assert flags("""
        class A:
            def __str__(self): return input()
        class B:
            def __str__(self): return 'constant'
        x = B() if condition else A()
    """, "str(x)") == [True]


def test_contains_precedes_iter_and_is_called_on_the_container():
    assert flags("""
        class Item:
            def __contains__(self, v):
                self.record = v
                return False
            def __iter__(self):
                self.other = input()
                return iter(())
        x = Item()
        input() not in x
    """, "x.record", "x.other") == [True, False]


@pytest.mark.parametrize("action", ["'a' in x", "list(x)", "for v in x: pass", "a, b = x"])
def test_iterator_side_effects(action):
    assert flags(f"""
        class Item:
            def __iter__(self):
                self.called = input()
                return iter(('one','two'))
        x = Item()
        {action}
    """, "x.called") == [True]


def test_unpacking_a_custom_iterable_keeps_position():
    assert flags("""
        class Item:
            def __iter__(self): return iter(('constant', input()))
        x, y = Item()
    """, "x", "y") == [False, True]


def test_generator_yields_flow_to_the_consumer():
    assert flags("""
        class Group:
            def __iter__(self):
                yield 'plain'
                yield input()
        data = [v for v in Group()]
    """, "data") == [True]


@pytest.mark.parametrize("action", ["b in rows", "rows.count(b)", "rows.index(b)", "rows.remove(b)"])
def test_sequence_comparison_may_be_skipped(action):
    assert flags(f"""
        class Entry:
            def __eq__(self, other):
                self.first = 'cleared'
                self.second = other.value
                return True
        a = Entry()
        a.first = input()
        b = Entry()
        b.value = input()
        rows = [a]
        {action}
    """, "a.first", "a.second") == [True, True]


@pytest.mark.parametrize("action", ["d.get(b)", "d[b]", "b in d", "d[b] = 1", "del d[b]", "d.pop(b)"])
def test_key_hash_and_conditional_comparison(action):
    assert flags(f"""
        class Token:
            def __hash__(self):
                self.marker = input()
                return 1
            def __eq__(self, other):
                self.checked = other.value
                return True
        a = Token()
        b = Token()
        b.value = input()
        d = {{a: 'fixed'}}
        {action}
    """, "a.marker", "b.marker", "a.checked") == [True, True, True]


def test_sequence_identity_shortcut_does_not_call_eq():
    assert flags("""
        class Item:
            def __eq__(self, other):
                self.checked = input()
                return True
        x = Item()
        x in [x]
    """, "x.checked") == [False]


def test_chained_comparison_evaluates_middle_operand_once():
    assert flags("""
        marks = []
        def middle():
            marks.append(input())
            return 1
        0 < middle() < 2
    """, "marks[0]", "marks[1]") == [True, False]

def test_spread_iterable_preserves_positions_in_nested_container():
    assert flags("""
        class Data:
            def __iter__(self): return iter((input(), 'ok'))
        xs = ['prefix', *Data(), 'suffix']
    """, "xs[0]", "xs[1]", "xs[2]", "xs[3]") == [False, True, False, False]


def test_membership_uses_sequence_fallback():
    assert flags("""
        class Sequence:
            def __getitem__(self, index):
                self.checked = input()
                raise IndexError
        data = Sequence()
        'word' in data
    """, "data.checked") == [True]


def test_optional_comparison_retains_preexisting_evidence_on_other_branch():
    assert flags("""
        class Item:
            def __eq__(self, other):
                self.result = ''
                return False
        x = Item()
        x.result = input()
        x in [x, Item()]
    """, "x.result") == [True]
