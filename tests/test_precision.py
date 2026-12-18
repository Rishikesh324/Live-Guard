from textwrap import dedent

import pytest

from llm_sast.detector import detect
from llm_sast.parser import parse_source


def observe(setup, *expressions):
    lines = dedent(setup).strip().splitlines()
    start = len(lines) + 1
    lines.extend(f"client.responses.create(instructions={expr})" for expr in expressions)
    result = detect([parse_source("\n".join(lines))])
    assert not result.errors
    hits = {f.line_number for f in result.findings_by_rule().get("LLM-SEC-002", [])}
    return [start + i in hits for i in range(len(expressions))]


@pytest.mark.parametrize("build", ["[None]*6", "6*[None]", "[None]*2 + [None]*4"])
def test_known_sequence_positions(build):
    assert observe(f"q={build}\na=q\na[-2]=input()", "q[4]", "q[3]", "q[-1]") == [True, False, False]


def test_repetition_keeps_nested_aliases_and_separates_top_level():
    assert observe("""
        part = {'value': 'fixed'}
        src = [part]
        copies = src * 4
        copies[0]['value'] = input()
        copies[2] = {}
    """, "src", "copies[1]", "copies[2]", "copies[-1]") == [True, True, False, True]


def test_combination_keeps_both_sides_and_left_to_right_order():
    assert observe("""
        parts = [input(), 'fixed']
        both = [parts.pop()] + [parts.pop()]
    """, "both[0]", "both[1]", "parts") == [False, True, False]


@pytest.mark.parametrize("count", ["0", "-3", "False"])
def test_empty_repetition_still_evaluates_elements(count):
    assert observe(f"original=[input()]\na=[original.pop()]*{count}", "a", "original") == [False, False]


def test_dynamic_and_oversize_repetitions_use_bounded_summary():
    assert observe("xs=[input()] * 999999999999999999999", "xs[20]") == [True]
    assert observe("xs=[input()] * count", "xs", "xs[2000]") == [True, True]


def test_in_place_repetition_is_visible_to_aliases():
    assert observe("a=[input(),'ok']\nb=a\nb*=2", "a[2]", "a[3]") == [True, False]
    assert observe("a=[input()]\nb=a\nb*=0", "a", "b") == [False, False]


def test_comprehension_element_preserves_field_shape_and_scope():
    assert observe("""
        item = 'fixed'
        rows = [{'clean':'fixed','raw':item} for item in [input()]]
        first = rows[0]
    """, "item", "first['clean']", "first['raw']", "rows") == [False, False, True, True]


def test_comprehension_nested_alias_and_possible_side_effects():
    assert observe("""
        current = {}
        rows = [current for i in source]
        current['a'] = input()
        log = []
        unused = [log.append(input()) for _ in source]
    """, "rows[1]['a']", "log") == [True, True]


def test_comprehension_may_be_empty_so_it_cannot_prove_cleanup():
    assert observe("a=[input()]\n_=[a.clear() for i in unknown]", "a") == [True]


def test_runtime_type_does_not_copy_scalar_payload():
    assert observe("v=input()", "type(v).__name__", "v.__class__", "v.upper()", "v") == [
        False, False, True, True]


def test_type_metadata_keeps_shared_fields_and_custom_access():
    assert observe("""
        class Base:
            policy = input()
        class Example(Base): pass
        item = Example()
    """, "item.__class__.policy", "type(item).policy") == [True, True]
    assert observe("""
        class Override:
            @property
            def __class__(self): return input()
        obj = Override()
    """, "obj.__class__") == [True]
    assert observe("def type(v): return v", "type(input())") == [True]
