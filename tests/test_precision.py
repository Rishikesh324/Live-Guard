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

@pytest.mark.parametrize("build", [
    "d={input():'fixed'}", "d={}\nd[input()]='fixed'",
    "d=dict([(input(),'fixed')])", "d={k:'fixed' for k in [input()]}",
    "d={}\nd.setdefault(input(),'fixed')", "d={}\nd.__setitem__(input(),'fixed')",
])
def test_key_sources_remain_separate_from_values(build):
    assert observe(build, "d.keys()", "d.values()", "d.items()", "d") == [True, False, True, True]


@pytest.mark.parametrize("copy", ["d.copy()", "dict(d)", "{**d}"])
def test_copy_and_clear_do_not_retain_stale_key_evidence(copy):
    assert observe(f"d={{input():'safe'}}\nm={copy}\nd.clear()",
                   "d", "m.keys()", "m.values()") == [False, True, False]


def test_view_lifetime_and_materialized_copy():
    assert observe("""
        d = {'title':input()}
        frozen = list(d.values())
        titles = d.keys()
        words = d.values()
        d.clear()
        d.update({input():'fixed'})
    """, "frozen", "titles", "words", "list(titles)", "list(words)") == [
        True, True, False, True, False]


def test_item_and_tuple_projection_through_helpers():
    assert observe("""
        def collect(m): return m.items()
        d = {('fixed',input()):(input(),'fixed')}
        for key, pair in collect(d):
            a, b = key
            x, y = pair
    """, "a", "b", "x", "y") == [False, True, True, False]


def test_explicit_and_implicit_iteration_agree_on_keys():
    assert observe("""
        d = {'safe':input()}
        for name in d: first = name
        for key, value in d.items(): selected = key
    """, "first", "selected", "value", "list(d)", "d.values()") == [False, False, True, False, True]


def test_nested_values_and_keys_in_comprehensions():
    assert observe("""
        data = {'k': ('fixed',input())}
        left = [row[0] for row in data.values()]
        right = [row[1] for row in data.values()]
        labels = [k for k,v in data.items()]
    """, "left", "right", "labels") == [False, True, False]


def test_views_observe_aliased_writes_and_branch_joins():
    assert observe("""
        store = {}
        alias = store
        v = store.values()
        k = alias.keys()
        if flag: alias.update({input():'ok'})
        else: store['a']=input()
    """, "v", "k") == [True, True]


def test_mapping_view_cycle_is_bounded():
    assert observe("""
        d={'k':input()}
        d['loop']=d.values()
    """, "d.values()", "d.keys()") == [True, False]


@pytest.mark.parametrize("annotation", ["dict", "dict[str,str]", "Map", "Map[str,str]", "typing.Dict"])
def test_mapping_contract_keeps_default_but_not_lookup_argument(annotation):
    setup = f"""
        import typing
        from collections.abc import Mapping as Map
        def read(d: {annotation}):
            client.responses.create(instructions=d.get(input()))
            client.responses.create(instructions=d.get('x', input()))
    """
    result = detect([parse_source(dedent(setup).strip())])
    assert not result.errors
    assert [f.line_number for f in result.findings_by_rule().get("LLM-SEC-002", [])] == [5]


def test_concrete_custom_lookup_overrides_annotation():
    assert observe("""
        class Echo:
            def get(self, key): return key
        def read(d: dict): return d.get(input())
    """, "read(Echo())") == [True]


def test_untyped_get_and_http_reader_keep_their_origins():
    assert observe("import httpx\nconn=httpx.Client()", "obj.get(input())", "conn.get('fixed')") == [
        True, True]

def test_materialized_views_are_snapshots_with_nested_references():
    assert observe("""
        child = {}
        d = {'name':child}
        snapshot = []
        snapshot.extend(d.values())
        d.clear()
        child['key']=input()
    """, "snapshot[0]['key']", "d.keys()", "d.values()") == [True, False, False]


def test_items_round_trip_and_pair_iterator():
    assert observe("""
        d = {'a':input(), 'b':'fixed'}
        snapshot = dict(d.items())
        name, value = next(iter(d.items()))
        d.clear()
    """, "snapshot['a']", "snapshot['b']", "name", "value") == [True, False, False, True]


def test_typed_reader_actual_values_and_request_sources_win():
    assert observe("""
        def pick(m: dict): return m.get('title')
        obj = {'title':input()}
    """, "pick(obj)", "pick({'title':'ok'})") == [True, False]


def test_stored_keys_do_not_disappear_after_unrelated_literal_writes():
    assert observe("""
        def names(m): return m.keys()
        record = {}
        record[input()] = False
        record['other'] = True
    """, "names(record)", "record.values()", "record.get('other')") == [True, False, False]


def test_unknown_mapping_writes_preserve_both_components():
    assert observe("d={}\nd['other']=input()\nexternal={input():1}\nd.update(external)",
                   "d.keys()", "d.values()", "external.values()") == [True, True, False]


def test_merged_mapping_keeps_opaque_alternatives():
    assert observe("x = {'ok':1} if flag else input()", "x.keys()", "x.values()") == [True, True]

def test_views_against_generated_concrete_dictionary_traces():
    from random import Random

    # Independent key and value markers model the provenance of each entry.
    # Never run generated source. A fresh dynamic key cannot collide with the
    # fixed marker keys in this witness. Only clear removes such keys.
    for seed in range(150):
        rng = Random(seed)
        table = {}
        lines = ["table={}", "alias=table", "names=table.keys()", "rows=table.values()"]
        for index in range(12):
            owner = rng.choice(["alias", "table"])
            slot = rng.randrange(5)
            op = rng.randrange(6)
            active = rng.choice([True, False])
            payload = "input()" if active else "'ok'"
            if op == 0:
                lines.append(f"{owner}.clear()")
                table.clear()
            elif op == 1:
                lines.append(f"{owner}.update({{input(): {payload}}})")
                table[("external", index)] = active
            elif op == 2:
                lines.append(f"{owner}.pop({slot}, None)")
                table.pop(slot, None)
            elif op == 3:
                lines.append(f"{owner}.setdefault({slot}, {payload})")
                table.setdefault(slot, active)
            else:
                lines.append(f"{owner}[{slot}] = {payload}")
                table[slot] = active
        expected = [any(isinstance(k, tuple) for k in table), any(table.values())]
        assert observe("\n".join(lines), "names", "rows") == expected, seed

def test_mapping_parameter_alias_keeps_writes_in_standalone_analysis():
    source = """
        def describe(source: dict):
            alias = source
            alias['body'] = input()
            client.responses.create(instructions=source.get('body'))
            client.responses.create(instructions=source.keys())
    """
    result = detect([parse_source(dedent(source).strip())])
    assert not result.errors
    assert [f.line_number for f in result.findings_by_rule().get("LLM-SEC-002", [])] == [4]


def test_builtin_mapping_annotation_shadow_is_not_a_contract():
    source = """
        class Echo:
            def get(self, key): return key
        dict = Echo
        def describe(source: dict):
            client.responses.create(instructions=source.get(input()))
    """
    result = detect([parse_source(dedent(source).strip())])
    assert not result.errors
    assert result.findings_by_rule().get("LLM-SEC-002")
