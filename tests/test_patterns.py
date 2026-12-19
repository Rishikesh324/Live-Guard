"""Only parse authored programs. Compare captures against independent value projections."""
import ast
from itertools import product
from textwrap import dedent

import pytest

from llm_sast.flow import ProjectFlow


def observed(source):
    tree = ast.parse(dedent(source))
    facts = ProjectFlow({"sample": tree},
                        lambda node: isinstance(node.func, ast.Name) and node.func.id == "show").facts["sample"]
    assert not facts.error
    return {call.args[0].value: bool(value.external) for call, value in facts.requests.items()}


def test_exhaustive_splits_and_mapping_remainders():
    # Tuple slices and plain dictionary selection are the reference operations.
    atoms = ("None", "input()")
    for flags in product((False, True), repeat=4):
        for offset in range(4):
            values = ", ".join(atoms[flag] for flag in flags)
            captures = [f"x{i}" for i in range(4)]
            captures[offset] = "*tail"
            calls = "\n  ".join(f"show({i}, {name.lstrip('*')})" for i, name in enumerate(captures))
            expected = dict(enumerate(flags))
            assert observed(f"match ({values}):\n case [{', '.join(captures)}]:\n  {calls}") == expected
            entries = ", ".join(f"{i}: {atoms[v]}" for i, v in enumerate(flags))
            code = f"match {{{entries}}}:\n case {{{offset}: x, **tail}}:\n  show(0,x)\n  show(1,tail)"
            assert observed(code) == {0: flags[offset], 1: any(flags[:offset] + flags[offset + 1:])}


def test_nested_alias_and_sibling_separation():
    assert observed("""
        obj = {'items': [None, input(), None], 'id': None}
        match obj:
            case {'items': [head, *middle, end] as group, **other} as original:
                show(0, head)
                show(1, middle)
                show(2, end)
                show(3, group)
                show(4, other)
                show(5, original)
                middle[0] = None
                show(6, original)
    """) == {0: False, 1: True, 2: False, 3: True, 4: False, 5: True, 6: True}


def test_rest_is_a_shallow_copy_with_shared_children():
    assert observed("""
        row = {'head': input(), 'body': [None], 'tail': None}
        match row:
            case {'head': value, **rest}:
                show(0, value)
                show(1, rest)
                row['tail'] = input()
                show(2, rest)
                rest['body'].append(input())
                show(3, row['body'])
                show(4, rest)
                show(5, rest.get('head'))
    """) == {0: True, 1: False, 2: False, 3: True, 4: True, 5: False}


@pytest.mark.parametrize("values,expected", [("[input(), None]", True), ("[None, input()]", True),
                                              ("[None, None]", False)])
def test_or_pattern_merges_both_legal_capture_positions(values, expected):
    assert observed(f"match {values}:\n case [1, item] | [item, 2]: show(0,item)") == {0: expected}


@pytest.mark.parametrize("subject", ["input()", "[None] if flag else input()", "unknown(input())"])
def test_unknown_shapes_preserve_possible_evidence(subject):
    assert observed(f"""
        match {subject}:
            case [first, *others]:
                show(0, first)
                show(1, others)
            case {{'name': x, **rest}}:
                show(2, x)
                show(3, rest)
    """) == dict.fromkeys(range(4), True)


def test_mapping_key_evidence_is_separate_and_unknown_keys_are_retained():
    assert observed("""
        match {input(): None, "id": None}:
            case {"id": x, **rest}:
                show(0, x)
                show(1, rest.keys())
                show(2, rest.values())
        match {name: input()}:
            case {"id": y, **other}:
                show(3, y)
                show(4, other)
                show(5, other.get("id"))
    """) == {0: False, 1: True, 2: False, 3: True, 4: True, 5: False}


def test_nonlocal_and_captured_pattern_bindings():
    assert observed("""
        def route():
            old = None
            def prior(): return old
            match {'choice':input(), 'rest':input()}:
                case {'choice':old, **more}:
                    def later(): return more
                    show(1, prior())
                    show(2, later())
        route()
    """) == {1: True, 2: True}


def test_starred_capture_keeps_multiple_different_lengths_and_aliases():
    assert observed("""
        data = [None, input(), None] if flag else [None, None]
        match data:
            case [first, *rest, last]:
                show(0,first)
                show(1,rest)
                show(2,last)
    """) == {0: False, 1: True, 2: False}


@pytest.mark.parametrize("subject,pattern", [
    ("[]", "[*rest]"), ("[1,2]", "[x,y]"), ("(1,2,3)", "[x,*rest,y]"),
    ("{'a': ['item']}", "{'a': [item]}"), ("{'a': 1, 'a': []}", "{'a': []}"),
    ("[1, {'x': 2}]", "[_, {'x': y}] as pair"),
])
def test_guaranteed_match_removes_impossible_fallback(subject, pattern):
    assert observed(f"match {subject}:\n case {pattern}: show(1, None)\n case _: show(2, input())") == {1: False}


@pytest.mark.parametrize("subject,pattern", [
    ("[1]", "[a,b]"), ("[1,2]", "[x,*rest,y,z]"), ("[1, *unknown]", "[x]"),
    ("[1]", "[x] if maybe(x)"), ("[unknown]", "[1]"), ("[1]", "[2]"),
    ("{'a': 2}", "{'b': value}"), ("{'a': [] , **other}", "{'a': []}"),
    ("{'a': [], 'a': 1}", "{'a': []}"), ("{'a': [1]}", "{'a': []}"),
    ("obj", "Wrapper(x)"), ("{'a': []}", "{Key.name: value}"),
])
def test_never_remove_uncertain_fallback(subject, pattern):
    assert observed(f"match {subject}:\n case {pattern}: pass\n case _: show(1, input())") == {1: True}


def test_repeated_literal_cases_do_not_accumulate_irrelevant_alternatives():
    code = "match {'a': [input()]}:\n case {'a': [*values]}: show(1, values)\n" * 100
    assert observed(code) == {1: True}


def test_unknown_length_preserves_possible_nested_aliases():
    assert observed("""
        data = [{'text': input()}]
        opaque(data)
        match data:
            case [entry, *others]:
                show(0, entry['text'])
                show(1, others[0]['text'])
    """) == {0: True, 1: True}


def test_rest_binding_does_not_overwrite_original_on_failure():
    assert observed("""
        rest = input()
        match maybe:
            case {"a": value, **rest} if flag: pass
        show(0, rest)
    """) == {0: True}
