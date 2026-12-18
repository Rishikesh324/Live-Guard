"""Check ordinary dictionary unions against a separate mapping model."""
from random import Random

import pytest

from llm_sast.detector import detect
from llm_sast.parser import parse_source


def check(code, *fields):
    probes = [f"client.responses.create(instructions={field})" for field in fields]
    result = detect([parse_source("\n".join([code, *probes]))])
    assert not result.errors
    hits = {f.line_number for f in result.findings_by_rule().get("LLM-SEC-002", [])}
    return [line in hits for line in range(code.count("\n") + 2, code.count("\n") + 2 + len(fields))]


def test_rightmost_present_value_wins_and_both_inputs_survive():
    code = """a = {"one": input(), "two": "plain"}
b = {"one": 0, "two": input()}
c = a | b
c["two"] = 1"""
    assert check(code, "a['one']", "b['two']", "c", "c['one']", "c['two']") == [
        True, True, False, False, False]


def test_union_is_shallow_and_evaluates_right_before_copy():
    code = """def mutate(original):
    original['extra'] = input()
    return {'fixed': 'ok'}
a = {'nested': []}
b = a | mutate(a)
a['nested'].append(input())
a['extra'] = 0"""
    assert check(code, "b['nested']", "b['extra']", "a['extra']", "b['fixed']") == [
        True, True, False, False]


def test_override_may_be_skipped():
    code = """original = {'text': input()}
other = {'text': 'plain'} if flag else {'more': input()}
out = original | other"""
    assert check(code, "out['text']", "out.get('more')") == [True, True]


@pytest.mark.parametrize("body, expected", [
    ("a | b", [False, True]),
    ("b | a", [True, False]),
    ("a | b | a", [True, False]),
    ("(a | b) | (b | a)", [True, False]),
    ("a | (b if flag else {})", [True, True]),
])
def test_overridden_callbacks_and_side_effects(body, expected):
    code = """class Log: pass
obj = Log()
def save_one(item): item.left = input()
def save_two(item): item.right = input()
a = {'write': save_one}
b = {'write': save_two}
calls = """ + body + """
calls['write'](obj)"""
    assert check(code, "obj.left", "obj.right") == expected


def test_unknown_keys_respect_right_hand_required_fields():
    assert check("""key = input()
dirty = {key: input()}
fixed = {'notice': 'ok'}
a = dirty | fixed
b = fixed | dirty""", "a['notice']", "b['notice']", "a.get('other')", "a") == [False, True, True, True]


def test_unresolved_operand_retains_evidence():
    assert check("data = unknown() | {'key': input()}", "data['key']") == [True]


def test_random_overlays_agree_with_explicit_copy_and_update():
    rng = Random(97249)
    fields = tuple("abcdefg")
    for _ in range(80):
        code = []
        expected = {}
        names = []
        for index in range(rng.randint(2, 5)):
            layer = {key: rng.choice([True, False]) for key in fields if rng.choice([True, False])}
            expected.update(layer)
            name = f"layer_{index}"
            names.append(name)
            body = ", ".join(f"{key!r}: " + ("input()" if marker else "0")
                             for key, marker in layer.items())
            code.append(f"{name} = {{{body}}}")
        code.append("out = " + " | ".join(names))
        actual = check("\n".join(code), *(f"out.get({key!r}, '')" for key in fields))
        assert actual == [expected.get(key, False) for key in fields], code
