"""Object boundaries specified from ordinary Python behavior."""
from textwrap import dedent

from llm_sast.detector import detect
from llm_sast.parser import parse_source


def check(source, expressions):
    text = dedent(source).strip()
    for expression, expected in expressions.items():
        result = detect([parse_source(text + "\nclient.responses.create(instructions=" + expression + ")")])
        assert not result.errors
        assert ("LLM-SEC-002" in result.findings_by_rule()) == expected, expression


def test_positional_record_fields():
    check("""
        from typing import NamedTuple
        class Entry(NamedTuple):
            number: int
            body: str
        m = Entry(12, input())
        k, v = m
    """, {"m[0]": False, "m[1]": True, "m[-1]": True, "k": False, "v": True,
          "m.number": False, "m.body": True})


def test_class_fallback_and_instance_override():
    check("""
        class Settings:
            template = 'plain'
            documents = []
        first = Settings()
        second = Settings()
        first.template = 'safe'
        Settings.template = input()
        first.documents.append(input())
    """, {"first.template": False, "second.template": True, "Settings.template": True,
          "second.documents": True})


def test_class_defaults_carry_evidence():
    check("""
        class Settings:
            name = input()
            fixed = 'blue'
        app = Settings()
    """, {"app.name": True, "Settings.name": True, "app.fixed": False})


def test_constructor_forwards_keyword_arguments():
    check("""
        class Settings:
            def __init__(self, **options):
                self.text = options.get('text')
                self.mode = options.get('mode')
        opts = dict(text=input(), mode='safe')
        cfg = Settings(**opts)
    """, {"cfg.text": True, "cfg.mode": False})


def test_varargs_and_parameter_defaults():
    check("""
        def choose(*args):
            return args[1]
        def fallback(text=input()):
            return text
        a = choose('x', input())
        b = choose(input(), 'x')
    """, {"a": True, "b": False, "fallback()": True, "fallback('x')": False})


def test_explicit_initializer_and_selector():
    check("""
        class Card:
            def __init__(self, caption):
                self.caption = caption
            def select(self):
                return self.caption
        a = Card(input())
        b = Card('fixed')
        held = [a, b]
    """, {"held[0].select()": True, "held[1].select()": False})


def test_static_method_returns_only_selected_data():
    check("""
        class Transformer:
            @staticmethod
            def first(a, b):
                return a
        left = Transformer.first(input(), 'x')
        right = Transformer.first('x', input())
    """, {"left": True, "right": False})


def test_method_dispatch_through_class_and_instance():
    check("""
        class Holder:
            def put(self, value):
                self.data = value
        h = Holder()
        Holder.put(h, input())
    """, {"h.data": True})


def test_unknown_mapping_can_supply_named_parameters():
    check("""
        class Request:
            def __init__(self, question, kind):
                self.body = question
                self.kind = kind
        entry = Request(kind="plain", **request.json)
    """, {"entry.body": True, "entry.kind": False})


def test_classmethod_sees_class_values():
    check("""
        class Policy:
            prompt = input()
            @classmethod
            def read(cls):
                return cls.prompt
        p = Policy()
        p.prompt = 'local'
    """, {"Policy.read()": True, "p.read()": True, "p.prompt": False})


def test_mutable_default_is_shared_across_calls():
    check("""
        def collect(item, items=[]):
            items.append(item)
            return items
        one = collect(input())
        two = collect('safe')
        separate = collect('ok', [])
    """, {"one": True, "two": True, "separate": False})


def test_record_factory_positions_and_keyword_access():
    check("""
        from collections import namedtuple as make_record
        Entry = make_record('Entry', 'number body')
        m = Entry(body=input(), number=1)
        n, text = m
    """, {"m.number": False, "m[0]": False, "m.body": True, "m[1]": True,
          "n": False, "text": True})
