"""Independent controls for incomplete definitions and runtime construction."""
from textwrap import dedent

import pytest

from llm_sast.detector import detect
from llm_sast.parser import parse_source


def check(text, *expressions):
    source = dedent(text).strip().splitlines()
    first = len(source) + 1
    source.extend(f"client.responses.create(instructions={e})" for e in expressions)
    result = detect([parse_source("\n".join(source))])
    assert not result.errors
    lines = {f.line_number for f in result.findings_by_rule().get("LLM-SEC-002", [])}
    return [first+i in lines for i in range(len(expressions))]


@pytest.mark.parametrize("slots", ["'data'", "('data',)", "['data']"])
def test_opaque_store_respects_closed_slots_and_overwrite(slots):
    code = f"""
        class Packet:
            __slots__ = {slots}
            banner = 'public'
            def __init__(self, value): ...
        item = Packet(input())
    """
    assert check(code, "item.data", "item.banner", "item") == [True, False, True]
    assert check(code + "    item.data = 'reset'\n", "item", "item.data") == [False, False]


def test_multiple_slots_never_infer_pairing_from_argument_order():
    code = """
        class Record:
            __slots__ = ('one', 'two')
            def __init__(self, one, two): ...
        x = Record('clean', input())
    """
    assert check(code, "x.one", "x.two") == [True, True]
    assert check(code + "    x.one = None\n", "x.one", "x.two", "x") == [False, True, True]


def test_inherited_slots_and_deleted_storage():
    code = """
        class Parent:
            __slots__ = ('body',)
            def __init__(self, x): ...
        class Child(Parent):
            __slots__ = ('info',)
            header = 'fixed'
        box = Child(input())
        del box.body
    """
    assert check(code, "box.info", "box.header", "getattr(box,'body',None)") == [True, False, False]


@pytest.mark.parametrize("base,slots", [
    ("", "unknown"), ("", "('data', '__dict__')"), ("(ThirdParty)", "('data',)"),
    ("(Open)", "()"), ("", "('__hidden',)"),
])
def test_open_or_ambiguous_shapes_retain_unknown_writes(base, slots):
    code = f"""
        class Open: pass
        class Packet{base}:
            __slots__ = {slots}
            def __init__(self, v): ...
        instance = Packet(input())
    """
    assert check(code, "instance.label", "instance") == [True, True]


def test_slotless_instance_and_opaque_default_arguments():
    assert check("""
        class Token:
            __slots__ = ()
            def __init__(self, raw): ...
        token = Token(input())
    """, "token") == [False]
    assert check("""
        class Ticket:
            def __init__(self, *, fallback=input()): ...
        a = Ticket()
        b = Ticket(fallback='clean')
    """, "a", "b") == [True, False]


def test_opaque_new_and_concrete_initializer():
    assert check("""
        class Box:
            def __new__(cls, value): ...
            def __init__(self, value):
                self.public = 'constant'
                self.body = value
        box = Box(input())
    """, "box.body", "box.public", "box.unknown") == [True, False, True]


@pytest.mark.parametrize("expression", ["type(x)", "x.__class__", "cls"])
def test_dynamic_constructors_respect_concrete_discard(expression):
    code = f"""
        class Item:
            def __init__(self, value):
                self.text=value
                self.fixed='ok'
        x = Item('plain')
        cls = type(x)
        y = {expression}(input())
    """
    assert check(code, "y.text", "y.fixed", "x.text") == [True, False, False]


def test_alternative_classes_do_not_pollute_sibling_fields():
    assert check("""
        class A:
            def __init__(self, data): self.payload=data
        class B:
            def __init__(self, data): self.payload='fixed'
        cls = A if flag else B
        obj = cls(input())
    """, "obj.payload", "obj.other") == [True, False]

@pytest.mark.parametrize("hint", ["Self", "'Item'", "Item"])
def test_opaque_allocator_has_a_declaration_of_instance_result(hint):
    source = f"""
        from typing import Self
        class Item:
            __slots__ = ('body',)
            title = 'clean'
            def __new__(cls, text) -> {hint}: ...
        result = Item(input())
    """
    assert check(source, "result.body", "result.title") == [True, False]


def test_custom_allocator_returning_none_is_not_an_initialized_instance():
    assert check("""
        class Factory:
            def __new__(cls, raw) -> None: ...
            def __init__(self, raw): self.data = raw
        result = Factory(input())
    """, "result") == [False]


def test_unmodeled_factory_does_not_assume_argument_mapping():
    assert check("""
        class Factory:
            def __new__(cls, first, second): ...
        result = Factory(input(), 'clean')
    """, "result") == [False]


def test_uncalled_method_sees_defaults_without_leaking_mutations_between_previews():
    source = """
        class Draft:
            shared = input()
            def __init__(self):
                self.text = input()
            def change(self):
                self.text = 'plain'
                self.extra = input()
            def show(self):
                client.responses.create(instructions=self.shared)
                client.responses.create(instructions=self.text)
                client.responses.create(instructions=self.extra)
    """
    result = detect([parse_source(dedent(source).strip())])
    assert not result.errors
    assert {f.line_number for f in result.findings_by_rule().get("LLM-SEC-002", [])} == {9, 10}

def test_constructor_callback_does_not_reenter_method_preview():
    assert check("""
        class Example:
            def __init__(self): self.prepare()
            def prepare(self): self.value = input()
        item = Example()
    """, "item.value") == [True]


def test_uncalled_method_preview_does_not_change_shared_module_state():
    assert check("""
        log = []
        class Item:
            def __init__(self): self.value = input()
            def record(self): log.append(self.value)
    """, "log") == [False]


def test_closed_slots_do_not_erase_an_existing_allocator_write():
    assert check("""
        class Packet:
            __slots__ = ('note',)
            def __new__(cls, v):
                out = object.__new__(cls)
                out.note = input()
                return out
            def __init__(self, v): ...
        box = Packet('plain')
    """, "box.note") == [True]
