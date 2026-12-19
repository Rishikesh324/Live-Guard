"""Language-level method resolution and receiver-state regressions."""
from textwrap import dedent

import pytest

from llm_sast.detector import detect
from llm_sast.parser import parse_source


def scan(source, expr, other=None):
    program = dedent(source).strip() + f"\nclient.responses.create(instructions={expr})"
    files = {"app.py": program, **(other or {})}
    result = detect([parse_source(text, name) for name, text in files.items()])
    assert not result.errors
    return result.findings_by_rule().get("LLM-SEC-002", [])


def test_diamond_uses_c3_for_both_delegation_and_fields():
    code = """
        class Root:
            title = 'root'
            def read(self): return 'fixed'
        class Left(Root):
            def read(self): return super().read()
        class Right(Root):
            title = input()
            def read(self): return self.title
        class Both(Left, Right): pass
        class Final(Both):
            def read(self): return 'fixed'
    """
    for expr in ("Both().read()", "Both.title", "Both().title", "Right().read()"):
        assert scan(code, expr)
    for expr in ("Root().read()", "Left().read()", "Final().read()"):
        assert not scan(code, expr)


def test_import_order_for_class_and_method():
    mods = {"library.py": "class Base:\n title = input()\n def read(self):\n  return self.title"}
    source = "from library import Base as View\nclass Derived(View): pass"
    for expr in ("Derived().title", "Derived().read()", "View.title"):
        assert scan(source, expr, mods)[0].locations[0] == ("library.py", 2)


def test_virtual_call_from_parent_uses_runtime_receiver():
    source = """
        class Base:
            def read(self): return self.choose()
            def choose(self): return 'fixed'
        class Specific(Base):
            def choose(self): return input()
    """
    assert scan(source, "Specific().read()")
    assert not scan(source, "Base().read()")


def test_dispatch_alternatives_do_not_overwrite_one_another():
    source = """
        class First:
            def apply(self, box): box['field'] = input()
        class Second:
            def apply(self, box): box['field'] = 'ok'
        d = {'field': 'fixed'}
        handler = First() if flag else Second()
        handler.apply(d)
    """
    assert scan(source, "d['field']")
    assert not scan(source.replace("input()", "'clean'"), "d['field']")


@pytest.mark.parametrize("bind", ["method = obj.pick", "method = getattr(obj, 'pick')"])
def test_stored_bound_method_is_not_rebound(bind):
    setup = """
        class Base:
            def __init__(self, value): self.text = value
            def pick(self): return self.text
        class Derived(Base): pass
        obj = Derived(input())
    """
    source = dedent(setup) + bind + "\nobj = Derived('fixed')"
    assert scan(source, "method()")
    assert not scan(source, "obj.pick()")


def test_classmethod_binding_and_static_method():
    source = """
        class Root:
            value = 'fixed'
            @classmethod
            def read(cls): return cls.value
            @staticmethod
            def pick(first, second): return first
        class Child(Root):
            value = input()
    """
    assert scan(source, "Child.read()")
    assert scan(source, "Child().read()")
    assert not scan(source, "Root.read()")
    assert not scan(source, "Child.pick('fixed', input())")


def test_callable_and_super_with_explicit_anchor():
    source = """
        class Base:
            def __call__(self, message): return message
        class Child(Base):
            def __call__(self, message): return super(Child, self).__call__(message)
        consume = Child()
    """
    assert scan(source, "consume(input())")
    assert not scan(source, "consume('fixed')")


def test_property_read():
    code = """
        class Base:
            @property
            def unsafe(self): return input()
            @property
            def safe(self): return 'ok'
        class Derived(Base): pass
    """
    assert scan(code, "Derived().unsafe")
    assert not scan(code, "Derived().safe")


def test_cycle_reports_incomplete_analysis():
    source = "class Left(Right): pass\nclass Right(Left): pass\nobj=Right()"
    assert detect([parse_source(source)]).errors


def test_indirect_method_selection_and_callbacks():
    code = """
        class Widget:
            def read(self): return input()
            def static_text(self): return 'fixed'
        obj = Widget()
        name = 'read' if active else 'static_text'
        registry = {'main': obj.read, 'safe': obj.static_text}
        def apply(callback):
            return callback()
    """
    assert scan(code, "getattr(obj, name)()")
    assert scan(code, "registry['main']()")
    assert scan(code, "apply(obj.read)")
    assert not scan(code, "registry['safe']()")
    assert not scan(code, "apply(obj.static_text)")


def test_field_shadows_inherited_property():
    code = """
        class Parent:
            @property
            def field(self): return input()
        class Local(Parent):
            field = 'fixed'
    """
    assert scan(code, "Parent().field")
    assert not scan(code, "Local().field")


def test_dispatched_branches_keep_both_mutation_outcomes():
    template = """
        class Change:
            def update(self, d):
                d['color'] = input()
        class Reset:
            def update(self, d):
                d.clear()
        obj = {a}() if flag else {b}()
        data = {{}}
        callback = obj.update
        callback(data)
    """
    for a, b in (("Change", "Reset"), ("Reset", "Change")):
        assert scan(template.format(a=a, b=b), "data.get('color')")


def test_conflicting_base_orders_fail_closed():
    source = """
        class A: pass
        class B: pass
        class X(A, B): pass
        class Y(B, A): pass
        class Z(X, Y): pass
        o = Z()
    """
    result = detect([parse_source(dedent(source))])
    assert result.errors


@pytest.mark.parametrize("base", ["super()", "super(Child, self)"])
@pytest.mark.parametrize("source, expected", [("input()", True), ("'safe'", False)])
def test_deferred_parent_method_binds_original_receiver(base, source, expected):
    code = f"""
        class Root:
            def read(self): return self.text
        class Child(Root):
            def read(self): return 'other'
            def callback(self): return {base}.read
        instance = Child()
        callback = instance.callback()
        instance.text = {source}
        instance = Child()
    """
    assert bool(scan(code, "callback()")) == expected


@pytest.mark.parametrize("expr, expected", [
    ("Leaf().display()", True), ("Solo().display()", False), ("Leaf().direct()", False),
    ("Leaf().inherited_field()", True), ("Solo().inherited_field()", False)
])
def test_saved_super_attributes_obey_diamond_and_descriptor_lookup(expr, expected):
    code = """
        class Root:
            text = "fixed"
            @property
            def title(self): return 'base'
        class Left(Root):
            text = "left"
            @property
            def title(self): return "left"
            def display(self): return super().title
            def direct(self): return self.title
            def inherited_field(self): return super().text
        class Right(Root):
            text = input()
            @property
            def title(self): return input()
        class Leaf(Left, Right): pass
        class Solo(Left): pass
    """
    assert bool(scan(code, expr)) == expected


def test_real_receiver_trace_preferred_but_preview_only_risk_survives():
    source = """class Parent:
    def __init__(self): self.payload = input()
    def send(self): client.responses.create(instructions=self.payload)
class Child(Parent):
    def run(self): super().send()
"""
    for suffix, expected in [("", [2, 3]), ("Child().run()", [2, 6, 3])]:
        report = detect([parse_source(source + suffix, "code.py")])
        assert not report.errors
        hit, = report.findings_by_rule()["LLM-SEC-002"]
        assert hit.flow == expected
