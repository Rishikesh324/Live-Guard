"""Callable and class construction checks on inert local syntax."""
import ast
from textwrap import dedent

import pytest

from llm_sast.flow import ProjectFlow


def flags(source, *expressions):
    lines = dedent(source).strip().splitlines()
    lines.extend(f"observe({i}, {expr})" for i, expr in enumerate(expressions))
    tree = ast.parse("\n".join(lines))
    original = ast.dump(tree)
    flow = ProjectFlow({"main.py": tree}, lambda call: isinstance(call.func, ast.Name)
                       and call.func.id == "observe")
    facts = flow.facts["main.py"]
    assert not facts.error
    assert ast.dump(tree) == original
    found = {node.args[0].value: bool(value.external) for node, value in facts.requests.items()}
    return [found[i] for i in range(len(expressions))]


@pytest.mark.parametrize("expression, expected", [
    ("(lambda x: x)(input())", True),
    ("(lambda x: 'local')(input())", False),
    ("(lambda x, /, *, y: y)(input(), y='fixed')", False),
    ("(lambda *args: args[-1])(None, input())", True),
    ("(lambda **kwargs: kwargs['item'])(item=input())", True),
    ("(lambda x: lambda: x)(input())()", True),
    ("(lambda x: lambda x: x)(input())('clean')", False),
    ("(lambda x: x if flag else '')(input())", True),
    ("(lambda x: x)(input()) if flag else 'safe'", True),
])
def test_inline_functions_bind_arguments_exactly(expression, expected):
    assert flags("", expression) == [expected]


def test_dispatch_table_calls_the_selected_body_and_does_not_apply_unused_effects():
    assert flags("""
        box = {}
        callbacks = {
            "store": lambda key, value: box.__setitem__(key, value),
            "ignore": lambda key, value: None,
        }
        callbacks["ignore"]("quiet", input())
        callbacks["store"]("live", input())
    """, "box['quiet']", "box['live']") == [False, True]


def test_captured_values_and_defaults_have_different_binding_times():
    assert flags("""
        def factory(value):
            late = lambda: value
            early = lambda x=value: x
            value = 'clean'
            return late, early
        read, saved = factory(input())
        other, second = factory('safe')
    """, "read()", "saved()", "other()", "second()") == [False, True, False, False]


def test_lambda_parameter_shadows_outer_value_and_closure_reads_later_assignment():
    assert flags("""
        def factory(text):
            fixed = lambda text: text
            captured = lambda: text
            text = input()
            return fixed, captured
        a, b = factory(None)
    """, "a('clean')", "b()") == [False, True]


@pytest.mark.parametrize("base", ["()", "(object,)"])
def test_runtime_class_method_binding_on_class_instance_and_stored_callback(base):
    assert flags(f"""
        Item = type('Item', {base}, {{'read': lambda instance: instance.text}})
        first, second = Item(), Item()
        first.text = input()
        second.text = 'safe'
        callback = first.read
    """, "callback()", "Item.read(second)", "Item.read(first)", "second.read()") == [
        True, False, True, False]


def test_runtime_initializer_and_callable_object_in_an_instance_field():
    assert flags("""
        Wrapper = type("Wrapper", (), {
            "__init__": lambda obj, raw: setattr(obj, "text", raw),
            "__call__": lambda obj: obj.text,
        })
        class Holder: pass
        receiver = Holder()
        receiver.call = Wrapper(input())
        other = Wrapper('plain')
    """, "receiver.call()", "other()") == [True, False]


def test_type_factory_copies_namespace_and_dispatches_through_inherited_attribute():
    assert flags("""
        class Parent:
            def read(self): return self.value
        namespace = {"value": input()}
        Child = type("Child", (Parent,), namespace)
        namespace["value"] = 'new'
        first = Child()
        second = Child()
        second.value = 'fixed'
    """, "first.read()", "second.read()", "type(first).value") == [True, False, True]


def test_factory_invocations_with_same_class_name_do_not_share_captures():
    assert flags("""
        def make(data):
            return type("Handler", (), {"read": lambda obj, key: [data, obj.field][key]})
        first = make(input())()
        second = make("fixed")()
        first.field = None
        second.field = input()
    """, "first.read(0)", "first.read(1)", "second.read(0)", "second.read(1)") == [
        True, False, False, True]


@pytest.mark.parametrize("kind", ["classmethod", "staticmethod"])
def test_dynamic_descriptors(kind):
    method = "lambda cls: cls.text" if kind == "classmethod" else "lambda: input()"
    assert flags(f"""
        C = type('C', (), {{'text': input(), 'read': {kind}({method})}})
    """, "C.read()", "C().read()") == [True, True]


def test_nested_classes_keep_their_base_receiver_and_lexical_scope():
    assert flags("""
        class Base:
            def read(self): return self.item
        def make(token, item):
            class Adapter(Base):
                def __init__(self, raw): self.item = raw
                def read(self): return super().read()
                def extra(self): return token
                @staticmethod
                def identity(raw): return raw
            return Adapter(item)
        a = make(input(), None)
        b = make(None, input())
    """, "a.read()", "a.extra()", "b.read()", "b.extra()", "a.identity(input())") == [
        False, True, True, False, True]


def test_class_level_function_binds_but_instance_callback_stays_unbound():
    assert flags("""
        class Handler: pass
        Handler.get = lambda obj: obj.raw
        first = Handler()
        first.raw = input()
        before = first.get
        first.get = lambda value: value
    """, "before()", "first.get('safe')", "first.get(input())") == [True, False, True]


def test_choice_of_callable_and_function_retains_both_possible_side_effects():
    assert flags("""
        result = {}
        class Writer:
            def __call__(self, text): result["obj"] = text
        function = lambda text: result.__setitem__("fn", text)
        action = Writer() if enabled else function
        action(input())
    """, "result['obj']", "result['fn']") == [True, True]


def test_locally_shadowed_type_has_ordinary_call_behavior():
    assert flags("""
        def type(name, parents, fields):
            return lambda: 'fixed'
        factory = type("Name", (), {"__call__": lambda obj: input()})
    """, "factory()") == [False]


def test_rebinding_class_method_keeps_old_bound_method():
    assert flags("""
        Model = type('Model', (), {'read': lambda obj: obj.value})
        instance = Model()
        instance.value = input()
        original = instance.read
        Model.read = lambda obj: 'safe'
    """, "original()", "instance.read()") == [True, False]


@pytest.mark.parametrize("index, expected", [
    ("0", False), ("1", True), ("-1", True), ("-2", False),
    ("0 if flag else 1", True), ("unknown", True), ("0 + unknown", True),
])
def test_callback_positions_widen_if_the_selector_is_unresolved(index, expected):
    assert flags("""
        items = [None, input()]
        pick = lambda pos: items[pos]
    """, f"pick({index})") == [expected]


def test_class_namespace_initializer_works_independently_of_other_factories():
    assert flags("""
        class Record:
            __init__ = lambda self, name: setattr(self, 'name', name)
        r = Record(input())
    """, "r.name") == [True]


def test_anonymous_callback_in_a_loop_uses_a_bounded_syntax_cache():
    assert flags("""
        current = None
        while active:
            callback = lambda x: x
            current = callback(input())
    """, "current") == [True]
