"""Branch, descriptor and alias controls for computed mutations."""
from random import Random
from textwrap import dedent

import pytest

from llm_sast.detector import detect
from llm_sast.parser import parse_source


def flags(text, *expressions):
    source = dedent(text).strip().splitlines()
    start = len(source) + 1
    source.extend(f"client.responses.create(instructions={expr})" for expr in expressions)
    report = detect([parse_source("\n".join(source))])
    assert not report.errors
    alarms = {finding.line_number for finding in report.findings_by_rule().get("LLM-SEC-002", [])}
    return [start + i in alarms for i in range(len(expressions))]


@pytest.mark.parametrize("name", ["'part'", "'p'+'art'", "'PART'.lower()", "'Part'.casefold()",
                                  "('part' if c else 'part')", "['part'][0]", "f('part')", "'_part'[1:]", "'xpart'[1]+'art'"])
def test_definite_name_overwrites_only_its_field(name):
    code = f"""
        class Box: pass
        def f(value): return value
        x = Box()
        x.public = 'fixed'
        alias = x
        key = {name}
        setattr(alias, key, input())
    """
    assert flags(code, "x.public", "x.part", "getattr(x, key)") == [False, True, True]
    assert flags(code + "    setattr(alias, key, None)\n", "x.part", "x") == [False, False]


def test_deleting_through_variable_reveals_shared_value():
    assert flags("""
        class Box:
            text = input()
        x = Box()
        x.text = 'plain'
        key = 'text'
        delattr(x, key)
    """, "x.text") == [True]


@pytest.mark.parametrize("write", ["setattr(obj, name, input())", "vars(obj)[name] = input()",
                                   "obj.__dict__[name] = input()"])
def test_alternatives_are_neither_global_nor_simultaneous(write):
    code = f"""
        class Message: pass
        obj = Message()
        obj.fixed = 'constant'
        name = 'a' if condition else 'b'
        {write}
    """
    assert flags(code, "obj.a", "obj.b", "obj.fixed") == [True, True, False]
    # Two independently selected names might differ.
    assert flags(code + "    setattr(obj, 'b' if other else 'a', 0)\n",
                 "obj.a", "obj.b", "obj.fixed") == [True, True, False]


@pytest.mark.parametrize("expr", ["input()", "'key' if flag else input()", "opaque('key')",
                                  "strange('key') if flag else 'other'", "'key' + input()",
                                  "f'key{suffix}'", "'key' if flag else 'x'*500"])
def test_partial_or_unknown_name_preserves_unrelated_possible_writes(expr):
    assert flags(f"""
        class Box: pass
        obj = Box()
        obj.misc = 'constant'
        name = {expr}
        setattr(obj, name, input())
        setattr(obj, name, 0)
    """, "obj.misc") == [True]


def test_descriptor_setters_and_deleters_take_separate_paths():
    code = """
        class Entity:
            @property
            def token(self): return self.store
            @token.setter
            def token(self, new): self.store = new
            @token.deleter
            def token(self): self.store = 'clean'
        obj = Entity()
        obj.other = 'constant'
        choice = 'token' if flag else 'alternate'
        setattr(obj, choice, input())
    """
    assert flags(code, "obj.store", "obj.other", "obj.alternate") == [True, False, True]
    assert flags(code + "    delattr(obj, choice)\n", "obj.store") == [True]
    assert flags(code + "    name = 'token'\n    delattr(obj, name)\n", "obj.store") == [False]


def test_namespace_update_bypasses_instance_protocols():
    assert flags("""
        class Row:
            def update(self, **k): self.other = input()
            def __setitem__(self, k, v): self.other = v
        row = Row()
        fields = vars(row)
        fields.update(data=input(), other='ok')
        which = 'body'
        row.__dict__[which] = input()
        del fields[which]
    """, "row.data", "row.other", "getattr(row, 'body', '')") == [True, False, False]


def test_namespace_access_never_reads_class_defaults():
    assert flags("""
        class T:
            header = input()
        obj = T()
        attrs = vars(obj)
        key = 'header'
    """, "attrs.get(key)", "obj.header") == [False, True]


def test_function_assigned_to_class_binds_receiver():
    assert flags("""
        def assign(target, v): target.selected = v
        class Example: pass
        name = 'write'
        setattr(Example, name, assign)
        first = Example()
        second = Example()
        first.write(input())
    """, "first.selected", "second.selected") == [True, False]


def test_instance_shadow_and_deletion_restore_original_method():
    assert flags("""
        def substitute(v): return 'fixed'
        class T:
            def read(self, arg): return arg
        t = T()
        name = 'read'
        setattr(t, name, substitute)
        before = t.read(input())
        delattr(t, name)
        after = t.read(input())
    """, "before", "after") == [False, True]


def test_instance_callback_and_default_are_plain_functions():
    assert flags("""
        def read(x): return x
        class Holder: pass
        h = Holder()
        h.compute = read
        first = h.compute(input())
        second = getattr(h, "missing", read)(input())
    """, "first", "second") == [True, True]


def test_class_callback_keeps_existing_bound_receiver():
    assert flags("""
        class Record:
            def put(self, data): self.text = data
        recipient = Record()
        class Emitter: send = recipient.put
        emitter = Emitter()
        emitter.send(input())
    """, "recipient.text", "emitter.text") == [True, False]


def test_many_unrelated_literals_keep_the_scan_complete():
    data = [f'field_{i}' for i in range(120)]
    assert flags(f"""
        class State: pass
        s = State()
        choices = {data!r}
        name = choices[i]
        setattr(s, name, input())
    """, "s.field_107") == [True]


def test_computed_fields_match_independent_state_model():
    random = Random(52411)
    for _ in range(80):
        names = [f'field_{random.randrange(99999)}_{i}' for i in range(4)]
        expected = {}
        lines = ["class Record: pass", "obj = Record()", "alias = obj", "state = vars(alias)"]
        for _ in range(12):
            key = random.choice(names)
            lines.append(f"key = {key!r}")
            if key in expected and random.randrange(5) == 0:
                lines.append(random.choice(["delattr(obj, key)", "del state[key]"]))
                expected.pop(key)
            else:
                expected[key] = random.choice([True, False])
                literal = "input()" if expected[key] else "'local'"
                lines.append(random.choice([f"setattr(alias, key, {literal})",
                                            f"obj.__dict__[key] = {literal}", f"state[key] = {literal}"]))
        actual = flags("\n".join(lines), *(f"getattr(obj, {name!r}, '')" for name in names))
        assert actual == [expected.get(name, False) for name in names], lines

@pytest.mark.parametrize("transform", ["prefix + kind", "f'{prefix}{kind}'", "f'{prefix}{kind!s}'"])
def test_computed_property_from_runtime_metadata(transform):
    code = f"""
        class Source: pass
        class Table:
            @property
            def load_source(self): return input()
        prefix = 'load_'
        obj = Source()
        kind = obj.__class__.__name__.lower()
        choice = {transform}
        table = Table()
        result = getattr(table, choice, 'local')
    """
    assert flags(code, "result", "kind", "choice") == [True, False, False]


def test_unknown_format_spec_does_not_prove_a_field_name():
    assert flags("""
        class T: pass
        obj = T()
        field = "text"
        setattr(obj, f"{field:{spec}}", input())
    """, "obj.text") == [True]


def test_class_namespace_iteration_keeps_property_evidence():
    assert flags("""
        class C:
            @property
            def pending(self): return input()
        obj = C()
        results = [getattr(obj, item) for item in vars(C).keys()]
    """, "results") == [True]


def test_mapping_methods_use_selected_key_on_live_namespace():
    assert flags("""
        class Item: pass
        obj = Item()
        obj.unrelated = input()
        state = vars(obj)
        key = "target"
        state.setdefault(key, "fixed")
        before = state.get(key)
        state.__setitem__(key, input())
        popped = state.pop(key)
    """, "before", "popped", "obj.target", "obj.unrelated") == [False, True, False, True]


def test_optional_class_shadow_preserves_both_possible_callbacks():
    assert flags("""
        class T:
            def run(self, payload): self.first = payload
        def replacement(receiver, item): receiver.second = item
        if flag:
            T.run = replacement
        t = T()
        t.run(input())
    """, "t.first", "t.second") == [True, True]


def test_getattr_default_for_optional_callback_can_supply_data():
    assert flags("""
        class T: pass
        def fallback(): return input()
        def other(): return 'safe'
        obj = T()
        if flag:
            obj.render = other
        value = getattr(obj, "render", fallback)()
    """, "value") == [True]


def test_selected_getters_do_not_run_in_sequence():
    assert flags("""
        class Store:
            @property
            def first(self):
                self.note = input()
                return ''
            @property
            def second(self):
                self.note = 'fixed'
                return ''
        store = Store()
        key = 'first' if flag else 'second'
        getattr(store, key)
    """, "store.note") == [True]
