from textwrap import dedent

import pytest

from llm_sast.detector import detect
from llm_sast.parser import parse_source


def traced(setup, expr):
    result = detect([parse_source(dedent(setup).strip() + f"\nclient.responses.create(instructions={expr})")])
    assert not result.errors
    return bool(result.findings_by_rule().get("LLM-SEC-002"))


@pytest.mark.parametrize("setup, expression, expected", [
    ("d={}\nif flag:\n d['k']='ok'", "d.get('k',input())", True),
    ("d={'k':'ok'}\nif flag:\n del d['k']", "d.get('k',input())", True),
    ("d={'k':'ok'}", "d.get('k',input())", False),
    ("d={}\nd[unknown]=input()\nd['k']='ok'", "d['k']", False),
    ("d={}\nd[unknown]=input()\nd['k']='ok'", "d['other']", True),
    ("d={}\nd['k']='ok'\nd[unknown]=input()", "d['k']", True),
    ("d={}\nif flag:\n d['k']='ok'\nd['k']='fixed'", "d.get('k',input())", False),
    ("d={'a':input(), 'b':'safe'}\nx=d\nx.__delitem__('a')", "d", False),
    ("d={}\nx=d\nx.__setitem__('a', input())", "d['a']", True),
    ("d={'a':input(), 'b':'safe'}", "d.__getitem__('b')", False),
    ("a=[input(),'ok']\nb=a\nb.reverse()", "a[0]", False),
    ("a=[input(),'ok']\nb=a\nb.reverse()", "a[1]", True),
    ("a=[input(),'ok']\nb=a\nb.sort()", "a[1]", True),
    ("a=[input(),'ok']\nb=a\nb[:] = ['x']", "a", False),
    ("a=['fixed','other']\nb=a\nb[1:1]=[input()]", "a[1]", True),
    ("a=['fixed','other']\nb=a\nb[1:1]=[input()]", "a[2]", False),
    ("a=['safe',input(),'end']\nb=a\ndel b[1:]", "a", False),
    ("a=[input(),'safe',input()]\na[::2]=['x','y']", "a", False),
    ("a=[input(),'safe',input()]\ndel a[::2]", "a", False),
    ("a=[input(),'safe']\nb=a[::-1]", "b[0]", False),
    ("a=[input(),'safe']\nb=a[::-1]", "b[1]", True),
    ("a=[input(),'safe']\nb=a[1:]", "b", False),
    ("a=[input(),'safe']\nb=a[:0]", "b", False),
    ("a=['x']\nb=a\nb[start:end]=[input()]", "a", True),
    ("a=[input()]\nb=a\nb[start:end]=['safe']", "a", True),
    ("a=[input()]\na[:]=a", "a[0]", True),
])
def test_state_changes(setup, expression, expected):
    assert traced(setup, expression) is expected


def test_inherited_property_calls_setter_getter_and_deleter():
    source = """
        class Document:
            @property
            def title(self): return self._text
            @title.setter
            def title(self, data): self._text = data
            @title.deleter
            def title(self): self._text = 'redacted'
        class Report(Document): pass
        r = Report()
        alias = r
        alias.title = input()
    """
    assert traced(source, "r._text")
    assert traced(source, "r.title")
    assert not traced(source + "    del alias.title\n", "r._text")
    assert not traced(source + "    setattr(r,'title','constant')\n", "alias.title")


def test_setter_can_reject_or_discard_value():
    code = """
        class Options:
            @property
            def theme(self): return self._theme
            @theme.setter
            def theme(self, value):
                self._theme = 'plain'
        style = Options()
        style.theme = input()
    """
    assert not traced(code, "style.theme")
    assert not traced(code, "style")

@pytest.mark.parametrize("copy", ["dict(d)", "{**d}", "d.copy()"])
def test_optional_key_and_overrides_survive_copy(copy):
    assert traced("d={}\nif enabled: d['a']='ok'\nx=" + copy, "x.get('a', input())")
    assert not traced("d={}\nd[unknown]=input()\nd['a']='ok'\nx=" + copy, "x['a']")


@pytest.mark.parametrize("apply", ["target.update(d)", "target |= d", "target = {**target, **d}"])
def test_optional_mapping_only_overwrites_on_some_paths(apply):
    setup = "target={'a': input()}\nd={}\nif enabled: d['a']='ok'\n"
    assert traced(setup + apply, "target['a']")
    assert not traced(setup + "d['a']='fixed'\n" + apply, "target['a']")


def test_starred_unpack_is_a_new_list_and_tail_is_indexed_from_end():
    source = "a=['ok',input(),'last']\nhead,*middle,tail=a"
    assert traced(source, "middle[0]")
    assert not traced(source, "tail")
    assert traced(source + "\nmiddle.clear()", "a[1]")
    assert not traced(source + "\nmiddle.clear()", "middle")
    assert not traced("first,*extra=[input()]", "extra")


def test_unpack_snapshots_values_before_writing_through_alias():
    assert traced("a=[input(),'ok']\na[1],last=a", "a[1]")
    assert not traced("a=[input(),'ok']\na[1],last=a", "last")


def test_optional_instance_field_retains_shared_fallback():
    assert traced("class Base: title=input()\nx=Base()\nif flag: x.title='fixed'", "x.title")


def test_property_and_regular_field_on_alternative_receivers():
    source = """
        class Plain: pass
        class Document:
            @property
            def title(self): return self.text
            @title.setter
            def title(self, value): self.text = value
        a, b = Plain(), Document()
        obj = b if flag else a
        obj.title = input()
    """
    assert traced(source, "b.text")
    assert traced(source, "a.title")
    assert traced(source, "obj.title")

def test_custom_index_operations_on_inherited_object_are_dispatched():
    source = """
        class Options:
            def __getitem__(self, key): return self.text
            def __setitem__(self, key, value): self.text = value
            def __delitem__(self, key): self.text = 'fixed'
        class Theme(Options): pass
        current = Theme()
        alias = current
        alias['title'] = input()
    """
    assert traced(source, "current.text")
    assert traced(source, "current['other']")
    assert not traced(source + "    del current['title']\n", "alias.text")
    assert not traced(source + "    current['title']='ok'\n", "alias['other']")


def test_custom_index_can_discard_input_and_slice_bounds_can_mutate():
    source = """
        class Box:
            def __setitem__(self, key, value): self.name = 'fixed'
        b = Box()
        b[0] = input()
        a = ['x']
        def position():
            b.other = input()
            return 0
    """
    assert not traced(source, "b")
    assert traced(source + "    a[position():]=[]\n", "b.other")


def test_list_unknown_write_and_known_overwrite_shift_together():
    code = "a=['x','y','z']\na[unknown]=input()\na[1]='ok'\ndel a[0]"
    assert not traced(code, "a[0]")
    assert traced(code, "a[1]")


def test_exact_slice_unpack_keeps_distinct_fields():
    source = "rows=['unused',input(),'fixed']\nleft,right=rows[1:]"
    assert traced(source, "left")
    assert not traced(source, "right")

@pytest.mark.parametrize("initial, expected", [("input()", True), ("'ok'", False)])
def test_lookup_captures_receiver_before_argument_replacement(initial, expected):
    source = f"""
        class Doc:
            def __init__(self, value): self.text = value
            def show(self, ignored): return self.text
        d = Doc({initial})
    """
    other = "'ok'" if expected else "input()"
    assert traced(source, f"d.show(d := Doc({other}))") is expected


def test_bound_target_is_captured_before_argument_side_effects():
    code = """
        class Source:
            def choose(self, ignored): return input()
            def safe(self, ignored): return 'ok'
        x = Source()
        x.report = x.choose
        def reset():
            x.report = x.safe
    """
    assert traced(code, "x.report(reset())")
    assert not traced(code + "    reset()\n", "x.report(None)")


def test_mixed_shadow_and_inherited_method_keep_both_alternatives():
    code = """
        class Parent:
            def read(self): return input()
            def public(self): return 'fixed'
        class Child(Parent): pass
        a, b = Child(), Child()
        a.read = a.public
        selected = a if flag else b
    """
    assert traced(code, "selected.read()")
    assert traced(code + "    callback=selected.read\n", "callback()")
    assert not traced(code, "a.read()")


def test_augmented_assignment_uses_one_target_and_original_value():
    code = """
        class Item: pass
        a, b = Item(), Item()
        a.text = input()
        b.text = 'ok'
        queue = [a,b]
        queue.pop(0).text += '!'
    """
    assert traced(code, "a.text")
    assert not traced(code, "b.text")
    assert not traced(code, "queue[0].text")


def test_augmented_assignment_reads_before_mutating_rhs_and_calls_setter():
    code = """
        class Item:
            @property
            def text(self): return self.saved
            @text.setter
            def text(self, v): self.saved = v
        item = Item()
        item.text = input()
        def reset():
            item.saved = 'ok'
            return '!'
        item.text += reset()
    """
    assert traced(code, "item.saved")

def test_augmented_slice_writes_back_after_mutation():
    source = "items=['a','b']\nother=items\nother[0:1] += [input()]"
    assert traced(source, "items[1]")
    assert not traced(source, "items[2]")


def test_side_effecting_index_evaluated_once_for_augmented_write():
    source = "rows=['a','b']\nindices=[0,1]\nrows[indices.pop()] += input()"
    assert traced(source, "rows")
    assert not traced(source + "\nindices.append(input())", "indices[0]")


def test_receiver_mutations_remain_visible_during_argument_evaluation():
    source = """
        class Page:
            text = 'fixed'
            def read(self, ignored): return self.text
        page = Page()
        def write():
            page.text = input()
    """
    assert traced(source, "page.read(write())")
