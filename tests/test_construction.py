"""Constructor behavior independent of external fixture names and labels."""
from textwrap import dedent

import pytest

from llm_sast.detector import detect
from llm_sast.parser import parse_source


def instructions(code, expr="instance"):
    result = detect([parse_source(dedent(code).strip() +
                                  f"\nclient.responses.create(instructions={expr})", "page.py")])
    assert not result.errors
    return result.findings_by_rule().get("LLM-SEC-002", [])


@pytest.mark.parametrize("arguments", ["input()", "raw=input()", "raw={'q': input()}"])
@pytest.mark.parametrize("kind", ["direct", "inherited", "delegated"])
def test_unavailable_initializer_may_retain_external_arguments(arguments, kind):
    declaration = "class Document:\n def __init__(self, raw): ...\n"
    constructor = "Document"
    if kind == "inherited":
        declaration += "class Report(Document): pass\n"
        constructor = "Report"
    if kind == "delegated":
        declaration += "class Report(Document):\n def __init__(self, raw):\n  super().__init__(raw)\n"
        constructor = "Report"
    assert instructions(declaration + f"instance = {constructor}({arguments})")
    assert not instructions(declaration + f"instance = {constructor}('fixed')")


@pytest.mark.parametrize("statement", ["pass", "self.name = 'plain'", "self.name = raw\n  self.name = 'fixed'"])
def test_concrete_discard_does_not_imply_external_state(statement):
    code = "class Document:\n def __init__(self, raw):\n  " + statement
    assert not instructions(code + "\ninstance = Document(input())")


def test_forwarded_fields_and_override():
    code = """
        class Display:
            def __init__(self, color, title):
                self.title = title
                self.color = color
        class Label(Display):
            def __init__(self, text):
                super().__init__('red', text)
                self.shape = 'square'
        instance = Label(input())
    """
    assert instructions(code, "instance.title")
    assert not instructions(code, "instance.color")
    assert not instructions(code, "instance.shape")


def test_custom_allocation_writes_before_initialization():
    code = """
        class Box:
            def __new__(cls, value):
                out = object.__new__(cls)
                out.payload = value
                return out
            def __init__(self, value):
                self.banner = 'ok'
        instance = Box(input())
    """
    assert instructions(code, "instance.payload")
    assert not instructions(code, "instance.banner")


@pytest.mark.parametrize("returned", ["return None", "return 'fixed'", "pass"])
def test_factory_non_instance_skips_init(returned):
    code = f"""
        class Box:
            def __new__(cls, raw):
                {returned}
            def __init__(self, raw):
                self.data = raw
        instance = Box(input())
    """
    assert not instructions(code)


def test_factory_can_return_an_argument():
    assert instructions("""
        class Factory:
            def __new__(cls, raw):
                return raw
        instance = Factory(input())
    """)


def test_constructor_transfer_across_modules_and_call_syntax():
    for index in range(16):
        field = f"item_{index}"
        parameter = f"candidate_{index}"
        parent = (f"class Storage{index}:\n"
                  f" def __init__(self, {parameter}):\n"
                  f"  self.{field} = {parameter}\n")
        for expected, argument in [(True, "input()"), (False, "'fixed'")]:
            supplied = f"{parameter}={argument}" if index % 2 else argument
            setup = (f"from storage import Storage{index} as Cache\n"
                     f"class Shell(Cache):\n def __init__(self):\n  super().__init__({supplied})\n"
                     f"client.responses.create(instructions=Shell().{field})")
            result = detect([parse_source(setup, "use.py"), parse_source(parent, "storage.py")])
            assert not result.errors
            assert ("LLM-SEC-002" in result.findings_by_rule()) == expected


def test_allocator_consuming_input_is_checked_even_if_init_ignores_it():
    hits = instructions("""
        class X:
            def __new__(cls, content):
                client.responses.create(instructions=content)
                return object.__new__(cls)
            def __init__(self, content):
                pass
        instance = X(input())
    """)
    assert len(hits) == 1 and hits[0].line_number == 3
