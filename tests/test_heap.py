"""Static-only object identity, updates and field isolation checks."""
from textwrap import dedent

import pytest

from llm_sast import heap
from llm_sast.detector import detect
from llm_sast.parser import parse_source


def inspect(setup, expression, *, role="instructions", extra=None):
    code = dedent(setup).strip() + f"\nclient.responses.create({role}={expression})"
    files = {"main.py": code, **(extra or {})}
    result = detect([parse_source(source, path) for path, source in files.items()])
    assert not result.errors
    return result.findings_by_rule()


@pytest.mark.parametrize("setup, expression", [
    ("class Data: pass\na = Data()\nvars(a)['data']=input()", "a.data"),
    ("class Data: pass\na = Data()\nsetattr(a,'x',input())", "a.__dict__['x']"),
    ("class Data: pass\na = Data()\na.x=input()", "getattr(a, 'x')"),
    ("class Config(dict): pass\nd = Config({'q': input()})", "d['q']"),
    ("from typing import TypedDict\nclass Config(TypedDict):\n q:str\nd=Config([('q',input())])", "d['q']"),
    ("from copy import copy\na=[[]]\nb=copy(a)\nb[0].append(input())", "a"),
    ("a = ['x']\nb = a\nb.insert(0, input())", "a[0]"),
    ("a = b = {}\nb['x'] = input()", "a['x']"),
    ("a = {}\nb = a\nb.update(x=input())", "a.get('x')"),
    ("a = {}\nb = a\nb |= {'x': input()}", "a['x']"),
    ("a = {}\nb = a\nb.setdefault('x', input())", "a['x']"),
    ("a = {}\nb = a\nb[key] = input()", "a['x']"),
    ("a = []\nb = a\nb.append(input())", "a[-1]"),
    ("a = []\nb = a\nb.extend(['ok', input()])", "a[1]"),
    ("a = []\nb = a\nb += [input()]", "a[0]"),
    ("a = [{}]\nb = a[:]\nb[0]['x'] = input()", "a[0]['x']"),
    ("a = {'v': []}\nb = a.copy()\nb['v'].append(input())", "a['v']"),
    ("a = {'x': input()}\nb = a\nout = b.pop('x')", "out"),
    ("a = []\na.append(a)\na.append(input())", "a"),
    ("a = {'x': 'a'}\nb = a if flag else {}\nb['x'] = input()", "a['x']"),
    ("a = {'x': input()}\nb = a if flag else {}\nb['x'] = 'fixed'", "a['x']"),
    ("a = {}\nb = a\nif flag:\n b['x'] = input()", "a['x']"),
    ("a = {}\nb = a\nwhile flag:\n b['x'] = input()", "a['x']"),
    ("class Rec:\n text: str\nr = Rec(**request.json)", "r.text"),
    ("class Rec:\n text: str\nr = Rec(text=input())", "r.text"),
    ("from types import SimpleNamespace\nr = SimpleNamespace()\nb = r\nb.value=input()", "r.value"),
    ("class Rec: pass\na = Rec()\nb = a\nb.child = []\nb.child.append(input())", "a.child"),
    ("def fill(d):\n d['k'] = input()\na = {}\nfill(a)", "a['k']"),
    ("def fill(d):\n if flag:\n  d.append(input())\n  return\na = []\nfill(a)", "a"),
    ("def make():\n return {'v': []}\na = make()\nb = a['v']\nb.append(input())", "a"),
])
def test_possible_writes(setup, expression):
    assert "LLM-SEC-002" in inspect(setup, expression)


@pytest.mark.parametrize("setup, expression", [
    ("class Data: pass\na=Data()\na.x=input()\ndelattr(a,'x')", "a"),
    ("a = ['x']\nb = a\nb.insert(0, input())", "a[1]"),
    ("from copy import deepcopy\na=[[]]\nb=deepcopy(a)\nb[0].append(input())", "a"),
    ("from copy import deepcopy\na=[]\na.append(a)\nb=deepcopy(a)\nb.append(input())", "a"),
    ("a = {}\nb = a\nb = {}\nb['x'] = input()", "a"),
    ("a = {}\nb = a.copy()\nb['x'] = input()", "a"),
    ("a = {'x': input()}\nb = a\nb['x'] = 'reset'", "a"),
    ("a = {'x': input()}\nb = a\ndel b['x']", "a"),
    ("a = {'x': input()}\nb = a\nb.pop('x')", "a"),
    ("a = {'x': 'safe'}\nb = a\nb.setdefault('x', input())", "a['x']"),
    ("a = {'hidden': input(), 'safe':'ok'}", "a.get('safe')"),
    ("a = {'hidden': input()}", "a.get('safe', 'ok')"),
    ("a = ['ok', input()]\nb = a\nb.pop()", "a"),
    ("a = [input(), 'ok']\nb = a\ndel b[0]", "a[0]"),
    ("a = [input()]\nb = a\nb.clear()", "a"),
    ("a = [input(), 'ok']\nb = a[:]\nb[1] = 'fixed'", "a[1]"),
    ("a = []\nb = list(a)\nb.append(input())", "a"),
    ("a = {}\na['cycle'] = a", "a"),
    ("class Rec: pass\na = Rec()\nb = Rec()\nb.value=input()", "a.value"),
    ("class Rec: pass\na = Rec()\nb=a\nb.hidden=input()\na.visible='ok'", "a.visible"),
    ("class Rec: pass\na=Rec()\na.x=input()\nb=a\ndel b.x", "a"),
    ("def make():\n return []\na=make()\nb=make()\na.append(input())", "b"),
    ("def reset(d):\n d.clear()\na = [input()]\nreset(a)", "a"),
    ("def ignore(d):\n d = [input()]\na = []\nignore(a)", "a"),
    ("a = []\nif flag:\n a.append(input())\n a.clear()", "a"),
])
def test_isolated_or_overwritten(setup, expression):
    assert "LLM-SEC-002" not in inspect(setup, expression)


def test_cross_file_methods_return_the_original_identity():
    other = {"record.py": "class Record:\n def __init__(self):\n  self.items = []\n"
             " def add(self, text):\n  self.items.append(text)\n  return self\n"}
    code = "from record import Record\na=Record()\nb=a.add(input())\nc=Record()"
    hits = inspect(code, "b.items", extra=other)["LLM-SEC-002"]
    assert ("record.py", 5) in hits[0].locations
    assert "LLM-SEC-002" in inspect(code, "a.items", extra=other)
    assert "LLM-SEC-002" not in inspect(code, "c.items", extra=other)


def test_role_and_content_are_read_at_use_time():
    setup = "m = {'role':'user'}\nmessages = [m]\nx = m\nx['content'] = input()"
    assert "LLM-SEC-004" in inspect(setup, "messages", role="messages")
    setup += "\nx['role'] = 'developer'"
    assert "LLM-SEC-002" in inspect(setup, "messages", role="messages")
    setup += "\nm.update(content='fixed')"
    assert "LLM-SEC-002" not in inspect(setup, "messages", role="messages")


def test_output_through_mutable_alias():
    code = "a = {}\nb=a\nb['answer']=client.responses.create(input='hello')\n"
    for expression, flagged in [("a['answer']", True), ("a.get('other')", False)]:
        result = detect([parse_source(code + f"render_template_string({expression})")])
        assert not result.errors
        assert ("LLM-SEC-005" in result.findings_by_rule()) == flagged


def test_field_budget_surfaces_incomplete_analysis(monkeypatch):
    monkeypatch.setattr(heap, "MAX_FIELDS", 2)
    result = detect([parse_source("a={}\na['x']=1\na['y']=2\na['z']=3")])
    assert result.errors and "limit" in result.errors[0][1]
