"""Conservative call selection for a set of possible callbacks."""
import ast

import pytest

from datasets.external import CallGraph


@pytest.mark.parametrize("signature, args, possible", [
    ("value", "", False),
    ("value", "1", True),
    ("value", "1, value=2", False),
    ("value=0", "", True),
    ("", "1", False),
    ("*, value", "", False),
    ("*, value", "value=1", True),
    ("*, value=None", "", True),
    ("value, /", "value=1", False),
    ("value, /, **rest", "1, value=2", True),
    ("value=0, /, **rest", "value=2", True),
    ("value=0", "other=2", False),
    ("*args", "1, 2, 3", True),
    ("**kwargs", "name=1", True),
    ("value", "*inputs", True),
    ("value", "**kwargs", True),
])
def test_possible_callback_respects_ordinary_python_arguments(signature, args, possible):
    tree = ast.parse(f"""
def candidate({signature}): pass
def fallback(*args, **kwargs): pass
choice = candidate if flag else fallback
choice({args})
""")
    edges = CallGraph(tree).edges
    assert ("main", "main.fallback") in edges
    assert (("main", "main.candidate") in edges) == possible


def test_stored_bound_receiver_counts_as_one_argument():
    tree = ast.parse("""
class Hook:
    def run(self, arg): pass
    def other(self): pass
obj = Hook()
task = obj.run if ready else obj.other
task(1)
""")
    assert CallGraph(tree).edges == {("main", "main.Hook.run")}


def test_decorators_can_change_the_signature():
    tree = ast.parse("""
@adapt
def callback(value): pass
def empty(): pass
item = callback if flag else empty
item()
""")
    assert CallGraph(tree).edges == {("main", "main.empty"), ("main", "main.callback")}


def test_bad_alternative_does_not_reenter_active_caller():
    tree = ast.parse("""
def load(selection, sink):
    handlers[selection](sink)
def finish(sink): pass
handlers = {"queue": load, "emit": finish}
load(selection, output)
""")
    assert CallGraph(tree).edges == {("main", "main.load"), ("main.load", "main.finish")}


def test_real_recursion_remains_incomplete():
    tree = ast.parse("""
def load(arg):
    options[position](arg)
def finish(arg): pass
options = [load, finish]
load(1)
""")
    with pytest.raises(ValueError, match="Incomplete"):
        CallGraph(tree)
