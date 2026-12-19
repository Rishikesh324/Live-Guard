"""Loop controls use a separate finite model of scalar assignments and exits."""
import ast
from itertools import product
from textwrap import dedent

import pytest

from llm_sast import control
from llm_sast.flow import ProjectFlow


def observe(source):
    tree = ast.parse(dedent(source))
    flow = ProjectFlow({"loop.py": tree}, lambda node: isinstance(node.func, ast.Name)
                       and node.func.id == "emit")
    result = flow.facts["loop.py"]
    assert not result.error
    return {node.args[0].value: bool(value.external) for node, value in result.requests.items()}


@pytest.mark.parametrize("iterator, nonempty", [
    ("range(0)", False), ("range(-4)", False), ("range(3, 3)", False),
    ("range(3, 9, -2)", False), ("range(8, 2, -2)", True), ("range(-3, -2)", True),
    ("range(1)", True), ("range(8)", True), ("range(9)", True), ("range(1000000000)", True),
    ("range(-18446744073709551615, 18446744073709551615)", True),
    ("[]", False), ("()", False), ("[None]", True), ("(1, 2)", True),
])
def test_normal_exhaustion_requires_a_trip_only_when_proven(iterator, nonempty):
    assert observe(f"""
        text = input()
        for i in {iterator}:
            emit(1, text)
            text = 'new'
        else:
            emit(2, text)
        emit(3, text)
    """) == ({1: True, 2: False, 3: False} if nonempty else {2: True, 3: True})


@pytest.mark.parametrize("iterator", [
    "records", "range(n)", "range(2, end)", "range(1, 3, 0)", "range(*args)",
    "[*records]", "items()", "range(1 << 3)",
])
def test_zero_trip_and_back_edge_remain_possible_when_bounds_are_unknown(iterator):
    assert observe(f"""
        text = input()
        prev = 'clean'
        for i in {iterator}:
            prev = text
            text = 'new'
        emit(1, text)
        emit(2, prev)
    """) == {1: True, 2: True}


@pytest.mark.parametrize("definition", [
    "def range(n): return []", "range = alternative", "from other import range",
    "from other import values as range", "from other import *",
])
def test_shadowed_range_preserves_the_entry_path(definition):
    assert observe(f"""
        {definition}
        text = input()
        for n in range(2):
            text = 'constant'
        emit(1, text)
    """) == {1: True}


def test_shadowed_parameter_and_local_import():
    assert observe("""
        def f(range):
            text = input()
            for n in range(2):
                text = 'constant'
            emit(1, text)
        def g():
            from utils import range
            text = input()
            for n in range(2):
                text = 'constant'
            emit(2, text)
    """) == {1: True, 2: True}


def test_ordered_values_and_each_inside_observation_survive_overwrites():
    assert observe("""
        previous = None
        current = None
        for item in (input(), 'fixed'):
            previous, current = current, item
            emit(1, current)
        emit(2, previous)
        emit(3, current)
    """) == {1: True, 2: True, 3: False}


@pytest.mark.parametrize("bounds, expected", [
    ("3", False), ("2, -1, -1", True), ("0, 3, 2", False), ("0, 2", False),
])
def test_position_selects_the_last_item_without_erasing_prior_observations(bounds, expected):
    assert observe(f"""
        data = [input(), 'clean', 'clean']
        for i in range({bounds}):
            value = data[i]
            emit(1, value)
        emit(2, value)
    """) == {1: True, 2: expected}


def test_nonlocal_mutation_and_final_iteration():
    assert observe("""
        state = {}
        def remember(value): state['value'] = value
        for value in [input(), 'clean']:
            remember(value)
            emit(1, state['value'])
        emit(2, state['value'])
    """) == {1: True, 2: False}


def test_continue_routes_through_finally_then_next_iteration():
    assert observe("""
        text = input()
        for item in ['fixed', input()]:
            try:
                continue
            finally:
                text = item
        else:
            emit(1, text)
        emit(2, text)
    """) == {1: True, 2: True}


def test_break_skips_later_assignments_and_else_but_runs_cleanup():
    assert observe("""
        value = None
        for item in [input(), None]:
            try:
                break
            finally:
                value = item
        else:
            emit(1, input())
        emit(2, value)
    """) == {2: True}


def test_may_break_before_clear_keeps_the_original_path():
    assert observe("""
        text = input()
        for i in range(4):
            if condition: break
            text = 'safe'
        else:
            emit(1, text)
        emit(2, text)
    """) == {1: False, 2: True}


def test_handler_edges_are_remapped_with_the_loop_body():
    assert observe("""
        for item in (input(), None):
            try:
                raise KeyError(item)
            except LookupError as error:
                seen = error.args[0]
                emit(1, seen)
        emit(2, seen)
    """) == {1: True, 2: False}


def test_final_return_stops_future_iterations():
    assert observe("""
        def first():
            for item in [None, input()]:
                return item
            return input()
        emit(1, first())
    """) == {1: False}


def test_large_loop_carries_data_across_multiple_back_edges():
    assert observe("""
        a = b = c = 'clean'
        for _ in range(999999999999):
            emit(1, a)
            a, b, c = b, c, input()
        emit(2, a)
    """) == {1: True, 2: True}


def test_unknown_outer_loop_and_inner_first_trip_are_independent():
    assert observe("""
        x = input()
        for record in collection:
            for offset in range(4):
                x = 'clean'
            emit(1, x)
        emit(2, x)
    """) == {1: False, 2: True}


def test_bounded_expansion_retains_the_generic_cost_graph():
    source = "for i in range(8):\n    x = data[i]\n"
    program = ast.parse(source * 90)
    regular = control.Graph(program.body)
    specialized = control.Graph(program.body, specialize=True)
    assert len(regular.nodes) < len(specialized.nodes) <= len(regular.nodes) + control.MAX_EXTRA_LOOP_NODES
    assert all(node.trip is None for node in regular.nodes)


def test_allocation_budget_zero_uses_a_nonempty_fixed_point(monkeypatch):
    monkeypatch.setattr(control, "MAX_EXTRA_LOOP_NODES", 0)
    assert observe("""
        current = input()
        for _ in range(5):
            current = 'fixed'
        emit(1, current)
    """) == {1: False}


def test_separate_boolean_model_for_loop_carried_dependencies():
    updates = {
        "a, b = b, a": lambda a, b: (b, a),
        "a, b = b, None": lambda a, b: (b, False),
        "a, b = None, a": lambda a, b: (False, a),
        "a, b = b, input()": lambda a, b: (b, True),
        "a, b = input(), a": lambda a, b: (True, a),
        "a, b = a, a": lambda a, b: (a, a),
    }
    values = ("None", "input()")
    for count, left, right, update in product(range(9), (0, 1), (0, 1), updates):
        a, b = bool(left), bool(right)
        program = f"""
            a, b = {values[left]}, {values[right]}
            for step in range({count}):
                {update}
            emit(1, a)
            emit(2, b)
        """
        for _ in range(count):
            a, b = updates[update](a, b)
        assert observe(program) == {1: a, 2: b}, program


def test_each_iteration_creates_fresh_objects_while_old_aliases_survive():
    assert observe("""
        class Item: pass
        saved = []
        for text in (input(), None):
            item = Item()
            item.value = text
            saved.append(item)
        emit(1, saved[0].value)
        emit(2, saved[1].value)
        item.value = input()
        emit(3, saved[1].value)
    """) == {1: True, 2: False, 3: True}


def test_per_iteration_defaults_and_the_shared_loop_variable():
    assert observe("""
        def factory():
            early = []
            late = []
            for text in [input(), None]:
                early.append(lambda saved=text: saved)
                late.append(lambda: text)
            return early, late
        before, after = factory()
        emit(1, before[0]())
        emit(2, before[1]())
        emit(3, after[0]())
        emit(4, after[1]())
    """) == {1: True, 2: False, 3: False, 4: False}


def test_separate_runtime_classes_capture_each_factory_argument():
    assert observe("""
        def make(raw):
            return type('Callback', (), {'run': lambda self: raw})
        workers = []
        for value in [None, input()]:
            workers.append(make(value)())
        emit(1, workers[0].run())
        emit(2, workers[1].run())
    """) == {1: False, 2: True}


def test_counted_graph_can_fall_back_if_specialization_would_exceed_budget(monkeypatch):
    monkeypatch.setattr(control, "MAX_GRAPH_NODES", 12)
    monkeypatch.setattr(control, "MAX_EXTRA_LOOP_NODES", 8)
    assert observe("""
        a = input()
        b = input()
        c = input()
        d = input()
        for i in range(3):
            a = b
        emit(1, a)
    """) == {1: True}


def test_shadowed_builtin_can_run_more_times_than_the_literal_count():
    assert observe("""
        def work(range):
            first = second = None
            for i in range(1):
                first, second = second, input()
            emit(1, first)
    """) == {1: True}


@pytest.mark.parametrize("condition, expected", [
    ("step == 2", True), ("step == 1", False),
    ("2 <= step", True), ("step < 2", False),
    ("step != 2", False), ("step > 1", True),
    ("step >= 4", False), ("2 > step", False),
])
def test_literal_iteration_conditions_keep_the_correct_final_value(condition, expected):
    assert observe(f"""
        value = 'start'
        for step in range(3):
            if {condition}:
                value = input()
            else:
                value = None
        emit(1, value)
    """) == {1: expected}


def test_unknown_rebinding_does_not_inherit_the_trip_number():
    assert observe("""
        for step in range(2):
            step = external()
            if step == 99:
                value = input()
            else:
                value = None
        emit(1, value)
    """) == {1: True}


def test_known_break_and_continue_with_loop_carried_dependencies():
    assert observe("""
        a = b = 'safe'
        for i in range(6):
            if i == 1: continue
            if i == 3: break
            a, b = b, input()
        else:
            a = b = 'safe'
        emit(1, a)
        emit(2, b)
    """) == {1: True, 2: True}
