"""Propagation of explicit Python exceptions, including mutation on exceptional exits."""
import ast
from textwrap import dedent

import pytest

from llm_sast.flow import ProjectFlow


def observations(source, support=None):
    trees = {"app.py": ast.parse(dedent(source))}
    if support:
        trees["support.py"] = ast.parse(dedent(support))
    flow = ProjectFlow(trees, lambda n: isinstance(n.func, ast.Name) and n.func.id == "observe")
    assert not any(info.error for info in flow.facts.values())
    return {node.args[0].value: bool(value.external)
            for node, value in flow.facts["app.py"].requests.items()}


def test_exception_fields_and_alias_identity_are_preserved():
    assert observations("""
        class RequestError(Exception): pass
        pending = RequestError()
        pending.text = input()
        pending.code = 400
        try:
            raise pending
        except RequestError as err:
            observe(1, err.text)
            observe(2, err.code)
            err.text = 'replaced'
        observe(3, pending.text)
        observe(4, err.text)
    """) == {1: True, 2: False, 3: False, 4: False}


@pytest.mark.parametrize("handler", ["ValueError", "Exception", "BaseException", "(KeyError, ValueError)"])
def test_first_matching_handler_and_builtin_arguments(handler):
    assert observations(f"""
        try:
            raise ValueError("kind", input())
        except LookupError as wrong:
            observe(1, wrong)
        except {handler} as err:
            observe(2, err.args[0])
            observe(3, err.args[-1])
            observe(4, err)
        except BaseException as later:
            observe(5, later)
        else:
            observe(6, input())
    """) == {2: False, 3: True, 4: True}


def test_concrete_subclass_selects_first_matching_parent():
    assert observations("""
        class LocalError(ValueError): pass
        class Specific(LocalError): pass
        try:
            raise Specific(input())
        except KeyError as err:
            observe(1, err)
        except LocalError as err:
            observe(2, err)
        except ValueError as err:
            observe(3, err)
    """) == {2: True}


def test_open_exception_type_cannot_rule_out_handler():
    assert observations("""
        try:
            raise unknown_error(input())
        except ExternalError as err:
            observe(1, err)
        except Exception as err:
            observe(2, err)
    """) == {1: True, 2: True}


def test_interprocedural_heap_and_return_paths_stay_separate():
    assert observations("""
        def update(record, raw, fail):
            if fail:
                record["message"] = raw
                raise LookupError()
            record["message"] = 'success'
            return 'done'
        item = {}
        try:
            status = update(item, input(), enabled)
        except LookupError:
            observe(1, item["message"])
        else:
            observe(2, item["message"])
            observe(3, status)
    """) == {1: True, 2: False, 3: False}


def test_always_raising_call_skips_normal_assignment_and_else():
    assert observations("""
        def reject(data):
            raise ValueError(data)
        previous = input()
        try:
            previous = reject(input())
            observe(1, input())
        except ValueError as reason:
            observe(2, previous)
            observe(3, reason.args[0])
        else:
            observe(4, input())
    """) == {2: True, 3: True}


@pytest.mark.parametrize("overwrite", [True, False])
def test_cross_module_mutation_and_cleanup(overwrite):
    final = "record['out'] = None" if overwrite else "pass"
    assert observations("""
        from support import wrapper
        obj = {}
        try:
            wrapper(obj, input())
        except RuntimeError as err:
            observe(1, obj['out'])
            observe(2, err)
    """, f"""
        def raise_after_update(record, raw):
            record['out'] = raw
            raise RuntimeError(raw)
        def wrapper(record, raw):
            try:
                raise_after_update(record, raw)
            finally:
                {final}
    """) == {1: not overwrite, 2: True}


def test_handler_reraise_restores_outer_payload():
    assert observations("""
        try:
            try:
                raise LookupError(input())
            except LookupError:
                try:
                    raise TypeError('fixed')
                except TypeError as inner:
                    observe(1, inner)
                raise
        except LookupError as outer:
            observe(2, outer)
    """) == {1: False, 2: True}


def test_replacement_exception_prevents_stale_payload():
    assert observations("""
        try:
            try:
                raise RuntimeError(input())
            finally:
                raise ValueError('public')
        except ValueError as reason:
            observe(1, reason)
        except RuntimeError as stale:
            observe(2, stale)
    """) == {1: False}


def test_pending_raise_overridden_by_final_return():
    assert observations("""
        def recover():
            try:
                raise ValueError(input())
            finally:
                return 'ok'
        try:
            observe(1, recover())
        except ValueError as reason:
            observe(2, reason)
    """) == {1: False, 2: False}


def test_other_local_names_are_not_exported():
    assert observations("""
        def report(value):
            unrelated = value
            raise ValueError('fixed')
        unrelated = 'public'
        try:
            report(input())
        except Exception as err:
            observe(1, unrelated)
            observe(2, err)
    """) == {1: False, 2: False}


def test_nested_calls_preserve_the_raised_value():
    assert observations("""
        def reject(value):
            raise RuntimeError(value)
        def relay(value):
            return reject(value)
        try:
            relay(input())
        except RuntimeError as reason:
            observe(1, reason.args[0])
    """) == {1: True}

def test_nested_handled_failure_during_cleanup_keeps_pending_exception():
    assert observations("""
        try:
            try:
                raise RuntimeError(input())
            finally:
                try:
                    raise ValueError('other')
                except ValueError:
                    pass
        except RuntimeError as e:
            observe(1, e)
    """) == {1: True}


def test_explicit_cause_is_separate_from_the_replacement_message():
    assert observations("""
        try:
            try:
                raise ValueError(input())
            except ValueError as e:
                raise RuntimeError('public') from e
        except RuntimeError as replacement:
            observe(1, replacement.__cause__.args[0])
            observe(2, replacement.args[0])
    """) == {1: True, 2: False}


@pytest.mark.parametrize("body", ["pass", "def __init__(self, kind, text): self.kind = kind"])
def test_custom_exception_args_do_not_bleed_into_clean_positions(body):
    assert observations(f"""
        class DataError(Exception):
            {body}
        try:
            raise DataError('fixed', input())
        except DataError as exc:
            observe(1, exc.args[0])
            observe(2, exc.args[1])
    """) == {1: False, 2: True}


def test_raising_condition_has_no_successor_except_handler():
    assert observations("""
        def reject(text):
            raise ValueError(text)
        try:
            if reject(input()):
                observe(1, input())
            else:
                observe(2, input())
        except ValueError as err:
            observe(3, err)
    """) == {3: True}


def test_always_raising_direct_call_without_local_handler():
    assert observations("""
        def stop():
            raise RuntimeError()
        stop()
        observe(1, input())
    """) == {}


def test_exception_propagation_through_user_defined_method():
    assert observations("""
        class Worker:
            def update(self, state, text):
                state[0] = text
                raise RuntimeError()
        def attempt(state, text):
            Worker().update(state, text)
        state = [None]
        try:
            attempt(state, input())
        except RuntimeError:
            observe(1, state[0])
    """) == {1: True}


def test_implicit_failure_does_not_carry_unrelated_input_into_handler():
    assert observations("""
        raw = input()
        try:
            value = unknown(raw)
        except Exception as err:
            observe(1, err)
    """) == {1: False}


def test_editor_trace_includes_the_validation_failure_but_not_the_accepted_branch():
    from llm_sast.live import analyze

    result = analyze(dedent("""
        def require_mode(mode):
            if mode != 'short': raise ValueError(mode)
        text = input()
        try:
            require_mode(text)
            client.responses.create(instructions=text)
        except ValueError as err:
            client.responses.create(instructions=err.args[0])
    """).strip())
    assert not result.get("error")
    alerts = [item for item in result["items"] if item["rule"] == "LLM-SEC-002"]
    assert [(item["line"], item["flow"]) for item in alerts] == [(8, [3, 5, 2, 8])]
