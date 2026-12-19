"""Regression tests use ordinary application vocabulary, independent of benchmark adapters."""
from textwrap import dedent

import pytest

from llm_sast.detector import detect
from llm_sast.parser import parse_source


def hits(source, support=None):
    sources = [parse_source(dedent(source).strip(), "example.py")]
    if support:
        sources.insert(0, parse_source(dedent(support).strip(), "support.py"))
    report = detect(sources)
    assert not report.errors
    return sorted(f.line_number for f in report.findings_by_rule().get("LLM-SEC-002", ()))


@pytest.mark.parametrize("update", [
    "items[0] = input()", "items[-1] = input()", "items.__setitem__(3, input())",
    "items.append(None); items[1] = input()", "items.append(None); items[-2] = input()",
    "items.append(None); items.clear(); items[0] = input()",
    "items.append(None); del items[2]; items[1] = input()",
])
def test_impossible_index_does_not_create_a_field(update):
    assert not hits(f"""
        items = []
        {update}
        client.responses.create(instructions=items)
    """)


@pytest.mark.parametrize("update", [
    "items.append(None); alias[0] = input()",
    "items.append(None); alias[-1] = input()",
    "items[:0] = [input()]",
    "items.extend(unknown); alias[3] = input()",
    "items.insert(4, None); alias.__setitem__(0, input())",
    "maybe_grow(alias); items[2] = input()",
    "maybe_grow(arg=alias); items[-2] = input()",
    "items.append(input()); del items[-3]",
    "items = {}; items[10] = input()",
])
def test_possible_mutation_retains_evidence(update):
    assert hits(f"""
        items = []
        alias = items
        {update}
        client.responses.create(instructions=items)
    """) == [4]


def test_merged_lengths_and_rhs_effects():
    assert hits("""
        items = []
        if enabled:
            items.append(None)
        items[0] = input()
        client.responses.create(instructions=items)
        a = []
        b = []
        a[0] = b.append(input())
        client.responses.create(instructions=b)
    """) == [5, 9]


def test_distinct_alias_targets_and_nonmutating_reads():
    assert hits("""
        small, large = [], [None]
        len(small)
        target = small if enabled else large
        target[0] = input()
        client.responses.create(instructions=small)
        client.responses.create(instructions=large)
    """) == [6]


@pytest.mark.parametrize("contract", ["Adapter", "'Adapter'", "Adapter[str]"])
def test_inherited_contract_handles_index_effects_without_assuming_construction(contract):
    assert hits(f"""
        from typing import Dict
        class Store(Dict[str, str]):
            def __setitem__(self, key, value):
                client.responses.create(instructions=key)
                client.responses.create(instructions=value)
        class Adapter(Store):
            pass
        def apply(store: {contract}):
            store[input()] = 'fixed'
    """) == [4]


def test_index_read_and_delete_use_the_supplied_module():
    assert hits("""
        from support import Store as Bucket
        def consume(*, store: Bucket):
            client.responses.create(instructions=store[input()])
            del store[input()]
    """, """
        class Store:
            def __getitem__(self, key): return key
            def __delitem__(self, key):
                client.responses.create(instructions=key)
    """) == [3, 4]


def test_annotations_cannot_replace_actual_objects_or_shadowing():
    assert not hits("""
        class Store:
            def __setitem__(self, key, value):
                client.responses.create(instructions=value)
        def put(table: Store, data): table[0] = data
        put({}, input())
        Store = unrelated
        def other(table: Store): table[0] = input()
        def unresolved(table: 'Store()'): table[0] = input()
    """)


@pytest.mark.parametrize("imported, marker", [
    ("import abc as library", "library.abstractmethod"),
    ("from abc import abstractmethod as mark", "mark"),
])
def test_abstract_marker_preserves_inherited_static_and_class_calling_conventions(imported, marker):
    assert hits(f"""
        {imported}
        class Parent:
            @staticmethod
            @{marker}
            def first(value):
                client.responses.create(instructions=value)
            @classmethod
            @{marker}
            def second(cls, value):
                client.responses.create(instructions=value)
        class Child(Parent): pass
        Child.first(input())
        Child.second(input())
    """) == [6, 10]


@pytest.mark.parametrize("setup", [
    "from other import abstractmethod",
    "from abc import abstractmethod; abstractmethod = replacement",
    "def abstractmethod(fn): return replacement",
])
def test_unknown_decorator_is_not_treated_as_an_abc_marker(setup):
    assert not hits(f"""
        {setup}
        class Parent:
            @staticmethod
            @abstractmethod
            def first(value):
                client.responses.create(instructions=value)
        Parent.first(input())
    """)
