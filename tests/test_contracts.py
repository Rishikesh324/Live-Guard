"""Explicit upstream inputs must never leak into unconfigured project scans."""
from textwrap import dedent

import pytest

from datasets import blind, contracts


def report(program, policy=None):
    applied = []

    def prepare(path, tree):
        applied.extend(contracts.apply(tree, contracts.contracts(policy, "store")))

    result = blind.predict({"store.py": dedent(program)}, prepare=prepare if policy else None)
    return [value for _, value in sorted(result["store.py"].items())], len(applied)


@pytest.mark.parametrize("method, receiver", [("__init__", "self"), ("__new__", "cls")])
@pytest.mark.parametrize("port", ["left", "right"])
def test_policy_binds_formal_ports_across_positional_and_keyword_calls(method, receiver, port):
    code = f"""
        class Box:
            def {method}({receiver}, left=None, right=None): ...
        _test_sink(Box(_test_source(), None))
        _test_sink(Box(right=_test_source()))
    """
    original = report(code)
    policy = f"@SkipObscure\ndef store.Box.{method}({receiver}, {port}: TaintInTaintOut): ..."
    assert report(code, policy) == ([port == "left", port == "right"], 1)
    assert report(code) == original
    assert original == ([method == "__init__"] * 2, 0)


def test_source_and_forwarding_survive_parent_delegation():
    code = """
        class Base:
            def __init__(self, value): pass
        class Child(Base):
            def __init__(self, one, two): super().__init__(two)
        class Local:
            def __init__(self): pass
        _test_sink(Child(_test_source(), 'safe'))
        _test_sink(Child('safe', _test_source()))
        _test_sink(Local())
    """
    assert report(code) == ([False, False, False], 0)
    assert report(code, dedent("""
        def store.Base.__init__(self, value: TaintInTaintOut[LocalReturn]): ...
        def store.Local.__init__() -> TaintSource[Test]: ...
    """)) == ([False, True, True], 2)


@pytest.mark.parametrize("policy", [
    "def store.Box.__init__(self, include: TaintInTaintOut): ...",
    "@SkipObscure\ndef other.Box.__init__(self, include: TaintInTaintOut): ...",
    "@SkipObscure\ndef store.Box.__init__(self, missing: TaintInTaintOut): ...",
    "@SkipObscure\ndef store.Box.__init__(self, include: Sanitize): ...",
    "@Unknown\n@SkipObscure\ndef store.Box.__init__(self, include: TaintInTaintOut): ...",
    "@SkipObscure\ndef store.Box.__init__(self, include: TaintInTaintOut): ...\n"
    "def store.Box.__init__(self, exclude: Other): ...",
    "def store.Box.__init__() -> TaintSource[Test]: ...",
    "ModelQuery(name='example', find='methods')",
])
def test_unsupported_or_ambiguous_input_preserves_opaque_warning(policy):
    assert report("""
        class Box:
            def __init__(self, include=None, exclude=None): ...
        _test_sink(Box(exclude=_test_source()))
    """, policy) == ([True], 0)


@pytest.mark.parametrize("declaration", [
    "def __init__(self, x, y): self.y = y",
    "def __init__(self, x, *args): ...",
    "def __init__(self, x, **kwargs): ...",
    "@decorator\n    def __init__(self, x, y): ...",
    "def __init__(self, x): ...\n    def __init__(self, x, y): ...",
])
def test_no_replacement_of_real_or_unsupported_methods(declaration):
    code = f"class Box:\n    {declaration}\n_test_sink(Box(None, _test_source()))"
    baseline, _ = report(code)
    policy = "@SkipObscure\ndef store.Box.__init__(self, x: TaintInTaintOut): ..."
    assert report(code, policy) == (baseline, 0)


def test_frozen_counterfactual_keeps_every_raw_positive_and_path():
    adapted = contracts.read("pysa-contracts.json")
    reachable = contracts.read("pysa-reachable-current.json")
    assert len(adapted["applied"]) == 4
    for split, prefix in contracts.SPLITS.items():
        row = adapted["results"][split]
        reference = contracts.read(prefix + "-current.json")["results"][contracts.REPO]
        assert reference["labels_sha256"] == row["labels_sha256"]
        assert not row["mismatches"].items() - reference["mismatches"].items()
        assert reachable[split]["endpoint_matches"].keys() <= row["mismatches"].keys()
