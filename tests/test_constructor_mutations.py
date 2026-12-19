"""Post-freeze model check for constructor and computed field interactions."""
from itertools import product
from random import Random

from llm_sast.detector import detect
from llm_sast.parser import parse_source


def cases():
    # Enumerate concrete outcomes separately from assembling the Python text.
    rng = Random(0xCE64C95)
    actions = ("read", "clear", "write", "erase")
    for opaque, inherit, external, action, choice, helper in product(
            (False, True), (False, True), (False, True), actions, (0, 1, 2), (False, True)):
        if action == "read" and (helper or choice):
            continue
        first, second, caption = [f"k_{i}_{rng.randrange(10**6)}" for i in range(3)]
        keys = [first, second]
        # A missing body may assign its argument to either slot or neither.
        bindings = (None, first, second) if opaque else (first,)
        possibilities = []
        for initial, selected in product(bindings, keys if choice == 2 else [keys[choice]]):
            marker = {initial: external}
            if action != "read":
                marker[selected] = action == "write"
            possibilities.append(marker)
        expected = [any(m.get(key, False) for m in possibilities) for key in (first, second, caption)]

        parent = ["class Parent:", f"    __slots__ = ({first!r},)"] if inherit else []
        cls = "Record(Parent)" if inherit else "Record"
        slots = keys[1:] if inherit else keys
        init = "..." if opaque else f"self.{first} = payload"
        source = parent + [
            f"class {cls}:",
            f"    __slots__ = {tuple(slots)!r}",
            f"    {caption} = 'shared'",
            f"    def __init__(self, payload): {init}",
            "value = input()" if external else "value = 'from code'",
            "item = Record(value)",
            "alias = item",
        ]
        key = repr(keys[choice]) if choice < 2 else f"{first!r} if condition else {second!r}"
        source.append(f"field = ({key}).upper().lower()")
        if action != "read":
            if action == "erase":
                # Provide an existing slot so deletion is feasible for every layout.
                body = ["setattr(obj, name, 0)", "delattr(obj, name)"]
            else:
                argument = "input()" if action == "write" else "None"
                body = [f"setattr(obj, name, {argument})"]
            if helper:
                source += ["def mutate(obj, name):", *("    " + line for line in body),
                           "mutate(alias, field)"]
            else:
                source += ["obj = alias", "name = field", *body]
        start = len(source) + 1
        for key in (first, second, caption):
            source.append(f"client.responses.create(instructions=getattr(item, {key!r}, ''))")
        yield "\n".join(source), start, expected


def compare_cases():
    for code, start, expected in cases():
        report = detect([parse_source(code)])
        assert not report.errors
        hits = {f.line_number for f in report.findings_by_rule().get("LLM-SEC-002", [])}
        observed = [start + index in hits for index in range(3)]
        yield code, expected, observed


def test_alias_mutations_respect_possible_constructor_storage():
    for code, expected, actual in compare_cases():
        assert actual == expected, code
