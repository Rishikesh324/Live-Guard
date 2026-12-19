"""Compare local controls with CPython object identity, without running external fixtures."""
from inspect import currentframe, getsourcelines

from datasets.blind import predict


class Parcel:
    def __init__(self):
        self.item = None

    def alias(self):
        return self

    def save(self, value):
        self.item = value

    def put(self, value):
        self.item = value
        return self


class Shared:
    entry = None

    def __init__(self, value):
        Shared.entry = value

    def publish(self):
        _test_sink(Shared.entry)


def store(value):
    Shared.entry = value


def read():
    _test_sink(Shared.entry)


def copy_fields(value):
    return value.copy()


def exercise():
    left = Parcel()
    right = Parcel()
    left.alias().save(_test_source())
    _test_sink(left)
    _test_sink(left.item)
    _test_sink(right)
    _test_sink(right.item)
    left.alias().save(None)
    right.alias().put(_test_source())
    _test_sink(right)
    _test_sink(right.item)
    _test_sink(right.alias())
    _test_sink(left)
    _test_sink(left.item)
    _test_sink(left.alias())

    Shared(_test_source()).publish()
    Shared(None).publish()
    store(_test_source())
    read()
    store(None)
    read()
    Shared(_test_source())
    read()
    Shared(None)
    read()

    original = {"value": _test_source()}
    snapshot = copy_fields(original)
    original["value"] = None
    _test_sink(snapshot["value"])
    _test_sink(original["value"])


def test_same_site_invocations_are_joined_and_copy_is_independent(monkeypatch):
    # A single sink site can receive both clean and marked objects.
    # Compare the union of actual observations per site with the scan.
    token = object()
    seen = {}
    definitions = (Parcel, Shared, store, read, copy_fields, exercise)
    starts = {}
    lines = []
    for definition in definitions:
        block, start = getsourcelines(definition)
        for i in range(len(block)):
            starts[start + i] = len(lines) + i + 1
        lines.extend(block)

    def observe(value):
        line = starts[currentframe().f_back.f_lineno]
        marked = value is token or (isinstance(value, Parcel) and value.item is token)
        seen.setdefault(line, []).append(marked)

    monkeypatch.setitem(globals(), "_test_source", lambda: token)
    monkeypatch.setitem(globals(), "_test_sink", observe)
    exercise()
    assert sum(map(sum, seen.values())) == 9
    assert sum(map(len, seen.values())) == 18
    project = {"objects.py": "".join(lines) + "\nexercise()\n"}
    actual = predict(project)["objects.py"]
    assert len(actual) == len(seen)
    assert {line: hit for (line, _), hit in actual.items()} == {
        line: any(values) for line, values in seen.items()
    }
