"""Persistent, bounded field maps for mutable values in each control-flow state."""
import ast
from dataclasses import dataclass, replace

from llm_sast.control import LimitReached
from llm_sast.values import FIXED, UNKNOWN, Value, join, merge_binding

ANY = object()
MAX_FIELDS = 256


def key_of(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, int, bytes)):
        return node.value
    if (isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub)
            and isinstance(node.operand, ast.Constant) and isinstance(node.operand.value, int)):
        return -node.operand.value
    return ANY


@dataclass(frozen=True, slots=True)
class Site:
    node: ast.AST
    context: tuple
    kind: str
    owner: tuple = ()
    columns: tuple = ()


@dataclass(frozen=True, slots=True)
class State:
    # Fields are copy-on-write. Forking a branch never shares a writable map.
    fields: dict
    length: int | None = None
    summary: bool = False

    def __post_init__(self):
        if len(self.fields) > MAX_FIELDS:
            raise LimitReached

    def index(self, site, key):
        if site.kind == "record" and isinstance(key, int):
            fields = site.columns
            if -len(fields) <= key < len(fields):
                return fields[key]
        if site.kind == "list" and isinstance(key, int) and key < 0:
            return self.length + key if self.length is not None else ANY
        return key

    def read(self, key, default=UNKNOWN):
        if key is ANY:
            return join((default, *self.fields.values()))
        found = self.fields.get(key, default)
        return join((found, self.fields[ANY])) if ANY in self.fields else found


def merge_state(left, right):
    if left is None:
        return right
    if right is None or left == right:
        return left
    fields = {k: merge_binding(left.fields.get(k, UNKNOWN), right.fields.get(k, UNKNOWN))
              for k in left.fields.keys() | right.fields.keys()}
    length = left.length if left.length == right.length else None
    return State(fields, length, left.summary or right.summary)


class Heap:
    """Operations use the caller's work budget and immutable Value domain."""

    def merge_env(self, a, b):
        self.charge(len(a) + len(b))
        result = {}
        for key in a.keys() | b.keys():
            if isinstance(key, Site):
                left, right = a.get(key), b.get(key)
                if left and right and left is not right:
                    self.charge(len(left.fields) + len(right.fields))
                result[key] = merge_state(left, right)
            else:
                result[key] = merge_binding(a.get(key, UNKNOWN), b.get(key, UNKNOWN))
        return result

    def allocate(self, env, node, kind, fields, owner=(), length=None, columns=()):
        self.charge(len(fields))
        site = Site(node, self.context, kind, owner, columns)
        state = State(fields, length)
        if site in env:
            # A loop can allocate multiple live objects at the same site.
            state = replace(merge_state(env[site], state), summary=True)
        env[site] = state
        return Value(refs=(site,), fixed=True)

    def contents(self, env, value, seen=frozenset()):
        """Resolve references only at use, so past writes do not stick to aliases."""
        if not value.refs:
            return value
        if len(seen) >= 24:
            raise LimitReached
        values = [replace(value, refs=(), uncertain=False)]
        for ref in value.refs:
            if ref in seen:
                continue
            if ref not in env:
                raise LimitReached
            state = env[ref]
            self.charge(len(state.fields))
            parts = {k: self.contents(env, v, seen | {ref}) for k, v in state.fields.items()}
            combined = join(parts.values())
            if ref.kind == "dict":
                trusted = parts.get("system_instruction", UNKNOWN).external
                if parts.get("role", UNKNOWN).instruction_role:
                    trusted = parts.get("content", UNKNOWN).external or trusted
                if trusted:
                    combined = replace(combined, trusted=trusted)
            values.append(combined)
        return join(values)

    def read(self, env, receiver, key, default=UNKNOWN):
        if not receiver.refs:
            return receiver
        values = []
        for ref in receiver.refs:
            state = env[ref]
            index = state.index(ref, key)
            self.charge(len(state.fields) if index is ANY else 1)
            fallback = default
            if ref.kind == "object" and ref.owner and index not in state.fields:
                path, cls = ref.owner
                shared = env.get(cls, self.globals[path].get(cls, UNKNOWN))
                if shared.refs:
                    class_state = env.get(shared.refs[0], self.globals[path].get(shared.refs[0]))
                    if class_state:
                        fallback = class_state.read(index, default)
            values.append(state.read(index, fallback))
        if receiver.uncertain:
            values.append(replace(receiver, refs=(), uncertain=False))
        return join(values) if len(values) != 1 else values[0]

    def write(self, env, receiver, key, value, *, append=False, delete=False, clear=False):
        for ref in receiver.refs:
            state = env[ref]
            self.charge(len(state.fields))
            fields = state.fields.copy()
            weak = receiver.uncertain or len(receiver.refs) != 1 or state.summary
            length = state.length
            index = state.index(ref, key)
            if clear:
                if not weak:
                    fields.clear()
                length = 0 if not weak and ref.kind == "list" else None
            elif delete:
                if not weak and index is not ANY:
                    fields.pop(index, None)
                if ref.kind == "list":
                    if not weak and isinstance(index, int) and length is not None and 0 <= index < length:
                        fields = {(k - 1 if isinstance(k, int) and k > index else k): v
                                  for k, v in fields.items()}
                        length -= 1
                    else:
                        fields = {ANY: join(fields.values())}
                        length = None
            else:
                if append:
                    index = length if length is not None else ANY
                    length = length + 1 if length is not None and not weak else None
                if weak or index is ANY:
                    value_at_key = merge_binding(fields.get(index, UNKNOWN), value)
                else:
                    value_at_key = value
                fields[index] = value_at_key
            env[ref] = State(fields, length, state.summary)

    def fields_of(self, env, value):
        """Capture a shallow snapshot, retaining references to nested objects."""
        states = [env[r] for r in value.refs]
        if not states:
            return {ANY: value}, None
        result = states[0]
        for state in states[1:]:
            self.charge(len(result.fields) + len(state.fields))
            result = merge_state(result, state)
        self.charge(len(result.fields))
        fields = result.fields.copy()
        if value.uncertain:
            fields[ANY] = join((fields.get(ANY, UNKNOWN), replace(value, refs=())))
        return fields, result.length

    def clone(self, env, node, value, deep):
        """Copy built-in containers and ordinary instances, including cycles."""
        memo = {}

        def visit(item, depth):
            if not item.refs:
                return item
            if depth >= 24:
                raise LimitReached
            refs = []
            for ref in item.refs:
                if ref not in memo:
                    state = env[ref]
                    self.charge(len(state.fields))
                    # Reserve the target before copying children. Repeated
                    # references in the same copy keep their shared identity.
                    target = Site(node, (*self.context, len(memo)), ref.kind, ref.owner, ref.columns)
                    memo[ref] = target
                    fields = {k: visit(v, depth + 1) if deep else v for k, v in state.fields.items()}
                    new = State(fields, state.length)
                    if target in env:
                        new = replace(merge_state(env[target], new), summary=True)
                    env[target] = new
                refs.append(memo[ref])
            return replace(item, refs=tuple(refs))
        return visit(value, 0)

    def mapping_fields(self, env, source, value):
        fields, length = self.fields_of(env, value)
        if length is None or not isinstance(source, (ast.List, ast.Tuple)):
            return fields
        # Reuse already-evaluated element values when dict() receives pairs.
        result = {}
        for i, pair in enumerate(source.elts):
            if not isinstance(pair, (ast.Tuple, ast.List)) or len(pair.elts) != 2:
                return {ANY: self.contents(env, value)}
            key = key_of(pair.elts[0])
            item = self.read(env, fields.get(i, UNKNOWN), 1)
            result[key] = join((result[key], item)) if key is ANY and key in result else item
        return result

    def operation(self, env, path, node, receiver, method, args, kwargs):
        kinds = {r.kind for r in receiver.refs}
        if not kinds or not kinds <= {"list", "dict"}:
            return None
        if method == "copy":
            return self.clone(env, node, receiver, False)
        if method == "clear":
            self.write(env, receiver, ANY, FIXED, clear=True)
            return FIXED
        if kinds == {"list"} and method == "insert" and len(args) >= 2:
            position = key_of(node.args[0])
            for ref in receiver.refs:
                state = env[ref]
                length = state.length
                self.charge(len(state.fields))
                item = args[1].at(path, node.lineno)
                if (length is None or not isinstance(position, int) or state.summary
                        or receiver.uncertain or len(receiver.refs) > 1):
                    env[ref] = State({ANY: join((*state.fields.values(), item))}, None, state.summary)
                else:
                    index = min(position, length) if position >= 0 else max(0, length + position)
                    fields = {(k + 1 if isinstance(k, int) and k >= index else k): v
                              for k, v in state.fields.items()}
                    fields[index] = item
                    env[ref] = State(fields, length + 1)
            return FIXED
        if kinds == {"list"} and method in {"append", "extend"} and args:
            if method == "append":
                self.write(env, receiver, ANY, args[0].at(path, node.lineno), append=True)
            else:
                fields, length = self.fields_of(env, args[0])
                if length is None:
                    for ref in receiver.refs:
                        env[ref] = replace(env[ref], length=None)
                    self.write(env, receiver, ANY, join(fields.values()).at(path, node.lineno))
                else:
                    for i in range(length):
                        self.write(env, receiver, ANY, fields.get(i, UNKNOWN).at(path, node.lineno), append=True)
            return FIXED
        if method == "pop" or (kinds == {"dict"} and method in {"get", "setdefault"}):
            key = key_of(node.args[0]) if args else -1
            default = args[1] if len(args) > 1 else FIXED
            result = self.read(env, receiver, key, default)
            if method == "pop":
                self.write(env, receiver, key, FIXED, delete=True)
            if method == "setdefault":
                self.write(env, receiver, key, result)
            return result
        if kinds == {"dict"} and method == "update":
            fields = self.mapping_fields(env, node.args[0] if isinstance(node, ast.Call) else None,
                                         args[0]) if args else {}
            fields.update(kwargs)
            for key, value in fields.items():
                self.write(env, receiver, ANY if key is None else key, value.at(path, node.lineno))
            return FIXED
        return None
