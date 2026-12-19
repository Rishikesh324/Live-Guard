"""Persistent, bounded field maps for mutable values in each control-flow state."""
import ast
from dataclasses import dataclass, replace

from llm_sast.control import LimitReached
from llm_sast.validation import LINKS
from llm_sast.values import FIXED, UNKNOWN, Value, join, literal_string, merge_binding

ANY = object()
MAX_FIELDS = 256
VIEWS = {"dict_keys", "dict_values", "dict_items"}


def key_of(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, int, bytes)):
        return node.value
    if (isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub)
            and isinstance(node.operand, ast.Constant) and isinstance(node.operand.value, int)):
        return -node.operand.value
    return ANY


def literal_slice(node):
    bounds = tuple(key_of(expr) if expr is not None else None
                   for expr in (node.lower, node.upper, node.step))
    if bounds[2] == 0 or any(x is not None and not isinstance(x, int) for x in bounds):
        return None
    return slice(*bounds)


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
    optional: frozenset = frozenset()
    masked: frozenset = frozenset()
    # Only nonliteral keys can carry data. Never mix this with value fields.
    key_data: Value = FIXED

    def __post_init__(self):
        if (len(self.fields) > MAX_FIELDS or len(self.masked) > MAX_FIELDS
                or (self.length is not None and not 0 <= self.length <= MAX_FIELDS)):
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
        if key in self.optional:
            found = join((found, default))
        if ANY in self.fields and key not in self.masked:
            found = join((found, self.fields[ANY]))
        return found


def merge_state(left, right):
    if left is None:
        return right
    if right is None or left == right:
        return left
    fields = {k: merge_binding(left.fields.get(k, UNKNOWN), right.fields.get(k, UNKNOWN))
              for k in left.fields.keys() | right.fields.keys()}
    length = left.length if left.length == right.length else None
    # A default remains possible when a key exists on only one path.
    optional = left.optional | right.optional | (left.fields.keys() ^ right.fields.keys())
    masked = left.masked & right.masked
    return State(fields, length, left.summary or right.summary, frozenset(optional), masked,
                 merge_binding(left.key_data, right.key_data))


class Heap:
    """Operations use the caller's work budget and immutable Value domain."""

    def merge_env(self, a, b):
        self.charge(len(a) + len(b))
        result = {}
        for key in a.keys() | b.keys():
            # Joined values can have identical source lines but distinct
            # runtime identities. Do not carry conditional copy facts across.
            if key == LINKS:
                continue
            if isinstance(key, Site):
                left, right = a.get(key), b.get(key)
                # A closure may first capture a name on just one branch.
                # Include the ordinary local on the other branch, but never
                # substitute a caller's same-named variable for an escaped cell.
                if key.kind == "binding" and key.context == self.scope_context:
                    name = key.columns[0]
                    if left is None:
                        left = State({0: a.get(name, UNKNOWN)})
                    if right is None:
                        right = State({0: b.get(name, UNKNOWN)})
                if left and right and left is not right:
                    self.charge(len(left.fields) + len(right.fields))
                result[key] = merge_state(left, right)
            else:
                result[key] = merge_binding(a.get(key, UNKNOWN), b.get(key, UNKNOWN))
        return result

    def allocate(self, env, node, kind, fields, owner=(), length=None, columns=()):
        state = fields if isinstance(fields, State) else State(fields, length)
        self.charge(len(state.fields))
        context = self.scope_context if kind == "binding" else self.context
        site = Site(node, context, kind, owner, columns)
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
            if ref.kind in VIEWS:
                element = self.view_element(env, state.fields[0], ref.kind)
                values.append(self.contents(env, element, seen | {ref}))
                continue
            parts = {k: self.contents(env, v, seen | {ref}) for k, v in state.fields.items()}
            combined = join(parts.values())
            if ref.kind == "dict":
                if state.key_data is not FIXED:
                    combined = join((combined, self.contents(env, state.key_data, seen | {ref})))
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
            if ref.owner and not receiver.namespace and (index not in state.fields or index in state.optional):
                fallback = self.shared_field(env, ref, index, default)
            values.append(state.read(index, fallback))
        if receiver.uncertain:
            values.append(replace(receiver, refs=(), uncertain=False))
        return join(values) if len(values) != 1 else values[0]

    def write(self, env, receiver, key, value, *, append=False, delete=False, clear=False, key_data=FIXED):
        for ref in receiver.refs:
            state = env[ref]
            if receiver.namespace and ref.kind == "class":
                # A class namespace is exposed through a read-only proxy.
                continue
            self.charge(len(state.fields))
            fields = state.fields.copy()
            optional, masked = state.optional, state.masked
            keys = state.key_data
            weak = receiver.uncertain or len(receiver.refs) != 1 or state.summary
            length = state.length
            index = state.index(ref, key)
            # A subscript assignment cannot extend a list. The RHS and key
            # have already run. Keep their effects, even on an invalid store.
            if (ref.kind == "list" and not (clear or append or state.summary)
                    and length is not None and isinstance(index, int)
                    and not 0 <= index < length):
                continue
            if clear:
                if not weak:
                    fields.clear()
                    keys = FIXED
                    optional = masked = frozenset()
                else:
                    optional = frozenset(fields)
                length = 0 if not weak and ref.kind == "list" else None
            elif delete:
                if not weak and index is not ANY:
                    fields.pop(index, None)
                    optional = optional - {index}
                    if ANY in fields:
                        masked = masked | {index}
                elif index is ANY:
                    optional = frozenset(fields)
                elif index in fields:
                    optional = optional | {index}
                if ref.kind == "list":
                    if not weak and isinstance(index, int) and length is not None and 0 <= index < length:
                        items = self.sequence(env, ref)
                        del items[index]
                        fields = dict(enumerate(items))
                        length -= 1
                    else:
                        fields = {ANY: join(fields.values())}
                        length = None
                    optional = masked = frozenset()
            else:
                if append:
                    index = length if length is not None else ANY
                    length = length + 1 if length is not None and not weak else None
                if index is ANY:
                    masked = frozenset()
                    if ref.kind == "dict" or receiver.namespace:
                        keys = merge_binding(keys, key_data)
                elif not weak:
                    optional = optional - {index}
                    if ANY in fields:
                        masked = masked | {index}
                elif index not in fields:
                    optional = optional | {index}
                if weak or index is ANY:
                    value_at_key = merge_binding(fields.get(index, UNKNOWN), value)
                else:
                    value_at_key = value
                fields[index] = value_at_key
            env[ref] = State(fields, length, state.summary, optional, masked, keys)

    def snapshot(self, env, value):
        """Capture a shallow snapshot, retaining references to nested objects."""
        states = [env[r] for r in value.refs]
        if not states:
            return State({ANY: value}, key_data=value)
        result = states[0]
        for state in states[1:]:
            self.charge(len(result.fields) + len(state.fields))
            result = merge_state(result, state)
        self.charge(len(result.fields))
        if value.uncertain:
            fields = result.fields.copy()
            fields[ANY] = join((fields.get(ANY, UNKNOWN), replace(value, refs=(), uncertain=False)))
            return State(fields, optional=frozenset(fields),
                         key_data=join((result.key_data, replace(value, refs=(), uncertain=False))))
        return replace(result, summary=False)

    @staticmethod
    def plain_mapping(value):
        # Leave custom operators and unknown alternatives conservative.
        return (bool(value.refs) and not value.uncertain
                and (value.namespace or all(r.kind == "dict" and not r.owner for r in value.refs)))

    def overlay(self, base, incoming):
        # A mapping expansion replaces a previous value only on paths
        # where the incoming key is present. Resolve wildcard order here.
        self.charge(len(base.fields) + len(incoming.fields))
        if not base.fields:
            return incoming
        if not incoming.fields:
            return base
        fields = {}
        keys = (base.fields.keys() | incoming.fields.keys()) - {ANY}
        required = (base.fields.keys() - base.optional) | (incoming.fields.keys() - incoming.optional)
        for key in keys:
            fields[key] = incoming.read(key, base.read(key))
        wild = [s for s in (base, incoming) if ANY in s.fields]
        masked = frozenset()
        if wild:
            fields[ANY] = join(s.fields[ANY] for s in wild)
            masked = frozenset(keys) | frozenset.intersection(*(s.masked for s in wild))
        return State(fields, optional=frozenset(keys - required), masked=masked,
                     key_data=merge_binding(base.key_data, incoming.key_data))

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
                    key_data = visit(state.key_data, depth + 1) if deep else state.key_data
                    new = replace(state, fields=fields, key_data=key_data)
                    if target in env:
                        new = replace(merge_state(env[target], new), summary=True)
                    env[target] = new
                refs.append(memo[ref])
            return replace(item, refs=tuple(refs))
        return visit(value, 0)

    def mapping_state(self, env, source, value):
        if value.refs and not value.uncertain and all(r.kind == "dict_items" for r in value.refs):
            value = join(env[r].fields[0] for r in value.refs)
        snapshot = self.snapshot(env, value)
        if snapshot.length is None or not isinstance(source, (ast.List, ast.Tuple)):
            return replace(snapshot, length=None)
        fields = snapshot.fields
        # Reuse already-evaluated element values when dict() receives pairs.
        result = {}
        keys = FIXED
        for i, pair in enumerate(source.elts):
            if not isinstance(pair, (ast.Tuple, ast.List)) or len(pair.elts) != 2:
                combined = self.contents(env, value)
                return State({ANY: combined}, key_data=combined)
            key = key_of(pair.elts[0])
            if key is ANY:
                keys = merge_binding(keys, self.read(env, fields.get(i, UNKNOWN), 0))
            item = self.read(env, fields.get(i, UNKNOWN), 1)
            result[key] = join((result[key], item)) if key is ANY and key in result else item
        return State(result, key_data=keys)

    def namespace_keys(self, env, ref):
        state = env[ref]
        methods = self.methods[ref.owner[1]] if ref.kind == "class" and ref.owner else ()
        self.charge(len(state.fields) + len(methods))
        names = [literal_string(k) for k in (*state.fields, *methods) if isinstance(k, str)]
        if ref.kind == "class" or ANY in state.fields:
            # Python supplies additional metadata. Preserve the unknown path.
            names.append(state.key_data)
        return join(names)

    def view_element(self, env, mapping, kind, node=None):
        """Read current cells on consumption. An items iterator yields a pair."""
        self.charge(len(mapping.refs))
        keys = join(self.namespace_keys(env, r) if mapping.namespace else env[r].key_data
                    for r in mapping.refs)
        if mapping.uncertain:
            keys = join((keys, replace(mapping, refs=(), uncertain=False)))
        if kind == "dict_keys":
            return keys
        values = self.read(env, mapping, ANY)
        if kind == "dict_values":
            return values
        if node is None:
            return join((keys, values))
        return self.allocate(env, node, "record", {0: keys, 1: values}, columns=(0, 1))

    @staticmethod
    def mapping_iterable(value):
        return value.namespace or any(r.kind == "dict" or r.kind in VIEWS for r in value.refs)

    def expanded_sequence(self, path, node, env):
        items = []
        exact = True
        for part in node.elts:
            if isinstance(part, ast.Starred):
                source = self.expr(path, part.value, env)
                state = self.sequence_snapshot(env, source, part)
                if state.length is None:
                    exact = False
                    items.append(state.read(ANY))
                else:
                    self.charge(state.length)
                    items.extend(state.read(i) for i in range(state.length))
            else:
                items.append(self.expr(path, part, env).at(path, node.lineno))
            if len(items) > MAX_FIELDS:
                raise LimitReached
        if exact:
            return self.allocate(env, node, "list", dict(enumerate(items)), length=len(items))
        return self.allocate(env, node, "list", {ANY: join(items)})

    def sequence_snapshot(self, env, source, node):
        iterator = self.protocol(env, source, node, ("__iter__",))
        if iterator is not None:
            source = iterator
        if self.mapping_iterable(source):
            return State({ANY: self.iteration(env, source, node)})
        return self.snapshot(env, source)

    def iteration(self, env, iterable, node):
        if not iterable.refs:
            return iterable
        iterator = self.protocol(env, iterable, node, ("__iter__",))
        if iterator is not None:
            item = self.protocol(env, iterator, node, ("__next__",))
            if item is not None:
                return item
            if not iterator.refs:
                return iterator
            iterable = iterator
        elements = []
        for ref in iterable.refs:
            if iterable.namespace:
                elements.append(self.namespace_keys(env, ref))
            elif ref.kind == "dict":
                elements.append(env[ref].key_data)
            elif ref.kind in VIEWS:
                elements.append(self.view_element(env, env[ref].fields[0], ref.kind, node))
            else:
                elements.append(self.read(env, Value(refs=(ref,), fixed=True), ANY))
        if iterable.uncertain:
            elements.append(replace(iterable, refs=(), uncertain=False))
        return join(elements)

    def sequence_result(self, env, node, left, right, *, inplace=False):
        """Model shallow sequence operations, bounded even for huge multipliers."""
        def is_sequence(value):
            return value.refs and not value.uncertain and all(r.kind == "list" for r in value.refs)

        if isinstance(node.op, ast.Add) and is_sequence(left) and is_sequence(right):
            first, second = self.snapshot(env, left), self.snapshot(env, right)
            if (first.length is None or second.length is None
                    or first.length + second.length > MAX_FIELDS):
                state = State({ANY: join((first.read(ANY), second.read(ANY)))})
            else:
                items = [part.read(i) for part in (first, second) for i in range(part.length)]
                state = State(dict(enumerate(items)), len(items))
        elif isinstance(node.op, ast.Mult) and (is_sequence(left) or (not inplace and is_sequence(right))):
            count_expr = node.value if inplace else node.right
            if not is_sequence(left):
                left, right = right, left
                count_expr = node.left
            count = key_of(count_expr)
            part = self.snapshot(env, left)
            if (isinstance(count, int) and count <= 0) or part.length == 0:
                state = State({}, 0)
            elif not isinstance(count, int) or part.length is None or count > MAX_FIELDS // part.length:
                state = State({ANY: part.read(ANY)})
            else:
                items = [part.read(i) for i in range(part.length)] * count
                state = State(dict(enumerate(items)), len(items))
        else:
            return None
        if not inplace:
            return self.allocate(env, node, "list", state)
        for ref in left.refs:
            original = env[ref]
            weak = len(left.refs) > 1 or original.summary
            env[ref] = merge_state(original, state) if weak else state
            self.charge(len(state.fields))
        return left

    def sequence(self, env, ref):
        state = env[ref]
        self.charge(len(state.fields))
        if state.length is None:
            return None
        return [state.read(i) for i in range(state.length)]

    def unpack(self, env, target, value):
        iterator = self.protocol(env, value, target, ("__iter__",))
        if iterator is not None:
            value = iterator
        return self.sequence_parts(env, target.elts, value, ast.Starred)

    def sequence_parts(self, env, elements, value, star_type):
        """Read all positions before binding any names or mutating the subject."""
        size = len(elements)
        self.charge(size)
        if not value.refs or not all(r.kind in {"list", "record"} for r in value.refs):
            return [value] * size
        star = next((i for i, n in enumerate(elements) if isinstance(n, star_type)), None)
        if star is None:
            return [self.read(env, value, i) for i in range(size)]
        tail = size - star - 1
        parts = [self.read(env, value, i) for i in range(star)]
        lengths = {len(r.columns) if r.kind == "record" else env[r].length for r in value.refs}
        length = next(iter(lengths)) if len(lengths) == 1 and not value.uncertain else None
        if length is None:
            middle = {ANY: self.read(env, value, ANY)}
            count = None
        else:
            count = max(0, length - star - tail)
            middle = {i: self.read(env, value, star + i) for i in range(count)}
        parts.append(self.allocate(env, elements[star], "list", middle, length=count))
        parts.extend(self.read(env, value, i) for i in range(-tail, 0))
        return parts

    def slice_read(self, env, owner, node):
        interval = literal_slice(node.slice)
        if (not owner.uncertain and len(owner.refs) == 1 and owner.refs[0].kind == "list"
                and interval is not None):
            items = self.sequence(env, owner.refs[0])
            if items is not None:
                subset = items[interval]
                return self.allocate(env, node, "list", dict(enumerate(subset)), length=len(subset))
        # A slice has its own identity even if the bounds are not known.
        return self.allocate(env, node, "list", {ANY: self.read(env, owner, ANY)})

    def sequence_edit(self, env, owner, mode, interval=None, replacement=FIXED):
        replacement_items = None
        if (mode == "replace" and not replacement.uncertain
                and len(replacement.refs) == 1 and replacement.refs[0].kind == "list"):
            replacement_items = self.sequence(env, replacement.refs[0])
        for ref in owner.refs:
            original = env[ref]
            items = self.sequence(env, ref)
            precise = items is not None and not (owner.uncertain or len(owner.refs) > 1 or original.summary)
            if precise and mode == "reverse":
                items.reverse()
            elif precise and interval is not None and mode == "delete":
                del items[interval]
            elif (precise and interval is not None and mode == "replace" and replacement_items is not None
                  and (interval.step in (None, 1) or len(items[interval]) == len(replacement_items))):
                items[interval] = replacement_items
            else:
                # A dynamic index, order or destination may affect any element.
                values = list(original.fields.values())
                if mode == "replace":
                    values.append(self.read(env, replacement, ANY))
                env[ref] = State({ANY: join(values)}, None, original.summary)
                continue
            env[ref] = State(dict(enumerate(items)), len(items))

    def operation(self, env, path, node, receiver, method, args, kwargs):
        kinds = {"dict"} if receiver.namespace else {r.kind for r in receiver.refs}
        if not kinds or not kinds <= {"list", "dict"}:
            return None
        if kinds == {"dict"} and method in {"keys", "values", "items"} and not args and not kwargs:
            return self.allocate(env, node, "dict_" + method, {0: receiver})
        indexed = bool(args) and method in {"__getitem__", "__delitem__", "__setitem__"}
        if indexed or method == "pop" or (kinds == {"dict"} and method in {"get", "setdefault"}):
            offset = args[0] if args else FIXED
            self.mapping_access(env, receiver, offset, node)
            key = key_of(node.args[0]) if args else -1

            def apply(local, index):
                if method == "__delitem__":
                    self.write(local, receiver, index, FIXED, delete=True)
                    return FIXED
                if method == "__setitem__":
                    if len(args) > 1:
                        self.write(local, receiver, index, args[1].at(path, node.lineno), key_data=offset)
                    return FIXED
                default = UNKNOWN if method == "__getitem__" else args[1] if len(args) > 1 else FIXED
                result = self.read(local, receiver, index, default)
                if method == "pop":
                    self.write(local, receiver, index, FIXED, delete=True)
                if method == "setdefault":
                    self.write(local, receiver, index, result, key_data=offset)
                return result

            return self.selected(env, key, offset, apply)
        if kinds == {"list"} and method in {"count", "index", "remove"} and args:
            self.search_sequence(env, receiver, args[0], node)
        if kinds == {"list"} and method in {"reverse", "sort", "remove"}:
            self.sequence_edit(env, receiver, method)
            return FIXED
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
                    items = self.sequence(env, ref)
                    items.insert(index, item)
                    env[ref] = State(dict(enumerate(items)), length + 1)
            return FIXED
        if kinds == {"list"} and method in {"append", "extend"} and args:
            if method == "append":
                self.write(env, receiver, ANY, args[0].at(path, node.lineno), append=True)
            else:
                snapshot = self.sequence_snapshot(env, args[0], node)
                fields, length = snapshot.fields, snapshot.length
                if length is None:
                    for ref in receiver.refs:
                        env[ref] = replace(env[ref], length=None)
                    self.write(env, receiver, ANY, join(fields.values()).at(path, node.lineno))
                else:
                    for i in range(length):
                        self.write(env, receiver, ANY, snapshot.read(i).at(path, node.lineno), append=True)
            return FIXED
        if kinds == {"dict"} and method == "update":
            source = node.args[0] if isinstance(node, ast.Call) and args else None
            delta = self.mapping_state(env, source, args[0]) if args else State({})
            named = State({ANY if k is None else k: v for k, v in kwargs.items()})
            delta = self.overlay(delta, named)
            delta = replace(delta, fields={k: v.at(path, node.lineno) for k, v in delta.fields.items()})
            for ref in receiver.refs:
                if receiver.namespace and ref.kind == "class":
                    continue
                original = env[ref]
                updated = self.overlay(original, delta)
                if receiver.uncertain or len(receiver.refs) > 1 or original.summary:
                    updated = merge_state(original, updated)
                env[ref] = updated
            return FIXED
        return None
