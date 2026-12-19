"""Implicit Python calls. Only analyze methods defined in the supplied trees."""
import ast

from llm_sast.conditions import boolean, comparison_result
from llm_sast.values import UNKNOWN, Value, join, literal_string


CONVERSIONS = {
    "str": ("__str__", "__repr__"),
    "repr": ("__repr__",),
    "ascii": ("__repr__",),
    "len": ("__len__",),
    "bool": ("__bool__", "__len__"),
    "int": ("__int__", "__index__"),
    "float": ("__float__", "__index__"),
    "hash": ("__hash__",),
    "iter": ("__iter__",),
    "next": ("__next__",),
}


class Protocols:
    def protocol(self, env, value, node, names, args=(), *, optional=False):
        """Special lookup bypasses instance attributes. Missing implementations
        retain an unmodeled branch. Each receiver starts from the same heap.
        """
        if value.namespace or not value.refs:
            return None
        targets = []
        unknown = value.uncertain
        for ref in value.refs:
            if ref.kind != "object" or not ref.owner:
                unknown = True
                continue
            one = Value(refs=(ref,), fixed=True)
            for name in names:
                choice = self.bindings(one, name, env)
                if choice.targets:
                    targets.extend(choice.targets)
                    break
            else:
                unknown = True
        if not targets:
            return None
        target = Value(targets=tuple(dict.fromkeys(targets)), uncertain=unknown or optional)
        result = self.dispatch(target, list(args), {}, env, node)
        if unknown:
            return join((result, self.contents(env, value)))
        return result

    def conversion(self, env, name, node, value):
        methods = CONVERSIONS.get(name)
        if methods is not None:
            return self.protocol(env, value, node, methods)
        if name == "format":
            return self.render(env, node, value)
        return None

    def render(self, env, node, value, conversion=-1, spec=None):
        if conversion == -1:
            rendered = self.protocol(env, value, node, ("__format__",),
                                     (spec if spec is not None else literal_string(""),))
            if rendered is not None:
                return rendered
        methods = CONVERSIONS["repr" if conversion in (97, 114) else "str"]
        rendered = self.protocol(env, value, node, methods)
        if spec is not None:
            base = self.contents(env, value) if rendered is None else rendered
            return join((base, spec)).without_names()
        return rendered

    def compare_elements(self, env, stored, needle, node):
        # Equality can be skipped on an identity match, a hash mismatch,
        # or when an earlier candidate already matched.
        if not stored.refs and not needle.refs:
            return
        if (not stored.uncertain and not needle.uncertain and len(stored.refs) == 1
                and stored.refs == needle.refs and not env[stored.refs[0]].summary):
            return
        result = self.protocol(env, stored, node, ("__eq__",), (needle,), optional=True)
        if result is None and needle.refs:
            self.protocol(env, needle, node, ("__eq__",), (stored,), optional=True)

    def mapping_access(self, env, receiver, key, node):
        if receiver.namespace or not receiver.refs:
            return
        mappings = [r for r in receiver.refs if r.kind == "dict"]
        if not mappings:
            return
        optional = receiver.uncertain or len(mappings) != len(receiver.refs)
        if key.refs:
            self.protocol(env, key, node, ("__hash__",), optional=optional)
        for ref in mappings:
            state = env[ref]
            if state.key_data.refs:
                self.compare_elements(env, state.key_data, key, node)

    def membership(self, env, container, item, node):
        if not container.refs or container.namespace:
            return
        branch = len(container.refs) > 1 or container.uncertain
        combined = self.fork(env) if container.uncertain else None
        for ref in container.refs:
            local = self.fork(env) if branch else env
            one = Value(fixed=True, refs=(ref,))
            if ref.kind == "dict":
                self.mapping_access(local, one, item, node)
            elif ref.kind == "list":
                self.search_sequence(local, one, item, node)
            elif ref.kind == "object":
                result = self.protocol(local, one, node, ("__contains__",), (item,))
                if result is None:
                    iterator = self.protocol(local, one, node, ("__iter__",))
                    if iterator is not None:
                        self.search_sequence(local, iterator, item, node)
                    else:
                        # The legacy sequence fallback probes integer indices.
                        element = self.protocol(local, one, node, ("__getitem__",), (UNKNOWN,))
                        if element is not None:
                            self.compare_elements(local, element, item, node)
            if branch:
                combined = local if combined is None else self.merge_env(combined, local)
        if combined is not None:
            env.clear()
            env.update(combined)

    def search_sequence(self, env, receiver, item, node):
        for ref in receiver.refs:
            if ref.kind == "list":
                state = env[ref]
                self.charge(len(state.fields))
                for element in state.fields.values():
                    if element.refs or item.refs:
                        self.compare_elements(env, element, item, node)

    def comparison(self, path, node, env):
        left = self.expr(path, node.left, env)
        evidence = [self.contents(env, left)]
        definite = True
        for index, (op, expr) in enumerate(zip(node.ops, node.comparators)):
            # Later operands run only after every previous comparison succeeds.
            local = env if definite else self.fork(env)
            right = self.expr(path, expr, local)
            if definite:
                decision = comparison_result(left, op, right)
                if decision is False or (decision is True and index + 1 == len(node.ops)):
                    return boolean(decision)
                definite = decision is True
            if isinstance(op, (ast.In, ast.NotIn)):
                self.membership(local, right, left, node)
            elif isinstance(op, (ast.Eq, ast.NotEq)):
                names = ("__eq__",) if isinstance(op, ast.Eq) else ("__ne__", "__eq__")
                result = self.protocol(local, left, node, names, (right,))
                if result is None:
                    result = self.protocol(local, right, node, names, (left,))
                if result is not None:
                    evidence.append(result)
            evidence.append(self.contents(local, right))
            if local is not env:
                merged = self.merge_env(env, local)
                env.clear()
                env.update(merged)
            left = right
        return join((UNKNOWN, *evidence)).without_names()
