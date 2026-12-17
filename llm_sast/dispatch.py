"""Python class lookup and construction using only the supplied syntax trees."""
import ast

from llm_sast.control import LimitReached
from llm_sast.heap import ANY
from llm_sast.utils import get_attribute_chain
from llm_sast.values import FIXED, UNKNOWN, join


def opaque_body(function):
    body = function.body
    if (body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)):
        body = body[1:]
    return (len(body) == 1 and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant) and body[0].value.value is Ellipsis)


class Dispatch:
    def hierarchy(self, owner, trail=()):
        """C3 linearization of resolvable local classes, cached per project."""
        if owner in self.orders:
            return self.orders[owner]
        if owner in trail or len(trail) >= 64:
            raise LimitReached
        path, cls = owner
        bases = []
        for expr in cls.bases:
            self.tick()
            base = expr.value if isinstance(expr, ast.Subscript) else expr
            if not isinstance(base, (ast.Name, ast.Attribute)):
                continue
            target = self.resolve(path, get_attribute_chain(base))
            if target and isinstance(target[1], ast.ClassDef):
                bases.append(target)
        if len(bases) > 32:
            raise LimitReached
        sequences = [list(self.hierarchy(b, (*trail, owner))) for b in bases] + [bases]
        order = [owner]
        while any(sequences):
            self.charge(sum(map(len, sequences)))
            tails = {item for seq in sequences for item in seq[1:]}
            candidate = next((s[0] for s in sequences if s and s[0] not in tails), None)
            if candidate is None or len(order) >= 128:
                raise LimitReached
            order.append(candidate)
            for seq in sequences:
                if seq and seq[0] == candidate:
                    seq.pop(0)
        self.orders[owner] = tuple(order)
        return self.orders[owner]

    def lookup(self, owner, name, start=None):
        order = self.hierarchy(owner)
        if start is not None:
            if start not in order:
                return None
            order = order[order.index(start) + 1:]
        for path, cls in order:
            self.tick()
            member = self.methods.get(cls, {}).get(name)
            if member:
                return path, member
        return None

    def class_value(self, owner, env):
        path, cls = owner
        value = env.get(cls, self.globals[path].get(cls))
        if value is None:
            return self.allocate(env, cls, "class", {}, owner)
        for ref in value.refs:
            if ref not in env:
                env[ref] = self.globals[path][ref]
        return value

    def super_target(self, path, expr, env):
        if not (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name)
                and expr.func.id == "super" and "super" not in env and "super" not in self.shadowed[path]):
            return None
        if not expr.args and self.frame:
            member, receiver = self.frame
            if member in self.defining:
                return self.defining[member], receiver
        if len(expr.args) == 2:
            start = self.resolve(path, get_attribute_chain(expr.args[0]))
            if start and isinstance(start[1], ast.ClassDef):
                return start, self.expr(path, expr.args[1], env)
        return None

    def initialize(self, target, receiver, actual, named, env, node):
        path, function = target
        if opaque_body(function):
            # An initializer stub has an existing receiver but no field mapping.
            # Preserve possible writes. A concrete pass never takes this path.
            if actual or named:
                self.write(env, receiver, ANY, join((*actual, *named.values())))
            return FIXED
        return self.invoke(path, function, [receiver, *actual], named, env, node)

    def construct(self, owner, node, actual, named, env):
        _, cls = owner
        init = self.lookup(owner, "__init__")
        factory = self.lookup(owner, "__new__")
        if factory:
            # A custom allocator may return an unrelated object or None.
            # Never invent an instance by copying all constructor arguments.
            typ = self.class_value(owner, env)
            instance = self.invoke(*factory, [typ, *actual], named, env, node)
            if not any(r.owner and r.kind == "object" and owner in self.hierarchy(r.owner)
                       for r in instance.refs):
                return instance
        elif init:
            instance = self.allocate(env, node, "object", {}, owner)
        else:
            bases = {get_attribute_chain(b).split(".")[-1] for b in cls.bases}
            if bases & {"dict", "TypedDict"}:
                fields = self.mapping_fields(env, node.args[0], actual[0]) if actual else {}
                fields.update(named)
                return self.allocate(env, node, "dict", fields, owner)
            declared = [s.target.id for s in cls.body
                        if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name)]
            fields = dict(zip(declared, actual))
            fields.update(named)
            if len(actual) > len(declared):
                fields[ANY] = join((*actual[len(declared):], fields.get(ANY, UNKNOWN)))
            record = "NamedTuple" in bases
            return self.allocate(env, node, "record" if record else "object", fields, owner,
                                 columns=tuple(declared) if record else ())
        if init:
            self.initialize(init, instance, actual, named, env, node)
        return instance
