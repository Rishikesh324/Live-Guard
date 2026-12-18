"""Python class lookup and construction using only the supplied syntax trees."""
import ast
from dataclasses import replace

from llm_sast.control import LimitReached
from llm_sast.heap import ANY, State
from llm_sast.utils import get_attribute_chain
from llm_sast.values import FIXED, UNKNOWN, Value, join


def opaque_body(function):
    body = function.body
    if (body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)):
        body = body[1:]
    return (len(body) == 1 and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant) and body[0].value.value is Ellipsis)


class Dispatch:
    def index_methods(self, path, cls):
        self.methods[cls] = {}
        for member in cls.body:
            if not isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            self.defining[member] = (path, cls)
            self.selectors.add(member.name)
            for decorator in member.decorator_list:
                if (isinstance(decorator, ast.Attribute)
                        and decorator.attr in {"setter", "deleter"}):
                    self.accessors[cls, member.name, decorator.attr] = member
                    break
            else:
                self.methods[cls][member.name] = member

    def descriptor_write(self, env, receiver, name, node, value=None):
        mode = "deleter" if value is None else "setter"
        targets, plain = [], []
        if not self.accessors:
            return False
        for ref in receiver.refs:
            member = self.lookup(ref.owner, name, env=env) if ref.owner and ref.kind == "object" else None
            if member:
                path, getter = member
                cls = self.defining[getter][1]
                accessor = self.accessors.get((cls, name, mode))
                if accessor:
                    targets.append((path, accessor, ref))
                    continue
            plain.append(ref)
        if not targets:
            return False
        original = self.fork(env) if plain else None
        target = Value(targets=tuple(targets), uncertain=receiver.uncertain)
        self.dispatch(target, [] if value is None else [value], {}, env, node)
        if plain:
            self.write(original, replace(receiver, refs=tuple(plain)), name,
                       value if value is not None else FIXED, delete=value is None)
            merged = self.merge_env(original, env)
            env.clear()
            env.update(merged)
        return True

    def index_call(self, env, receiver, method, node, args):
        if not receiver.refs or not any(r.owner for r in receiver.refs):
            return None
        target = self.bindings(receiver, method, env)
        if target.targets and not target.uncertain:
            return self.dispatch(target, args, {}, env, node)
        return None

    def module_order(self, files):
        """Visit local dependencies first, without executing imports."""
        seen = set()
        for root in files:
            stack = [(root, False)]
            while stack:
                path, emit = stack.pop()
                if emit:
                    yield path, files[path]
                elif path not in seen:
                    seen.add(path)
                    stack.append((path, True))
                    for alias in reversed(tuple(self.aliases[path].values())):
                        target = self.modules.get(alias) or self.modules.get(alias.rpartition(".")[0])
                        if target and target not in seen:
                            stack.append((target, False))

    def shared_field(self, env, ref, name, default):
        for path, cls in self.hierarchy(ref.owner):
            shared = env.get(cls, self.globals[path].get(cls, UNKNOWN))
            if not shared.refs:
                continue
            site = shared.refs[0]
            state = env.get(site, self.globals[path].get(site))
            if state and (name in state.fields or ANY in state.fields):
                return self.import_value(path, state.read(name, default), env)
        return default

    def import_value(self, path, value, env):
        """Bring reachable cells across a module boundary, preserving local writes."""
        stack = list(value.refs)
        while stack:
            ref = stack.pop()
            if ref not in env and ref in self.globals[path]:
                state = self.globals[path][ref]
                self.charge(len(state.fields))
                env[ref] = state
                stack.extend(state.key_data.refs)
                for item in state.fields.values():
                    stack.extend(item.refs)
        return value

    def bindings(self, receiver, name, env, start=None, *, getter=False):
        """Bind the defining method to each feasible runtime receiver."""
        targets = []
        uncertain = receiver.uncertain
        for ref in receiver.refs:
            owner = ref.owner
            if not owner:
                uncertain = True
                continue
            target = self.lookup(owner, name, start, env)
            if not target:
                uncertain = True
                continue
            path, member = target
            decorators = {get_attribute_chain(d) for d in member.decorator_list}
            if (decorators == {"property"}) != getter or (getter and ref.kind == "class"):
                uncertain = True
                continue
            if decorators == {"classmethod"}:
                bound = self.class_value(owner, env).refs[0]
            elif decorators == {"staticmethod"}:
                bound = None
            elif not decorators or getter:
                bound = None if ref.kind == "class" else ref
            else:
                uncertain = True
                continue
            targets.append((path, member, bound))
        return Value(targets=tuple(dict.fromkeys(targets)), uncertain=uncertain)

    def resolve_callee(self, path, node, name, env):
        """Resolve a member, bound callback, local function or class before argument effects."""
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        parent = self.super_target(path, node.func.value, env) if method else None
        receiver = parent[1] if parent else self.expr(path, node.func.value, env) if method else UNKNOWN
        resolved = self.resolve(path, name) if name.partition(".")[0] not in env else None
        target = None
        if receiver.refs and any(r.owner for r in receiver.refs):
            target = (self.bindings(receiver, method, env, parent[0]) if parent
                      else self.method_value(env, receiver, method))
        elif isinstance(node.func, ast.Name) and name in env:
            callee = env[name]
            if callee.targets:
                target = callee
            elif callee.refs and all(r.kind == "class" for r in callee.refs):
                if len(callee.refs) == 1:
                    resolved = callee.refs[0].owner
            elif callee.refs:
                target = self.bindings(callee, "__call__", env)
        elif isinstance(node.func, (ast.Call, ast.Subscript)):
            callee = self.expr(path, node.func, env)
            target = callee if callee.targets else self.bindings(callee, "__call__", env)
        return method, parent, receiver, resolved, target

    def method_value(self, env, receiver, name):
        # A field on one instance must not shadow a method on every path.
        if not any(name in env[r].fields for r in receiver.refs):
            return self.bindings(receiver, name, env)
        values = [UNKNOWN] if receiver.uncertain else []
        for ref in receiver.refs:
            state = env[ref]
            single = Value(refs=(ref,), fixed=True)
            if name in state.fields:
                values.append(state.read(name))
            if name not in state.fields or name in state.optional:
                values.append(self.bindings(single, name, env))
        return join(values)

    def runtime_type(self, env, value):
        # Metadata has no scalar payload. Known classes still own shared fields.
        choices = [self.class_value(ref.owner, env) if ref.owner and ref.kind == "object" else UNKNOWN
                   for ref in value.refs]
        if not choices or value.uncertain:
            choices.append(UNKNOWN)
        return join(choices)

    def attribute(self, env, receiver, name, node, default=UNKNOWN):
        if name == "__dict__" and all(r.kind == "object" for r in receiver.refs):
            return receiver
        if all(r.owner for r in receiver.refs):
            getter = self.bindings(receiver, name, env, getter=True)
            if getter.targets:
                if getter.uncertain:
                    fallback = self.read(env, receiver, name, default)
                    return join((fallback, self.dispatch(getter, [], {}, env, node)))
                return self.dispatch(getter, [], {}, env, node)
            method = self.method_value(env, receiver, name)
            if method.targets:
                return method
        if name == "__class__" and not any(name in env[r].fields for r in receiver.refs):
            return self.runtime_type(env, receiver)
        return self.read(env, receiver, name, default)

    def dispatch(self, target, args, keywords, env, node):
        """Each possible implementation receives the same pre-call state."""
        fork = len(target.targets) > 1 or target.uncertain
        outcomes = []
        merged = self.fork(env) if target.uncertain else None
        if target.uncertain:
            outcomes.append(join((UNKNOWN, *args, *keywords.values())))
        for path, method, ref in target.targets:
            local = self.fork(env) if fork else env
            bound = [Value(fixed=True, refs=(ref,))] if ref else []
            if ref and method.name == "__init__":
                result = self.initialize((path, method), bound[0], args, keywords, local, node)
            else:
                result = self.invoke(path, method, [*bound, *args], keywords, local, node)
            outcomes.append(result)
            if fork:
                merged = local if merged is None else self.merge_env(merged, local)
        if merged is not None:
            env.clear()
            env.update(merged)
        return join(outcomes)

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

    def lookup(self, owner, name, start=None, env=None):
        order = self.hierarchy(owner)
        if start is not None:
            if start not in order:
                return None
            order = order[order.index(start) + 1:]
        for path, cls in order:
            self.tick()
            if env is not None:
                shared = env.get(cls, self.globals[path].get(cls, UNKNOWN))
                if shared.refs:
                    cell = shared.refs[0]
                    state = env.get(cell, self.globals[path].get(cell))
                    if state and name in state.fields:
                        return None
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
                base = self.mapping_state(env, node.args[0], actual[0]) if actual else State({})
                fields = self.overlay(base, State(named))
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
