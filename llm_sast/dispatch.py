"""Python class lookup and construction using only the supplied syntax trees."""
import ast
from dataclasses import replace

from llm_sast.control import LimitReached
from llm_sast.dynamic import BoundClosure, DynamicClasses
from llm_sast.heap import ANY, MAX_FIELDS, State, key_of
from llm_sast.utils import get_attribute_chain
from llm_sast.values import FIXED, UNKNOWN, Value, join, literal_string


def opaque_body(function):
    body = function.body
    if (body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)):
        body = body[1:]
    return (len(body) == 1 and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant) and body[0].value.value is Ellipsis)


def direct_slots(cls):
    """A literal layout is useful only when Python cannot add arbitrary fields."""
    if cls.keywords or cls.decorator_list:
        return None
    layout = None
    for member in cls.body:
        if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if member.name in {"__getattribute__", "__getattr__", "__setattr__", "__delattr__"}:
                return None
            continue
        if isinstance(member, (ast.Pass, ast.Expr)):
            continue
        if not isinstance(member, (ast.Assign, ast.AnnAssign)):
            return None
        targets = member.targets if isinstance(member, ast.Assign) else [member.target]
        if not all(isinstance(t, ast.Name) for t in targets):
            return None
        if not any(t.id == "__slots__" for t in targets):
            continue
        if layout is not None or len(targets) != 1:
            return None
        value = member.value
        items = value.elts if isinstance(value, (ast.List, ast.Tuple)) else [value]
        if len(items) > MAX_FIELDS:
            return None
        layout = []
        for item in items:
            if not isinstance(item, ast.Constant) or not isinstance(item.value, str):
                return None
            name = item.value
            if name == "__weakref__":
                continue
            if not name.isidentifier() or name.startswith("__"):
                return None
            layout.append(name)
    return tuple(layout) if layout is not None else None


class Dispatch(DynamicClasses):
    def index_methods(self, path, cls):
        self.methods[cls] = {}
        self.slots[cls] = direct_slots(cls)
        for member in cls.body:
            if not isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if member.name == "__init__" and self.simple_initializer(member):
                self.preview_initializers.add(member)
            self.defining[member] = (path, cls)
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
        if receiver.namespace or not receiver.refs or not any(r.owner for r in receiver.refs):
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
            shared = self.class_binding(path, cls, env)
            if not shared.refs:
                continue
            site = shared.refs[0]
            state = env.get(site, self.globals[path].get(site))
            if state and (name in state.fields or ANY in state.fields):
                return self.import_value(path, state.read(name, default), env)
        return default

    def import_value(self, path, value, env):
        """Bring reachable cells across a module boundary, preserving local writes."""
        def reachable(item):
            yield from item.refs
            for _, _, bound in item.targets:
                if isinstance(bound, BoundClosure):
                    yield bound.cell
                    yield bound.receiver
                elif bound is not None:
                    yield bound

        stack = list(reachable(value))
        while stack:
            ref = stack.pop()
            if ref not in env and ref in self.globals[path]:
                state = self.globals[path][ref]
                self.charge(len(state.fields))
                env[ref] = state
                stack.extend(reachable(state.key_data))
                for item in state.fields.values():
                    stack.extend(reachable(item))
        return value

    def binding_decorators(self, path, member):
        decorators = [get_attribute_chain(d) for d in member.decorator_list]
        # abc.abstractmethod marks the underlying function without changing
        # its calling convention. Other decorators may replace it entirely.
        if decorators:
            marker = decorators[-1]
            root, dot, tail = marker.partition(".")
            imported = self.aliases[path].get(root)
            if (imported and imported + dot + tail == "abc.abstractmethod"
                    and root not in self.functions[path] and root not in self.globals[path]
                    and isinstance(member.decorator_list[-1], (ast.Name, ast.Attribute))):
                decorators.pop()
        return set(decorators)

    def bindings(self, receiver, name, env, start=None, *, getter=False, overrides=None):
        """Bind the defining method to each feasible runtime receiver."""
        targets = []
        uncertain = receiver.uncertain
        for ref in receiver.refs:
            owner = ref.owner
            if not owner:
                uncertain = True
                continue
            fields = [] if overrides is None else overrides
            target = self.lookup(owner, name, start, env, fields)
            if overrides is None and not getter and fields:
                for field in fields:
                    targets.extend(self.bind_field(env, field, ref).targets)
                    uncertain |= field.uncertain or not field.targets
                if not target:
                    continue
            if not target:
                uncertain = True
                continue
            path, member = target
            decorators = self.binding_decorators(path, member)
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
        callee = None
        if not receiver.namespace and any(r.owner or r.kind == "object" for r in receiver.refs):
            if parent:
                target = self.bindings(receiver, method, env, parent[0])
            elif method == "__class__":
                callee = self.attribute(env, receiver, method, node.func)
            else:
                callee = self.method_value(env, receiver, method)
        elif isinstance(node.func, ast.Name) and name in env:
            callee = env[name]
        elif isinstance(node.func, (ast.Call, ast.Subscript, ast.Lambda, ast.IfExp)):
            callee = self.expr(path, node.func, env)
        if callee is not None:
            # A branch may select a function, a class or a callable object.
            # Resolve all represented alternatives before argument effects.
            choices = list(callee.targets)
            uncertain = callee.uncertain
            for ref in callee.refs:
                if ref.kind == "class" and ref.owner:
                    choices.append((*ref.owner, None))
                elif ref.owner:
                    bound = self.bindings(Value(refs=(ref,)), "__call__", env)
                    choices.extend(bound.targets)
                    uncertain |= bound.uncertain
                else:
                    uncertain = True
            if choices:
                target = Value(targets=tuple(dict.fromkeys(choices)), uncertain=uncertain)
        return method, parent, receiver, resolved, target

    def method_value(self, env, receiver, name, default=UNKNOWN):
        # Instance fields shadow class methods on just the paths that wrote them.
        values = [default] if receiver.uncertain else []
        for ref in receiver.refs:
            state = env[ref]
            if ref.kind != "class":
                if name in state.fields or (ANY in state.fields and name not in state.masked):
                    values.append(state.read(name))
                if name in state.fields and name not in state.optional:
                    continue
            overrides = []
            single = (receiver if len(receiver.refs) == 1 and not receiver.uncertain
                      else Value(refs=(ref,), fixed=True))
            method = self.bindings(single, name, env, overrides=overrides)
            for field in overrides:
                values.append(self.bind_field(env, field, ref))
            if method.targets:
                values.append(method)
            elif not overrides or overrides[-1].uncertain:
                values.append(default)
        return join(values) if len(values) != 1 else values[0]

    def selected(self, env, key, offset, action):
        """Evaluate alternative keys from the same state, including property side effects."""
        if key is not ANY or not offset.selectors:
            return action(env, key)
        names = offset.selectors
        if not offset.exact_names:
            names = (*names, ANY)
        if len(names) == 1:
            return action(env, names[0])
        merged = None
        values = []
        for name in names:
            local = self.fork(env)
            values.append(action(local, name))
            merged = local if merged is None else self.merge_env(merged, local)
        env.clear()
        env.update(merged)
        return join(values)

    def reflect(self, env, node, operation, args, item):
        receiver, offset = args[:2]

        def apply(local, name):
            if operation == "getattr":
                return self.attribute(local, receiver, name, node, item)
            delete = operation == "delattr"
            if not self.descriptor_write(local, receiver, name, node, None if delete else item):
                self.write(local, receiver, name, item, delete=delete)
            return FIXED

        return self.selected(env, key_of(node.args[1]), offset, apply)

    def runtime_type(self, env, value):
        # Metadata has no scalar payload. Known classes still own shared fields.
        choices = [self.class_value(ref.owner, env) if ref.owner and ref.kind == "object" else UNKNOWN
                   for ref in value.refs]
        if not choices or value.uncertain:
            choices.append(UNKNOWN)
        return join(choices)

    def attribute(self, env, receiver, name, node, default=UNKNOWN):
        if name == "__dict__" and all(r.kind in {"object", "class"} for r in receiver.refs):
            return replace(receiver, namespace=True)
        if (name == "__name__" and not receiver.uncertain and not receiver.namespace
                and all(r.kind == "class" and r.owner and name not in env[r].fields
                        and ANY not in env[r].fields for r in receiver.refs)):
            return join(literal_string(r.owner[1].name) for r in receiver.refs)
        if all(r.owner for r in receiver.refs) and not receiver.namespace:
            getter = self.bindings(receiver, name, env, getter=True)
            if getter.targets:
                if getter.uncertain:
                    fallback = self.read(env, receiver, name, default)
                    return join((fallback, self.dispatch(getter, [], {}, env, node)))
                return self.dispatch(getter, [], {}, env, node)
            method = self.method_value(env, receiver, name, default)
            if method.targets:
                return method
        if name == "__class__" and not any(name in env[r].fields for r in receiver.refs):
            return self.runtime_type(env, receiver)
        return self.read(env, receiver, name, default)

    def compatible(self, candidate, count, keywords):
        """Return false only for a demonstrably incompatible Python signature."""
        _, function, bound = candidate
        if isinstance(function, ast.ClassDef) or function.decorator_list:
            return True
        params = function.args
        positional = [*params.posonlyargs, *params.args]
        self.charge(len(positional) + len(params.kwonlyargs) + len(keywords))
        supplied = count + (bound is not None and bound.kind != "closure")
        if supplied > len(positional) and not params.vararg:
            return False
        required = len(positional) - len(params.defaults)
        for index, param in enumerate(positional):
            named = index >= len(params.posonlyargs) and param.arg in keywords
            if index < supplied and named:
                return False
            if supplied <= index < required and not named:
                return False
        for param, default in zip(params.kwonlyargs, params.kw_defaults):
            if default is None and param.arg not in keywords:
                return False
        if keywords and not params.kwarg:
            allowed = {param.arg for param in (*params.args, *params.kwonlyargs)}
            if not allowed.issuperset(keywords):
                return False
        return True

    def dispatch(self, target, args, keywords, env, node):
        """Each possible implementation receives the same pre-call state."""
        candidates = target.targets
        if len(candidates) > 32:
            raise LimitReached
        if (len(candidates) > 1 and isinstance(node, ast.Call) and ANY not in keywords
                and not any(isinstance(arg, ast.Starred) for arg in node.args)
                and not any(kw.arg is None for kw in node.keywords)):
            candidates = tuple(c for c in candidates if self.compatible(c, len(args), keywords))
            if not candidates:
                return join((UNKNOWN, *args, *keywords.values()))
        fork = len(candidates) > 1 or target.uncertain
        outcomes = []
        merged = self.fork(env) if target.uncertain else None
        if target.uncertain:
            outcomes.append(join((UNKNOWN, *args, *keywords.values())))
        for path, method, ref in candidates:
            local = self.fork(env) if fork else env
            receiver = ref.receiver if isinstance(ref, BoundClosure) else ref
            bound = [Value(fixed=True, refs=(receiver,))] if receiver else []
            if isinstance(ref, BoundClosure):
                result = self.invoke(path, method, [*bound, *args], keywords, local, node,
                                     closure=(ref.cell, local))
            elif ref and ref.kind == "closure":
                result = self.invoke(path, method, args, keywords, local, node, closure=(ref, local))
            elif isinstance(method, ast.ClassDef):
                result = self.construct((path, method), node, args, keywords, local)
            elif ref and method.name == "__init__":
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
            if expr in self.base_values:
                bases.append(self.base_values[expr])
                continue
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

    def lookup(self, owner, name, start=None, env=None, overrides=None):
        order = self.hierarchy(owner)
        if start is not None:
            if start not in order:
                return None
            order = order[order.index(start) + 1:]
        for path, cls in order:
            self.tick()
            if env is not None:
                shared = self.class_binding(path, cls, env)
                if shared.refs:
                    cell = shared.refs[0]
                    state = env.get(cell, self.globals[path].get(cell))
                    if state:
                        present = name in state.fields
                        possible = ANY in state.fields and name not in state.masked
                        if overrides is not None and (present or possible):
                            overrides.append(self.import_value(path, state.read(name), env))
                        if present and name not in state.optional:
                            return None
            member = self.methods.get(cls, {}).get(name)
            if member:
                return path, member
        return None

    def class_value(self, owner, env):
        path, cls = owner
        value = self.class_binding(path, cls, env)
        if not value.refs:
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
            if member in self.local_methods and len(receiver.refs) == 1:
                ref = receiver.refs[0]
                if ref.owner:
                    for owner in self.hierarchy(ref.owner):
                        if self.local_definitions.get(owner[1]) is self.local_methods[member]:
                            return owner, receiver
            while member in self.enclosing:
                self.tick()
                member = self.enclosing[member]
            if member in self.defining:
                return self.defining[member], receiver
        if len(expr.args) == 2:
            start = self.resolve(path, get_attribute_chain(expr.args[0]))
            if start and isinstance(start[1], ast.ClassDef):
                return start, self.expr(path, expr.args[1], env)
        return None

    def inherited_value(self, env, start, receiver, node):
        """Resolve a saved super attribute from the runtime MRO after start."""
        method = self.bindings(receiver, node.attr, env, start)
        getter = self.bindings(receiver, node.attr, env, start, getter=True)
        values = []
        if method.targets:
            values.append(method)
        if getter.targets:
            values.append(self.dispatch(getter, [], {}, env, node))
        for ref in receiver.refs:
            if not ref.owner:
                values.append(self.contents(env, Value(refs=(ref,))))
                continue
            fields = []
            self.lookup(ref.owner, node.attr, start, env, fields)
            values.extend(self.bind_field(env, value, ref) for value in fields)
        if not values:
            return self.contents(env, receiver) if node.value.args else UNKNOWN
        return join(values) if len(values) > 1 else values[0]

    def preview_receiver(self, function, param, env):
        """Model an ordinary default instance in a private method preview."""
        owner = self.defining.get(function)
        if not owner or function.name in {"__init__", "__new__"} or function.decorator_list:
            return self.allocate(env, param, "object", {})
        init = self.lookup(owner, "__init__")
        if self.lookup(owner, "__new__") or (init and init[1] not in self.preview_initializers):
            # Without a default instance, keep the open receiver used for
            # standalone methods. Real call sites still dispatch normally.
            return self.allocate(env, param, "object", {})
        receiver = self.allocate(env, param, "object", {}, owner)
        if init:
            self.invoke(*init, [receiver], {}, env, param)
            # Only evidence supplied by the manufactured initializer is
            # speculative. Later writes made by the method are its own.
            fields = env[receiver.refs[0]].fields
            self.preview_origins = self.preview_origins.union(
                value.external[0] for value in fields.values() if value.external)
        return receiver

    @staticmethod
    def simple_initializer(function):
        # Never re-enter a preview through an initializer callback.
        args = function.args
        positional = [*args.posonlyargs, *args.args]
        if (not positional or function.decorator_list or len(positional) > 1 + len(args.defaults)
                or None in args.kw_defaults):
            return False
        for stmt in function.body:
            if isinstance(stmt, ast.Pass) or (isinstance(stmt, ast.Expr)
                                             and isinstance(stmt.value, ast.Constant)
                                             and isinstance(stmt.value.value, str)):
                continue
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                target = stmt.targets[0]
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                target = stmt.target
            else:
                return False
            if (not isinstance(target, ast.Attribute) or not isinstance(target.value, ast.Name)
                    or target.value.id != positional[0].arg):
                return False
            if any(isinstance(n, ast.Name) and n.id == positional[0].arg for n in ast.walk(stmt.value)):
                return False
        return True

    def closed_layout(self, owner):
        slots = set()
        for path, cls in self.hierarchy(owner):
            layout = self.slots[cls]
            if layout is None:
                return None
            self.charge(len(layout) + len(cls.bases))
            slots.update(layout)
            if len(slots) > MAX_FIELDS:
                raise LimitReached
            for base in cls.bases:
                name = get_attribute_chain(base)
                if name == "object" and name not in self.shadowed[path] and name not in self.globals[path]:
                    continue
                target = self.resolve(path, name)
                if not target or not isinstance(target[1], ast.ClassDef):
                    return None
        return tuple(sorted(slots))

    def opaque_writes(self, target, receiver, actual, named, env):
        path, function = target
        params = function.args
        supplied = {p.arg for p in (*params.posonlyargs, *params.args)[:1 + len(actual)]}
        inputs = [*actual, *named.values()]
        for param, default in self.default_arguments(params):
            if param.arg not in supplied and param.arg not in named:
                saved = env.get(default, self.globals[path].get(default, UNKNOWN))
                inputs.append(self.import_value(path, saved, env))
        if not inputs:
            return
        possible = join(inputs)
        for ref in receiver.refs:
            slots = self.closed_layout(ref.owner) if ref.owner else None
            # No field-to-argument correspondence is implied by matching names.
            # A stub might leave a value set by an earlier allocator untouched.
            weak = Value(refs=(ref,), uncertain=True)
            for name in (ANY,) if slots is None else slots:
                self.write(env, weak, name, possible)

    def initialize(self, target, receiver, actual, named, env, node):
        path, function = target
        if opaque_body(function):
            self.opaque_writes(target, receiver, actual, named, env)
            return FIXED
        return self.invoke(path, function, [receiver, *actual], named, env, node)

    def construct(self, owner, node, actual, named, env):
        _, cls = owner
        overrides = []
        init = self.lookup(owner, "__init__", env=env, overrides=overrides)
        factory = self.lookup(owner, "__new__")
        if not factory and any(field.targets for field in overrides):
            instance = self.allocate(env, node, "object", {}, owner)
            target = self.bindings(instance, "__init__", env)
            self.dispatch(target, actual, named, env, node)
            return instance
        if factory and opaque_body(factory[1]):
            # Unlike __init__, an allocator has no pre-existing receiver.
            # Require evidence of an instance result before modeling storage.
            annotation = factory[1].returns
            hint = (annotation.value if isinstance(annotation, ast.Constant)
                    else get_attribute_chain(annotation) if annotation is not None else None)
            if annotation is not None:
                if hint not in {cls.name, "Self", "typing.Self", "typing_extensions.Self"}:
                    return UNKNOWN
            elif not init or opaque_body(init[1]):
                return UNKNOWN
            instance = self.allocate(env, node, "object", {}, owner)
            self.opaque_writes(factory, instance, actual, named, env)
        elif factory:
            # A custom allocator may return an unrelated object or None.
            # Never invent an instance by copying all constructor arguments.
            typ = self.class_value(owner, env)
            instance = self.invoke(*factory, [typ, *actual], named, env, node)
            if not any(r.owner and r.kind == "object" and owner in self.hierarchy(r.owner)
                       for r in instance.refs):
                return instance
        elif init:
            fields = {}
            if cls.bases and self.exception_ancestry(owner):
                fields = self.exception_fields(env, node, actual)
            instance = self.allocate(env, node, "object", fields, owner)
        else:
            bases = {get_attribute_chain(b).split(".")[-1] for b in cls.bases}
            if bases & {"dict", "TypedDict"}:
                base = self.mapping_state(env, node.args[0], actual[0]) if actual else State({})
                fields = self.overlay(base, State(named))
                return self.allocate(env, node, "dict", fields, owner)
            if cls.bases and not named and self.exception_ancestry(owner):
                return self.allocate(env, node, "object", self.exception_fields(env, node, actual), owner)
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
