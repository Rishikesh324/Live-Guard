"""Represent local class factories without constructing or invoking user objects."""
import ast
from dataclasses import dataclass, replace

from llm_sast.heap import ANY, Site, State
from llm_sast.values import UNKNOWN, Value


@dataclass(frozen=True, slots=True)
class BoundClosure:
    """A function descriptor can have both a lexical scope and a receiver."""
    cell: Site
    receiver: Site
    kind = "bound_closure"


class DynamicClasses:
    def bind_field(self, env, field, receiver):
        """Bind a descriptor from the class, preserving any existing bound method."""
        if not field.targets or receiver.kind not in {"object", "class"}:
            return field
        choices = []
        for path, method, bound in field.targets:
            if bound is None or bound.kind == "closure":
                decorators = self.binding_decorators(path, method)
                if field.proof and field.proof[0] == "descriptor":
                    decorators = {field.proof[1]}
                instance = None
                if decorators == {"classmethod"}:
                    instance = self.class_value(receiver.owner, env).refs[0]
                elif receiver.kind == "object" and decorators != {"staticmethod"}:
                    instance = receiver
                if instance is not None:
                    bound = BoundClosure(bound, instance) if bound is not None else instance
            choices.append((path, method, bound))
        return replace(field, targets=tuple(choices))

    def class_binding(self, path, cls, env):
        site = self.class_sites.get(cls)
        if site is not None and (site in env or site in self.globals[path]):
            return Value(refs=(site,), fixed=True)
        return env.get(cls, self.globals[path].get(cls, UNKNOWN))

    def runtime_class(self, path, node, name, bases, namespace, env):
        # Distinct factory calls can build classes with the same display name.
        # Repeated allocations at a loop site must reuse the same abstract class.
        key = (node, self.context, name, tuple(bases))
        cls = self.runtime_classes.get(key)
        if cls is None:
            expressions = []
            for base in bases:
                expr = ast.copy_location(ast.Name(id=base[1].name, ctx=ast.Load()), node)
                self.base_values[expr] = base
                expressions.append(expr)
            cls = ast.ClassDef(name=name, bases=expressions, keywords=[], body=[], decorator_list=[])
            if "type_params" in ast.ClassDef._fields:
                cls.type_params = []
            ast.copy_location(cls, node)
            self.runtime_classes[key] = cls
            if isinstance(node, ast.ClassDef):
                self.local_definitions[cls] = node
            self.index_methods(path, cls)
        value = self.allocate(env, cls, "class", namespace, (path, cls))
        self.class_sites[cls] = value.refs[0]
        return value

    def local_class(self, path, stmt, env, local, fields):
        bases = []
        for expr in stmt.bases:
            base = self.base_values.get(expr)
            if base is None and isinstance(expr, ast.Name):
                base = self.resolve(path, expr.id)
            if base and isinstance(base[1], ast.ClassDef):
                bases.append(base)
        for member in stmt.body:
            if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)) and member.name in local:
                fields[member.name] = local[member.name]
                self.local_methods[member] = stmt
        value = self.runtime_class(path, stmt, stmt.name, bases, State(fields), env)
        self.bind_local(env, stmt.name, value)

    def type_factory(self, path, env, node, args):
        name, parents, mapping = args
        if (not name.exact_names or len(name.selectors) != 1 or not self.plain_mapping(mapping)
                or not isinstance(node.args[1], ast.Tuple) or parents.uncertain or len(parents.refs) != 1):
            return None
        namespace = self.snapshot(env, mapping)
        if (ANY in namespace.fields or "__new__" in namespace.fields
                or not all(isinstance(key, str) for key in namespace.fields)):
            return None
        base_state = env[parents.refs[0]]
        if base_state.summary or base_state.length != len(node.args[1].elts):
            return None
        bases = []
        for i, expr in enumerate(node.args[1].elts):
            self.tick()
            if (isinstance(expr, ast.Name) and expr.id == "object"
                    and "object" not in self.shadowed[path] and "object" not in env):
                continue
            base = base_state.read(i)
            if (base.uncertain or len(base.refs) != 1 or base.refs[0].kind != "class"
                    or not base.refs[0].owner):
                return None
            bases.append(base.refs[0].owner)
        return self.runtime_class(path, node, name.selectors[0], bases, namespace, env)
