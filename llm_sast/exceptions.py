"""Bounded transport of explicit Python exceptions and their reachable heap cells."""
import ast
import builtins

from llm_sast.heap import Site
from llm_sast.values import UNKNOWN

# Only interpreter-provided types participate. Never import the target program.
BUILTINS = {name: obj for name, obj in vars(builtins).items()
            if isinstance(obj, type) and issubclass(obj, BaseException)}


class Exceptions:
    def exception_fields(self, env, node, args):
        arguments = self.allocate(env, node, "list", dict(enumerate(args)), length=len(args))
        return {"args": arguments}

    def exception_object(self, env, node, name, args):
        fields = self.exception_fields(env, node, args)
        return self.allocate(env, node, "exception", fields, columns=(name,))

    def raise_value(self, path, stmt, env):
        if stmt.exc is None:
            return env.get("$active", env.get("$raised", UNKNOWN))
        value = self.expr(path, stmt.exc, env)
        if (isinstance(stmt.exc, ast.Name) and stmt.exc.id in BUILTINS
                and stmt.exc.id not in self.shadowed[path] and stmt.exc.id not in env):
            value = self.exception_object(env, stmt.exc, stmt.exc.id, [])
        if stmt.cause is not None:
            cause = self.expr(path, stmt.cause, env)
            if value.refs and all(r.kind in {"exception", "object"} for r in value.refs):
                self.write(env, value, "__cause__", cause)
        return value.at(path, stmt.lineno)

    def pass_exception(self, caller, state, captures, escape):
        """Project the failing call onto caller locals, retaining post-write cells."""
        outer = self.fork(caller)
        self.charge(len(state))
        outer.update((key, val) for key, val in state.items() if isinstance(key, Site))
        if captures:
            self.refresh_bindings(outer, captures)
        outer["$raised"] = state["$raised"]
        escape(outer)

    def exception_types(self, ref):
        """Return the known ancestry, or None for an open/dynamic hierarchy."""
        if ref.kind == "exception":
            return set(BUILTINS[ref.columns[0]].__mro__)
        if not ref.owner:
            return None
        return self.exception_ancestry(ref.owner)

    def exception_ancestry(self, owner):
        order = self.hierarchy(owner)
        result = set(order)
        for path, cls in order:
            if cls.keywords or cls.decorator_list:
                return None
            for base in cls.bases:
                self.tick()
                if not isinstance(base, ast.Name) or base.id in self.globals[path]:
                    return None
                if base.id in BUILTINS and base.id not in self.shadowed[path]:
                    result.update(BUILTINS[base.id].__mro__)
                elif self.resolve(path, base.id) not in result:
                    return None
        return result if BaseException in result else None

    def matches_handler(self, path, cls, types, env):
        if cls is None:
            return True
        if types is None:
            return None
        if isinstance(cls, ast.Tuple):
            decisions = [self.matches_handler(path, part, types, env) for part in cls.elts]
            return True if True in decisions else None if None in decisions else False
        if not isinstance(cls, ast.Name) or cls.id in env:
            return None
        if cls.id in BUILTINS and cls.id not in self.shadowed[path]:
            return BUILTINS[cls.id] in types
        target = self.resolve(path, cls.id)
        if target and isinstance(target[1], ast.ClassDef):
            return target in types
        return None

    def destinations(self, path, node, env):
        """Respect handler order only when the exception and target are resolved."""
        value = env.get("$raised", UNKNOWN)
        types = None
        if (not isinstance(node.syntax, ast.TryStar) and not value.uncertain
                and len(value.refs) == 1):
            types = self.exception_types(value.refs[0])
        for handler, target in zip(node.syntax.handlers, node.successors):
            self.tick()
            decision = self.matches_handler(path, handler.type, types, env)
            if decision is not False:
                yield target
            if decision is True:
                return
        if len(node.successors) > len(node.syntax.handlers):
            yield node.successors[-1]
