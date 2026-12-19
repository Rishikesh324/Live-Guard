"""Local function bindings and captured cells for the bounded interpreter."""
import ast

from llm_sast.values import UNKNOWN, Value


class Scopes:
    def local_names(self, function):
        """Names in the defining frame. A child function has a distinct scope."""
        if function in self.locals_by_function:
            return self.locals_by_function[function]
        args = function.args
        names = {p.arg for p in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
        names.update(p.arg for p in (args.vararg, args.kwarg) if p)
        excluded = set()
        globals_here = set()
        stack = list(function.body)
        while stack:
            self.tick()
            stmt = stack.pop()
            if isinstance(stmt, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                names.add(stmt.name)
            elif isinstance(stmt, (ast.Global, ast.Nonlocal)):
                excluded.update(stmt.names)
                if isinstance(stmt, ast.Global):
                    globals_here.update(stmt.names)
            elif isinstance(stmt, ast.Name) and isinstance(stmt.ctx, ast.Store):
                names.add(stmt.id)
            elif isinstance(stmt, ast.pattern):
                if isinstance(stmt, (ast.MatchAs, ast.MatchStar)) and stmt.name:
                    names.add(stmt.name)
                if isinstance(stmt, ast.MatchMapping) and stmt.rest:
                    names.add(stmt.rest)
                stack.extend(ast.iter_child_nodes(stmt))
            elif not isinstance(stmt, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                stack.extend(ast.iter_child_nodes(stmt))
        self.declared_globals[function] = globals_here
        self.locals_by_function[function] = names - excluded
        return self.locals_by_function[function]

    def lambda_value(self, path, node, env):
        """Retain the original expression nodes for diagnostics and bound the cache by syntax."""
        method = self.lambdas.get(node)
        if method is None:
            result = ast.copy_location(ast.Return(value=node.body), node.body)
            method = ast.FunctionDef(name="<lambda>", args=node.args, body=[result],
                                     decorator_list=[], returns=None, type_comment=None)
            if "type_params" in ast.FunctionDef._fields:
                method.type_params = []
            self.lambdas[node] = ast.copy_location(method, node)
        for _, default in self.default_arguments(node.args):
            env[default] = self.expr(path, default, env)
        cell = None
        if self.frame or node.args.defaults or any(node.args.kw_defaults):
            cell = self.close_function(path, method, env, bind=False)
        return Value(fixed=True, targets=((path, method, cell),))

    def close_function(self, path, stmt, env, *, bind=True):
        parent = self.frame[0] if self.frame else None
        if parent:
            self.enclosing[stmt] = parent
        else:
            self.free_names[stmt] = ()
        if stmt not in self.free_names:
            available = self.local_names(parent).union(self.free_names.get(parent, ()))
            used = set()
            for statement in stmt.body:
                for node in ast.walk(statement):
                    self.tick()
                    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                        used.add(node.id)
                    elif isinstance(node, ast.Nonlocal):
                        used.update(node.names)
            # A global declaration in a child applies only to that child.
            local = self.local_names(stmt)
            self.free_names[stmt] = sorted((available & used) - local - self.declared_globals[stmt])
        names = self.free_names[stmt]
        fields = {}
        for name in names:
            # Siblings share a lexical cell. Different outer call sites must
            # never write into each other's captures.
            slot = self.captures.get(name)
            if slot is None or slot.refs[0] not in env:
                slot = self.allocate(env, parent, "binding", {0: env.get(name, UNKNOWN)}, columns=(name,))
                self.captures[name] = slot
            fields[name] = slot
        # Defaults are evaluated once, independently of later lexical writes.
        fields.update((expr, env[expr]) for _, expr in self.default_arguments(stmt.args))
        cell = self.allocate(env, stmt, "closure", fields).refs[0]
        if bind:
            callback = Value(fixed=True, targets=((path, stmt, cell),))
            self.bind_local(env, stmt.name, callback)
        return cell

    def bind_local(self, env, name, value):
        env[name] = value
        slot = self.captures.get(name)
        if slot is not None and slot.refs[0] in env:
            self.write(env, slot, 0, value)

    def open_function(self, local, closure):
        captured = local[closure]
        self.charge(len(captured.fields))
        for key, value in captured.fields.items():
            if isinstance(key, str) and value.refs:
                self.captures[key] = value
                local[key] = self.read(local, value, 0)
            else:
                local[key] = value

    def refresh_bindings(self, env, bindings):
        self.charge(len(bindings))
        for name, slot in bindings.items():
            if slot.refs[0] in env:
                env[name] = self.read(env, slot, 0, env.get(name, UNKNOWN))

    def record_bases(self, path, cls, env):
        """Evaluate each dynamic base once, before executing the class body."""
        for expr in cls.bases:
            base = expr.value if isinstance(expr, ast.Subscript) else expr
            if isinstance(base, ast.Name) and base.id not in env:
                continue
            value = self.expr(path, base, env)
            if isinstance(expr, ast.Subscript):
                offset = self.expr(path, expr.slice, env)
                if not value.refs or not all(r.kind == "class" for r in value.refs):
                    value = self.subscript(env, value, offset, expr)
            if not value.uncertain and len(value.refs) == 1 and value.refs[0].kind == "class":
                resolved = value.refs[0].owner
                if resolved and self.base_values.get(expr) != resolved:
                    self.base_values[expr] = resolved
                    # A preview may already have visited a descendant.
                    self.orders.clear()
