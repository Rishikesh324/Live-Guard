"""Local context protocols. Keep the saved exit and the entered value separate."""
import ast

from llm_sast.dispatch import opaque_body
from llm_sast.control import LimitReached
from llm_sast.heap import ANY, Site, State
from llm_sast.utils import get_attribute_chain
from llm_sast.values import FIXED, UNKNOWN, Value, join


def suppresses(target):
    """Accept a definite suppression decision only for a simple literal return."""
    if target.uncertain or len(target.targets) != 1:
        return None
    method = target.targets[0][1]
    if not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)) or method.decorator_list or opaque_body(method):
        return None
    statements = method.body
    if not all(isinstance(s, (ast.Pass, ast.Assign, ast.AnnAssign, ast.Expr)) for s in statements[:-1]):
        return None
    last = statements[-1]
    if isinstance(last, ast.Return):
        if last.value is None:
            return False
        if isinstance(last.value, ast.Constant):
            return bool(last.value.value)
    if isinstance(last, (ast.Pass, ast.Assign, ast.AnnAssign, ast.Expr)):
        return False
    return None


class Managers:
    def manager_call(self, env, item, target, args):
        if not target.targets:
            return UNKNOWN
        if not target.uncertain and len(target.targets) == 1:
            path, method, receiver = target.targets[0]
            if isinstance(receiver, Site) and receiver.kind == "object":
                return self.invoke(path, method, [Value(refs=(receiver,), fixed=True), *args], {},
                                   env, item, direct=True)
        return self.dispatch(target, args, {}, env, item)

    def enter_manager(self, path, item, env, asynchronous):
        manager = self.expr(path, item.context_expr, env)
        if self.halted is item.context_expr:
            return False
        entered, cleanup = self.prepare_manager(env, item, manager, asynchronous)
        if self.halted is item:
            return False
        env[item] = cleanup
        if item.optional_vars:
            env[item.optional_vars] = entered.at(path, item.context_expr.lineno)
        return True

    def prepare_manager(self, env, item, manager, asynchronous):
        if len(manager.refs) == 1 and not manager.uncertain:
            ref = manager.refs[0]
            if ref.kind == "exit_stack":
                return manager, manager
            if ref.kind == "context_adapter":
                return self.read(env, manager, 0), manager
        entry, exit_name = ("__aenter__", "__aexit__") if asynchronous else ("__enter__", "__exit__")
        # Protocol lookup bypasses instance properties. Capture both methods
        # before entry can replace class attributes or rebind the receiver.
        target = self.bindings(manager, entry, env)
        cleanup = self.bindings(manager, exit_name, env)
        entered = manager
        if target.targets:
            result = self.manager_call(env, item, target, [])
            if target.uncertain or any(opaque_body(f) for _, f, _ in target.targets):
                entered = join((manager, result))
            else:
                entered = result
        return entered, cleanup

    def exit_manager(self, item, env, edges, send):
        target = env.pop(item, UNKNOWN)
        failure = len(edges) == 2
        args = [UNKNOWN, env.get("$raised", UNKNOWN), UNKNOWN] if failure else [FIXED] * 3
        decision = self.finish_manager(env, item, target, args)
        if self.halted is item:
            return
        if not failure:
            send(edges[0], env)
            return
        # A speculative implicit failure alone is insufficient evidence that
        # an unresolved external manager resumes after a terminal body.
        if decision is None and not target.targets and not target.refs and "$raised" not in env:
            decision = False
        if decision is not False:
            resumed = self.fork(env) if decision is None else env
            resumed.pop("$raised", None)
            send(edges[1], resumed)
        if decision is not True:
            send(edges[0], env)

    def finish_manager(self, env, item, target, args, depth=0):
        if depth >= 8:
            raise LimitReached
        if len(target.refs) == 1:
            ref = target.refs[0]
            if ref.kind == "context_adapter":
                method = ref.columns[0]
                if method:
                    resource = self.read(env, target, 0)
                    close = self.method_value(env, resource, method)
                    self.manager_call(env, item, close, [])
                return False
            if ref.kind == "exit_stack":
                return self.drain_stack(env, item, ref, args, depth)
        self.manager_call(env, item, target, args)
        return suppresses(target)

    def resource_call(self, path, node, env, receiver, method, qualified, args, keywords):
        """Use only unshadowed contextlib imports and recognized stack identities."""
        root = get_attribute_chain(node.func).partition(".")[0]
        if root in self.aliases[path] and "contextlib" not in self.modules:
            if qualified in {"contextlib.ExitStack", "contextlib.AsyncExitStack"} and not args and not keywords:
                return self.allocate(env, node, "exit_stack", {}, length=0)
            closers = {"contextlib.closing": "close", "contextlib.aclosing": "aclose",
                       "contextlib.nullcontext": ""}
            if qualified in closers and not any(isinstance(a, ast.Starred) for a in node.args):
                closer = closers[qualified]
                if len(args) == 1 and not keywords:
                    resource = args[0]
                elif not closer and not args and keywords.keys() <= {"enter_result"}:
                    resource = keywords.get("enter_result", FIXED)
                else:
                    return None
                return self.allocate(env, node, "context_adapter", {0: resource}, columns=(closer,))
        if receiver.uncertain or len(receiver.refs) != 1 or receiver.refs[0].kind != "exit_stack":
            return None
        ref = receiver.refs[0]
        if method in {"close", "aclose", "pop_all"} and not args and not keywords:
            if method == "pop_all":
                pending = env[ref]
                if not pending.summary:
                    env[ref] = State({}, 0)
                return self.allocate(env, node, "exit_stack", pending)
            self.drain_stack(env, node, ref, [FIXED] * 3, 0)
            return FIXED
        if not args or any(isinstance(a, ast.Starred) for a in node.args):
            return None
        if method in {"enter_context", "enter_async_context"} and len(args) == 1 and not keywords:
            result, target = self.prepare_manager(env, node, args[0], method == "enter_async_context")
            if self.halted is node:
                return UNKNOWN
            entry = self.allocate(env, node, "registered_exit", {0: target})
        elif method in {"callback", "push_async_callback"} and None not in keywords:
            result = args[0]
            fields = {**dict(enumerate(args)), **keywords}
            entry = self.allocate(env, node, "registered_call", fields)
        else:
            return None
        self.write(env, receiver, ANY, entry, append=True)
        return result

    def drain_stack(self, env, node, ref, args, depth):
        """Pop before invoking. Retain both branches for optional registrations."""
        pending = env[ref]
        self.charge(len(pending.fields))
        if not pending.summary:
            env[ref] = State({}, 0)
        decision = False
        # An unknown tail is appended after a branch joins unequal lengths.
        keys = sorted(pending.fields, key=lambda k: (k is ANY, k), reverse=True)
        for key in keys:
            entries = pending.fields[key]
            optional = (key is ANY or key in pending.optional or pending.summary
                        or entries.uncertain or len(entries.refs) != 1)
            merged = env if optional else None
            for entry in entries.refs:
                # Alternative registrations at one index are mutually exclusive.
                local = self.fork(env) if optional else env
                fields = local[entry].fields
                self.charge(len(fields))
                target = fields.get(0, UNKNOWN)
                if entry.kind == "registered_exit":
                    suppressed = self.finish_manager(local, node, target, args, depth + 1)
                    if suppressed is True and not optional:
                        decision = True
                        args = [FIXED] * 3
                    elif suppressed is not False and decision is not True:
                        decision = None
                elif entry.kind == "registered_call":
                    if not target.targets and target.refs:
                        target = self.bindings(target, "__call__", local)
                    if target.targets:
                        supplied = [fields[i] for i in sorted(k for k in fields if type(k) is int and k > 0)]
                        named = {k: v for k, v in fields.items() if isinstance(k, str)}
                        self.dispatch(target, supplied, named, local, entry.node)
                if optional:
                    merged = self.merge_env(merged, local)
            if optional and merged is not env:
                env.clear()
                env.update(merged)
        return decision
