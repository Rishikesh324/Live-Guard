"""Local context protocols. Keep the saved exit and the entered value separate."""
import ast

from llm_sast.dispatch import opaque_body
from llm_sast.heap import Site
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
        entry, exit_name = ("__aenter__", "__aexit__") if asynchronous else ("__enter__", "__exit__")
        # Protocol lookup bypasses instance properties. Capture both methods
        # before entry can replace class attributes or rebind the receiver.
        target = self.bindings(manager, entry, env)
        cleanup = self.bindings(manager, exit_name, env)
        entered = manager
        if target.targets:
            result = self.manager_call(env, item, target, [])
            if self.halted is item:
                return False
            if target.uncertain or any(opaque_body(f) for _, f, _ in target.targets):
                entered = join((manager, result))
            else:
                entered = result
        env[item] = cleanup
        if item.optional_vars:
            env[item.optional_vars] = entered.at(path, item.context_expr.lineno)
        return True

    def exit_manager(self, item, env, edges, send):
        target = env.pop(item, UNKNOWN)
        failure = len(edges) == 2
        args = [UNKNOWN, env.get("$raised", UNKNOWN), UNKNOWN] if failure else [FIXED] * 3
        self.manager_call(env, item, target, args)
        if self.halted is item:
            return
        if not failure:
            send(edges[0], env)
            return
        # A speculative implicit failure alone is insufficient evidence that
        # an unresolved external manager resumes after a terminal body.
        decision = suppresses(target) if target.targets or "$raised" in env else False
        if decision is not False:
            resumed = self.fork(env) if decision is None else env
            resumed.pop("$raised", None)
            send(edges[1], resumed)
        if decision is not True:
            send(edges[0], env)
