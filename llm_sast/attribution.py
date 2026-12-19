"""Optional call-site evidence for a request. Never changes reachability."""
import ast
from dataclasses import dataclass

MAX_VISITS = 128


@dataclass(frozen=True, slots=True)
class Boundary:
    path: str
    line: int
    column: int
    prefix: int

    def extend(self, trace):
        step = self.path, self.line
        # Keep the origin and final request even at the evidence limit.
        if step in trace or len(trace) >= 64 or self.prefix >= len(trace):
            return trace
        return (*trace[:self.prefix], step, *trace[self.prefix:])


def arguments(site, args, named):
    """Align only explicit syntax, including bound receivers and indexed keys."""
    if isinstance(site, ast.Subscript) and len(args) in (2, 3):
        yield site.value, args[0]
        yield site.slice, args[1]
        if len(args) == 3:
            yield None, args[2]
    if not isinstance(site, ast.Call):
        return
    extra = len(args) - len(site.args)
    if (extra not in (0, 1) or any(isinstance(a, ast.Starred) for a in site.args)
            or any(k.arg is None or k.arg not in named for k in site.keywords)):
        return
    if extra:
        yield site.func.value if isinstance(site.func, ast.Attribute) else site.func, args[0]
    yield from zip(site.args, args[extra:])
    for kw in site.keywords:
        yield kw.value, named[kw.arg]


def boundary(frames, trace):
    """Find the outermost unique argument containing a prefix of the same witness.

    Read pre-call, copy-on-write states only. A separate small budget prevents
    optional diagnostics from consuming the analyzer's reachability budget.
    """
    if not trace:
        return None
    remaining = MAX_VISITS
    for path, site, env, args, named in frames:
        if env is None or len(args) + len(named) > remaining:
            return None
        if isinstance(site, ast.Call) and len(site.args) + len(site.keywords) > remaining:
            return None
        match = None
        for expr, value in arguments(site, args, named):
            seen = set()
            stack = [value]
            prefix = 0
            while stack:
                current = stack.pop()
                remaining -= 1
                if remaining < 0:
                    return None
                origin = current.external
                if origin and trace[:len(origin)] == origin:
                    prefix = max(prefix, len(origin))
                for ref in current.refs:
                    if ref in seen:
                        continue
                    seen.add(ref)
                    state = env.get(ref)
                    if state is None or len(stack) + len(state.fields) + 1 > remaining:
                        return None
                    stack.extend(state.fields.values())
                    stack.append(state.key_data)
            if prefix:
                if match or expr is None:
                    return None
                match = Boundary(path, expr.lineno, expr.col_offset, prefix)
        if match:
            return match
    return None
