"""Immutable evidence and abstract references shared by control-flow states."""
from dataclasses import dataclass, replace

from llm_sast.control import LimitReached

MAX_NAMES = 32
MAX_NAME_LENGTH = 128

Trace = tuple[tuple[str, int], ...]


@dataclass(frozen=True, slots=True)
class Value:
    external: Trace = ()
    trusted: Trace = ()
    output: Trace = ()
    fixed: bool = False
    providers: frozenset[str] = frozenset()
    proof: tuple = ()
    screened: bool = False
    indirect: bool = False
    refs: tuple = ()
    uncertain: bool = False
    instruction_role: bool = False
    targets: tuple = ()
    selectors: tuple[str, ...] = ()
    exact_names: bool = False
    namespace: bool = False

    def without_names(self):
        if self.proof and self.proof[0] in {"integer", "boolean", "none"}:
            return replace(self, proof=())
        if not self.selectors:
            return self
        return replace(self, selectors=(), exact_names=False)

    def at(self, path, line):
        if not (self.external or self.trusted or self.output):
            return self
        step = (path, line)

        def extend(trace):
            if not trace or trace[-1] == step:
                return trace
            return (*trace[:63], step)
        if all(not trace or trace[-1] == step for trace in (self.external, self.trusted, self.output)):
            return self
        return Value(extend(self.external), extend(self.trusted), extend(self.output),
                     self.fixed, self.providers, self.proof, self.screened, self.indirect,
                     self.refs, self.uncertain, self.instruction_role, self.targets, self.selectors,
                     self.exact_names, self.namespace)


UNKNOWN = Value()
FIXED = Value(fixed=True)


def join(values):
    """Keep a witness for each possible origin. Every path must agree on fixedness."""
    external = trusted = output = ()
    fixed = screened = exact_names = namespace = True
    indirect = False
    providers = frozenset()
    refs = targets = selectors = ()
    uncertain = role = False
    seen = False
    for value in values:
        role |= value.instruction_role
        namespace &= value.namespace
        exact_names &= value.exact_names
        if value.selectors and selectors != value.selectors:
            selectors = (tuple(dict.fromkeys((*selectors, *value.selectors)))
                         if selectors else value.selectors)
            if len(selectors) > MAX_NAMES:
                # Widen the key, never discard evidence or stop a large literal.
                selectors = selectors[:MAX_NAMES]
                exact_names = False
        if value.targets:
            uncertain |= value.uncertain or (seen and not targets)
            targets = tuple(dict.fromkeys((*targets, *value.targets)))
            if len(targets) > 32:
                raise LimitReached
        elif targets:
            uncertain = True
        if value.refs:
            uncertain |= value.uncertain or (seen and not refs)
            refs = tuple(dict.fromkeys((*refs, *value.refs)))
            if len(refs) > 32:
                raise LimitReached
        elif refs:
            uncertain = True
        seen = True
        if value.external and (not external or (screened and not value.screened)):
            external, indirect = value.external, value.indirect
        trusted = trusted or value.trusted
        output = output or value.output
        fixed &= value.fixed
        if value.external and not value.screened:
            screened = False
        if value.providers:
            providers |= value.providers
    if not (external or trusted or output or providers or refs or role or targets or selectors):
        return FIXED if fixed else UNKNOWN
    return Value(external, trusted, output, fixed, providers,
                 screened=bool(external) and screened, indirect=indirect, refs=refs,
                 uncertain=uncertain, instruction_role=role, targets=targets, selectors=selectors,
                 exact_names=exact_names, namespace=namespace)


def merge_binding(left, right):
    if left == right:
        return left
    combined = join((left, right))
    if left.proof and left.proof == right.proof:
        return replace(combined, proof=left.proof)
    return combined


def literal_string(text):
    if len(text) > MAX_NAME_LENGTH:
        return FIXED
    return Value(fixed=True, selectors=(text,), exact_names=True,
                 instruction_role=text in {"system", "developer"})


def sum_value(left, right):
    """A string sum has product semantics, unlike alternative paths."""
    if left.exact_names and right.exact_names and len(left.selectors) * len(right.selectors) <= MAX_NAMES:
        if len(left.selectors) == len(right.selectors) == 1:
            return literal_string(left.selectors[0] + right.selectors[0])
        return join(literal_string(a + b) for a in left.selectors for b in right.selectors)
    return join((left, right)).without_names()
