"""Project structural pattern captures without deciding which case executes."""
import ast

from llm_sast.heap import ANY, State, key_of
from llm_sast.values import merge_binding


class Patterns:
    def bind_pattern(self, env, pattern, subject):
        # An OR pattern may bind the same name at several positions. Read
        # every alternative before writing any enclosing lexical cells.
        captures = {}
        for name, value in self.pattern_values(env, pattern, subject):
            captures[name] = merge_binding(captures[name], value) if name in captures else value
        for name, value in captures.items():
            self.bind_local(env, name, value)

    def pattern_values(self, env, pattern, subject):
        self.tick()
        if isinstance(pattern, (ast.MatchAs, ast.MatchStar)):
            if pattern.name:
                yield pattern.name, subject
            if isinstance(pattern, ast.MatchAs) and pattern.pattern:
                yield from self.pattern_values(env, pattern.pattern, subject)
        elif isinstance(pattern, ast.MatchOr):
            for alternative in pattern.patterns:
                yield from self.pattern_values(env, alternative, subject)
        elif isinstance(pattern, ast.MatchSequence):
            items = pattern.patterns
            concrete = subject.refs and not (subject.uncertain or subject.external or subject.output)
            sequence = concrete and all(r.kind in {"list", "record"} for r in subject.refs)
            if sequence and all(r.kind == "record" or env[r].length is not None for r in subject.refs):
                parts = self.sequence_parts(env, items, subject, ast.MatchStar)
            else:
                # An opaque sequence might yield any of its contents. Even
                # then a starred capture has its own shallow list.
                element = self.read(env, subject, ANY) if sequence else subject
                parts = [self.allocate(env, item, "list", {ANY: element})
                         if isinstance(item, ast.MatchStar) else element for item in items]
            for child, value in zip(items, parts, strict=True):
                yield from self.pattern_values(env, child, value)
        elif isinstance(pattern, ast.MatchMapping):
            known = self.plain_mapping(subject) and not (
                subject.namespace or subject.external or subject.output)
            keys = [key_of(node) for node in pattern.keys]
            for key, child in zip(keys, pattern.patterns, strict=True):
                value = self.read(env, subject, key) if known else subject
                yield from self.pattern_values(env, child, value)
            if pattern.rest:
                state = (self.snapshot(env, subject) if known else
                         State({ANY: subject}, key_data=subject))
                removed = frozenset(k for k in keys if k is not ANY)
                fields = {k: v for k, v in state.fields.items() if k not in removed}
                masked = state.masked | removed if ANY in fields else state.masked
                remainder = State(fields, optional=state.optional - removed,
                                  masked=masked, key_data=state.key_data)
                yield pattern.rest, self.allocate(env, pattern, "dict", remainder)
        elif isinstance(pattern, ast.MatchClass):
            # Descriptors and __match_args__ can be dynamic.
            for child in (*pattern.patterns, *pattern.kwd_patterns):
                yield from self.pattern_values(env, child, subject)
