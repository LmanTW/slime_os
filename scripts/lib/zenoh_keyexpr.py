"""Host reference for the Zenoh key expressions a Profile 0 peer may subscribe with.

A peer's subscription may name a set of keys with two kinds of chunk and no other: `*` is exactly one
chunk, and `**` is any number of chunks, none included. A chunk that starts with `@` is verbatim: only an
identical chunk matches it, so neither wildcard matches one. `$*`, a wildcard inside a chunk, a form
that is not canonical, and a wildcard in an expression that holds a verbatim chunk are refused as
`wildcard-keyexpr`. The rules are the Zenoh key-expression RFC and the inclusion tests of
eclipse-zenoh 1.0.0 (`commons/zenoh-keyexpr`), read and not run.

This module owns two things the Rust side must agree with: `includes`, whether one expression covers a
key, and `refusal_class`, the class the decoder gives an expression. `includes` is written twice, as a
walk over chunks and as a regular expression, and `cross_check` requires both to agree over every
expression and key of a small alphabet, so a matcher that is wrong in the same way as its author is
caught by the second form.
"""

from __future__ import annotations

import itertools
import re
from collections.abc import Callable
from functools import lru_cache

WILD = "*"
DOUBLE = "**"
VERBATIM = "@"


class KeyexprError(Exception):
    pass


def verbatim(chunk: str) -> bool:
    return chunk.startswith(VERBATIM)


class Rules:
    """How `includes` reads a chunk. The defaults are the language's; a control flips one."""

    def __init__(self, **changes: bool) -> None:
        self.star_may_be_empty = False
        self.star_takes_many = False
        self.star_matches_verbatim = False
        self.double_needs_one = False
        self.double_takes_one = False
        self.double_matches_verbatim = False
        for name, value in changes.items():
            if not hasattr(self, name):
                raise KeyexprError(f"no such rule: {name}")
            setattr(self, name, value)


def includes(expr: str, key: str, rules: Rules | None = None) -> bool:
    """Whether the keys `expr` names include `key`, which holds no wildcard."""
    rules = rules or Rules()
    chunks, keys = expr.split("/"), key.split("/")

    @lru_cache(maxsize=None)
    def walk(i: int, j: int) -> bool:
        if i == len(chunks):
            return j == len(keys)
        chunk = chunks[i]
        if chunk == DOUBLE:
            if not rules.double_needs_one and walk(i + 1, j):
                return True
            if j == len(keys) or (verbatim(keys[j]) and not rules.double_matches_verbatim):
                return False
            if walk(i + 1, j + 1):
                return True
            return not rules.double_takes_one and walk(i, j + 1)
        if chunk == WILD:
            if rules.star_may_be_empty and walk(i + 1, j):
                return True
            if j == len(keys) or (verbatim(keys[j]) and not rules.star_matches_verbatim):
                return False
            if rules.star_takes_many and walk(i, j + 1):
                return True
            return walk(i + 1, j + 1)
        return j < len(keys) and chunk == keys[j] and walk(i + 1, j + 1)

    return walk(0, 0)


_PLAIN = r"(?!@)[^/]+"


def includes_by_regex(expr: str, key: str) -> bool:
    """The same relation as a regular expression over the key text, written without `includes`."""
    chunks = expr.split("/")
    pattern = ""
    for index, chunk in enumerate(chunks):
        first, last = index == 0, index == len(chunks) - 1
        if chunk == DOUBLE:
            if first and last:
                pattern += rf"(?:{_PLAIN}(?:/{_PLAIN})*)"
            elif first:
                pattern += rf"(?:{_PLAIN}/)*"
            else:
                pattern += rf"(?:/{_PLAIN})*"
            continue
        follows_leading_double = index == 1 and chunks[0] == DOUBLE
        if not first and not follows_leading_double:
            pattern += "/"
        pattern += _PLAIN if chunk == WILD else re.escape(chunk)
    return re.fullmatch(pattern, key) is not None


def refusal_class(expr: str, *, wildcards: bool, key_max: int = 129) -> str | None:
    """The class the decoder gives `expr` as a subscriber's key, or None when it takes it.

    `wildcards` is whether the session's parameters admit a wildcard. Without it every `*` and `$` is
    `wildcard-keyexpr`. The wildcard class is judged before the invalid class, as the decoder does.
    """
    raw = expr.encode()
    if len(raw) > key_max:
        return "over-bound"
    if not raw:
        return "invalid-keyexpr"
    chunks = expr.split("/")
    if "$" in expr:
        return "wildcard-keyexpr"
    if "*" in expr:
        if not wildcards:
            return "wildcard-keyexpr"
        if any("*" in chunk and chunk not in (WILD, DOUBLE) for chunk in chunks):
            return "wildcard-keyexpr"
        if any(a == DOUBLE and b in (WILD, DOUBLE) for a, b in itertools.pairwise(chunks)):
            return "wildcard-keyexpr"
        if any(verbatim(chunk) for chunk in chunks):
            return "wildcard-keyexpr"
    if any(mark in expr for mark in "?#") or expr.startswith("/") or expr.endswith("/") or "//" in expr:
        return "invalid-keyexpr"
    return None


def canonical_expressions(alphabet: tuple[str, ...], depth: int) -> list[str]:
    """Every expression of up to `depth` chunks the decoder takes with wildcards on."""
    found = []
    for size in range(1, depth + 1):
        for chunks in itertools.product((*alphabet, WILD, DOUBLE), repeat=size):
            expr = "/".join(chunks)
            if refusal_class(expr, wildcards=True) is None:
                found.append(expr)
    return found


def keys_of(alphabet: tuple[str, ...], depth: int) -> list[str]:
    return ["/".join(chunks) for size in range(1, depth + 1) for chunks in itertools.product(alphabet, repeat=size)]


def cross_check(matcher: Callable[[str, str], bool] = includes) -> int:
    """`matcher` against the regular-expression form over every small expression and key; returns the pairs."""
    exprs = canonical_expressions(("a", "b"), 4)
    keys = keys_of(("a", "b", "@a"), 4)
    for expr in exprs:
        for key in keys:
            if matcher(expr, key) != includes_by_regex(expr, key):
                raise KeyexprError(f"the matcher says {matcher(expr, key)} for {expr!r} and {key!r}, the regular expression says the opposite")
    return len(exprs) * len(keys)
