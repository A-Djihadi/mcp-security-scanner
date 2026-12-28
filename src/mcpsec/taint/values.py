"""What the analysis knows about one value: which dangers it carries, and its shape.

A mask of bits, so that merging two values is an ``or`` and every fixed point
terminates. ``argvs`` lists the argument lists the value may be, None when it is
not known to be a list. ``model`` is the pydantic model of the file that a tainted
value is an instance of, or a list of.
"""

from __future__ import annotations

from itertools import product
from typing import NamedTuple

from .argv import Arg, Argv

# One bit per danger: a protection removes its own bit only (ADR-0013).
SHELL, SQL, CODE = 1, 2, 4
#: Taint that is there whatever the function is called with.
OWN = SHELL | SQL | CODE
_PARAM_SHIFT = 3
#: Taint that comes from a parameter of the function being analyzed.
FROM_PARAM = OWN << _PARAM_SHIFT
TAINT = OWN | FROM_PARAM

# Facts that are not dangers.
BUILT = 64  # a query built by SQLAlchemy: its methods bind their arguments
DATABASE = 128  # comes from a database module
SQL_TEXT = 256  # contains a literal that reads as SQL
TABLE = 512  # a dict: looking a key up does not return the key

#: Bounds on the argument lists tracked for one value. Beyond them the value is
#: unknown, so hostile code cannot make the analysis explode.
_MAX_ARGVS = 16
_MAX_ARGS = 256

#: A list about which nothing is known: the worst is assumed.
UNKNOWN: frozenset[Argv] = frozenset({(Arg(None, True),)})


class Value(NamedTuple):
    mask: int = 0
    argvs: frozenset[Argv] | None = None
    model: str | None = None


CLEAN = Value()
SOURCE = Value(OWN)


def carries(mask: int, danger: int) -> bool:
    return bool(mask & (danger | danger << _PARAM_SHIFT))


def without(mask: int, dangers: int) -> int:
    return mask & ~(dangers | dangers << _PARAM_SHIFT)


def as_param(value: Value) -> Value:
    """``value`` once it is a parameter of the function it is given to."""
    taint = (value.mask | value.mask >> _PARAM_SHIFT) & OWN
    return value._replace(mask=value.mask & ~TAINT | taint << _PARAM_SHIFT)


def as_own(value: Value) -> Value:
    """``value`` seen from an inner function: no longer one of its parameters."""
    taint = (value.mask | value.mask >> _PARAM_SHIFT) & OWN
    return value._replace(mask=value.mask & ~TAINT | taint)


def join(a: Value, b: Value) -> Value:
    """Either ``a`` or ``b``: what two branches leave behind."""
    if a is b or a == b:
        return a
    if a.argvs is None or b.argvs is None:
        argvs = b.argvs if a.argvs is None else a.argvs
        other = a if a.argvs is None else b
        if argvs is not None and carries(other.mask, SHELL):
            argvs = UNKNOWN
    elif UNKNOWN <= a.argvs or UNKNOWN <= b.argvs:
        argvs = UNKNOWN
    else:
        argvs = a.argvs | b.argvs
        if len(argvs) > _MAX_ARGVS:
            argvs = UNKNOWN
    if a.model == b.model or not b.mask & TAINT:
        model = a.model
    else:
        model = None if a.mask & TAINT else b.model
    return Value(a.mask | b.mask, argvs, model)


def as_list(value: Value) -> frozenset[Argv]:
    """The argument lists of ``value``; one opaque element when it is not a list."""
    if value.argvs is not None:
        return value.argvs
    return frozenset({(Arg(None, carries(value.mask, SHELL)),)})


def concat(parts: list[frozenset[Argv]]) -> frozenset[Argv]:
    total: frozenset[Argv] = frozenset({()})
    for part in parts:
        total = frozenset(left + right for left, right in product(total, part))
        if len(total) > _MAX_ARGVS or any(len(argv) > _MAX_ARGS for argv in total):
            return UNKNOWN
    return total
