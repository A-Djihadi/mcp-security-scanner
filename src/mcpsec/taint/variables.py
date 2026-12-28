"""The variables of the function being read, and what each branch does to them.

A branch works on the same table as the code before it and is then undone, so it
costs what it changes, not what the function holds.

A block that an exception may interrupt is watched: every value given to a variable
on the way is kept, because the block may stop right after any of them.
"""

from __future__ import annotations

from collections.abc import Callable, Container

from .values import CLEAN, TAINT, Value, join

Env = dict[str, Value]


class Variables:
    """``unwritten`` tells what a name is worth as long as nothing is written to it."""

    def __init__(self, values: Env, unwritten: Callable[[str], Value | None]) -> None:
        self.now = values
        self.fields: dict[str, dict[str, None]] = {}  # ``a.b``, ``a.b.c`` written so far, by ``a``
        self._unwritten = unwritten
        self.left: Env = {}  # what inner functions may give a variable, at any time
        self.written: list[str] = []  # every name given a value, in order
        self._before: list[dict[str, Value | None]] = []  # one per open branch
        self._watched: list[Env] = []  # every value given, joined; one per open watch

    def get(self, name: str) -> Value | None:
        return self.now.get(name)

    def set(self, name: str, value: Value | None) -> None:
        """Give ``name`` a value. None: it is not a variable any more."""
        if self.left and value is not None:
            value = join(value, self.left.get(name, CLEAN))
            if "." in name:  # the object that has this field may be another one
                owner = self.left.get(name.partition(".")[0], CLEAN)
                value = join(value, Value(owner.mask & TAINT))
        if self._before:
            self._before[-1].setdefault(name, self.now.get(name))
        if self._watched and value is not None:
            _add(self._watched[-1], name, value)
        if "." in name:
            self.fields.setdefault(name.partition(".")[0], {})[name] = None
        self._put(name, value)

    def _put(self, name: str, value: Value | None) -> None:
        self.written.append(name)
        if value is None:
            self.now.pop(name, None)
        else:
            self.now[name] = value

    def enter(self) -> None:
        """Start a branch."""
        self._before.append({})

    def leave(self) -> Env:
        """Undo the current branch. Returns the variables it had changed."""
        before = self._before.pop()
        changes = {name: self.now[name] for name in before if name in self.now}
        for name, value in before.items():
            self._put(name, value)
        return changes

    def watch(self) -> None:
        """Start to keep every value given to a variable."""
        self._watched.append({})

    def unwatch(self, local: Container[str] = ()) -> Env:
        """Every value given since the matching ``watch``, joined for each variable.

        The watch around this one learns them too, except the ``local`` names.
        """
        seen = self._watched.pop()
        if self._watched:
            for name, value in seen.items():
                if name not in local:
                    _add(self._watched[-1], name, value)
        return seen

    def merge(self, ends: list[Env]) -> None:
        """Continue with what any of the paths leaves behind, given their changes."""
        merged: Env = {}
        paths: dict[str, int] = {}
        for changes in ends:
            for name, value in changes.items():
                _add(merged, name, value)
                paths[name] = paths.get(name, 0) + 1
        # An object before its fields: what an unwritten field is worth depends on it.
        for name in sorted(merged, key=_depth) if self.fields else merged:
            value = merged[name]
            if paths[name] < len(ends):  # a path left it alone
                before = self.now.get(name)
                if before is None:
                    before = self._unwritten(name)
                if before is not None:
                    value = join(before, value)
            self.set(name, value)


def _depth(name: str) -> int:
    return name.count(".")


def _add(known: Env, name: str, value: Value) -> None:
    known[name] = join(known[name], value) if name in known else value


class Exits:
    """What the ``break`` and ``continue`` of one loop leave behind, joined."""

    def __init__(self, variables: Variables) -> None:
        self.changes: Env = {}
        self.count = 0
        self._variables = variables
        self._seen = len(variables.written)

    def add(self) -> None:
        """The loop is left here. A name not written since the last time is known."""
        self.count += 1
        written, now = self._variables.written, self._variables.now
        for name in dict.fromkeys(written[self._seen :]):
            if name in now:
                _add(self.changes, name, now[name])
        self._seen = len(written)

    def through(self, changes: Env) -> None:
        """A ``finally`` that makes these ``changes`` runs on the way out."""
        for name, value in changes.items():
            _add(self.changes, name, value)
