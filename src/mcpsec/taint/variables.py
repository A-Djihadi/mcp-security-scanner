"""The variables of the function being read, and what each branch does to them.

A branch works on the same table as the code before it and is then undone, so it
costs what it changes, not what the function holds.
"""

from __future__ import annotations

from .values import Value, join

Env = dict[str, Value]


class Variables:
    def __init__(self, values: Env) -> None:
        self.now = values
        self.written: list[str] = []  # every name given a value, in order
        self._before: list[dict[str, Value | None]] = []  # one per open branch

    def get(self, name: str) -> Value | None:
        return self.now.get(name)

    def set(self, name: str, value: Value | None) -> None:
        """Give ``name`` a value. None: it is not a variable any more."""
        if self._before:
            self._before[-1].setdefault(name, self.now.get(name))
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
        changes = self.changes()
        for name, value in self._before.pop().items():
            self._put(name, value)
        return changes

    def changes(self) -> Env:
        """What the current branch changed so far."""
        return {name: self.now[name] for name in self._before[-1] if name in self.now}

    def merge(self, ends: list[Env]) -> None:
        """Continue with what any of the paths leaves behind, given their changes."""
        merged: Env = {}
        paths: dict[str, int] = {}
        for changes in ends:
            for name, value in changes.items():
                merged[name] = join(merged[name], value) if name in merged else value
                paths[name] = paths.get(name, 0) + 1
        for name, value in merged.items():
            before = self.now.get(name)
            if before is not None and paths[name] < len(ends):  # a path left it alone
                value = join(before, value)
            self.set(name, value)


class Exits:
    """What the ``break`` and ``continue`` of one loop leave behind, joined."""

    def __init__(self, variables: Variables) -> None:
        self.changes: Env = {}
        self._variables = variables
        self._seen = len(variables.written)

    def add(self) -> None:
        """The loop is left here. A name not written since the last time is known."""
        written, now = self._variables.written, self._variables.now
        for name in dict.fromkeys(written[self._seen :]):
            if name in now:
                self.changes[name] = join(self.changes.get(name, now[name]), now[name])
        self._seen = len(written)
