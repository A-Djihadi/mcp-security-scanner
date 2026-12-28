"""Exception types shared across mcpsec."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any


class McpsecError(Exception):
    """Base class for all mcpsec errors."""


class ParseError(McpsecError):
    """A file could not be parsed into targets (malformed or unreadable input).

    The scan goes on, names the file in the report and exits with code 2.
    ``targets`` holds what could still be read, so that breaking one part of a
    file on purpose does not hide the rest from the rules.
    """

    def __init__(self, message: str, targets: Sequence[Any] = ()) -> None:
        super().__init__(message)
        self.targets = list(targets)
