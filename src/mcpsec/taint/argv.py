"""Does an argument list let tainted input choose the code that runs? (ADR-0012)

``subprocess.run(["git", "clone", url])`` starts no shell: ``url`` can at worst
be read as an option by ``git``. ``["bash", "-c", url]`` or ``[url, "-v"]`` run
whatever the input says. This module tells the two apart.
"""

from __future__ import annotations

import re
from typing import NamedTuple

from ..programs import INLINE_CODE, SHELLS, WRAPPERS, basename


class Arg(NamedTuple):
    """One element of an argument list."""

    text: str | None  # the literal value, None when it is not a literal
    tainted: bool


Argv = tuple[Arg, ...]

# These join the words that follow and hand them to a shell: ``ssh host words...``.
_JOINS_WORDS = frozenset({"ssh", "cmd", "powershell", "pwsh"})
_SHELL_LIKE = SHELLS | _JOINS_WORDS
# ``-o pipefail``, ``-eo pipefail``: options of a shell followed by their value.
_VALUE_OPTION = re.compile(r"[-+][A-Za-z]*[oO]|--rcfile|--init-file")
# ``npx``, ``uvx`` and ``bunx`` download and run the package they are given.
_LAUNCHERS = WRAPPERS | {
    "timeout", "nice", "ionice", "setsid", "xargs", "time", "npx", "uvx", "bunx",
}
# More programs whose first operand, or the value of these flags, is code.
_SCRIPTED = {
    "awk": {"-e", "--source"}, "gawk": {"-e", "--source"}, "mawk": {"-e"}, "nawk": {"-e"},
    "sed": {"-e", "--expression"}, "osascript": {"-e"}, "lua": {"-e"}, "rscript": {"-e"},
}
# ``find . -exec <program>``
_EXEC_FLAGS = frozenset({"-exec", "-execdir", "-ok", "-okdir"})
_DURATION = re.compile(r"\d+(\.\d+)?[smhd]?")
# Used when the program itself is not a literal, e.g. ``[sys.executable, "-c", x]``.
_COMMON_INLINE_FLAGS = frozenset({"-c", "/c", "-e", "--eval"})


def runs_tainted_code(argv: Argv) -> bool:
    """True when tainted input picks the program, or is code for a shell/interpreter."""
    rest = list(argv)
    while rest:
        head = rest.pop(0)
        if head.tainted:
            return True
        if head.text is None:
            return _inline_code(rest, _COMMON_INLINE_FLAGS) or _nested_shell(rest)
        base = basename(head.text)
        if base in _LAUNCHERS:
            while rest and not rest[0].tainted and _is_launcher_option(rest[0].text):
                rest.pop(0)
            continue
        if base in _SHELL_LIKE:
            return _shell_runs(base, rest)
        flags = _interpreter_flags(base)
        if flags is not None:
            return _inline_code(rest, flags) or _script_is_tainted(rest)
        return _nested_shell(rest)
    return False


def _any_tainted(args: list[Arg]) -> bool:
    return any(arg.tainted for arg in args)


def _interpreter_flags(base: str) -> set[str] | None:
    table = INLINE_CODE | _SCRIPTED
    return table.get(base) or table.get(base.rstrip("0123456789."))


def _is_launcher_option(text: str | None) -> bool:
    return text is not None and (
        text.startswith("-") or "=" in text or _DURATION.fullmatch(text) is not None
    )


def _shell_runs(base: str, args: list[Arg]) -> bool:
    """``sh -c <code> words``, ``sh <script> words``: the words are only parameters."""
    if base in _JOINS_WORDS:
        return _any_tainted(args)
    skip = False
    for i, arg in enumerate(args):
        if arg.tainted:
            return True
        if skip:
            skip = False
        elif arg.text is None:
            return _any_tainted(args[i + 1 :])  # it may be ``-c``
        elif _VALUE_OPTION.fullmatch(arg.text):
            skip = True
        elif not arg.text.startswith(("-", "+")):
            # The code or the script. ``-c`` after a script is a word like any other.
            return False
    return False


def _inline_code(args: list[Arg], flags: set[str] | frozenset[str]) -> bool:
    """Tainted code after an inline-code flag. What follows the code is not code."""
    is_code = False
    for i, arg in enumerate(args):
        if is_code:
            if arg.tainted:
                return True
            is_code = False
        elif arg.text in flags:
            if arg.text == "/c":  # cmd.exe joins the words
                return _any_tainted(args[i + 1 :])
            is_code = True
        elif arg.text is None or not arg.text.startswith("-"):
            return False
    return False


def _script_is_tainted(args: list[Arg]) -> bool:
    """The first operand of an interpreter is the script it runs."""
    for arg in args:
        if arg.tainted:
            return True
        if arg.text is None or not arg.text.startswith("-"):
            return False
    return False


def _nested_shell(args: list[Arg]) -> bool:
    """``docker exec box sh -c <tainted>``: a shell started by another program."""
    for i, arg in enumerate(args[:-1]):
        if arg.text is None:
            continue
        if arg.text in _EXEC_FLAGS and args[i + 1].tainted:
            return True
        base, following = basename(arg.text), args[i + 1].text or ""
        if base in SHELLS and following.startswith(("-", "/")):
            return _shell_runs(base, args[i + 1 :])
        flags = _interpreter_flags(base)
        if flags is not None and following in flags:
            return _inline_code(args[i + 1 :], flags)
    return False
