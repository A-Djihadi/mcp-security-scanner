"""Shells, launchers and interpreters: what a command line really runs.

Shared by the MCP permission rules (a server's ``command``) and the taint
analysis (the argument list given to ``subprocess``).
"""

from __future__ import annotations

SHELLS = frozenset(
    {
        "sh", "bash", "zsh", "dash", "ash", "ksh", "mksh", "fish", "csh", "tcsh",
        "powershell", "pwsh", "cmd",
    }
)

#: Launchers that run another program: the real command is their first operand.
WRAPPERS = frozenset({"env", "sudo", "doas", "nohup", "stdbuf", "exec", "command"})

#: Interpreters whose flag runs inline code passed on the command line.
INLINE_CODE = {
    "python": {"-c"}, "python3": {"-c"}, "py": {"-c"}, "pypy3": {"-c"},
    "node": {"-e", "--eval", "-p", "--print"}, "bun": {"-e", "--eval"},
    "deno": {"eval"}, "ruby": {"-e"}, "perl": {"-e", "-E"}, "php": {"-r"},
}


def basename(command: str) -> str:
    """Program name without directory, case or ``.exe`` (``C:\\\\Bin\\\\Cmd.EXE`` -> ``cmd``)."""
    base = command.strip().rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    return base.removesuffix(".exe")
