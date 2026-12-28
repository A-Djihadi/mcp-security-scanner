"""Python source parser: one ``python_source`` target per ``.py`` file.

The parser reads the file text (so rules stay pure) and emits a target whose
payload carries the raw ``source`` string for the taint analyzer, and the number
of MCP tool handlers recognized in it. A file that Python itself could not
compile raises ``ParseError``: the rules would see nothing in it.
"""

from __future__ import annotations

import ast
import tokenize
from pathlib import Path

from ..errors import ParseError
from ..model import SourceLocation, Target, TargetKind
from ..taint import count_tool_handlers
from ._common import normalize_path


class PythonSourceParser:
    """Parse a ``.py`` file into a single ``python_source`` target."""

    def parse(self, path: Path) -> list[Target]:
        try:
            with tokenize.open(path) as file:  # honours the BOM and the coding line
                text = file.read()
            tools = count_tool_handlers(ast.parse(text))
        except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
            raise ParseError(f"not readable as Python: {exc}") from exc
        location = SourceLocation(path=normalize_path(path), start_line=1, start_column=1)
        return [
            Target(
                kind=TargetKind.PYTHON_SOURCE,
                name=normalize_path(path),
                location=location,
                payload={"source": text, "tools": tools},
            )
        ]
