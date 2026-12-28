"""File discovery.

Discovers every supported input format under a scan root. T5 added the Hermes
skill layout (``profiles/*/skills/*/SKILL.md``); the CLI (T10) walks all
supported filenames recursively and maps each to its parser. T22 adds ``*.py``
source files for the taint/flow analysis, and therefore also excludes
never-source directories (vendored dependencies and caches) so a Python server
tree does not scan its own ``.venv``. Code that no parser reads is returned too, by
language, so that the report can say what was left out.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path, PurePosixPath

_SUPPORTED_NAMES = frozenset(
    {
        "mcp.json",
        ".mcp.json",
        "claude_desktop_config.json",
        "package.json",
        "requirements.txt",
        "pyproject.toml",
        "SKILL.md",
        "smithery.yaml",
        "server.json",
    }
)

_SUPPORTED_LOWER = frozenset(name.lower() for name in _SUPPORTED_NAMES)

_PYTHON_SUFFIX = ".py"

# Languages by file suffix, for code that is present but that no rule reads.
_LANGUAGES = {
    ".py": "Python", ".pyw": "Python", ".pyx": "Cython", ".ipynb": "Jupyter notebook",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".mts": "TypeScript", ".cts": "TypeScript",
    ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".vue": "Vue", ".svelte": "Svelte",
    ".go": "Go", ".rs": "Rust", ".php": "PHP", ".cs": "C#", ".java": "Java", ".kt": "Kotlin",
    ".rb": "Ruby", ".swift": "Swift", ".scala": "Scala", ".dart": "Dart", ".lua": "Lua",
    ".ex": "Elixir", ".exs": "Elixir", ".c": "C", ".h": "C", ".cc": "C++", ".cpp": "C++",
    ".hpp": "C++", ".sh": "Shell", ".bash": "Shell", ".zsh": "Shell", ".ps1": "PowerShell",
    ".bat": "Batch", ".cmd": "Batch",
}

# Build output is not scanned, but code found there is reported as not analyzed:
# it is sometimes the only copy of a server.
_BUILD_DIRS = frozenset({"dist", "build"})

# Directories that are never part of an MCP server's own source tree. Keeping
# these out of discovery prevents scanning vendored dependencies and caches.
_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        ".tox",
        ".nox",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".egg-info",
        "node_modules",
    }
)


def discover_skill_files(root: Path) -> list[Path]:
    """Find ``SKILL.md`` files under the Hermes ``profiles/*/skills/*/`` layout.

    Results are sorted for determinism.
    """
    return sorted(root.glob("profiles/*/skills/*/SKILL.md"))


def _excluded(rel: Path, patterns: tuple[str, ...]) -> bool:
    """True if ``rel`` (or one of its parent directories) matches a glob pattern."""
    posix = PurePosixPath(rel.as_posix())
    candidates = [posix.as_posix(), *(p.as_posix() for p in posix.parents if p.as_posix() != ".")]
    return any(fnmatch(c, pat.rstrip("/")) for c in candidates for pat in patterns)


@dataclass
class Discovery:
    """Paths relative to the scan root, sorted."""

    inputs: list[Path] = field(default_factory=list)
    not_analyzed: dict[str, list[Path]] = field(default_factory=dict)
    unreadable_dirs: list[tuple[Path, OSError]] = field(default_factory=list)


def discover(root: Path, exclude: tuple[str, ...] = ()) -> Discovery:
    """Walk ``root`` once: files to parse, and code that no parser reads.

    Includes any ``SKILL.md`` (the Hermes layout is a subset of the recursive
    walk) and any ``*.py`` source file (taint/flow analysis, T22). Directories in
    ``_SKIP_DIRS`` are ignored, and so are paths matching an ``exclude`` glob
    (matched against the relative path and each of its parent directories:
    ``tests/fixtures`` prunes the tree).
    """
    root = Path(root)
    result = Discovery()

    def unreadable(error: OSError) -> None:
        result.unreadable_dirs.append((Path(error.filename).relative_to(root), error))

    for directory, subdirs, files in os.walk(root, onerror=unreadable):
        here = Path(directory).relative_to(root)
        subdirs[:] = [
            name
            for name in subdirs
            if name not in _SKIP_DIRS and not _excluded(here / name, exclude)
        ]
        in_build = not _BUILD_DIRS.isdisjoint(here.parts)
        for name in files:
            rel = here / name
            if _excluded(rel, exclude) or not (root / rel).is_file():
                continue
            supported = name in _SUPPORTED_NAMES or name.endswith(_PYTHON_SUFFIX)
            if supported and not in_build:
                result.inputs.append(rel)
                continue
            # ``skill.md``: loaded as SKILL.md on file systems that ignore case.
            is_manifest = name.lower() in _SUPPORTED_LOWER
            group = name if is_manifest else _language(name)
            if group is not None:
                result.not_analyzed.setdefault(group, []).append(rel)

    result.inputs.sort(key=Path.as_posix)
    for paths in result.not_analyzed.values():
        paths.sort(key=Path.as_posix)
    return result


def _language(name: str) -> str | None:
    name = name.lower()
    if name.endswith((".d.ts", ".d.mts", ".d.cts")):
        return None  # type declarations hold no code
    return _LANGUAGES.get(os.path.splitext(name)[1])


def discover_files(root: Path, exclude: tuple[str, ...] = ()) -> list[Path]:
    """Return supported input files under ``root`` as paths relative to it."""
    return discover(root, exclude).inputs
