"""Facts about a target that live outside its own file.

Rules are pure functions of one target (ADR-0002), but two verdicts depend on
the repository around it: is this Python file test code, and is this dependency
fixed by a lock file? The CLI answers here, once, and stores the answer in the
target payload. Everything is relative to the scan root: neither the directories
above it nor their lock files count.
"""

from __future__ import annotations

import re
from pathlib import Path

from .model import Target, TargetKind

# Lock files read by the installer of each manifest. ``requirements.txt`` has
# none: ``pip install -r`` does not look at ``uv.lock`` or ``poetry.lock``.
_LOCK_FILES = {
    "package.json": (
        "npm-shrinkwrap.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "bun.lockb",
    ),
    "pyproject.toml": ("uv.lock", "poetry.lock", "pdm.lock"),
}

_PACKAGE_NAME = re.compile(rb"(?:@[\w.-]+/)?[\w.-]+")
_TEST_DIRS = frozenset({"test", "tests", "__tests__"})


def is_test_path(rel: Path) -> bool:
    """True for test code, by the usual directory and file name conventions."""
    return (
        any(part.lower() in _TEST_DIRS for part in rel.parts[:-1])
        or rel.name == "conftest.py"
        or rel.name.startswith("test_")
        or rel.stem.endswith("_test")
    )


class RepoContext:
    """Annotates targets with what the rest of the scanned tree says about them."""

    def __init__(self, root: Path) -> None:
        self._root = root
        self._locked_names: dict[Path, frozenset[bytes]] = {}

    def annotate(self, targets: list[Target], rel: Path) -> None:
        for target in targets:
            if target.kind is TargetKind.PYTHON_SOURCE:
                target.payload["is_test"] = is_test_path(rel)
            elif target.kind is TargetKind.DEPENDENCY:
                target.payload["lock_file"] = self._lock_file(target.name, rel)

    def _lock_file(self, name: str, manifest: Path) -> str | None:
        """Nearest lock file, from the manifest up to the root, that fixes ``name``."""
        wanted = _normalize(name.encode("utf-8", "surrogatepass"))
        for directory in manifest.parents:
            for lock_name in _LOCK_FILES.get(manifest.name, ()):
                lock = directory / lock_name
                if wanted in self._names(lock):
                    return lock.as_posix()
        return None

    def _names(self, lock: Path) -> frozenset[bytes]:
        if lock not in self._locked_names:
            path = self._root / lock
            try:
                data = path.read_bytes() if path.is_file() else b""
            except OSError:
                data = b""  # unreadable lock file: the dependency stays a warning
            self._locked_names[lock] = frozenset(
                _normalize(token) for token in set(_PACKAGE_NAME.findall(data))
            )
        return self._locked_names[lock]


def _normalize(name: bytes) -> bytes:
    """PEP 503 name normalization; harmless for npm names, which are compared alike."""
    return re.sub(rb"[-_.]+", b"-", name).lower()
