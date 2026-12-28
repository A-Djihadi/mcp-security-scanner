"""What a scan read, and what it did not.

A static scanner that stays silent about code it cannot read is misleading: an
empty report would look like a clean one. Every report carries this summary.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .urls import redact_urls

_SHOWN = 5  # paths per line in the text report; SARIF lists them all


@dataclass
class Coverage:
    """Paths are relative to the scan root, grouped by language or file name."""

    read: dict[str, list[str]] = field(default_factory=dict)
    not_analyzed: dict[str, list[str]] = field(default_factory=dict)
    unreadable: dict[str, str] = field(default_factory=dict)  # path -> reason
    mcp_tools: int = 0

    def add_read(self, group: str, path: str) -> None:
        self.read.setdefault(group, []).append(path)

    def add_unreadable(self, path: str, error: BaseException) -> None:
        """A file whose content escaped the rules, wholly or in part."""
        # An OSError's text holds the absolute path, which differs between machines.
        text = error.strerror if isinstance(error, OSError) else str(error)
        reason = " ".join(redact_urls(text or type(error).__name__).split())[:300]
        self.unreadable.setdefault(path, reason)
        for group in list(self.read):
            self.read[group] = [p for p in self.read[group] if p != path]
            if not self.read[group]:
                del self.read[group]

    def as_dict(self) -> dict:
        return {
            "read": self.read,
            "notAnalyzed": self.not_analyzed,
            "unreadable": [
                {"path": path, "reason": reason}
                for path, reason in sorted(self.unreadable.items())
            ],
            "mcpTools": self.mcp_tools,
        }

    def verdict_without_findings(self) -> str:
        """The first line of a report with no finding. Only a full read is clean."""
        if self.unreadable:
            return "Nothing reported, but some files could not be read."
        if self.not_analyzed:
            return "Nothing reported, but part of the code was not analyzed."
        if not self.read:
            return "Nothing to scan: no supported file was found."
        if "Python" in self.read and not self.mcp_tools:
            return (
                "Nothing reported, but no MCP tool was recognized in the Python code: "
                "the injection rules had little to check."
            )
        return "No findings."

    def as_text(self) -> str:
        files = sum(len(paths) for paths in self.read.values())
        lines = [
            (f"Coverage: {_count(files, 'file')} read, "
            f"{_count(self.mcp_tools, 'MCP tool')} recognized.")
        ]
        for title, groups in (("Read", self.read), ("Not analyzed", self.not_analyzed)):
            lines += [f"  {title}: {name} {_paths(groups[name])}" for name in sorted(groups)]
        lines += [
            f"  Could not be read: {path}: {reason}"
            for path, reason in sorted(self.unreadable.items())
        ]
        return "\n".join(lines) + "\n"


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"


def _paths(paths: list[str]) -> str:
    shown = ", ".join(paths[:_SHOWN])
    more = f", and {len(paths) - _SHOWN} more" if len(paths) > _SHOWN else ""
    return f"{len(paths)} ({shown}{more})"
