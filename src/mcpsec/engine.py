"""Rule engine: applies the enabled rule set over targets.

The engine owns the enable/disable set and severity threshold (ADR-0002). It
deduplicates identical findings, filters below the severity threshold, and
sorts deterministically by (path, line, column, rule id, message). A rule that
fails on a target does not stop the run: the failure is kept in ``failures``.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import replace
from typing import Any

from .model import (
    Finding,
    RuleRegistry,
    Target,
    dedupe_findings,
    sort_findings,
)
from .urls import display_url, redact_urls

_SEVERITY = {"error": 2, "warning": 1, "note": 0}


class RuleEngine:
    def __init__(
        self,
        registry: RuleRegistry,
        *,
        disabled: Iterable[str] = (),
        min_severity: str | None = None,
    ) -> None:
        self._registry = registry
        self._disabled = frozenset(disabled)
        self._min_severity = min_severity
        self.failures: list[tuple[Target, Exception]] = []

    def run(self, targets: Iterable[Target]) -> list[Finding]:
        findings: list[Finding] = []
        rules = [rule for rule in self._registry if rule.id not in self._disabled]
        # Every rule on one target before the next: the flow rules share its analysis.
        for target in targets:
            for rule in rules:
                try:
                    findings.extend(_without_secrets(f, target) for f in rule.check(target))
                except Exception as exc:  # noqa: BLE001 - hostile input must not hide the other files
                    self.failures.append((target, exc))

        findings = dedupe_findings(findings)
        if self._min_severity is not None:
            threshold = _SEVERITY[self._min_severity]
            findings = [f for f in findings if _SEVERITY[f.level] >= threshold]
        return sort_findings(findings)


def _without_secrets(finding: Finding, target: Target) -> Finding:
    """What a rule says, with every URL displayable.

    The location is left alone: its snippet is part of the fingerprint and is not
    written in a report.
    """
    # The declared values first: in a message, nothing says where a broken URL ends.
    declared = [target.payload.get("url")]
    if "//" in str(target.payload.get("version_spec")):
        declared.append(target.payload["version_spec"])

    def clean(value: Any) -> Any:
        if isinstance(value, str):
            for raw in declared:
                if isinstance(raw, str) and raw:
                    value = value.replace(raw, display_url(raw))
            return redact_urls(value)
        if isinstance(value, dict):
            return {key: clean(item) for key, item in value.items()}
        return [clean(item) for item in value] if isinstance(value, list) else value

    return replace(
        finding, message=clean(finding.message), properties=clean(finding.properties)
    )
