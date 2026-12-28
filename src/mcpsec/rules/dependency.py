"""Dependency rule: DEP-unpinned."""

from __future__ import annotations

from ..model import Finding, Target, TargetKind


class DEPUnpinned:
    id = "DEP-unpinned"
    level = "warning"
    short_description = "Dependency version is not pinned."
    online = False

    def check(self, target: Target) -> list[Finding]:
        if target.kind is not TargetKind.DEPENDENCY:
            return []
        payload = target.payload
        if payload.get("pinned") is not False or payload.get("local"):
            return []
        spec = payload.get("version_spec", "")
        detail = f'spec "{spec}"' if spec else "no version spec"
        message = f'dependency "{target.name}" is unpinned ({detail})'

        level, lock = self.level, payload.get("lock_file")
        if lock:
            launcher = payload.get("launcher")
            # npm publishes npm-shrinkwrap.json with the package, and only that one.
            if launcher and not lock.endswith("npm-shrinkwrap.json"):
                message += f"; {lock} does not apply to users who start the package with {launcher}"
            else:
                level = "note"
                message += f"; {lock} fixes the installed version"
        return [Finding(self.id, level, message, target.location)]
