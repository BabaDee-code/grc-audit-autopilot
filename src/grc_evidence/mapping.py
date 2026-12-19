"""Control mapping layer: attaches framework controls to checks and rolls results up per control."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from .models import STATUS_PRECEDENCE, CheckResult, Status


@dataclass
class ControlStatus:
    framework: str
    control_id: str
    title: str
    status: Status
    checks: list[tuple[str, Status]] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for _, status in self.checks:
            out[status.value] = out.get(status.value, 0) + 1
        return out


@lru_cache(maxsize=4)
def _load(path: str | None) -> dict[str, Any]:
    text = Path(path).read_text(encoding="utf-8") if path else resources.files("grc_evidence.controls").joinpath("catalog.yaml").read_text(encoding="utf-8")
    return yaml.safe_load(text)


class Catalog:
    def __init__(self, path: str | Path | None = None) -> None:
        data = _load(str(path) if path else None)
        self.frameworks: dict[str, dict[str, Any]] = data["frameworks"]
        self.checks: dict[str, dict[str, list[str]]] = data["checks"]

    def framework_names(self) -> list[str]:
        return list(self.frameworks)

    def controls_for(self, check_id: str, frameworks: list[str] | None = None) -> dict[str, list[str]]:
        mapping = self.checks.get(check_id, {})
        return {fw: list(ids) for fw, ids in mapping.items() if frameworks is None or fw in frameworks}

    def attach(self, results: list[CheckResult], frameworks: list[str] | None = None) -> None:
        for r in results:
            r.controls = self.controls_for(r.check_id, frameworks)

    def rollup(self, results: list[CheckResult], frameworks: list[str] | None = None) -> list[ControlStatus]:
        frameworks = frameworks or self.framework_names()
        by_control: dict[tuple[str, str], list[tuple[str, Status]]] = {}
        for r in results:
            for fw, ids in self.controls_for(r.check_id, frameworks).items():
                for cid in ids:
                    by_control.setdefault((fw, cid), []).append((r.check_id, r.status))
        out = []
        for fw in frameworks:
            for cid, title in self.frameworks[fw]["controls"].items():
                checks = by_control.get((fw, cid), [])
                out.append(ControlStatus(fw, cid, title, rollup_status([s for _, s in checks]), sorted(checks)))
        return out


def rollup_status(statuses: list[Status]) -> Status:
    """A control fails if any check fails; errors outrank passes; no evidence means NOT_TESTED."""
    meaningful = [s for s in statuses if s != Status.NOT_TESTED]
    if not meaningful:
        return Status.NOT_TESTED
    for status in STATUS_PRECEDENCE:
        if status in meaningful:
            return status
    return Status.NOT_TESTED
