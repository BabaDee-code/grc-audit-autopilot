"""Core data types shared by collectors, the mapping layer and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"
    NOT_APPLICABLE = "N/A"
    NOT_TESTED = "NOT_TESTED"


# Order used when several check results roll up into one control status.
STATUS_PRECEDENCE = [Status.FAIL, Status.ERROR, Status.PASS, Status.NOT_APPLICABLE, Status.NOT_TESTED]


@dataclass(frozen=True)
class CheckSpec:
    """Static description of a check, attached to a collector method by @check."""

    check_id: str
    title: str
    datasets: tuple[str, ...]
    severity: str = "medium"


@dataclass
class Outcome:
    """What a check function returns. The collector turns it into a CheckResult."""

    status: Status
    summary: str
    findings: list[dict[str, Any]] = field(default_factory=list)
    evaluated: int = 0


def passed(summary: str, evaluated: int = 0) -> Outcome:
    return Outcome(Status.PASS, summary, [], evaluated)


def failed(summary: str, findings: list[dict[str, Any]] | None = None, evaluated: int = 0) -> Outcome:
    return Outcome(Status.FAIL, summary, findings or [], evaluated)


def not_applicable(summary: str) -> Outcome:
    return Outcome(Status.NOT_APPLICABLE, summary)


def from_findings(findings: list[dict[str, Any]], evaluated: int, noun: str, problem: str) -> Outcome:
    """Pass when there are no findings, fail otherwise, with a consistent summary."""
    if evaluated == 0:
        return not_applicable(f"No {noun} found to evaluate.")
    if findings:
        return failed(f"{len(findings)} of {evaluated} {noun} {problem}.", findings, evaluated)
    return passed(f"All {evaluated} {noun} passed.", evaluated)


@dataclass
class CheckResult:
    check_id: str
    title: str
    collector: str
    status: Status
    summary: str
    severity: str = "medium"
    findings: list[dict[str, Any]] = field(default_factory=list)
    resources_evaluated: int = 0
    evidence_refs: list[str] = field(default_factory=list)
    controls: dict[str, list[str]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        return data


@dataclass
class CollectorRun:
    collector: str
    display_name: str
    mode: str
    started_at: str
    finished_at: str
    datasets: dict[str, Any] = field(default_factory=dict)
    context: dict[str, Any] = field(default_factory=dict)
    results: list[CheckResult] = field(default_factory=list)
    error: str | None = None
