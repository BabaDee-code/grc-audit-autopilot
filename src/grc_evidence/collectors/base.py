"""Base class and decorators that every collector builds on.

A collector does two things:

* ``gather_live()`` calls a vendor API and returns *normalized datasets*: plain
  dicts and lists that are saved as evidence. In mock mode the same datasets are
  read from a JSON fixture instead, so checks never know where data came from.
* Methods decorated with ``@check`` are pure functions over those datasets.
  They return an ``Outcome`` (pass/fail plus offending resources).
"""

from __future__ import annotations

import inspect
import json
import os
import traceback
from abc import ABC, abstractmethod
from collections.abc import Callable
from datetime import datetime
from importlib import resources
from pathlib import Path
from typing import Any, ClassVar

from ..models import CheckResult, CheckSpec, CollectorRun, Outcome, Status
from ..util import iso, parse_ts, utcnow


class CollectorConfigError(RuntimeError):
    """Raised when required settings or credentials are missing for live mode."""


class MissingDependencyError(CollectorConfigError):
    """Raised when the vendor SDK for live mode is not installed."""


def check(check_id: str, title: str, datasets: list[str] | tuple[str, ...], severity: str = "medium") -> Callable:
    """Mark a collector method as a control check.

    ``check_id`` may contain ``{collector}``, which is replaced by the collector's
    name. Shared base classes (for example the HR collectors) use this.
    """

    def decorator(fn: Callable) -> Callable:
        fn._check_spec = CheckSpec(check_id, title, tuple(datasets), severity)
        return fn

    return decorator


def require(module: str, extra: str):
    """Import a vendor SDK lazily, with an install hint when it is missing."""
    try:
        return __import__(module, fromlist=["_"])
    except ImportError as exc:  # pragma: no cover - depends on environment
        raise MissingDependencyError(f"Live mode needs the '{module}' package. Install it with: pip install 'grc-audit-autopilot[{extra}]'") from exc


class Collector(ABC):
    name: ClassVar[str]
    display_name: ClassVar[str]
    category: ClassVar[str] = "other"
    description: ClassVar[str] = ""
    #: Environment variables live mode reads. Documented in ``list`` output and the README.
    env_vars: ClassVar[tuple[str, ...]] = ()

    def __init__(
        self,
        settings: dict[str, Any] | None = None,
        mock: bool = False,
        fixtures_dir: Path | None = None,
        now: datetime | None = None,
    ) -> None:
        self.settings = settings or {}
        self.mock = mock
        self.fixtures_dir = fixtures_dir
        self.now = now or utcnow()
        self.context: dict[str, Any] = {}

    # ----- configuration helpers -------------------------------------------------
    def setting(self, key: str, default: Any = None) -> Any:
        return self.settings.get(key, default)

    def env(self, var: str, required: bool = True) -> str | None:
        value = os.environ.get(var)
        if required and not value:
            raise CollectorConfigError(f"{self.name}: environment variable {var} is not set")
        return value

    def required_setting(self, key: str) -> Any:
        value = self.settings.get(key)
        if value in (None, "", []):
            raise CollectorConfigError(f"{self.name}: setting '{key}' is required in the config file")
        return value

    # ----- checks ----------------------------------------------------------------
    @classmethod
    def check_specs(cls) -> list[tuple[str, CheckSpec]]:
        """Return (method name, spec) pairs with ``{collector}`` expanded, sorted by id."""
        found = []
        for attr, member in inspect.getmembers(cls, predicate=inspect.isfunction):
            spec = getattr(member, "_check_spec", None)
            if spec is not None:
                found.append((attr, CheckSpec(spec.check_id.format(collector=cls.name), spec.title, spec.datasets, spec.severity)))
        return sorted(found, key=lambda pair: pair[1].check_id)

    # ----- data ------------------------------------------------------------------
    def load_fixture(self) -> dict[str, Any]:
        if self.fixtures_dir:
            text = (Path(self.fixtures_dir) / f"{self.name}.json").read_text(encoding="utf-8")
        else:
            text = resources.files("grc_evidence.fixtures").joinpath(f"{self.name}.json").read_text(encoding="utf-8")
        payload = json.loads(text)
        meta = payload.get("_meta", {})
        as_of = parse_ts(meta.get("as_of"))
        if as_of:
            # Fixtures carry their own "now" so age-based checks stay deterministic.
            self.now = as_of
        self.context = meta.get("context", {})
        return payload["datasets"]

    def gather(self) -> dict[str, Any]:
        return self.load_fixture() if self.mock else self.gather_live()

    @abstractmethod
    def gather_live(self) -> dict[str, Any]:
        """Call the vendor API and return normalized datasets. Set ``self.context`` too."""

    # ----- run -------------------------------------------------------------------
    def run(self) -> CollectorRun:
        started = utcnow()
        run = CollectorRun(
            collector=self.name,
            display_name=self.display_name,
            mode="mock" if self.mock else "live",
            started_at=iso(started),
            finished_at=iso(started),
        )
        try:
            run.datasets = self.gather()
        except Exception as exc:  # noqa: BLE001 - any failure becomes an ERROR result
            run.error = f"{type(exc).__name__}: {exc}"
            for _, spec in self.check_specs():
                run.results.append(self._result(spec, Outcome(Status.ERROR, f"Collection failed: {run.error}")))
            run.finished_at = iso(utcnow())
            run.context = self.context
            return run

        run.context = self.context
        for attr, spec in self.check_specs():
            missing = [d for d in spec.datasets if d not in run.datasets]
            if missing:
                outcome = Outcome(Status.ERROR, f"Dataset(s) not collected: {', '.join(missing)}")
            else:
                try:
                    outcome = getattr(self, attr)(run.datasets)
                except Exception as exc:  # noqa: BLE001
                    outcome = Outcome(Status.ERROR, f"Check raised {type(exc).__name__}: {exc}")
                    if os.environ.get("GRC_DEBUG"):
                        traceback.print_exc()
            run.results.append(self._result(spec, outcome))
        run.finished_at = iso(utcnow())
        return run

    def _result(self, spec: CheckSpec, outcome: Outcome) -> CheckResult:
        return CheckResult(
            check_id=spec.check_id,
            title=spec.title,
            collector=self.name,
            status=outcome.status,
            summary=outcome.summary,
            severity=spec.severity,
            findings=outcome.findings,
            resources_evaluated=outcome.evaluated,
            evidence_refs=[f"raw/{self.name}/{d}.json" for d in spec.datasets],
        )
