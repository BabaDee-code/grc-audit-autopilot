"""Collector registry. Built-in collectors register on import; plugins via entry points."""

from __future__ import annotations

from importlib import import_module
from importlib.metadata import entry_points
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .collectors.base import Collector

_REGISTRY: dict[str, type[Collector]] = {}
_LOADED = False

BUILTIN_MODULES = [
    # Cloud
    "aws",
    "gcp",
    "azure",
    # Identity
    "okta",
    "entra",
    "google_workspace",
    # Code
    "github",
    "gitlab",
    "dependabot",
    # HR
    "workday",
    "bamboohr",
    "rippling",
    # Endpoints
    "jamf",
    "intune",
    "crowdstrike",
    # Change and tickets
    "jira",
    "servicenow",
    "linear",
    # Vulnerability management
    "wiz",
    "tenable",
    "snyk",
    # Logging and monitoring
    "splunk",
    "datadog",
    # Collaboration
    "microsoft_365",
    "slack",
    # Secrets
    "vault",
    # Training and vendors
    "knowbe4",
    "vendors",
]


def register(cls: type[Collector]) -> type[Collector]:
    if cls.name in _REGISTRY and _REGISTRY[cls.name] is not cls:
        raise ValueError(f"Duplicate collector name: {cls.name}")
    _REGISTRY[cls.name] = cls
    return cls


def _load() -> None:
    global _LOADED
    if _LOADED:
        return
    _LOADED = True
    for module in BUILTIN_MODULES:
        import_module(f"grc_evidence.collectors.{module}")
    # Third-party collectors: declare an entry point in the group "grc_evidence.collectors".
    for ep in entry_points(group="grc_evidence.collectors"):
        register(ep.load())


def all_collectors() -> dict[str, type[Collector]]:
    _load()
    return dict(sorted(_REGISTRY.items()))


def get(name: str) -> type[Collector]:
    collectors = all_collectors()
    if name not in collectors:
        raise KeyError(f"Unknown collector '{name}'. Known: {', '.join(collectors)}")
    return collectors[name]
