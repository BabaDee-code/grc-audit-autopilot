"""Configuration file loading. Secrets never live here: collectors read them from env vars."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

DEFAULT_FRAMEWORKS = ["soc2", "iso27001", "nist_800_53"]


def load_config(path: str | Path | None) -> dict[str, Any]:
    if not path:
        return {"run": {}, "collectors": {}, "correlations": {}}
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    data.setdefault("run", {})
    data.setdefault("collectors", {})
    data.setdefault("correlations", {})
    return data


def enabled_collectors(config: dict[str, Any]) -> list[str]:
    return [name for name, settings in config.get("collectors", {}).items() if (settings or {}).get("enabled", True)]
