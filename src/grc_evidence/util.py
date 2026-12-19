"""Small helpers: timestamps, canonical JSON and hashing."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any

_TZ_NO_COLON = re.compile(r"([+-]\d{2})(\d{2})$")
_FRACTIONAL_SECONDS = re.compile(r"(\d{2}:\d{2}:\d{2})\.(\d+)")
_EMPTY = {"", "n/a", "no_information", "not_supported", "none", "null", "never"}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ts(value: Any) -> datetime | None:
    """Parse the timestamp formats the supported APIs return. Returns None for empty markers."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        # Epoch seconds, or milliseconds when the number is large.
        seconds = value / 1000 if value > 10_000_000_000 else value
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    text = str(value).strip()
    if text.lower() in _EMPTY:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    if "T" in text or " " in text.strip():
        text = _TZ_NO_COLON.sub(r"\1:\2", text)  # Jira and ServiceNow write +0000
    # Python 3.10 accepts three or six fractional digits; normalize only the
    # fractional seconds, leaving any timezone suffix untouched.
    text = _FRACTIONAL_SECONDS.sub(lambda match: f"{match[1]}.{match[2][:6].ljust(6, '0')}", text)
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        try:
            dt = datetime.strptime(text, "%Y-%m-%d")
        except ValueError:
            return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def days_since(value: Any, now: datetime) -> float | None:
    dt = parse_ts(value)
    if dt is None:
        return None
    return (now - dt).total_seconds() / 86400


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON encoding used for hashing evidence payloads."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def version_tuple(version: str) -> tuple[int, ...]:
    parts = []
    for piece in str(version).split("."):
        digits = "".join(c for c in piece if c.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)
