"""Shared check logic used by several collectors."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from typing import Any

from ..models import Outcome, from_findings
from ..util import parse_ts


def inactive_accounts(
    accounts: Iterable[dict[str, Any]],
    now: datetime,
    limit_days: int,
    id_key: str,
    last_key: str,
    created_key: str = "created",
    noun: str = "active accounts",
) -> Outcome:
    """Fail on accounts whose last sign-in (or creation, if never signed in) is older than the limit."""
    accounts = list(accounts)
    findings = []
    for acct in accounts:
        last = parse_ts(acct.get(last_key))
        reference = last or parse_ts(acct.get(created_key))
        if reference is None or (now - reference).days > limit_days:
            findings.append(
                {
                    "account": acct.get(id_key),
                    "last_sign_in": last.isoformat() if last else None,
                    "days_inactive": (now - reference).days if reference else None,
                }
            )
    return from_findings(findings, len(accounts), noun, f"have not signed in for over {limit_days} days")


def sla_breaches(
    items: Iterable[dict[str, Any]],
    now: datetime,
    sla_days: dict[str, int],
    id_key: str,
    severity_key: str,
    opened_key: str,
    closed_key: str | None = None,
    noun: str = "items",
) -> Outcome:
    """Fail on items open (or closed) longer than the SLA for their severity.

    ``sla_days`` maps a lower-cased severity to its allowed days. Severities not in
    the map are evaluated but never breach.
    """
    items = list(items)
    findings, evaluated = [], 0
    for item in items:
        sev = str(item.get(severity_key, "")).lower()
        if sev not in sla_days:
            continue
        evaluated += 1
        opened = parse_ts(item.get(opened_key))
        closed = parse_ts(item.get(closed_key)) if closed_key else None
        if opened is None:
            continue
        age = ((closed or now) - opened).days
        if age > sla_days[sev]:
            findings.append({"id": item.get(id_key), "severity": sev, "age_days": age, "sla_days": sla_days[sev], "open": closed is None})
    return from_findings(findings, evaluated, noun, "exceeded the remediation SLA for their severity")


DEFAULT_VULN_SLA = {"critical": 15, "high": 30}
