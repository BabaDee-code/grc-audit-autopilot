"""Cross-source checks that need data from more than one collector.

These are the checks auditors care most about and that screenshots cannot
prove: people who left the company but still have accounts, accounts nobody
in HR owns, laptops with no EDR sensor, new hires who skipped training.

Each correlation reads the datasets of whichever relevant collectors ran in
the same run. If a needed source did not run, the check is NOT_TESTED rather
than failing.
"""

from __future__ import annotations

import fnmatch
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .models import CheckResult, CollectorRun, Outcome, Status, from_findings
from .util import parse_ts

HR_SOURCES = ("workday", "bamboohr", "rippling")
DEVICE_SOURCES = ("jamf", "intune")


@dataclass(frozen=True)
class Correlation:
    check_id: str
    title: str
    severity: str
    fn: Callable[[dict[str, CollectorRun], datetime, dict[str, Any]], Outcome]


def _ok_runs(runs: dict[str, CollectorRun], names) -> dict[str, CollectorRun]:
    return {n: runs[n] for n in names if n in runs and runs[n].error is None}


def _employees(runs: dict[str, CollectorRun]) -> list[dict[str, Any]]:
    people: dict[str, dict[str, Any]] = {}
    for run in _ok_runs(runs, HR_SOURCES).values():
        for e in run.datasets.get("employees", []):
            if e.get("email"):
                people.setdefault(e["email"].lower(), {**e, "hr_source": run.collector})
    return list(people.values())


def active_identities(runs: dict[str, CollectorRun]) -> dict[str, set[str]]:
    """Map lower-cased email to the identity sources where that account is active."""
    found: dict[str, set[str]] = {}

    def add(email: str | None, source: str) -> None:
        if email:
            found.setdefault(email.lower(), set()).add(source)

    ok = _ok_runs(runs, ("okta", "entra", "google_workspace", "slack"))
    if "okta" in ok:
        for u in ok["okta"].datasets.get("users", []):
            if u.get("status", "ACTIVE") == "ACTIVE":
                add(u.get("email") or u.get("login"), "okta")
    if "entra" in ok:
        for u in ok["entra"].datasets.get("users", []):
            if u.get("enabled") and str(u.get("user_type", "Member")).lower() == "member":
                add(u.get("upn"), "entra")
    if "google_workspace" in ok:
        for u in ok["google_workspace"].datasets.get("users", []):
            if not u.get("suspended"):
                add(u.get("email"), "google_workspace")
    if "slack" in ok:
        for m in ok["slack"].datasets.get("members", []):
            if not m.get("deleted"):
                add(m.get("email"), "slack")
    return found


def _not_tested(reason: str) -> Outcome:
    return Outcome(Status.NOT_TESTED, reason)


def leavers_deprovisioned(runs, now, settings) -> Outcome:
    if not _ok_runs(runs, HR_SOURCES):
        return _not_tested("No HR source ran (Workday, BambooHR or Rippling).")
    identities = active_identities(runs)
    if not identities:
        return _not_tested("No identity source ran (Okta, Entra ID, Google Workspace or Slack).")
    grace = settings.get("leaver_grace_days", 1)
    leavers = [e for e in _employees(runs) if e.get("status") == "terminated"]
    findings, evaluated = [], 0
    for e in leavers:
        ended = parse_ts(e.get("termination_date"))
        if ended is None or (now - ended).days < grace:
            continue
        evaluated += 1
        still = sorted(identities.get(e["email"].lower(), set()))
        if still:
            findings.append(
                {"employee": e["email"], "terminated": e["termination_date"], "days_since_termination": (now - ended).days, "still_active_in": still}
            )
    return from_findings(findings, evaluated, "terminated employees", f"still have active accounts {grace}+ days after leaving")


def orphaned_accounts(runs, now, settings) -> Outcome:
    if not _ok_runs(runs, HR_SOURCES):
        return _not_tested("No HR source ran (Workday, BambooHR or Rippling).")
    identities = active_identities(runs)
    if not identities:
        return _not_tested("No identity source ran (Okta, Entra ID, Google Workspace or Slack).")
    ignore = settings.get("service_account_patterns", ["svc-*", "admin-*", "*@*.onmicrosoft.com", "noreply*", "breakglass*"])
    # Leavers are reported by xsrc.leavers_deprovisioned, so only unknown accounts count here.
    known = {e["email"].lower() for e in _employees(runs)}
    findings = []
    for email, sources in sorted(identities.items()):
        if email in known or any(fnmatch.fnmatch(email, p) for p in ignore):
            continue
        findings.append({"account": email, "active_in": sorted(sources)})
    return from_findings(findings, len(identities), "active accounts", "match no current employee in HR")


def edr_coverage(runs, now, settings) -> Outcome:
    devices_runs = _ok_runs(runs, DEVICE_SOURCES)
    edr = _ok_runs(runs, ("crowdstrike",))
    if not devices_runs or not edr:
        return _not_tested("Needs a device source (Jamf or Intune) and CrowdStrike in the same run.")
    hosts = edr["crowdstrike"].datasets.get("hosts", [])
    serials = {str(h.get("serial", "")).upper() for h in hosts if h.get("serial")}
    names = {str(h.get("hostname", "")).lower() for h in hosts if h.get("hostname")}
    findings, evaluated = [], 0
    for run in devices_runs.values():
        for dev in run.datasets.get("devices", []):
            if dev.get("os") not in ("macOS", "Windows"):
                continue
            evaluated += 1
            if str(dev.get("serial", "")).upper() not in serials and str(dev.get("hostname", "")).lower() not in names:
                findings.append({"device": dev.get("hostname"), "serial": dev.get("serial"), "managed_by": run.collector, "user": dev.get("user")})
    return from_findings(findings, evaluated, "managed laptops and desktops", "have no CrowdStrike sensor")


def new_hire_training(runs, now, settings) -> Outcome:
    if not _ok_runs(runs, HR_SOURCES) or not _ok_runs(runs, ("knowbe4",)):
        return _not_tested("Needs an HR source and KnowBe4 in the same run.")
    window = settings.get("new_hire_training_days", 30)
    lookback = settings.get("new_hire_lookback_days", 180)
    completions: dict[str, datetime] = {}
    for e in runs["knowbe4"].datasets.get("enrollments", []):
        done = parse_ts(e.get("completion_date"))
        if e.get("status") == "Passed" and done:
            key = e["user_email"].lower()
            completions[key] = min(completions.get(key, done), done)
    findings, evaluated = [], 0
    for e in _employees(runs):
        hired = parse_ts(e.get("hire_date"))
        if e.get("status") != "active" or hired is None:
            continue
        tenure = (now - hired).days
        if tenure <= window or tenure > lookback:
            continue
        evaluated += 1
        done = completions.get(e["email"].lower())
        if done is None or (done - hired).days > window:
            findings.append({"employee": e["email"], "hire_date": e["hire_date"], "first_training": done.date().isoformat() if done else None})
    return from_findings(
        findings, evaluated, f"employees hired in the last {lookback} days", f"did not finish security training within {window} days of starting"
    )


CORRELATIONS = [
    Correlation("xsrc.leavers_deprovisioned", "Leavers' accounts are disabled after termination", "critical", leavers_deprovisioned),
    Correlation("xsrc.orphaned_accounts", "Every active account belongs to a current employee", "high", orphaned_accounts),
    Correlation("xsrc.edr_coverage", "Every managed computer runs the EDR sensor", "high", edr_coverage),
    Correlation("xsrc.new_hire_training", "New hires complete security training on time", "medium", new_hire_training),
]

SOURCES = {
    "xsrc.leavers_deprovisioned": HR_SOURCES + ("okta", "entra", "google_workspace", "slack"),
    "xsrc.orphaned_accounts": HR_SOURCES + ("okta", "entra", "google_workspace", "slack"),
    "xsrc.edr_coverage": DEVICE_SOURCES + ("crowdstrike",),
    "xsrc.new_hire_training": HR_SOURCES + ("knowbe4",),
}


def run_correlations(runs: dict[str, CollectorRun], now: datetime, settings: dict[str, Any] | None = None) -> list[CheckResult]:
    settings = settings or {}
    results = []
    for corr in CORRELATIONS:
        try:
            outcome = corr.fn(runs, now, settings)
        except Exception as exc:  # noqa: BLE001
            outcome = Outcome(Status.ERROR, f"Correlation raised {type(exc).__name__}: {exc}")
        refs = [f"raw/{name}/" for name in SOURCES[corr.check_id] if name in runs]
        results.append(
            CheckResult(
                check_id=corr.check_id,
                title=corr.title,
                collector="correlation",
                status=outcome.status,
                summary=outcome.summary,
                severity=corr.severity,
                findings=outcome.findings,
                resources_evaluated=outcome.evaluated,
                evidence_refs=refs,
            )
        )
    return results
