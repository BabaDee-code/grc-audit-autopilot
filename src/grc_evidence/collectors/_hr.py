"""Shared logic for HR sources.

Every HR collector returns one normalized dataset, ``employees``::

    {"employee_id", "email", "name", "status": "active"|"terminated",
     "hire_date", "termination_date", "department", "manager_email"}

The joiner-leaver correlation checks (see correlations.py) read this dataset
from whichever HR collector ran, and compare it with identity providers.
"""

from __future__ import annotations

from typing import Any

from ..models import Outcome, from_findings
from .base import Collector, check

ACTIVE_WORDS = {"active", "employed", "leave", "on leave", "1", "true"}


def normalize_status(value: Any) -> str:
    return "active" if str(value).strip().lower() in ACTIVE_WORDS else "terminated"


class HRCollector(Collector):
    category = "hr"

    @check("{collector}.records.complete", "HR records are complete for access reviews", ["employees"], "medium")
    def records_complete(self, d) -> Outcome:
        findings = []
        for e in d["employees"]:
            problems = []
            if not e.get("email"):
                problems.append("no work email")
            if e.get("status") == "terminated" and not e.get("termination_date"):
                problems.append("terminated without a termination date")
            if not e.get("hire_date"):
                problems.append("no hire date")
            if problems:
                findings.append({"employee_id": e.get("employee_id"), "name": e.get("name"), "issues": problems})
        return from_findings(findings, len(d["employees"]), "employee records", "are missing fields needed for joiner-leaver checks")

    @check("{collector}.records.manager_assigned", "Active employees have a manager for access approvals", ["employees"], "low")
    def manager_assigned(self, d) -> Outcome:
        active = [e for e in d["employees"] if e.get("status") == "active"]
        findings = [{"employee": e.get("email") or e.get("employee_id")} for e in active if not e.get("manager_email")]
        return from_findings(findings, len(active), "active employees", "have no manager recorded")
