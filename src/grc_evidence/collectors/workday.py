"""Workday: worker roster from a Report-as-a-Service (RaaS) custom report.

Create a custom report with the fields below and share it with an Integration
System User that has view-only access. Field names are configurable under
``field_map`` because every tenant names them differently.
"""

from __future__ import annotations

from typing import Any

from ..http import RestClient
from ..registry import register
from ._hr import HRCollector, normalize_status

DEFAULT_FIELDS = {
    "employee_id": "Employee_ID",
    "email": "Work_Email",
    "name": "Worker",
    "status": "Active_Status",
    "hire_date": "Hire_Date",
    "termination_date": "Termination_Date",
    "department": "Supervisory_Organization",
    "manager_email": "Manager_Email",
}


@register
class WorkdayCollector(HRCollector):
    name = "workday"
    display_name = "Workday"
    description = "Worker roster (hires, terminations, managers) from a RaaS custom report."
    env_vars = ("WORKDAY_USERNAME", "WORKDAY_PASSWORD")

    def gather_live(self) -> dict[str, Any]:
        url = self.required_setting("report_url")
        fields = {**DEFAULT_FIELDS, **self.setting("field_map", {})}
        client = RestClient(url, auth=(self.env("WORKDAY_USERNAME"), self.env("WORKDAY_PASSWORD")))
        self.context = {"report": url.split("?")[0]}
        rows = client.get("", params={"format": "json"}).get("Report_Entry", [])
        employees = []
        for row in rows:
            e = {key: row.get(src) for key, src in fields.items()}
            e["status"] = normalize_status(e["status"])
            employees.append(e)
        return {"employees": employees}
