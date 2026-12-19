"""BambooHR: employee roster including terminated employees, via a custom report.

Uses an API key from a BambooHR user with read access to the listed fields.
"""

from __future__ import annotations

from typing import Any

from ..http import RestClient
from ..registry import register
from ._hr import HRCollector, normalize_status

FIELDS = ["id", "workEmail", "displayName", "status", "hireDate", "terminationDate", "department", "supervisorEmail"]


@register
class BambooHRCollector(HRCollector):
    name = "bamboohr"
    display_name = "BambooHR"
    description = "Employee roster (hires, terminations, managers) from a custom report."
    env_vars = ("BAMBOOHR_API_KEY",)

    def gather_live(self) -> dict[str, Any]:
        company = self.required_setting("company_domain")
        client = RestClient(f"https://api.bamboohr.com/api/gateway.php/{company}/v1", auth=(self.env("BAMBOOHR_API_KEY"), "x"))
        self.context = {"company": company}
        resp = client.request("POST", "/reports/custom", params={"format": "JSON", "onlyCurrent": "false"}, json={"fields": FIELDS})
        resp.raise_for_status()
        employees = [
            {
                "employee_id": str(e.get("id")),
                "email": e.get("workEmail"),
                "name": e.get("displayName"),
                "status": normalize_status(e.get("status")),
                "hire_date": e.get("hireDate"),
                "termination_date": None if e.get("terminationDate") in (None, "0000-00-00") else e.get("terminationDate"),
                "department": e.get("department"),
                "manager_email": e.get("supervisorEmail"),
            }
            for e in resp.json().get("employees", [])
        ]
        return {"employees": employees}
