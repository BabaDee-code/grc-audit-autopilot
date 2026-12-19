"""Rippling: employee roster including terminated employees.

Uses a Rippling API token with read access to employees.
"""

from __future__ import annotations

from typing import Any

from ..http import RestClient
from ..registry import register
from ._hr import HRCollector, normalize_status


@register
class RipplingCollector(HRCollector):
    name = "rippling"
    display_name = "Rippling"
    description = "Employee roster (hires, terminations, managers), including terminated workers."
    env_vars = ("RIPPLING_API_TOKEN",)

    def gather_live(self) -> dict[str, Any]:
        client = RestClient("https://api.rippling.com/platform/api", headers={"Authorization": f"Bearer {self.env('RIPPLING_API_TOKEN')}"})
        self.context = {"source": "rippling"}
        raw, offset = [], 0
        while True:
            page = client.get("/employees/include_terminated", params={"limit": 100, "offset": offset}) or []
            raw.extend(page)
            if len(page) < 100:
                break
            offset += 100
        by_id = {e.get("id"): e for e in raw}
        employees = [
            {
                "employee_id": e.get("id"),
                "email": e.get("workEmail"),
                "name": e.get("name"),
                "status": normalize_status(e.get("roleState") == "ACTIVE"),
                "hire_date": e.get("startDate"),
                "termination_date": e.get("endDate"),
                "department": e.get("department"),
                "manager_email": (by_id.get(e.get("manager")) or {}).get("workEmail"),
            }
            for e in raw
        ]
        return {"employees": employees}
