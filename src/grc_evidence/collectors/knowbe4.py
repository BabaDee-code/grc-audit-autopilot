"""KnowBe4: security awareness training completion.

Uses a Reporting API key (read-only). Region is set with knowbe4.region in config.
"""

from __future__ import annotations

from typing import Any

from ..http import RestClient
from ..models import Outcome, from_findings
from ..registry import register
from ..util import days_since
from .base import Collector, check

REGIONS = {"us": "us.api.knowbe4.com", "eu": "eu.api.knowbe4.com", "ca": "ca.api.knowbe4.com", "uk": "uk.api.knowbe4.com", "de": "de.api.knowbe4.com"}


@register
class KnowBe4Collector(Collector):
    name = "knowbe4"
    display_name = "KnowBe4"
    category = "training"
    description = "Annual security awareness training completion and overdue enrollments."
    env_vars = ("KNOWBE4_API_KEY",)

    def _all(self, client: RestClient, path: str) -> list[dict[str, Any]]:
        rows, page = [], 1
        while True:
            batch = client.get(path, params={"page": page, "per_page": 500}) or []
            rows.extend(batch)
            if len(batch) < 500:
                return rows
            page += 1

    def gather_live(self) -> dict[str, Any]:
        host = REGIONS[self.setting("region", "us")]
        client = RestClient(f"https://{host}/v1", headers={"Authorization": f"Bearer {self.env('KNOWBE4_API_KEY')}"})
        self.context = {"region": self.setting("region", "us")}
        users = [{"id": u["id"], "email": u["email"], "status": u.get("status")} for u in self._all(client, "/users")]
        enrollments = [
            {
                "user_email": e["user"]["email"],
                "module": e.get("module_name"),
                "status": e.get("status"),
                "enrollment_date": e.get("enrollment_date"),
                "completion_date": e.get("completion_date"),
            }
            for e in self._all(client, "/training/enrollments")
        ]
        return {"users": users, "enrollments": enrollments}

    def _last_completion(self, d) -> dict[str, str]:
        latest: dict[str, str] = {}
        for e in d["enrollments"]:
            if e.get("status") == "Passed" and e.get("completion_date"):
                email = e["user_email"].lower()
                if email not in latest or e["completion_date"] > latest[email]:
                    latest[email] = e["completion_date"]
        return latest

    @check("knowbe4.training.annual_completion", "Users completed security training in the last year", ["users", "enrollments"], "medium")
    def annual(self, d) -> Outcome:
        window = self.setting("training_window_days", 365)
        latest = self._last_completion(d)
        active = [u for u in d["users"] if u.get("status") == "active"]
        findings = []
        for u in active:
            done = latest.get(u["email"].lower())
            age = days_since(done, self.now) if done else None
            if age is None or age > window:
                findings.append({"user": u["email"], "last_completed": done})
        return from_findings(findings, len(active), "active users", f"have not completed training in the last {window} days")

    @check("knowbe4.training.overdue", "No overdue training enrollments", ["enrollments"], "low")
    def overdue(self, d) -> Outcome:
        findings = [{"user": e["user_email"], "module": e["module"]} for e in d["enrollments"] if e.get("status") == "Past Due"]
        return from_findings(findings, len(d["enrollments"]), "enrollments", "are past due")
