"""Linear: security issue remediation times via the GraphQL API.

Uses a personal or OAuth API key with read access. Issues are selected by label.
"""

from __future__ import annotations

from typing import Any

from ..http import RestClient
from ..models import Outcome
from ..registry import register
from ._common import sla_breaches
from .base import Collector, check

PRIORITY_NAMES = {1: "urgent", 2: "high", 3: "medium", 4: "low", 0: "none"}
QUERY = """
query($label: String!, $after: String) {
  issues(first: 100, after: $after, filter: {labels: {name: {eq: $label}}}) {
    nodes { identifier title priority createdAt completedAt state { name } }
    pageInfo { hasNextPage endCursor }
  }
}
"""


@register
class LinearCollector(Collector):
    name = "linear"
    display_name = "Linear"
    category = "change"
    description = "Time to resolve security-labelled issues by priority."
    env_vars = ("LINEAR_API_KEY",)

    def gather_live(self) -> dict[str, Any]:
        label = self.setting("security_label", "security")
        client = RestClient("https://api.linear.app", headers={"Authorization": self.env("LINEAR_API_KEY")})
        self.context = {"label": label}
        issues, after = [], None
        while True:
            body = client.post("/graphql", json={"query": QUERY, "variables": {"label": label, "after": after}})
            data = body["data"]["issues"]
            for n in data["nodes"]:
                issues.append(
                    {
                        "id": n["identifier"],
                        "title": n["title"],
                        "priority": PRIORITY_NAMES.get(n.get("priority"), "none"),
                        "created": n["createdAt"],
                        "completed": n.get("completedAt"),
                        "state": n["state"]["name"],
                    }
                )
            if not data["pageInfo"]["hasNextPage"]:
                break
            after = data["pageInfo"]["endCursor"]
        return {"security_issues": issues}

    @check("linear.security_issues.sla", "Security issues resolved within SLA", ["security_issues"], "medium")
    def sla(self, d) -> Outcome:
        return sla_breaches(
            d["security_issues"],
            self.now,
            self.setting("sla_days", {"urgent": 7, "high": 30}),
            "id",
            "priority",
            "created",
            "completed",
            noun="urgent/high security issues",
        )
