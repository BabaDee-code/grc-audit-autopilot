"""Wiz: open cloud security issues measured against remediation SLAs.

Uses a Wiz service account (client credentials) with the read:issues scope.
"""

from __future__ import annotations

from typing import Any

from ..http import RestClient
from ..models import Outcome
from ..registry import register
from ._common import DEFAULT_VULN_SLA, sla_breaches
from .base import Collector, check

QUERY = """
query Issues($after: String) {
  issues: issuesV2(first: 500, after: $after, filterBy: {status: [OPEN, IN_PROGRESS]}) {
    nodes { id severity createdAt status sourceRule { name } entitySnapshot { name type } }
    pageInfo { hasNextPage endCursor }
  }
}
"""


@register
class WizCollector(Collector):
    name = "wiz"
    display_name = "Wiz"
    category = "vulnerability"
    description = "Open Wiz issues by severity and age against remediation SLAs."
    env_vars = ("WIZ_CLIENT_ID", "WIZ_CLIENT_SECRET", "WIZ_API_URL")

    def gather_live(self) -> dict[str, Any]:
        api = self.setting("api_url") or self.env("WIZ_API_URL")
        token_url = self.setting("auth_url", "https://auth.app.wiz.io/oauth/token")
        tok = RestClient(token_url).request(
            "POST",
            "",
            data={
                "grant_type": "client_credentials",
                "audience": "wiz-api",
                "client_id": self.env("WIZ_CLIENT_ID"),
                "client_secret": self.env("WIZ_CLIENT_SECRET"),
            },
        )
        tok.raise_for_status()
        client = RestClient(api, headers={"Authorization": f"Bearer {tok.json()['access_token']}"})
        self.context = {"api_url": api}
        issues, after = [], None
        while True:
            data = client.post("", json={"query": QUERY, "variables": {"after": after}})["data"]["issues"]
            for n in data["nodes"]:
                issues.append(
                    {
                        "id": n["id"],
                        "severity": n["severity"],
                        "created_at": n["createdAt"],
                        "status": n["status"],
                        "rule": (n.get("sourceRule") or {}).get("name"),
                        "resource": (n.get("entitySnapshot") or {}).get("name"),
                    }
                )
            if not data["pageInfo"]["hasNextPage"]:
                break
            after = data["pageInfo"]["endCursor"]
        return {"open_issues": issues}

    @check("wiz.issues.sla", "Critical/high Wiz issues fixed within SLA", ["open_issues"], "high")
    def sla(self, d) -> Outcome:
        return sla_breaches(
            d["open_issues"], self.now, self.setting("sla_days", DEFAULT_VULN_SLA), "id", "severity", "created_at", noun="open critical/high issues"
        )
