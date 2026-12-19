"""Dependabot: open dependency vulnerability alerts across a GitHub org, measured against SLA.

Needs a token with read access to Dependabot alerts (GITHUB_TOKEN).
"""

from __future__ import annotations

from typing import Any

from ..models import Outcome
from ..registry import register
from ._common import DEFAULT_VULN_SLA, sla_breaches
from .base import Collector, check
from .github import github_client


@register
class DependabotCollector(Collector):
    name = "dependabot"
    display_name = "GitHub Dependabot"
    category = "vulnerability"
    description = "Open Dependabot alerts by severity and age, measured against remediation SLAs."
    env_vars = ("GITHUB_TOKEN",)

    def gather_live(self) -> dict[str, Any]:
        org = self.required_setting("org")
        gh = github_client(self)
        self.context = {"org": org}
        alerts = [
            {
                "id": f"{a['repository']['name']}#{a['number']}",
                "repo": a["repository"]["name"],
                "package": a.get("dependency", {}).get("package", {}).get("name"),
                "severity": a.get("security_advisory", {}).get("severity"),
                "created_at": a.get("created_at"),
            }
            for a in gh.paginate(f"/orgs/{org}/dependabot/alerts", params={"state": "open", "per_page": 100})
        ]
        return {"open_alerts": alerts}

    @check("dependabot.alerts.sla", "Dependabot critical/high alerts fixed within SLA", ["open_alerts"], "high")
    def sla(self, d) -> Outcome:
        return sla_breaches(
            d["open_alerts"], self.now, self.setting("sla_days", DEFAULT_VULN_SLA), "id", "severity", "created_at", noun="open critical/high alerts"
        )
