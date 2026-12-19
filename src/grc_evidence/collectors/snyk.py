"""Snyk: open code and dependency issues against SLA, via the Snyk REST API.

Uses a service account token with org-level read (Org Viewer) access.
"""

from __future__ import annotations

from typing import Any

from ..http import RestClient
from ..models import Outcome
from ..registry import register
from ._common import DEFAULT_VULN_SLA, sla_breaches
from .base import Collector, check

API_VERSION = "2024-10-15"


@register
class SnykCollector(Collector):
    name = "snyk"
    display_name = "Snyk"
    category = "vulnerability"
    description = "Open critical/high Snyk issues by age against remediation SLAs."
    env_vars = ("SNYK_TOKEN",)

    def gather_live(self) -> dict[str, Any]:
        org = self.required_setting("org_id")
        base = self.setting("api_url", "https://api.snyk.io")
        client = RestClient(base, headers={"Authorization": f"token {self.env('SNYK_TOKEN')}", "Accept": "application/vnd.api+json"})
        self.context = {"org_id": org}
        issues = []
        url: str | None = f"/rest/orgs/{org}/issues?version={API_VERSION}&limit=100&status=open&effective_severity_level=critical,high"
        while url:
            body = client.get(url)
            for item in body.get("data", []):
                attrs = item.get("attributes", {})
                issues.append(
                    {
                        "id": item["id"],
                        "title": attrs.get("title"),
                        "severity": attrs.get("effective_severity_level"),
                        "created_at": attrs.get("created_at"),
                        "type": attrs.get("type"),
                    }
                )
            nxt = (body.get("links") or {}).get("next")
            url = f"{base}{nxt}" if nxt and nxt.startswith("/") else nxt
        return {"open_issues": issues}

    @check("snyk.issues.sla", "Critical/high Snyk issues fixed within SLA", ["open_issues"], "high")
    def sla(self, d) -> Outcome:
        return sla_breaches(
            d["open_issues"], self.now, self.setting("sla_days", DEFAULT_VULN_SLA), "id", "severity", "created_at", noun="open critical/high issues"
        )
