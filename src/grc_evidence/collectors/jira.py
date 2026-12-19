"""Jira Cloud: change tickets with recorded approval, and incident resolution times.

Uses an Atlassian account email + API token with Browse Projects on the
change and incident projects. JQL and the approver field are configurable.
"""

from __future__ import annotations

from typing import Any

from ..http import RestClient
from ..models import Outcome, from_findings
from ..registry import register
from ._common import sla_breaches
from .base import Collector, check

DEFAULT_CHANGE_JQL = "issuetype = Change AND statusCategory = Done AND resolved >= -90d"
DEFAULT_INCIDENT_JQL = "issuetype = Incident AND created >= -90d"
DEFAULT_INCIDENT_SLA = {"highest": 2, "high": 7}


@register
class JiraCollector(Collector):
    name = "jira"
    display_name = "Jira"
    category = "change"
    description = "Approval evidence on completed change tickets; incident time to resolve by priority."
    env_vars = ("JIRA_URL", "JIRA_EMAIL", "JIRA_API_TOKEN")

    def _search(self, client: RestClient, jql: str, fields: list[str]) -> list[dict[str, Any]]:
        return list(
            client.paginate_cursor(
                "/rest/api/3/search/jql",
                {"jql": jql, "fields": ",".join(fields), "maxResults": 100},
                items_key="issues",
                cursor_param="nextPageToken",
                cursor_path=["nextPageToken"],
            )
        )

    def gather_live(self) -> dict[str, Any]:
        base = self.setting("url") or self.env("JIRA_URL")
        client = RestClient(base, auth=(self.env("JIRA_EMAIL"), self.env("JIRA_API_TOKEN")))
        approver_field = self.setting("approver_field", "customfield_10050")
        self.context = {"url": base, "approver_field": approver_field}

        changes = []
        for issue in self._search(client, self.setting("change_jql", DEFAULT_CHANGE_JQL), ["summary", "status", "created", "resolutiondate", approver_field]):
            f = issue["fields"]
            approvers = f.get(approver_field) or []
            if isinstance(approvers, dict):
                approvers = [approvers]
            changes.append(
                {
                    "key": issue["key"],
                    "summary": f.get("summary"),
                    "status": (f.get("status") or {}).get("name"),
                    "created": f.get("created"),
                    "resolved": f.get("resolutiondate"),
                    "approvers": [a.get("emailAddress") or a.get("displayName") for a in approvers if isinstance(a, dict)],
                }
            )
        incidents = [
            {
                "key": i["key"],
                "priority": (i["fields"].get("priority") or {}).get("name"),
                "created": i["fields"].get("created"),
                "resolved": i["fields"].get("resolutiondate"),
            }
            for i in self._search(client, self.setting("incident_jql", DEFAULT_INCIDENT_JQL), ["priority", "created", "resolutiondate"])
        ]
        return {"changes": changes, "incidents": incidents}

    @check("jira.changes.approved", "Completed changes have a recorded approver", ["changes"], "high")
    def approved(self, d) -> Outcome:
        findings = [{"ticket": c["key"], "summary": c["summary"]} for c in d["changes"] if not c["approvers"]]
        return from_findings(findings, len(d["changes"]), "completed changes", "have no approver recorded")

    @check("jira.incidents.resolution_sla", "Incidents resolved within SLA", ["incidents"], "medium")
    def incident_sla(self, d) -> Outcome:
        return sla_breaches(
            d["incidents"],
            self.now,
            self.setting("incident_sla_days", DEFAULT_INCIDENT_SLA),
            "key",
            "priority",
            "created",
            "resolved",
            noun="high-priority incidents",
        )
