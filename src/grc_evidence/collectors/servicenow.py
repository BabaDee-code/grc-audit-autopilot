"""ServiceNow: change request approvals and incident SLA attainment via the Table API.

Uses a service account with the itil (read) role, or an OAuth client.
"""

from __future__ import annotations

from typing import Any

from ..http import RestClient
from ..models import Outcome, from_findings
from ..registry import register
from .base import Collector, check

CLOSED_STATES = {"closed", "review", "implement", "3", "0", "-1"}


@register
class ServiceNowCollector(Collector):
    name = "servicenow"
    display_name = "ServiceNow"
    category = "change"
    description = "Approval state of implemented change requests; incident SLA attainment."
    env_vars = ("SERVICENOW_INSTANCE", "SERVICENOW_USERNAME", "SERVICENOW_PASSWORD")

    def _table(self, client: RestClient, table: str, query: str, fields: str) -> list[dict[str, Any]]:
        rows, offset = [], 0
        while True:
            page = client.get(
                f"/api/now/table/{table}",
                params={
                    "sysparm_query": query,
                    "sysparm_fields": fields,
                    "sysparm_display_value": "true",
                    "sysparm_limit": 1000,
                    "sysparm_offset": offset,
                },
            )["result"]
            rows.extend(page)
            if len(page) < 1000:
                return rows
            offset += 1000

    def gather_live(self) -> dict[str, Any]:
        instance = self.setting("instance") or self.env("SERVICENOW_INSTANCE")
        client = RestClient(f"https://{instance}.service-now.com", auth=(self.env("SERVICENOW_USERNAME"), self.env("SERVICENOW_PASSWORD")))
        days = self.setting("lookback_days", 90)
        self.context = {"instance": instance, "lookback_days": days}
        changes = [
            {"number": r["number"], "type": r.get("type"), "state": r.get("state"), "approval": r.get("approval"), "closed_at": r.get("closed_at")}
            for r in self._table(client, "change_request", f"sys_created_on>=javascript:gs.daysAgoStart({days})", "number,type,state,approval,closed_at")
        ]
        incidents = [
            {
                "number": r["number"],
                "priority": r.get("priority"),
                "made_sla": str(r.get("made_sla")).lower() == "true",
                "opened_at": r.get("opened_at"),
                "resolved_at": r.get("resolved_at"),
            }
            for r in self._table(client, "incident", f"opened_at>=javascript:gs.daysAgoStart({days})", "number,priority,made_sla,opened_at,resolved_at")
        ]
        return {"change_requests": changes, "incidents": incidents}

    @check("servicenow.changes.approved", "Implemented changes were approved", ["change_requests"], "high")
    def approved(self, d) -> Outcome:
        done = [c for c in d["change_requests"] if str(c.get("state", "")).lower() in CLOSED_STATES]
        findings = [
            {"change": c["number"], "type": c.get("type"), "approval": c.get("approval")} for c in done if str(c.get("approval", "")).lower() != "approved"
        ]
        return from_findings(findings, len(done), "implemented changes", "were not approved")

    @check("servicenow.incidents.sla", "Incidents met their SLA", ["incidents"], "medium")
    def sla(self, d) -> Outcome:
        resolved = [i for i in d["incidents"] if i.get("resolved_at")]
        findings = [{"incident": i["number"], "priority": i.get("priority")} for i in resolved if not i.get("made_sla")]
        return from_findings(findings, len(resolved), "resolved incidents", "missed their SLA")
