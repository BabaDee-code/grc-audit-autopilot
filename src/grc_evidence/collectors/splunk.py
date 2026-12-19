"""Splunk Enterprise / Cloud: index retention and enabled alerting searches.

Uses a token for a role with list_indexes-like read access (the built-in
"user" role plus access to the indexes in scope).
"""

from __future__ import annotations

from typing import Any

from ..http import RestClient
from ..models import Outcome, failed, from_findings, passed
from ..registry import register
from .base import Collector, check


@register
class SplunkCollector(Collector):
    name = "splunk"
    display_name = "Splunk"
    category = "logging"
    description = "Retention of security log indexes and count of enabled scheduled alerts."
    env_vars = ("SPLUNK_URL", "SPLUNK_TOKEN")

    def gather_live(self) -> dict[str, Any]:
        base = self.setting("url") or self.env("SPLUNK_URL")
        client = RestClient(base, headers={"Authorization": f"Bearer {self.env('SPLUNK_TOKEN')}"}, verify=self.setting("verify_tls", True))
        self.context = {"url": base}
        idx = client.get("/services/data/indexes", params={"output_mode": "json", "count": 0})
        indexes = [
            {"name": e["name"], "retention_days": int(e["content"].get("frozenTimePeriodInSecs", 0)) // 86400, "disabled": e["content"].get("disabled", False)}
            for e in idx.get("entry", [])
        ]
        ss = client.get("/services/saved/searches", params={"output_mode": "json", "count": 0})
        searches = [
            {
                "name": e["name"],
                "scheduled": bool(e["content"].get("is_scheduled")),
                "disabled": bool(e["content"].get("disabled")),
                "actions": e["content"].get("actions", ""),
            }
            for e in ss.get("entry", [])
        ]
        return {"indexes": indexes, "saved_searches": searches}

    @check("splunk.indexes.retention", "Security log indexes retained long enough", ["indexes"], "high")
    def retention(self, d) -> Outcome:
        minimum = self.setting("retention_min_days", 365)
        scope = set(self.setting("security_indexes", [])) or {i["name"] for i in d["indexes"] if not i["name"].startswith("_")}
        indexes = [i for i in d["indexes"] if i["name"] in scope and not i["disabled"]]
        findings = [{"index": i["name"], "retention_days": i["retention_days"]} for i in indexes if i["retention_days"] < minimum]
        return from_findings(findings, len(indexes), "security indexes", f"keep data for under {minimum} days")

    @check("splunk.alerts.enabled", "Security alerts are scheduled and enabled", ["saved_searches"], "medium")
    def alerts(self, d) -> Outcome:
        minimum = self.setting("min_enabled_alerts", 5)
        alerts = [s for s in d["saved_searches"] if s["scheduled"] and not s["disabled"] and s["actions"]]
        if len(alerts) >= minimum:
            return passed(f"{len(alerts)} scheduled alerts with actions are enabled (minimum {minimum}).", len(d["saved_searches"]))
        disabled = [{"search": s["name"]} for s in d["saved_searches"] if s["disabled"]]
        return failed(f"Only {len(alerts)} enabled alerts with actions; at least {minimum} expected.", disabled, len(d["saved_searches"]))
