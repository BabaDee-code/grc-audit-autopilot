"""Datadog: log index retention and monitors that notify someone.

Uses an API key plus an application key scoped to logs_read_config and monitors_read.
"""

from __future__ import annotations

import re
from typing import Any

from ..http import RestClient
from ..models import Outcome, from_findings
from ..registry import register
from .base import Collector, check

NOTIFY = re.compile(r"@[\w.\-]+")


@register
class DatadogCollector(Collector):
    name = "datadog"
    display_name = "Datadog"
    category = "logging"
    description = "Log index retention; monitors that are muted or notify no one."
    env_vars = ("DD_API_KEY", "DD_APP_KEY", "DD_SITE (optional)")

    def gather_live(self) -> dict[str, Any]:
        site = self.setting("site") or "datadoghq.com"
        client = RestClient(f"https://api.{site}", headers={"DD-API-KEY": self.env("DD_API_KEY"), "DD-APPLICATION-KEY": self.env("DD_APP_KEY")})
        self.context = {"site": site}
        indexes = [{"name": i["name"], "retention_days": i.get("num_retention_days")} for i in client.get("/api/v1/logs/config/indexes").get("indexes", [])]
        monitors = [
            {
                "id": m["id"],
                "name": m["name"],
                "type": m.get("type"),
                "muted": bool((m.get("options") or {}).get("silenced")),
                "notifies": bool(NOTIFY.search(m.get("message") or "")),
            }
            for m in client.get("/api/v1/monitor") or []
        ]
        return {"log_indexes": indexes, "monitors": monitors}

    @check("datadog.logs.retention", "Log indexes retained long enough", ["log_indexes"], "high")
    def retention(self, d) -> Outcome:
        minimum = self.setting("retention_min_days", 30)
        findings = [{"index": i["name"], "retention_days": i["retention_days"]} for i in d["log_indexes"] if (i["retention_days"] or 0) < minimum]
        return from_findings(findings, len(d["log_indexes"]), "log indexes", f"keep logs for under {minimum} days")

    @check("datadog.monitors.notify", "Monitors are active and notify a responder", ["monitors"], "medium")
    def notify(self, d) -> Outcome:
        findings = [{"monitor": m["name"], "muted": m["muted"], "notifies": m["notifies"]} for m in d["monitors"] if m["muted"] or not m["notifies"]]
        return from_findings(findings, len(d["monitors"]), "monitors", "are muted or notify no one")
