"""Tenable Vulnerability Management: open vulnerabilities vs SLA, and scan coverage.

Uses API keys for a user with the Basic role on the relevant assets.
"""

from __future__ import annotations

import time
from typing import Any

from ..http import RestClient
from ..models import Outcome, from_findings
from ..registry import register
from ..util import days_since
from ._common import DEFAULT_VULN_SLA, sla_breaches
from .base import Collector, check


@register
class TenableCollector(Collector):
    name = "tenable"
    display_name = "Tenable Vulnerability Management"
    category = "vulnerability"
    description = "Open critical/high vulnerabilities against SLA; assets not scanned recently."
    env_vars = ("TENABLE_ACCESS_KEY", "TENABLE_SECRET_KEY")

    def gather_live(self) -> dict[str, Any]:
        client = RestClient(
            "https://cloud.tenable.com", headers={"X-ApiKeys": f"accessKey={self.env('TENABLE_ACCESS_KEY')};secretKey={self.env('TENABLE_SECRET_KEY')}"}
        )
        self.context = {"source": "cloud.tenable.com"}
        export = client.post("/vulns/export", json={"num_assets": 500, "filters": {"state": ["OPEN", "REOPENED"], "severity": ["critical", "high"]}})
        uuid = export["export_uuid"]
        for _ in range(120):
            status = client.get(f"/vulns/export/{uuid}/status")
            if status["status"] == "FINISHED":
                break
            time.sleep(5)
        vulns = []
        for chunk in status.get("chunks_available", []):
            for v in client.get(f"/vulns/export/{uuid}/chunks/{chunk}"):
                vulns.append(
                    {
                        "id": f"{v['asset'].get('uuid')}:{v['plugin'].get('id')}",
                        "asset": v["asset"].get("hostname") or v["asset"].get("ipv4"),
                        "plugin": v["plugin"].get("name"),
                        "severity": v.get("severity"),
                        "first_found": v.get("first_found"),
                    }
                )
        assets = [
            {"id": a["id"], "hostname": (a.get("hostname") or [None])[0], "last_scanned": a.get("last_scan_time") or a.get("last_seen")}
            for a in client.get("/assets").get("assets", [])
        ]
        return {"open_vulnerabilities": vulns, "assets": assets}

    @check("tenable.vulns.sla", "Critical/high vulnerabilities remediated within SLA", ["open_vulnerabilities"], "high")
    def sla(self, d) -> Outcome:
        return sla_breaches(
            d["open_vulnerabilities"], self.now, self.setting("sla_days", DEFAULT_VULN_SLA), "id", "severity", "first_found", noun="open critical/high findings"
        )

    @check("tenable.assets.scan_coverage", "Assets scanned within the required interval", ["assets"], "medium")
    def coverage(self, d) -> Outcome:
        limit = self.setting("scan_interval_days", 30)
        findings = []
        for a in d["assets"]:
            age = days_since(a.get("last_scanned"), self.now)
            if age is None or age > limit:
                findings.append({"asset": a.get("hostname") or a["id"], "last_scanned": a.get("last_scanned")})
        return from_findings(findings, len(d["assets"]), "assets", f"have not been scanned in {limit} days")
