"""CrowdStrike Falcon: sensor health and prevention policy coverage.

Uses an API client with the Hosts: Read scope (OAuth2 client credentials).
"""

from __future__ import annotations

from typing import Any

from ..http import RestClient
from ..models import Outcome, from_findings
from ..registry import register
from ..util import days_since
from .base import Collector, check


@register
class CrowdStrikeCollector(Collector):
    name = "crowdstrike"
    display_name = "CrowdStrike Falcon"
    category = "endpoint"
    description = "EDR sensor last-seen and prevention policy assignment per host."
    env_vars = ("FALCON_CLIENT_ID", "FALCON_CLIENT_SECRET", "FALCON_BASE_URL (optional)")

    def gather_live(self) -> dict[str, Any]:
        base = self.setting("base_url") or "https://api.crowdstrike.com"
        auth = RestClient(base).request(
            "POST", "/oauth2/token", data={"client_id": self.env("FALCON_CLIENT_ID"), "client_secret": self.env("FALCON_CLIENT_SECRET")}
        )
        auth.raise_for_status()
        client = RestClient(base, headers={"Authorization": f"Bearer {auth.json()['access_token']}"})
        self.context = {"base_url": base}
        ids, offset = [], None
        while True:
            params = {"limit": 5000, **({"offset": offset} if offset else {})}
            body = client.get("/devices/queries/devices-scroll/v1", params=params)
            ids.extend(body.get("resources", []))
            offset = body.get("meta", {}).get("pagination", {}).get("offset")
            if not offset or not body.get("resources"):
                break
        hosts = []
        for i in range(0, len(ids), 100):
            body = client.post("/devices/entities/devices/v2", json={"ids": ids[i : i + 100]})
            for h in body.get("resources", []):
                prevention = (h.get("device_policies") or {}).get("prevention") or {}
                hosts.append(
                    {
                        "hostname": h.get("hostname"),
                        "serial": h.get("serial_number"),
                        "platform": h.get("platform_name"),
                        "sensor_version": h.get("agent_version"),
                        "last_seen": h.get("last_seen"),
                        "prevention_policy_applied": bool(prevention.get("applied")),
                    }
                )
        return {"hosts": hosts}

    @check("crowdstrike.hosts.sensor_active", "EDR sensors reporting recently", ["hosts"], "high")
    def sensor_active(self, d) -> Outcome:
        limit = self.setting("stale_days", 7)
        findings = []
        for h in d["hosts"]:
            age = days_since(h.get("last_seen"), self.now)
            if age is None or age > limit:
                findings.append({"host": h["hostname"], "last_seen": h.get("last_seen")})
        return from_findings(findings, len(d["hosts"]), "hosts", f"have not reported for over {limit} days")

    @check("crowdstrike.hosts.prevention_policy", "Prevention policy applied to every host", ["hosts"], "high")
    def prevention(self, d) -> Outcome:
        findings = [{"host": h["hostname"]} for h in d["hosts"] if not h.get("prevention_policy_applied")]
        return from_findings(findings, len(d["hosts"]), "hosts", "have no prevention policy applied")
