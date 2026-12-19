"""Jamf Pro: macOS fleet FileVault status, OS version and last check-in.

Uses an API client (OAuth client credentials) with the read-only privilege
"Read Computers".
"""

from __future__ import annotations

from typing import Any

from ..http import RestClient
from ..models import Outcome, from_findings
from ..registry import register
from ._endpoint import EndpointCollector
from .base import check


@register
class JamfCollector(EndpointCollector):
    name = "jamf"
    display_name = "Jamf Pro"
    description = "macOS FileVault encryption, OS version, last check-in and firewall status."
    env_vars = ("JAMF_URL", "JAMF_CLIENT_ID", "JAMF_CLIENT_SECRET")

    def gather_live(self) -> dict[str, Any]:
        base = (self.setting("url") or self.env("JAMF_URL")).rstrip("/")
        token = RestClient(base).request(
            "POST",
            "/api/oauth/token",
            data={"grant_type": "client_credentials", "client_id": self.env("JAMF_CLIENT_ID"), "client_secret": self.env("JAMF_CLIENT_SECRET")},
        )
        token.raise_for_status()
        client = RestClient(base, headers={"Authorization": f"Bearer {token.json()['access_token']}"})
        self.context = {"url": base}
        devices, page = [], 0
        while True:
            body = client.get(
                "/api/v1/computers-inventory",
                params={
                    "section": ["GENERAL", "HARDWARE", "OPERATING_SYSTEM", "DISK_ENCRYPTION", "SECURITY", "USER_AND_LOCATION"],
                    "page": page,
                    "page-size": 100,
                },
            )
            for c in body.get("results", []):
                general, enc = c.get("general") or {}, c.get("diskEncryption") or {}
                devices.append(
                    {
                        "serial": (c.get("hardware") or {}).get("serialNumber"),
                        "hostname": general.get("name"),
                        "user": (c.get("userAndLocation") or {}).get("email"),
                        "os": "macOS",
                        "os_version": (c.get("operatingSystem") or {}).get("version"),
                        "encrypted": enc.get("fileVault2Status") == "ALL_ENCRYPTED"
                        or enc.get("bootPartitionEncryptionDetails", {}).get("partitionFileVault2State") == "ENCRYPTED",
                        "firewall_enabled": (c.get("security") or {}).get("firewallEnabled"),
                        "last_seen": general.get("lastContactTime"),
                    }
                )
            page += 1
            if page * 100 >= body.get("totalCount", 0):
                break
        return {"devices": devices}

    @check("jamf.devices.firewall", "macOS firewall enabled", ["devices"], "medium")
    def firewall(self, d) -> Outcome:
        findings = [{"device": x["hostname"]} for x in d["devices"] if x.get("firewall_enabled") is False]
        return from_findings(findings, len(d["devices"]), "Macs", "have the application firewall off")
