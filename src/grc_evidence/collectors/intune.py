"""Microsoft Intune: managed device compliance, encryption, OS version and sync recency.

Uses Microsoft Graph with DeviceManagementManagedDevices.Read.All.
"""

from __future__ import annotations

from typing import Any

from ..models import Outcome, from_findings
from ..registry import register
from ._endpoint import EndpointCollector
from .base import check
from .entra import graph_client


@register
class IntuneCollector(EndpointCollector):
    name = "intune"
    display_name = "Microsoft Intune"
    description = "Device compliance state, BitLocker/FileVault encryption, OS version and last sync."
    env_vars = ("AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET (or federated credential)")

    def gather_live(self) -> dict[str, Any]:
        g = graph_client()
        self.context = {"source": "intune"}
        select = "deviceName,serialNumber,userPrincipalName,operatingSystem,osVersion,isEncrypted,lastSyncDateTime,complianceState"
        devices = [
            {
                "serial": m.get("serialNumber"),
                "hostname": m.get("deviceName"),
                "user": m.get("userPrincipalName"),
                "os": m.get("operatingSystem"),
                "os_version": m.get("osVersion"),
                "encrypted": m.get("isEncrypted", False),
                "last_seen": m.get("lastSyncDateTime"),
                "compliant": m.get("complianceState") == "compliant",
            }
            for m in g.paginate("/deviceManagement/managedDevices", params={"$select": select})
        ]
        return {"devices": devices}

    @check("intune.devices.compliant", "Devices meet Intune compliance policies", ["devices"], "high")
    def compliant(self, d) -> Outcome:
        findings = [{"device": x["hostname"], "user": x.get("user")} for x in d["devices"] if not x.get("compliant")]
        return from_findings(findings, len(d["devices"]), "devices", "are not compliant")
