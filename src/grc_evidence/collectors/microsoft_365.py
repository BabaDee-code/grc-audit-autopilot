"""Microsoft 365: SharePoint/OneDrive external sharing and Microsoft Secure Score.

Uses Microsoft Graph with SharePointTenantSettings.Read.All and SecurityEvents.Read.All.
"""

from __future__ import annotations

from typing import Any

from ..models import Outcome, failed, passed
from ..registry import register
from .base import Collector, check
from .entra import graph_client

SHARING_ORDER = ["disabled", "existingExternalUserSharingOnly", "externalUserSharingOnly", "externalUserAndGuestSharing"]


@register
class Microsoft365Collector(Collector):
    name = "microsoft_365"
    display_name = "Microsoft 365"
    category = "collaboration"
    description = "SharePoint and OneDrive external sharing level; Microsoft Secure Score."
    env_vars = ("AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET (or federated credential)")

    def gather_live(self) -> dict[str, Any]:
        g = graph_client()
        self.context = {"source": "graph"}
        sp = g.get("/admin/sharepoint/settings")
        score = (g.get("/security/secureScores", params={"$top": 1}).get("value") or [{}])[0]
        return {
            "sharepoint_settings": {"sharing_capability": sp.get("sharingCapability"), "anyone_link_expiry_days": sp.get("sharingAnyoneLinkExpirationInDays")},
            "secure_score": {"current": score.get("currentScore"), "max": score.get("maxScore"), "created": score.get("createdDateTime")},
        }

    @check("microsoft_365.sharepoint.external_sharing", "SharePoint and OneDrive block anonymous sharing", ["sharepoint_settings"], "high")
    def sharing(self, d) -> Outcome:
        allowed = self.setting("max_sharing_capability", "externalUserSharingOnly")
        level = d["sharepoint_settings"].get("sharing_capability")
        if level in SHARING_ORDER and SHARING_ORDER.index(level) <= SHARING_ORDER.index(allowed):
            return passed(f"Sharing level is '{level}' (allowed up to '{allowed}').", 1)
        return failed(f"Sharing level is '{level}', above the allowed '{allowed}'.", [{"sharing_capability": level}], 1)

    @check("microsoft_365.secure_score.threshold", "Microsoft Secure Score at or above target", ["secure_score"], "medium")
    def secure_score(self, d) -> Outcome:
        target = self.setting("secure_score_min_pct", 60)
        s = d["secure_score"]
        pct = round(100 * (s.get("current") or 0) / (s.get("max") or 1), 1)
        if pct >= target:
            return passed(f"Secure Score is {pct}% (target {target}%).", 1)
        return failed(f"Secure Score is {pct}%, below the {target}% target.", [{"score_pct": pct}], 1)
