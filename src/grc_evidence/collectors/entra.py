"""Microsoft Entra ID: Conditional Access MFA, MFA registration, inactive users, Global Admin count.

Uses Microsoft Graph with an app registration granted Policy.Read.All,
AuditLog.Read.All, UserAuthenticationMethod.Read.All, User.Read.All and
RoleManagement.Read.Directory (application permissions, admin consented).
"""

from __future__ import annotations

from typing import Any

from ..http import RestClient
from ..models import Outcome, failed, from_findings, passed
from ..registry import register
from ._common import inactive_accounts
from .base import Collector, check, require

GLOBAL_ADMIN_TEMPLATE = "62e90394-69f5-4237-9190-012177145e10"
GRAPH = "https://graph.microsoft.com/v1.0"


def graph_client() -> RestClient:
    identity = require("azure.identity", "entra")
    token = identity.DefaultAzureCredential().get_token("https://graph.microsoft.com/.default").token
    return RestClient(GRAPH, headers={"Authorization": f"Bearer {token}", "ConsistencyLevel": "eventual"})


@register
class EntraCollector(Collector):
    name = "entra"
    display_name = "Microsoft Entra ID"
    category = "identity"
    description = "Conditional Access MFA, MFA registration, inactive users and Global Administrator count."
    env_vars = ("AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET (or federated credential)")

    def gather_live(self) -> dict[str, Any]:
        g = graph_client()
        org = g.get("/organization")["value"][0]
        self.context = {"tenant_id": org.get("id"), "tenant_name": org.get("displayName")}

        policies = [
            {
                "name": p.get("displayName"),
                "state": p.get("state"),
                "include_users": p.get("conditions", {}).get("users", {}).get("includeUsers", []),
                "exclude_users": p.get("conditions", {}).get("users", {}).get("excludeUsers", []),
                "include_applications": p.get("conditions", {}).get("applications", {}).get("includeApplications", []),
                "built_in_controls": (p.get("grantControls") or {}).get("builtInControls", []),
                "authentication_strength": ((p.get("grantControls") or {}).get("authenticationStrength") or {}).get("displayName"),
            }
            for p in g.paginate("/identity/conditionalAccess/policies")
        ]
        registration = [
            {"upn": r["userPrincipalName"], "is_mfa_registered": r.get("isMfaRegistered"), "is_admin": r.get("isAdmin"), "user_type": r.get("userType")}
            for r in g.paginate("/reports/authenticationMethods/userRegistrationDetails")
        ]
        users = [
            {
                "upn": u["userPrincipalName"],
                "enabled": u.get("accountEnabled"),
                "user_type": u.get("userType"),
                "created": u.get("createdDateTime"),
                "last_sign_in": (u.get("signInActivity") or {}).get("lastSignInDateTime"),
            }
            for u in g.paginate("/users", params={"$select": "userPrincipalName,accountEnabled,userType,createdDateTime,signInActivity", "$top": 999})
        ]
        admins = [m.get("userPrincipalName") or m.get("displayName") for m in g.paginate(f"/directoryRoles(roleTemplateId='{GLOBAL_ADMIN_TEMPLATE}')/members")]
        return {"conditional_access_policies": policies, "mfa_registration": registration, "users": users, "global_admins": admins}

    @check("entra.ca.mfa_all_users", "Conditional Access requires MFA for all users", ["conditional_access_policies"], "critical")
    def ca_mfa(self, d) -> Outcome:
        policies = d["conditional_access_policies"]
        for p in policies:
            if (
                p["state"] == "enabled"
                and "All" in p["include_users"]
                and "All" in p["include_applications"]
                and ("mfa" in p["built_in_controls"] or p.get("authentication_strength"))
            ):
                excluded = len(p.get("exclude_users", []))
                return passed(f"Policy '{p['name']}' requires MFA for all users and apps ({excluded} excluded accounts).", len(policies))
        return failed(
            "No enabled Conditional Access policy requires MFA for all users and all apps.",
            [{"policy": p["name"], "state": p["state"]} for p in policies],
            len(policies),
        )

    @check("entra.mfa.registration", "Member users registered for MFA", ["mfa_registration"], "high")
    def registration(self, d) -> Outcome:
        members = [r for r in d["mfa_registration"] if r.get("user_type", "member").lower() == "member"]
        findings = [{"user": r["upn"], "admin": bool(r.get("is_admin"))} for r in members if not r["is_mfa_registered"]]
        findings.sort(key=lambda f: not f["admin"])
        return from_findings(findings, len(members), "member users", "have not registered an MFA method")

    @check("entra.users.inactive", "Inactive Entra users are disabled", ["users"], "medium")
    def inactive(self, d) -> Outcome:
        enabled = [u for u in d["users"] if u["enabled"]]
        return inactive_accounts(enabled, self.now, self.setting("inactive_days", 90), "upn", "last_sign_in", noun="enabled users")

    @check("entra.roles.global_admin_count", "Global Administrator count within limits", ["global_admins"], "high")
    def global_admins(self, d) -> Outcome:
        low, high = self.setting("global_admin_min", 2), self.setting("global_admin_max", 4)
        count = len(d["global_admins"])
        if low <= count <= high:
            return passed(f"{count} Global Administrators (allowed {low} to {high}).", count)
        return failed(f"{count} Global Administrators; allowed range is {low} to {high}.", [{"admin": a} for a in d["global_admins"]], count)
