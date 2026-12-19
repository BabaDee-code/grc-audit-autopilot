"""Google Workspace: 2-Step Verification, inactive users and super admin count.

Uses the Admin SDK Directory API with a service account that has domain-wide
delegation for the read-only scope admin.directory.user.readonly, impersonating
an admin named in the config (GWS_ADMIN_EMAIL).
"""

from __future__ import annotations

from typing import Any

from ..models import Outcome, failed, from_findings, passed
from ..registry import register
from ._common import inactive_accounts
from .base import Collector, check, require

SCOPES = ["https://www.googleapis.com/auth/admin.directory.user.readonly"]


@register
class GoogleWorkspaceCollector(Collector):
    name = "google_workspace"
    display_name = "Google Workspace"
    category = "identity"
    description = "2-Step Verification enrollment and enforcement, inactive users, super admin count."
    env_vars = ("GOOGLE_APPLICATION_CREDENTIALS (service account key or WIF config)", "GWS_ADMIN_EMAIL")

    def gather_live(self) -> dict[str, Any]:
        discovery = require("googleapiclient.discovery", "gcp")
        gauth = require("google.auth", "gcp")
        creds, _ = gauth.default(scopes=SCOPES)
        admin_email = self.setting("admin_email") or self.env("GWS_ADMIN_EMAIL")
        if hasattr(creds, "with_subject"):
            creds = creds.with_subject(admin_email)
        directory = discovery.build("admin", "directory_v1", credentials=creds, cache_discovery=False)
        customer = self.setting("customer", "my_customer")
        self.context = {"customer": customer}

        users, token = [], None
        while True:
            resp = directory.users().list(customer=customer, maxResults=500, pageToken=token, projection="basic").execute()
            for u in resp.get("users", []):
                users.append(
                    {
                        "email": u["primaryEmail"],
                        "suspended": u.get("suspended", False),
                        "is_admin": u.get("isAdmin", False),
                        "enrolled_2sv": u.get("isEnrolledIn2Sv", False),
                        "enforced_2sv": u.get("isEnforcedIn2Sv", False),
                        "created": u.get("creationTime"),
                        "last_login": None if str(u.get("lastLoginTime", "")).startswith("1970") else u.get("lastLoginTime"),
                    }
                )
            token = resp.get("nextPageToken")
            if not token:
                break
        return {"users": users}

    def _active(self, d):
        return [u for u in d["users"] if not u["suspended"]]

    @check("google_workspace.users.2sv_enrolled", "Workspace users enrolled in 2-Step Verification", ["users"], "high")
    def enrolled(self, d) -> Outcome:
        users = self._active(d)
        findings = [{"user": u["email"], "admin": u["is_admin"]} for u in users if not u["enrolled_2sv"]]
        return from_findings(findings, len(users), "active users", "are not enrolled in 2-Step Verification")

    @check("google_workspace.users.2sv_enforced", "2-Step Verification enforced", ["users"], "high")
    def enforced(self, d) -> Outcome:
        users = self._active(d)
        findings = [{"user": u["email"]} for u in users if not u["enforced_2sv"]]
        return from_findings(findings, len(users), "active users", "are in an org unit where 2SV is not enforced")

    @check("google_workspace.users.inactive", "Inactive Workspace users are suspended", ["users"], "medium")
    def inactive(self, d) -> Outcome:
        return inactive_accounts(self._active(d), self.now, self.setting("inactive_days", 90), "email", "last_login", noun="active users")

    @check("google_workspace.admins.super_admin_count", "Super admin count within limits", ["users"], "high")
    def super_admins(self, d) -> Outcome:
        maximum = self.setting("super_admin_max", 4)
        admins = [u["email"] for u in self._active(d) if u["is_admin"]]
        if len(admins) <= maximum:
            return passed(f"{len(admins)} super admins (limit {maximum}).", len(admins))
        return failed(f"{len(admins)} super admins exceed the limit of {maximum}.", [{"admin": a} for a in admins], len(admins))
