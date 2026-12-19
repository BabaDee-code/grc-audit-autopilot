"""Okta: sign-on and authentication policies, password policy, inactive users and admin MFA.

Uses the Okta Management API with a read-only admin API token (OKTA_API_TOKEN)
or an OAuth service app scoped to okta.users.read, okta.policies.read,
okta.roles.read and okta.factors.read.
"""

from __future__ import annotations

from typing import Any

from ..http import RestClient
from ..models import Outcome, from_findings
from ..registry import register
from ._common import inactive_accounts
from .base import Collector, check


@register
class OktaCollector(Collector):
    name = "okta"
    display_name = "Okta"
    category = "identity"
    description = "MFA in sign-on and authentication policies, password policy, inactive users, admin MFA."
    env_vars = ("OKTA_DOMAIN", "OKTA_API_TOKEN")

    def gather_live(self) -> dict[str, Any]:
        domain = self.setting("domain") or self.env("OKTA_DOMAIN")
        client = RestClient(f"https://{domain}", headers={"Authorization": f"SSWS {self.env('OKTA_API_TOKEN')}"})
        self.context = {"domain": domain}

        policies = []
        for ptype in ("OKTA_SIGN_ON", "ACCESS_POLICY"):
            for p in client.paginate("/api/v1/policies", params={"type": ptype}):
                rules = []
                for r in client.paginate(f"/api/v1/policies/{p['id']}/rules"):
                    actions = r.get("actions", {})
                    signon = actions.get("signon", {})
                    app = actions.get("appSignOn", {})
                    rules.append(
                        {
                            "name": r.get("name"),
                            "status": r.get("status"),
                            "access": signon.get("access") or app.get("access"),
                            "require_factor": signon.get("requireFactor"),
                            "factor_mode": app.get("verificationMethod", {}).get("factorMode"),
                        }
                    )
                policies.append({"id": p["id"], "name": p.get("name"), "type": ptype, "status": p.get("status"), "rules": rules})

        password = []
        for p in client.paginate("/api/v1/policies", params={"type": "PASSWORD"}):
            pw = p.get("settings", {}).get("password", {})
            password.append(
                {
                    "name": p.get("name"),
                    "status": p.get("status"),
                    "min_length": pw.get("complexity", {}).get("minLength"),
                    "history_count": pw.get("age", {}).get("historyCount"),
                }
            )

        users = [
            {
                "id": u["id"],
                "login": u["profile"]["login"],
                "email": u["profile"].get("email"),
                "status": u["status"],
                "created": u.get("created"),
                "last_login": u.get("lastLogin"),
            }
            for u in client.paginate("/api/v1/users", params={"filter": 'status eq "ACTIVE"', "limit": 200})
        ]

        admins = []
        for a in client.paginate("/api/v1/iam/assignees/users", items_key="value"):
            uid = a.get("id")
            user = client.get(f"/api/v1/users/{uid}")
            factors = client.get(f"/api/v1/users/{uid}/factors") or []
            admins.append(
                {
                    "id": uid,
                    "login": user["profile"]["login"],
                    "active_factors": sorted(f["factorType"] for f in factors if f.get("status") == "ACTIVE"),
                }
            )

        return {"auth_policies": policies, "password_policies": password, "users": users, "admins": admins}

    @check("okta.policy.mfa_required", "Sign-on policies require MFA", ["auth_policies"], "critical")
    def mfa_policy(self, d) -> Outcome:
        findings, evaluated = [], 0
        for p in d["auth_policies"]:
            if p["status"] != "ACTIVE":
                continue
            for r in p["rules"]:
                if r["status"] != "ACTIVE" or r.get("access") == "DENY":
                    continue
                evaluated += 1
                if not (r.get("require_factor") or r.get("factor_mode") == "2FA"):
                    findings.append({"policy": p["name"], "rule": r["name"]})
        return from_findings(findings, evaluated, "active allow rules", "let users in without a second factor")

    @check("okta.policy.password_strength", "Password policy meets minimum length", ["password_policies"], "medium")
    def password(self, d) -> Outcome:
        minimum = self.setting("password_min_length", 12)
        active = [p for p in d["password_policies"] if p["status"] == "ACTIVE"]
        findings = [{"policy": p["name"], "min_length": p["min_length"]} for p in active if (p["min_length"] or 0) < minimum]
        return from_findings(findings, len(active), "active password policies", f"allow passwords shorter than {minimum}")

    @check("okta.users.inactive", "Inactive Okta users are deactivated", ["users"], "medium")
    def inactive(self, d) -> Outcome:
        return inactive_accounts(d["users"], self.now, self.setting("inactive_days", 90), "login", "last_login", noun="active users")

    @check("okta.admins.mfa_enrolled", "Okta administrators enrolled in MFA", ["admins"], "critical")
    def admin_mfa(self, d) -> Outcome:
        findings = [{"admin": a["login"]} for a in d["admins"] if not a["active_factors"]]
        return from_findings(findings, len(d["admins"]), "administrators", "have no active MFA factor")
