"""Slack: two-factor authentication for members and admin count.

Uses a bot or user token with users:read. The has_2fa field is only returned
to tokens of workspace admins/owners on paid plans.
"""

from __future__ import annotations

from typing import Any

from ..http import RestClient
from ..models import Outcome, failed, from_findings, passed
from ..registry import register
from .base import Collector, check


@register
class SlackCollector(Collector):
    name = "slack"
    display_name = "Slack"
    category = "collaboration"
    description = "Two-factor authentication across members; workspace admin and owner count."
    env_vars = ("SLACK_TOKEN",)

    def gather_live(self) -> dict[str, Any]:
        client = RestClient("https://slack.com/api", headers={"Authorization": f"Bearer {self.env('SLACK_TOKEN')}"})
        team = client.get("/team.info").get("team", {})
        self.context = {"team": team.get("domain")}
        members = []
        for m in client.paginate_cursor(
            "/users.list", {"limit": 200}, items_key="members", cursor_param="cursor", cursor_path=["response_metadata", "next_cursor"]
        ):
            if m.get("is_bot") or m.get("id") == "USLACKBOT":
                continue
            members.append(
                {
                    "id": m["id"],
                    "email": (m.get("profile") or {}).get("email"),
                    "deleted": m.get("deleted", False),
                    "is_admin": m.get("is_admin", False),
                    "is_owner": m.get("is_owner", False),
                    "is_restricted": m.get("is_restricted", False),
                    "has_2fa": m.get("has_2fa"),
                }
            )
        return {"members": members}

    @check("slack.members.two_factor", "Slack members use two-factor authentication", ["members"], "high")
    def two_factor(self, d) -> Outcome:
        active = [m for m in d["members"] if not m["deleted"]]
        findings = [{"member": m["email"] or m["id"], "admin": m["is_admin"]} for m in active if m.get("has_2fa") is False]
        return from_findings(findings, len(active), "active members", "have not turned on two-factor authentication")

    @check("slack.members.admin_count", "Slack admin and owner count within limits", ["members"], "medium")
    def admins(self, d) -> Outcome:
        maximum = self.setting("admin_max", 5)
        admins = [m["email"] or m["id"] for m in d["members"] if not m["deleted"] and (m["is_admin"] or m["is_owner"])]
        if len(admins) <= maximum:
            return passed(f"{len(admins)} admins and owners (limit {maximum}).", len(admins))
        return failed(f"{len(admins)} admins and owners exceed the limit of {maximum}.", [{"admin": a} for a in admins], len(admins))
