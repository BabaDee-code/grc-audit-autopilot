"""GitLab: group 2FA, protected default branches, merge request approvals, owner count.

Uses a group access token (or PAT) with the read_api scope. Works with
gitlab.com and self-managed instances (GITLAB_URL).
"""

from __future__ import annotations

import os
from typing import Any
from urllib.parse import quote

from ..http import RestClient
from ..models import Outcome, failed, from_findings, passed
from ..registry import register
from .base import Collector, check

DEVELOPER, MAINTAINER, OWNER = 30, 40, 50


@register
class GitLabCollector(Collector):
    name = "gitlab"
    display_name = "GitLab"
    category = "code"
    description = "Group 2FA, protected default branches, MR approval rules and owner count."
    env_vars = ("GITLAB_TOKEN", "GITLAB_URL (optional)")

    def gather_live(self) -> dict[str, Any]:
        group = self.required_setting("group")
        url = self.setting("url") or os.environ.get("GITLAB_URL", "https://gitlab.com")
        gl = RestClient(f"{url}/api/v4", headers={"PRIVATE-TOKEN": self.env("GITLAB_TOKEN")})
        gid = quote(str(group), safe="")
        self.context = {"group": group, "url": url}

        g = gl.get(f"/groups/{gid}")
        group_data = {
            "full_path": g["full_path"],
            "require_two_factor_authentication": g.get("require_two_factor_authentication"),
            "two_factor_grace_period": g.get("two_factor_grace_period"),
        }

        projects = []
        for p in gl.paginate(f"/groups/{gid}/projects", params={"include_subgroups": "true", "archived": "false", "per_page": 100}):
            branch = p.get("default_branch")
            protected = gl.get(f"/projects/{p['id']}/protected_branches/{quote(branch or '', safe='')}", allow_404=True) if branch else None
            rules = gl.get(f"/projects/{p['id']}/approval_rules", allow_404=True) or []
            approvals = gl.get(f"/projects/{p['id']}/approvals", allow_404=True) or {}
            required = max([r.get("approvals_required", 0) for r in rules] + [approvals.get("approvals_before_merge", 0) or 0])
            projects.append(
                {
                    "path": p["path_with_namespace"],
                    "default_branch": branch,
                    "protected": protected is not None,
                    "allow_force_push": bool(protected and protected.get("allow_force_push")),
                    "push_access_levels": [lvl.get("access_level") for lvl in (protected or {}).get("push_access_levels", [])],
                    "approvals_required": required,
                    "author_can_approve": bool(approvals.get("merge_requests_author_approval")),
                }
            )

        members = [
            {"username": m["username"], "access_level": m["access_level"], "state": m.get("state")}
            for m in gl.paginate(f"/groups/{gid}/members/all", params={"per_page": 100})
        ]
        return {"group": group_data, "projects": projects, "members": members}

    @check("gitlab.group.two_factor_required", "Group requires 2FA", ["group"], "critical")
    def two_factor(self, d) -> Outcome:
        g = d["group"]
        if g.get("require_two_factor_authentication"):
            return passed(f"{g['full_path']} requires 2FA (grace period {g.get('two_factor_grace_period')}h).", 1)
        return failed(f"{g['full_path']} does not require 2FA.", [{"group": g["full_path"]}], 1)

    @check("gitlab.project.protected_default_branch", "Default branches protected from direct pushes", ["projects"], "high")
    def protected(self, d) -> Outcome:
        findings = []
        for p in d["projects"]:
            levels = [lvl for lvl in p["push_access_levels"] if lvl is not None]
            weak_push = any(0 < lvl < MAINTAINER for lvl in levels)
            if not p["protected"] or p["allow_force_push"] or weak_push:
                findings.append({"project": p["path"], "protected": p["protected"], "force_push": p["allow_force_push"], "push_levels": levels})
        return from_findings(findings, len(d["projects"]), "projects", "leave the default branch open to direct or force pushes")

    @check("gitlab.project.mr_approvals", "Merge requests need independent approval", ["projects"], "high")
    def approvals(self, d) -> Outcome:
        need = self.setting("required_approvals", 1)
        findings = [
            {"project": p["path"], "approvals_required": p["approvals_required"], "author_can_approve": p["author_can_approve"]}
            for p in d["projects"]
            if p["approvals_required"] < need or p["author_can_approve"]
        ]
        return from_findings(findings, len(d["projects"]), "projects", f"do not require {need}+ approvals from someone other than the author")

    @check("gitlab.group.owner_count", "Group owner count within limits", ["members"], "medium")
    def owners(self, d) -> Outcome:
        maximum = self.setting("owner_max", 3)
        owners = [m["username"] for m in d["members"] if m["access_level"] >= OWNER and m.get("state", "active") == "active"]
        if len(owners) <= maximum:
            return passed(f"{len(owners)} group owners (limit {maximum}).", len(owners))
        return failed(f"{len(owners)} group owners exceed the limit of {maximum}.", [{"owner": o} for o in owners], len(owners))
