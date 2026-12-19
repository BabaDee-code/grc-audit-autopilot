"""GitHub: organization 2FA and base permissions, default branch protection, secret scanning.

Uses a fine-grained token or GitHub App with read-only Administration, Metadata
and Secret scanning alerts permissions on the org's repositories, plus
read-only org Members and Administration.
"""

from __future__ import annotations

import os
from typing import Any

from ..http import RestClient
from ..models import Outcome, failed, from_findings, passed
from ..registry import register
from .base import Collector, check


def github_client(collector: Collector) -> RestClient:
    api = collector.setting("api_url") or os.environ.get("GITHUB_API_URL", "https://api.github.com")
    return RestClient(
        api,
        headers={
            "Authorization": f"Bearer {collector.env('GITHUB_TOKEN')}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )


@register
class GitHubCollector(Collector):
    name = "github"
    display_name = "GitHub"
    category = "code"
    description = "Org 2FA, base permissions, default branch protection or rulesets, secret scanning."
    env_vars = ("GITHUB_TOKEN",)

    def gather_live(self) -> dict[str, Any]:
        org = self.required_setting("org")
        gh = github_client(self)
        self.context = {"org": org}
        o = gh.get(f"/orgs/{org}")
        org_data = {
            "login": o["login"],
            "two_factor_requirement_enabled": o.get("two_factor_requirement_enabled"),
            "default_repository_permission": o.get("default_repository_permission"),
        }
        names = self.setting("repos") or [r["name"] for r in gh.paginate(f"/orgs/{org}/repos", params={"per_page": 100, "type": "all"})]
        repos = []
        for name in names:
            r = gh.get(f"/repos/{org}/{name}")
            branch = r["default_branch"]
            protection = gh.get(f"/repos/{org}/{name}/branches/{branch}/protection", allow_404=True)
            rules = gh.get(f"/repos/{org}/{name}/rules/branches/{branch}", allow_404=True) or []
            reviews, force_push_blocked = 0, False
            if protection:
                reviews = (protection.get("required_pull_request_reviews") or {}).get("required_approving_review_count", 0)
                force_push_blocked = not (protection.get("allow_force_pushes") or {}).get("enabled", False)
            for rule in rules:
                if rule.get("type") == "pull_request":
                    reviews = max(reviews, rule.get("parameters", {}).get("required_approving_review_count", 0))
                if rule.get("type") == "non_fast_forward":
                    force_push_blocked = True
            sa = r.get("security_and_analysis") or {}
            repos.append(
                {
                    "name": name,
                    "archived": r.get("archived", False),
                    "visibility": r.get("visibility"),
                    "default_branch": branch,
                    "branch_protected": bool(protection) or bool(rules),
                    "required_approvals": reviews,
                    "force_push_blocked": force_push_blocked,
                    "secret_scanning": (sa.get("secret_scanning") or {}).get("status") == "enabled",
                    "push_protection": (sa.get("secret_scanning_push_protection") or {}).get("status") == "enabled",
                }
            )
        return {"organization": org_data, "repositories": repos}

    def _live_repos(self, d):
        return [r for r in d["repositories"] if not r["archived"]]

    @check("github.org.two_factor_required", "Organization requires 2FA", ["organization"], "critical")
    def two_factor(self, d) -> Outcome:
        org = d["organization"]
        if org.get("two_factor_requirement_enabled"):
            return passed(f"{org['login']} requires two-factor authentication.", 1)
        return failed(f"{org['login']} does not require two-factor authentication.", [{"org": org["login"]}], 1)

    @check("github.org.base_permissions", "Organization base permission is least privilege", ["organization"], "medium")
    def base_permission(self, d) -> Outcome:
        perm = d["organization"].get("default_repository_permission")
        if perm in ("none", "read"):
            return passed(f"Base repository permission is '{perm}'.", 1)
        return failed(f"Base repository permission is '{perm}', giving every member write access or more.", [{"permission": perm}], 1)

    @check("github.repo.branch_protection", "Default branches require reviewed pull requests", ["repositories"], "high")
    def branch_protection(self, d) -> Outcome:
        need = self.setting("required_approvals", 1)
        repos = self._live_repos(d)
        findings = [
            {"repo": r["name"], "branch": r["default_branch"], "approvals": r["required_approvals"], "force_push_blocked": r["force_push_blocked"]}
            for r in repos
            if not r["branch_protected"] or r["required_approvals"] < need or not r["force_push_blocked"]
        ]
        return from_findings(findings, len(repos), "active repositories", f"do not require {need}+ approvals and block force pushes")

    @check("github.repo.secret_scanning", "Secret scanning and push protection enabled", ["repositories"], "high")
    def secret_scanning(self, d) -> Outcome:
        repos = self._live_repos(d)
        findings = [
            {"repo": r["name"], "secret_scanning": r["secret_scanning"], "push_protection": r["push_protection"]}
            for r in repos
            if not (r["secret_scanning"] and r["push_protection"])
        ]
        return from_findings(findings, len(repos), "active repositories", "lack secret scanning or push protection")
