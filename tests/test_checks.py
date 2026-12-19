"""Targeted tests for check logic: each check is a pure function over normalized datasets."""

import copy

from grc_evidence import registry
from grc_evidence.collectors._common import inactive_accounts, sla_breaches
from grc_evidence.models import Status


def collector(name, **settings):
    c = registry.get(name)(settings=settings, mock=True)
    data = c.load_fixture()
    return c, copy.deepcopy(data)


def test_aws_root_mfa_fails_when_disabled():
    c, d = collector("aws")
    assert c.root_mfa(d).status == Status.PASS
    d["account_summary"]["AccountMFAEnabled"] = 0
    assert c.root_mfa(d).status == Status.FAIL


def test_aws_password_policy_missing_fails():
    c, d = collector("aws")
    d["password_policy"] = None
    assert c.password_policy(d).status == Status.FAIL


def test_aws_thresholds_are_configurable():
    c, d = collector("aws", key_max_age_days=2000, inactive_days=2000)
    assert c.key_rotation(d).status == Status.PASS
    assert c.inactive_users(d).status == Status.PASS


def test_aws_user_mfa_findings_name_the_user():
    c, d = collector("aws")
    out = c.user_mfa(d)
    assert out.status == Status.FAIL
    assert [f["user"] for f in out.findings] == ["bob.martinez"]


def test_inactive_accounts_uses_creation_date_when_never_signed_in(now):
    accounts = [
        {"id": "new", "last": None, "created": "2026-12-01T00:00:00Z"},
        {"id": "old", "last": None, "created": "2025-01-01T00:00:00Z"},
        {"id": "active", "last": "2026-12-14T00:00:00Z", "created": "2020-01-01T00:00:00Z"},
    ]
    out = inactive_accounts(accounts, now, 90, "id", "last")
    assert [f["account"] for f in out.findings] == ["old"]


def test_sla_breaches_ignores_unlisted_severities(now):
    items = [
        {"id": 1, "sev": "critical", "opened": "2026-11-01T00:00:00Z"},
        {"id": 2, "sev": "low", "opened": "2020-01-01T00:00:00Z"},
        {"id": 3, "sev": "high", "opened": "2026-11-01T00:00:00Z", "closed": "2026-11-10T00:00:00Z"},
    ]
    out = sla_breaches(items, now, {"critical": 15, "high": 30}, "id", "sev", "opened", "closed")
    assert out.evaluated == 2
    assert [f["id"] for f in out.findings] == [1]


def test_okta_deny_rules_do_not_need_mfa():
    c, d = collector("okta")
    d["auth_policies"] = [p for p in d["auth_policies"] if p["name"] == "Default Policy"]
    assert c.mfa_policy(d).status == Status.PASS


def test_entra_ca_policy_must_cover_all_users():
    c, d = collector("entra")
    assert c.ca_mfa(d).status == Status.PASS
    d["conditional_access_policies"][0]["include_users"] = ["some-group-id"]
    assert c.ca_mfa(d).status == Status.FAIL


def test_entra_global_admin_bounds():
    c, d = collector("entra", global_admin_min=3)
    assert c.global_admins(d).status == Status.FAIL


def test_github_ignores_archived_repos_and_requires_approvals():
    c, d = collector("github", required_approvals=2)
    out = c.branch_protection(d)
    names = {f["repo"] for f in out.findings}
    assert "old-marketing-site" not in names
    assert {"web", "infra"} <= names


def test_gitlab_developer_push_access_fails():
    c, d = collector("gitlab")
    out = c.protected(d)
    assert [f["project"] for f in out.findings] == ["acme-example/frontend"]


def test_gcp_allowed_members_are_respected():
    c, d = collector("gcp", allowed_primitive_members=["user:dana.lee@acme.example", "group:platform-admins@acme.example", "user:bob.martinez@acme.example"])
    assert c.primitive_roles(d).status == Status.PASS


def test_azure_cmk_requirement():
    c, d = collector("azure")
    assert c.encryption(d).status == Status.PASS
    c2, d2 = collector("azure", require_customer_managed_keys=True)
    assert c2.encryption(d2).status == Status.FAIL


def test_endpoint_os_minimum_is_configurable():
    c, d = collector("jamf", min_os_versions={"macOS": "13.0"})
    assert c.os_current(d).status == Status.PASS


def test_hr_records_flag_missing_termination_date():
    c, d = collector("workday")
    out = c.records_complete(d)
    assert out.findings[0]["employee_id"] == "W1011"


def test_vendor_checks_scope_by_criticality():
    c, d = collector("vendors")
    out = c.reviews(d)
    assert [f["vendor"] for f in out.findings] == ["Okta"]
    assert [f["vendor"] for f in c.dpa(d).findings] == ["Email Marketing Tool"]


def test_m365_sharing_levels():
    c, d = collector("microsoft_365")
    d["sharepoint_settings"]["sharing_capability"] = "existingExternalUserSharingOnly"
    assert c.sharing(d).status == Status.PASS


def test_vault_auto_rotated_keys_pass():
    c, d = collector("vault")
    d["transit_keys"] = [k for k in d["transit_keys"] if k["auto_rotate_period"]]
    assert c.rotation(d).status == Status.PASS


def test_empty_dataset_is_not_applicable():
    c, d = collector("aws")
    d["rds_instances"] = []
    assert c.rds_encryption(d).status == Status.NOT_APPLICABLE


def test_check_raising_is_reported_as_error(monkeypatch):
    cls = registry.get("slack")
    original = cls.two_factor

    def boom(self, d):
        raise RuntimeError("bad data")

    boom._check_spec = original._check_spec
    monkeypatch.setattr(cls, "two_factor", boom)
    run = cls(mock=True).run()
    result = next(r for r in run.results if r.check_id == "slack.members.two_factor")
    assert result.status == Status.ERROR and "bad data" in result.summary
