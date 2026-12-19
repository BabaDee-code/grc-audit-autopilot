"""Exercise live-mode code paths offline, with fake SDK clients and a fake HTTP session."""

import io

import pytest

from grc_evidence import http as http_mod
from grc_evidence import registry
from grc_evidence.http import RestClient
from grc_evidence.models import Status

from .conftest import FakeSession

# ---------------------------------------------------------------- HTTP client


def test_paginate_follows_link_headers():
    session = FakeSession(
        {
            "/items?page=2": [{"id": 3}],
            "/items": (200, [{"id": 1}, {"id": 2}], {"Link": '<https://api.test/items?page=2>; rel="next"'}),
        }
    )
    client = RestClient("https://api.test", session=session)
    assert [i["id"] for i in client.paginate("/items")] == [1, 2, 3]


def test_paginate_follows_odata_next_link():
    session = FakeSession(
        {
            "/users?$skiptoken=abc": {"value": [{"id": "b"}]},
            "/users": {"value": [{"id": "a"}], "@odata.nextLink": "https://graph.test/users?$skiptoken=abc"},
        }
    )
    client = RestClient("https://graph.test", session=session)
    assert [u["id"] for u in client.paginate("/users")] == ["a", "b"]


def test_retries_on_429(monkeypatch):
    monkeypatch.setattr(http_mod.time, "sleep", lambda s: None)
    calls = {"n": 0}

    class Flaky(FakeSession):
        def request(self, method, url, params=None, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                from .conftest import make_response

                return make_response(url, {}, 429, {"Retry-After": "1"})
            return super().request(method, url, params, **kw)

    client = RestClient("https://api.test", session=Flaky({"/ok": {"fine": True}}))
    assert client.get("/ok") == {"fine": True}
    assert calls["n"] == 2


# ---------------------------------------------------------------- GitHub (REST)


@pytest.fixture
def github_routes():
    return {
        "/orgs/acme": {"login": "acme", "two_factor_requirement_enabled": True, "default_repository_permission": "read"},
        "/orgs/acme/repos": [{"name": "api"}, {"name": "docs"}],
        "/repos/acme/api": {
            "default_branch": "main",
            "archived": False,
            "visibility": "private",
            "security_and_analysis": {"secret_scanning": {"status": "enabled"}, "secret_scanning_push_protection": {"status": "enabled"}},
        },
        "/repos/acme/api/branches/main/protection": {
            "required_pull_request_reviews": {"required_approving_review_count": 1},
            "allow_force_pushes": {"enabled": False},
        },
        "/repos/acme/api/rules/branches/main": [],
        "/repos/acme/docs": {"default_branch": "main", "archived": False, "visibility": "public", "security_and_analysis": {}},
        "/repos/acme/docs/branches/main/protection": (404, {"message": "Branch not protected"}),
        "/repos/acme/docs/rules/branches/main": [{"type": "pull_request", "parameters": {"required_approving_review_count": 1}}, {"type": "non_fast_forward"}],
    }


def test_github_live_gather(monkeypatch, github_routes):
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    session = FakeSession(github_routes)
    monkeypatch.setattr(http_mod.requests, "Session", lambda: session)
    run = registry.get("github")(settings={"org": "acme"}).run()
    assert run.error is None, run.error
    repos = {r["name"]: r for r in run.datasets["repositories"]}
    assert repos["docs"]["branch_protected"] and repos["docs"]["required_approvals"] == 1  # via ruleset
    results = {r.check_id: r.status for r in run.results}
    assert results["github.org.base_permissions"] == Status.PASS
    assert results["github.repo.branch_protection"] == Status.PASS
    assert results["github.repo.secret_scanning"] == Status.FAIL
    assert session.headers["Authorization"] == "Bearer test-token"


def test_bamboohr_live_gather(monkeypatch):
    monkeypatch.setenv("BAMBOOHR_API_KEY", "k")
    session = FakeSession(
        {
            "/reports/custom": {
                "employees": [
                    {
                        "id": 1,
                        "workEmail": "a@x.example",
                        "displayName": "A",
                        "status": "Active",
                        "hireDate": "2024-01-01",
                        "terminationDate": "0000-00-00",
                        "supervisorEmail": "m@x.example",
                    },
                    {
                        "id": 2,
                        "workEmail": "b@x.example",
                        "displayName": "B",
                        "status": "Inactive",
                        "hireDate": "2023-01-01",
                        "terminationDate": "2026-01-31",
                        "supervisorEmail": None,
                    },
                ]
            }
        }
    )
    monkeypatch.setattr(http_mod.requests, "Session", lambda: session)
    run = registry.get("bamboohr")(settings={"company_domain": "x"}).run()
    assert run.error is None
    emps = run.datasets["employees"]
    assert [e["status"] for e in emps] == ["active", "terminated"]
    assert emps[0]["termination_date"] is None


# ---------------------------------------------------------------- Vendors (file)


def test_vendors_reads_csv(tmp_path):
    path = tmp_path / "vendors.csv"
    path.write_text(
        "name,criticality,owner,last_review_date,soc2_report_expiry,dpa_signed,data_access\n"
        "Acme Cloud,critical,sec@x.example,2026-01-01,2099-01-01,yes,yes\n"
        "Tiny Tool,low,,,,no,no\n"
    )
    run = registry.get("vendors")(settings={"path": str(path)}).run()
    assert run.error is None
    assert all(r.status in (Status.PASS, Status.FAIL) for r in run.results)
    assert run.datasets["vendors"][0]["dpa_signed"] is True


# ---------------------------------------------------------------- AWS (boto3)


class _Exc:
    class NoSuchEntityException(Exception):
        pass


class FakePaginator:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **kw):
        return iter(self.pages)


class FakeClient:
    exceptions = _Exc

    def __init__(self, service):
        self.service = service

    # IAM / STS
    def get_caller_identity(self):
        return {"Account": "123456789012"}

    def get_account_summary(self):
        return {"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}}

    def generate_credential_report(self):
        return {"State": "COMPLETE"}

    def get_credential_report(self):
        text = io.StringIO()
        text.write(
            "user,arn,user_creation_time,password_enabled,password_last_used,mfa_active,access_key_1_active,access_key_1_last_rotated,"
            "access_key_1_last_used_date,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date\n"
        )
        text.write("<root_account>,arn,2020-01-01T00:00:00+00:00,not_supported,no_information,true,false,N/A,N/A,false,N/A,N/A\n")
        return {"Content": text.getvalue().encode()}

    def get_account_password_policy(self):
        raise _Exc.NoSuchEntityException()

    # CloudTrail
    def describe_trails(self, **kw):
        return {"trailList": [{"Name": "t", "TrailARN": "arn:t", "IsMultiRegionTrail": True, "LogFileValidationEnabled": True}]}

    def get_trail_status(self, Name):
        return {"IsLogging": True}

    # S3
    def list_buckets(self):
        return {"Buckets": [{"Name": "b1"}]}

    def get_bucket_encryption(self, Bucket):
        return {"ServerSideEncryptionConfiguration": {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}}

    def get_public_access_block(self, AccountId):
        return {"PublicAccessBlockConfiguration": dict.fromkeys(("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True)}

    # EC2 / RDS / GuardDuty / KMS
    def get_ebs_encryption_by_default(self):
        return {"EbsEncryptionByDefault": True}

    def get_paginator(self, op):
        if op == "describe_db_instances":
            return FakePaginator([{"DBInstances": [{"DBInstanceIdentifier": "db1", "StorageEncrypted": True, "BackupRetentionPeriod": 7}]}])
        return FakePaginator([{"Keys": [{"KeyId": "k1"}]}])

    def list_detectors(self):
        return {"DetectorIds": ["d1"]}

    def get_detector(self, DetectorId):
        return {"Status": "ENABLED"}

    def describe_key(self, KeyId):
        return {"KeyMetadata": {"KeyManager": "CUSTOMER", "KeyState": "Enabled", "KeySpec": "SYMMETRIC_DEFAULT"}}

    def get_key_rotation_status(self, KeyId):
        return {"KeyRotationEnabled": True}


class FakeSessionAws:
    region_name = "us-east-1"

    def client(self, service, region_name=None):
        return FakeClient(service)


def test_aws_live_gather_with_fake_boto(monkeypatch):
    cls = registry.get("aws")
    monkeypatch.setattr(cls, "session_factory", staticmethod(lambda: FakeSessionAws()))
    run = cls().run()
    assert run.error is None, run.error
    assert run.context["account_id"] == "123456789012"
    results = {r.check_id: r.status for r in run.results}
    assert results["aws.iam.password_policy"] == Status.FAIL  # no policy set
    assert results["aws.iam.root_mfa"] == Status.PASS
    assert results["aws.guardduty.enabled"] == Status.PASS
    assert results["aws.kms.key_rotation"] == Status.PASS
    assert results["aws.iam.user_mfa"] == Status.NOT_APPLICABLE  # only root in report
