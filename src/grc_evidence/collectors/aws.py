"""AWS: IAM, CloudTrail, GuardDuty, KMS, S3, EBS and RDS evidence via boto3.

Credentials come from the standard boto3 chain (env vars, profile, SSO, or the
GitHub Actions OIDC role). Grant the read-only policy in docs/policies/aws-readonly-policy.json.
"""

from __future__ import annotations

import csv
import io
import time
from typing import Any

from ..models import Outcome, failed, from_findings, not_applicable, passed
from ..registry import register
from ..util import days_since, parse_ts
from .base import Collector, check, require


@register
class AwsCollector(Collector):
    name = "aws"
    display_name = "Amazon Web Services"
    category = "cloud"
    description = "IAM, root account, CloudTrail, GuardDuty, KMS, S3, EBS and RDS configuration."
    env_vars = ("AWS_PROFILE or AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY or OIDC role",)

    session_factory = None  # tests can inject a fake boto3 session

    # ------------------------------------------------------------------ live
    def _session(self):
        if self.session_factory:
            return self.session_factory()
        boto3 = require("boto3", "aws")
        return boto3.Session(profile_name=self.setting("profile"))

    def gather_live(self) -> dict[str, Any]:
        session = self._session()
        regions = self.setting("regions") or [session.region_name or "us-east-1"]
        iam = session.client("iam")
        sts = session.client("sts")
        account_id = sts.get_caller_identity()["Account"]
        self.context = {"account_id": account_id, "regions": regions}

        data: dict[str, Any] = {}
        data["account_summary"] = iam.get_account_summary()["SummaryMap"]
        data["credential_report"] = self._credential_report(iam)
        try:
            data["password_policy"] = iam.get_account_password_policy()["PasswordPolicy"]
        except iam.exceptions.NoSuchEntityException:
            data["password_policy"] = None

        trails = []
        ct = session.client("cloudtrail", region_name=regions[0])
        for trail in ct.describe_trails(includeShadowTrails=False)["trailList"]:
            status = ct.get_trail_status(Name=trail["TrailARN"])
            trails.append(
                {
                    "name": trail["Name"],
                    "home_region": trail.get("HomeRegion"),
                    "is_multi_region": trail.get("IsMultiRegionTrail", False),
                    "is_logging": status.get("IsLogging", False),
                    "log_file_validation": trail.get("LogFileValidationEnabled", False),
                    "kms_key_id": trail.get("KmsKeyId"),
                }
            )
        data["cloudtrail_trails"] = trails

        s3 = session.client("s3")
        buckets = []
        for bucket in s3.list_buckets().get("Buckets", []):
            try:
                rules = s3.get_bucket_encryption(Bucket=bucket["Name"])["ServerSideEncryptionConfiguration"]["Rules"]
                algo = rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
            except Exception:  # noqa: BLE001 - no encryption configuration
                algo = None
            buckets.append({"name": bucket["Name"], "sse_algorithm": algo})
        data["s3_buckets"] = buckets

        s3control = session.client("s3control", region_name=regions[0])
        try:
            data["s3_account_public_access_block"] = s3control.get_public_access_block(AccountId=account_id)["PublicAccessBlockConfiguration"]
        except Exception:  # noqa: BLE001 - NoSuchPublicAccessBlockConfiguration
            data["s3_account_public_access_block"] = None

        ebs, rds_instances, guardduty, kms_keys = {}, [], {}, []
        for region in regions:
            ec2 = session.client("ec2", region_name=region)
            ebs[region] = ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]

            rds = session.client("rds", region_name=region)
            for page in rds.get_paginator("describe_db_instances").paginate():
                for db in page["DBInstances"]:
                    rds_instances.append(
                        {
                            "id": db["DBInstanceIdentifier"],
                            "region": region,
                            "engine": db.get("Engine"),
                            "storage_encrypted": db.get("StorageEncrypted", False),
                            "backup_retention_days": db.get("BackupRetentionPeriod", 0),
                        }
                    )

            gd = session.client("guardduty", region_name=region)
            detector_ids = gd.list_detectors().get("DetectorIds", [])
            enabled = False
            for detector_id in detector_ids:
                enabled = enabled or gd.get_detector(DetectorId=detector_id).get("Status") == "ENABLED"
            guardduty[region] = {"detectors": len(detector_ids), "enabled": enabled}

            kms = session.client("kms", region_name=region)
            for page in kms.get_paginator("list_keys").paginate():
                for key in page["Keys"]:
                    meta = kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]
                    if meta.get("KeyManager") != "CUSTOMER" or meta.get("KeyState") != "Enabled":
                        continue
                    symmetric = meta.get("KeySpec", "SYMMETRIC_DEFAULT") == "SYMMETRIC_DEFAULT"
                    rotation = kms.get_key_rotation_status(KeyId=key["KeyId"])["KeyRotationEnabled"] if symmetric else None
                    kms_keys.append({"key_id": key["KeyId"], "region": region, "symmetric": symmetric, "rotation_enabled": rotation})
        data["ebs_default_encryption"] = ebs
        data["rds_instances"] = rds_instances
        data["guardduty_detectors"] = guardduty
        data["kms_keys"] = kms_keys
        return data

    @staticmethod
    def _credential_report(iam) -> list[dict[str, str]]:
        for _ in range(30):
            if iam.generate_credential_report()["State"] == "COMPLETE":
                break
            time.sleep(2)
        content = iam.get_credential_report()["Content"]
        text = content.decode("utf-8") if isinstance(content, bytes) else content
        return list(csv.DictReader(io.StringIO(text)))

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def _iam_users(report: list[dict[str, str]]) -> list[dict[str, str]]:
        return [row for row in report if row.get("user") != "<root_account>"]

    # ----------------------------------------------------------------- checks
    @check("aws.iam.root_mfa", "Root account has MFA enabled", ["account_summary"], "critical")
    def root_mfa(self, d) -> Outcome:
        if d["account_summary"].get("AccountMFAEnabled") == 1:
            return passed("Root account MFA is enabled.", 1)
        return failed("Root account MFA is not enabled.", [{"resource": "root"}], 1)

    @check("aws.iam.root_access_keys", "Root account has no access keys", ["account_summary"], "critical")
    def root_keys(self, d) -> Outcome:
        if d["account_summary"].get("AccountAccessKeysPresent", 0) == 0:
            return passed("Root account has no access keys.", 1)
        return failed("Root account has active access keys.", [{"resource": "root"}], 1)

    @check("aws.iam.root_recent_use", "Root account not used for daily work", ["credential_report"], "high")
    def root_recent_use(self, d) -> Outcome:
        window = self.setting("root_use_window_days", 30)
        root = next((r for r in d["credential_report"] if r.get("user") == "<root_account>"), None)
        if root is None:
            return not_applicable("Root account row missing from credential report.")
        uses = {f: root.get(f) for f in ("password_last_used", "access_key_1_last_used_date", "access_key_2_last_used_date")}
        recent = {f: v for f, v in uses.items() if (age := days_since(v, self.now)) is not None and age <= window}
        if recent:
            return failed(f"Root account was used in the last {window} days.", [{"resource": "root", **recent}], 1)
        return passed(f"Root account not used in the last {window} days.", 1)

    @check("aws.iam.user_mfa", "IAM users with console access have MFA", ["credential_report"], "high")
    def user_mfa(self, d) -> Outcome:
        users = [u for u in self._iam_users(d["credential_report"]) if u.get("password_enabled") == "true"]
        findings = [{"user": u["user"], "arn": u.get("arn")} for u in users if u.get("mfa_active") != "true"]
        return from_findings(findings, len(users), "console users", "have no MFA device")

    @check("aws.iam.inactive_users", "Inactive IAM users are removed", ["credential_report"], "medium")
    def inactive_users(self, d) -> Outcome:
        limit = self.setting("inactive_days", 90)
        users = self._iam_users(d["credential_report"])
        findings = []
        for u in users:
            activity = [parse_ts(u.get(f)) for f in ("password_last_used", "access_key_1_last_used_date", "access_key_2_last_used_date")]
            activity = [a for a in activity if a]
            last = max(activity) if activity else parse_ts(u.get("user_creation_time"))
            age = (self.now - last).days if last else None
            if age is None or age > limit:
                findings.append({"user": u["user"], "last_activity": last.isoformat() if last else None, "days_inactive": age})
        return from_findings(findings, len(users), "IAM users", f"have had no activity for over {limit} days")

    @check("aws.iam.access_key_rotation", "Active access keys rotated within policy", ["credential_report"], "medium")
    def key_rotation(self, d) -> Outcome:
        limit = self.setting("key_max_age_days", 90)
        findings, keys = [], 0
        for u in self._iam_users(d["credential_report"]):
            for n in (1, 2):
                if u.get(f"access_key_{n}_active") != "true":
                    continue
                keys += 1
                age = days_since(u.get(f"access_key_{n}_last_rotated"), self.now)
                if age is None or age > limit:
                    findings.append({"user": u["user"], "key": n, "age_days": round(age) if age is not None else None})
        return from_findings(findings, keys, "active access keys", f"are older than {limit} days")

    @check("aws.iam.password_policy", "Account password policy meets minimums", ["password_policy"], "medium")
    def password_policy(self, d) -> Outcome:
        policy = d["password_policy"]
        if not policy:
            return failed("No account password policy is set.", [{"resource": "password_policy"}], 1)
        min_len = self.setting("password_min_length", 14)
        min_reuse = self.setting("password_reuse_prevention", 24)
        problems = []
        if policy.get("MinimumPasswordLength", 0) < min_len:
            problems.append(f"minimum length {policy.get('MinimumPasswordLength')} < {min_len}")
        if policy.get("PasswordReusePrevention", 0) < min_reuse:
            problems.append(f"reuse prevention {policy.get('PasswordReusePrevention', 0)} < {min_reuse}")
        if problems:
            return failed("Password policy is weaker than required.", [{"resource": "password_policy", "issues": problems}], 1)
        return passed("Password policy meets the configured minimums.", 1)

    @check("aws.cloudtrail.multi_region_logging", "CloudTrail logs all regions", ["cloudtrail_trails"], "high")
    def cloudtrail(self, d) -> Outcome:
        trails = d["cloudtrail_trails"]
        good = [t for t in trails if t["is_multi_region"] and t["is_logging"]]
        if good:
            return passed(f"Multi-region trail(s) logging: {', '.join(t['name'] for t in good)}.", len(trails))
        return failed(
            "No multi-region CloudTrail trail is logging.",
            [{"trail": t["name"], "multi_region": t["is_multi_region"], "logging": t["is_logging"]} for t in trails],
            len(trails),
        )

    @check("aws.cloudtrail.log_validation", "CloudTrail log file validation enabled", ["cloudtrail_trails"], "medium")
    def cloudtrail_validation(self, d) -> Outcome:
        trails = d["cloudtrail_trails"]
        findings = [{"trail": t["name"]} for t in trails if not t.get("log_file_validation")]
        return from_findings(findings, len(trails), "trails", "lack log file integrity validation")

    @check("aws.guardduty.enabled", "GuardDuty threat detection enabled", ["guardduty_detectors"], "high")
    def guardduty(self, d) -> Outcome:
        regions = d["guardduty_detectors"]
        findings = [{"region": r} for r, info in regions.items() if not info.get("enabled")]
        return from_findings(findings, len(regions), "regions", "have no enabled GuardDuty detector")

    @check("aws.kms.key_rotation", "Customer-managed KMS keys rotate automatically", ["kms_keys"], "medium")
    def kms_rotation(self, d) -> Outcome:
        keys = [k for k in d["kms_keys"] if k.get("symmetric")]
        findings = [{"key_id": k["key_id"], "region": k["region"]} for k in keys if not k.get("rotation_enabled")]
        return from_findings(findings, len(keys), "symmetric customer-managed keys", "have rotation disabled")

    @check("aws.s3.default_encryption", "S3 buckets encrypted at rest", ["s3_buckets"], "high")
    def s3_encryption(self, d) -> Outcome:
        buckets = d["s3_buckets"]
        findings = [{"bucket": b["name"]} for b in buckets if not b.get("sse_algorithm")]
        return from_findings(findings, len(buckets), "buckets", "have no default encryption")

    @check("aws.s3.account_public_access_block", "S3 Block Public Access enabled for the account", ["s3_account_public_access_block"], "high")
    def s3_public_block(self, d) -> Outcome:
        cfg = d["s3_account_public_access_block"]
        flags = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
        if not cfg:
            return failed("Account-level S3 Block Public Access is not configured.", [{"resource": "account"}], 1)
        off = [f for f in flags if not cfg.get(f)]
        if off:
            return failed("Some Block Public Access settings are off.", [{"resource": "account", "disabled": off}], 1)
        return passed("All four account-level Block Public Access settings are on.", 1)

    @check("aws.ec2.ebs_default_encryption", "EBS encryption by default enabled", ["ebs_default_encryption"], "medium")
    def ebs(self, d) -> Outcome:
        regions = d["ebs_default_encryption"]
        findings = [{"region": r} for r, on in regions.items() if not on]
        return from_findings(findings, len(regions), "regions", "do not encrypt new EBS volumes by default")

    @check("aws.rds.storage_encryption", "RDS instances encrypted at rest", ["rds_instances"], "high")
    def rds_encryption(self, d) -> Outcome:
        dbs = d["rds_instances"]
        findings = [{"db": db["id"], "region": db["region"]} for db in dbs if not db.get("storage_encrypted")]
        return from_findings(findings, len(dbs), "RDS instances", "are not encrypted")

    @check("aws.rds.backups", "RDS automated backups retained", ["rds_instances"], "medium")
    def rds_backups(self, d) -> Outcome:
        minimum = self.setting("backup_retention_min_days", 7)
        dbs = d["rds_instances"]
        findings = [{"db": db["id"], "retention_days": db.get("backup_retention_days")} for db in dbs if db.get("backup_retention_days", 0) < minimum]
        return from_findings(findings, len(dbs), "RDS instances", f"keep backups for under {minimum} days")
