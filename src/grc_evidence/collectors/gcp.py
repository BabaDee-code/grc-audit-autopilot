"""Google Cloud: IAM, audit logging, Cloud Storage and Cloud SQL via the Google API client.

Authenticates with Application Default Credentials (gcloud auth, a workload
identity pool in CI, or GOOGLE_APPLICATION_CREDENTIALS).
"""

from __future__ import annotations

from typing import Any

from ..models import Outcome, failed, from_findings, passed
from ..registry import register
from ..util import days_since
from .base import Collector, check, require

PRIMITIVE_ROLES = {"roles/owner", "roles/editor"}
PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}


@register
class GcpCollector(Collector):
    name = "gcp"
    display_name = "Google Cloud"
    category = "cloud"
    description = "Project IAM, service account keys, audit logs, Cloud Storage and Cloud SQL."
    env_vars = ("GOOGLE_APPLICATION_CREDENTIALS or gcloud ADC",)

    def gather_live(self) -> dict[str, Any]:
        discovery = require("googleapiclient.discovery", "gcp")
        project = self.required_setting("project_id")
        self.context = {"project_id": project}

        crm = discovery.build("cloudresourcemanager", "v1", cache_discovery=False)
        policy = crm.projects().getIamPolicy(resource=project, body={"options": {"requestedPolicyVersion": 3}}).execute()

        iam = discovery.build("iam", "v1", cache_discovery=False)
        keys = []
        accounts = iam.projects().serviceAccounts().list(name=f"projects/{project}").execute().get("accounts", [])
        for sa in accounts:
            resp = iam.projects().serviceAccounts().keys().list(name=sa["name"], keyTypes="USER_MANAGED").execute()
            for key in resp.get("keys", []):
                keys.append({"service_account": sa["email"], "key_id": key["name"].split("/")[-1], "valid_after_time": key.get("validAfterTime")})

        storage = discovery.build("storage", "v1", cache_discovery=False)
        buckets = []
        for b in storage.buckets().list(project=project).execute().get("items", []):
            bpolicy = storage.buckets().getIamPolicy(bucket=b["name"]).execute()
            members = {m for binding in bpolicy.get("bindings", []) for m in binding.get("members", [])}
            buckets.append(
                {
                    "name": b["name"],
                    "uniform_bucket_level_access": b.get("iamConfiguration", {}).get("uniformBucketLevelAccess", {}).get("enabled", False),
                    "public": bool(members & PUBLIC_MEMBERS),
                    "kms_key": b.get("encryption", {}).get("defaultKmsKeyName"),
                }
            )

        sqladmin = discovery.build("sqladmin", "v1beta4", cache_discovery=False)
        instances = []
        for inst in sqladmin.instances().list(project=project).execute().get("items", []):
            settings = inst.get("settings", {})
            ip = settings.get("ipConfiguration", {})
            instances.append(
                {
                    "name": inst["name"],
                    "backup_enabled": settings.get("backupConfiguration", {}).get("enabled", False),
                    "require_ssl": ip.get("requireSsl", False) or ip.get("sslMode") in ("ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"),
                    "public_ip": ip.get("ipv4Enabled", False),
                }
            )

        return {
            "iam_policy": {"bindings": policy.get("bindings", []), "auditConfigs": policy.get("auditConfigs", [])},
            "service_account_keys": keys,
            "buckets": buckets,
            "sql_instances": instances,
        }

    @check("gcp.iam.primitive_roles", "Basic Owner/Editor roles not broadly granted", ["iam_policy"], "high")
    def primitive_roles(self, d) -> Outcome:
        allowed = set(self.setting("allowed_primitive_members", []))
        findings, evaluated = [], 0
        for binding in d["iam_policy"]["bindings"]:
            if binding["role"] not in PRIMITIVE_ROLES:
                continue
            for member in binding.get("members", []):
                evaluated += 1
                if member.split(":", 1)[0] in ("user", "group") and member not in allowed:
                    findings.append({"member": member, "role": binding["role"]})
        return from_findings(findings, evaluated, "basic-role grants", "go to people outside the allowed list")

    @check("gcp.iam.sa_key_rotation", "Service account keys rotated within policy", ["service_account_keys"], "medium")
    def sa_keys(self, d) -> Outcome:
        limit = self.setting("key_max_age_days", 90)
        keys = d["service_account_keys"]
        findings = []
        for k in keys:
            age = days_since(k.get("valid_after_time"), self.now)
            if age is None or age > limit:
                findings.append({"service_account": k["service_account"], "key_id": k["key_id"], "age_days": round(age) if age else None})
        return from_findings(findings, len(keys), "user-managed keys", f"are older than {limit} days")

    @check("gcp.logging.data_access_audit_logs", "Data Access audit logs enabled for all services", ["iam_policy"], "high")
    def audit_logs(self, d) -> Outcome:
        for cfg in d["iam_policy"].get("auditConfigs", []):
            if cfg.get("service") == "allServices":
                types = {c.get("logType") for c in cfg.get("auditLogConfigs", []) if not c.get("exemptedMembers")}
                missing = {"ADMIN_READ", "DATA_READ", "DATA_WRITE"} - types
                if not missing:
                    return passed("Admin read, data read and data write audit logs are on for all services.", 1)
                return failed("Some audit log types are off for allServices.", [{"missing": sorted(missing)}], 1)
        return failed("No allServices audit log configuration exists.", [{"resource": "project auditConfigs"}], 1)

    @check("gcp.storage.uniform_access", "Buckets use uniform bucket-level access", ["buckets"], "medium")
    def uniform(self, d) -> Outcome:
        findings = [{"bucket": b["name"]} for b in d["buckets"] if not b["uniform_bucket_level_access"]]
        return from_findings(findings, len(d["buckets"]), "buckets", "still allow object ACLs")

    @check("gcp.storage.no_public_buckets", "No publicly readable buckets", ["buckets"], "critical")
    def public(self, d) -> Outcome:
        allowed = set(self.setting("allowed_public_buckets", []))
        findings = [{"bucket": b["name"]} for b in d["buckets"] if b["public"] and b["name"] not in allowed]
        return from_findings(findings, len(d["buckets"]), "buckets", "are open to allUsers or allAuthenticatedUsers")

    @check("gcp.sql.backups_enabled", "Cloud SQL automated backups enabled", ["sql_instances"], "medium")
    def sql_backups(self, d) -> Outcome:
        findings = [{"instance": i["name"]} for i in d["sql_instances"] if not i["backup_enabled"]]
        return from_findings(findings, len(d["sql_instances"]), "SQL instances", "have backups off")

    @check("gcp.sql.require_ssl", "Cloud SQL requires encrypted connections", ["sql_instances"], "medium")
    def sql_ssl(self, d) -> Outcome:
        findings = [{"instance": i["name"]} for i in d["sql_instances"] if not i["require_ssl"]]
        return from_findings(findings, len(d["sql_instances"]), "SQL instances", "accept unencrypted connections")
