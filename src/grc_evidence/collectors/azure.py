"""Azure: storage accounts, activity log export, SQL TDE and Defender plans via the Azure SDK.

Authenticates with DefaultAzureCredential (az login, a service principal in
AZURE_CLIENT_ID/AZURE_TENANT_ID/AZURE_CLIENT_SECRET, or GitHub OIDC). Assign the
built-in Reader and Security Reader roles on the subscription.
"""

from __future__ import annotations

from typing import Any

from ..models import Outcome, failed, from_findings, passed
from ..registry import register
from .base import Collector, check, require

DEFAULT_DEFENDER_PLANS = ["VirtualMachines", "SqlServers", "StorageAccounts", "KeyVaults"]


def _rg(resource_id: str) -> str:
    parts = resource_id.split("/")
    return parts[parts.index("resourceGroups") + 1] if "resourceGroups" in parts else ""


@register
class AzureCollector(Collector):
    name = "azure"
    display_name = "Microsoft Azure"
    category = "cloud"
    description = "Storage account security, activity log export, SQL TDE and Defender for Cloud plans."
    env_vars = ("AZURE_SUBSCRIPTION_ID", "AZURE_TENANT_ID/AZURE_CLIENT_ID/AZURE_CLIENT_SECRET or az login")

    def gather_live(self) -> dict[str, Any]:
        identity = require("azure.identity", "azure")
        storage_mod = require("azure.mgmt.storage", "azure")
        monitor_mod = require("azure.mgmt.monitor", "azure")
        sql_mod = require("azure.mgmt.sql", "azure")
        security_mod = require("azure.mgmt.security", "azure")

        sub = self.setting("subscription_id") or self.env("AZURE_SUBSCRIPTION_ID")
        cred = identity.DefaultAzureCredential()
        self.context = {"subscription_id": sub}

        storage = storage_mod.StorageManagementClient(cred, sub)
        accounts = []
        for acct in storage.storage_accounts.list():
            enc = getattr(acct, "encryption", None)
            accounts.append(
                {
                    "name": acct.name,
                    "resource_group": _rg(acct.id),
                    "https_only": bool(acct.enable_https_traffic_only),
                    "min_tls_version": acct.minimum_tls_version,
                    "allow_blob_public_access": bool(acct.allow_blob_public_access),
                    "encryption_key_source": getattr(enc, "key_source", None),
                }
            )

        monitor = monitor_mod.MonitorManagementClient(cred, sub)
        settings = monitor.subscription_diagnostic_settings.list(sub)
        diagnostics = [
            {
                "name": s.name,
                "enabled_categories": sorted(log.category for log in (s.logs or []) if log.enabled),
                "destination": s.workspace_id or s.storage_account_id or s.event_hub_authorization_rule_id,
            }
            for s in getattr(settings, "value", settings) or []
        ]

        sql = sql_mod.SqlManagementClient(cred, sub)
        databases = []
        for server in sql.servers.list():
            rg = _rg(server.id)
            for db in sql.databases.list_by_server(rg, server.name):
                if db.name == "master":
                    continue
                tde = sql.transparent_data_encryptions.get(rg, server.name, db.name, "current")
                databases.append({"server": server.name, "database": db.name, "tde_state": str(getattr(tde, "state", "")).split(".")[-1]})

        security = security_mod.SecurityCenter(cred, sub)
        try:
            pricings = security.pricings.list(scope_id=f"subscriptions/{sub}")
        except TypeError:  # older SDKs take no scope argument
            pricings = security.pricings.list()
        plans = [{"name": p.name, "tier": str(p.pricing_tier).split(".")[-1]} for p in getattr(pricings, "value", pricings)]

        return {"storage_accounts": accounts, "activity_log_diagnostics": diagnostics, "sql_databases": databases, "defender_plans": plans}

    @check("azure.storage.secure_transfer", "Storage accounts require HTTPS and TLS 1.2", ["storage_accounts"], "high")
    def secure_transfer(self, d) -> Outcome:
        accts = d["storage_accounts"]
        findings = [
            {"account": a["name"], "https_only": a["https_only"], "min_tls": a["min_tls_version"]}
            for a in accts
            if not a["https_only"] or a["min_tls_version"] not in ("TLS1_2", "TLS1_3")
        ]
        return from_findings(findings, len(accts), "storage accounts", "allow HTTP or TLS below 1.2")

    @check("azure.storage.no_public_blob_access", "Anonymous blob access disabled", ["storage_accounts"], "critical")
    def public_blob(self, d) -> Outcome:
        accts = d["storage_accounts"]
        findings = [{"account": a["name"]} for a in accts if a["allow_blob_public_access"]]
        return from_findings(findings, len(accts), "storage accounts", "allow anonymous blob access")

    @check("azure.storage.encryption_at_rest", "Storage encrypted at rest with approved keys", ["storage_accounts"], "medium")
    def encryption(self, d) -> Outcome:
        require_cmk = self.setting("require_customer_managed_keys", False)
        accts = d["storage_accounts"]
        findings = []
        for a in accts:
            src = a.get("encryption_key_source")
            if not src or (require_cmk and src != "Microsoft.Keyvault"):
                findings.append({"account": a["name"], "key_source": src})
        return from_findings(findings, len(accts), "storage accounts", "do not use the required encryption keys")

    @check("azure.monitor.activity_log_export", "Activity log exported for retention", ["activity_log_diagnostics"], "high")
    def activity_log(self, d) -> Outcome:
        needed = {"Administrative", "Security", "Policy"}
        for s in d["activity_log_diagnostics"]:
            if needed <= set(s["enabled_categories"]):
                return passed(f"Diagnostic setting '{s['name']}' exports the activity log.", len(d["activity_log_diagnostics"]))
        return failed(
            "No diagnostic setting exports Administrative, Security and Policy activity logs.",
            [{"setting": s["name"], "categories": s["enabled_categories"]} for s in d["activity_log_diagnostics"]],
            len(d["activity_log_diagnostics"]),
        )

    @check("azure.sql.tde_enabled", "SQL databases use Transparent Data Encryption", ["sql_databases"], "high")
    def tde(self, d) -> Outcome:
        dbs = d["sql_databases"]
        findings = [{"server": db["server"], "database": db["database"]} for db in dbs if db["tde_state"] != "Enabled"]
        return from_findings(findings, len(dbs), "databases", "have TDE off")

    @check("azure.defender.plans_enabled", "Defender for Cloud plans enabled", ["defender_plans"], "high")
    def defender(self, d) -> Outcome:
        required = self.setting("required_defender_plans", DEFAULT_DEFENDER_PLANS)
        tiers = {p["name"]: p["tier"] for p in d["defender_plans"]}
        findings = [{"plan": name, "tier": tiers.get(name, "missing")} for name in required if tiers.get(name) != "Standard"]
        return from_findings(findings, len(required), "required Defender plans", "are not on the Standard tier")
