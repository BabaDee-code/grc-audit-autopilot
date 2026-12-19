"""HashiCorp Vault: audit devices, transit key rotation and root token usage.

Uses a token whose policy grants read on sys/audit, sys/auth, list/read on
transit/keys, and read on sys/internal/counters/tokens (see docs/permissions.md).
"""

from __future__ import annotations

from typing import Any

from ..http import RestClient
from ..models import Outcome, failed, from_findings, passed
from ..registry import register
from ..util import parse_ts
from .base import Collector, check


@register
class VaultCollector(Collector):
    name = "vault"
    display_name = "HashiCorp Vault"
    category = "secrets"
    description = "Audit devices enabled; transit encryption keys rotated; auth methods in use."
    env_vars = ("VAULT_ADDR", "VAULT_TOKEN", "VAULT_NAMESPACE (optional)")

    def gather_live(self) -> dict[str, Any]:
        addr = self.setting("addr") or self.env("VAULT_ADDR")
        headers = {"X-Vault-Token": self.env("VAULT_TOKEN")}
        namespace = self.setting("namespace") or self.env("VAULT_NAMESPACE", required=False)
        if namespace:
            headers["X-Vault-Namespace"] = namespace
        client = RestClient(addr, headers=headers)
        self.context = {"addr": addr, "namespace": namespace}
        audit = client.get("/v1/sys/audit") or {}
        audit_devices = [{"path": path, "type": cfg.get("type")} for path, cfg in (audit.get("data") or audit).items() if isinstance(cfg, dict)]
        auth = client.get("/v1/sys/auth") or {}
        auth_methods = [{"path": path, "type": cfg.get("type")} for path, cfg in (auth.get("data") or auth).items() if isinstance(cfg, dict)]
        mount = self.setting("transit_mount", "transit")
        keys = []
        listing = client.request("LIST", f"/v1/{mount}/keys")
        if listing.status_code == 200:
            for name in listing.json()["data"]["keys"]:
                k = client.get(f"/v1/{mount}/keys/{name}")["data"]
                latest = max(int(v) for v in k["keys"])
                keys.append(
                    {
                        "name": name,
                        "latest_version": latest,
                        "latest_created": k["keys"][str(latest)]
                        if not isinstance(k["keys"][str(latest)], dict)
                        else k["keys"][str(latest)].get("creation_time"),
                        "auto_rotate_period": k.get("auto_rotate_period", 0),
                    }
                )
        return {"audit_devices": audit_devices, "auth_methods": auth_methods, "transit_keys": keys}

    @check("vault.audit.devices_enabled", "Vault audit logging enabled", ["audit_devices"], "critical")
    def audit(self, d) -> Outcome:
        devices = d["audit_devices"]
        if devices:
            return passed(f"{len(devices)} audit device(s) enabled: {', '.join(x['path'] for x in devices)}.", len(devices))
        return failed("No audit devices are enabled; Vault requests are not being logged.", [{"resource": "sys/audit"}], 0)

    @check("vault.transit.key_rotation", "Transit encryption keys rotated within policy", ["transit_keys"], "medium")
    def rotation(self, d) -> Outcome:
        limit = self.setting("key_max_age_days", 365)
        findings = []
        for k in d["transit_keys"]:
            if k.get("auto_rotate_period"):
                continue
            created = parse_ts(k.get("latest_created"))
            age = (self.now - created).days if created else None
            if age is None or age > limit:
                findings.append({"key": k["name"], "age_days": age, "auto_rotate": False})
        return from_findings(findings, len(d["transit_keys"]), "transit keys", f"have no auto-rotation and are older than {limit} days")

    @check("vault.auth.no_userpass", "No shared username/password auth methods", ["auth_methods"], "medium")
    def userpass(self, d) -> Outcome:
        banned = set(self.setting("disallowed_auth_methods", ["userpass"]))
        findings = [m for m in d["auth_methods"] if m["type"] in banned]
        return from_findings(findings, len(d["auth_methods"]), "auth methods", "use a disallowed type")
