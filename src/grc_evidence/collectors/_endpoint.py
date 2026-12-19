"""Shared checks for device management sources (Jamf, Intune).

Each returns a normalized ``devices`` dataset::

    {"serial", "hostname", "user", "os", "os_version", "encrypted", "last_seen", "compliant"}
"""

from __future__ import annotations

from ..models import Outcome, from_findings
from ..util import days_since, version_tuple
from .base import Collector, check


class EndpointCollector(Collector):
    category = "endpoint"

    @check("{collector}.devices.disk_encryption", "Managed devices have full-disk encryption", ["devices"], "high")
    def disk_encryption(self, d) -> Outcome:
        findings = [{"device": x["hostname"], "serial": x["serial"], "user": x.get("user")} for x in d["devices"] if not x.get("encrypted")]
        return from_findings(findings, len(d["devices"]), "devices", "are not encrypted")

    @check("{collector}.devices.os_current", "Managed devices run a supported OS version", ["devices"], "medium")
    def os_current(self, d) -> Outcome:
        minimums = self.setting("min_os_versions", {"macOS": "14.0", "Windows": "10.0.19045", "iOS": "17.0"})
        findings, evaluated = [], 0
        for x in d["devices"]:
            minimum = minimums.get(x.get("os"))
            if not minimum:
                continue
            evaluated += 1
            if version_tuple(x.get("os_version", "0")) < version_tuple(minimum):
                findings.append({"device": x["hostname"], "os": x["os"], "version": x.get("os_version"), "minimum": minimum})
        return from_findings(findings, evaluated, "devices", "run an OS older than the supported minimum")

    @check("{collector}.devices.checkin_recent", "Managed devices checked in recently", ["devices"], "low")
    def checkin(self, d) -> Outcome:
        limit = self.setting("stale_days", 30)
        findings = []
        for x in d["devices"]:
            age = days_since(x.get("last_seen"), self.now)
            if age is None or age > limit:
                findings.append({"device": x["hostname"], "last_seen": x.get("last_seen")})
        return from_findings(findings, len(d["devices"]), "devices", f"have not checked in for over {limit} days")
