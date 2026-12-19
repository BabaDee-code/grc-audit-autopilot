"""Vendor review tracker: third-party risk evidence from a YAML or CSV register.

Point ``vendors.path`` at a file you maintain (or export from your GRC tool)
with columns: name, criticality, owner, last_review_date, soc2_report_expiry,
dpa_signed, data_access. This collector reads a file, so it needs no API.
"""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

import yaml

from ..models import Outcome, from_findings
from ..registry import register
from ..util import days_since, parse_ts
from .base import Collector, check

TRUE = {"true", "yes", "y", "1"}


def _bool(value: Any) -> bool:
    return value is True or str(value).strip().lower() in TRUE


@register
class VendorsCollector(Collector):
    name = "vendors"
    display_name = "Vendor review tracker"
    category = "vendor"
    description = "Third-party risk reviews, SOC 2 report currency and DPAs from a vendor register file."
    env_vars = ()

    def gather_live(self) -> dict[str, Any]:
        path = Path(self.required_setting("path"))
        self.context = {"register": str(path)}
        if path.suffix.lower() == ".csv":
            with path.open(newline="", encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
        else:
            rows = yaml.safe_load(path.read_text(encoding="utf-8")) or []
            rows = rows.get("vendors", rows) if isinstance(rows, dict) else rows
        vendors = [
            {
                "name": r.get("name"),
                "criticality": str(r.get("criticality", "low")).lower(),
                "owner": r.get("owner"),
                "last_review_date": str(r["last_review_date"]) if r.get("last_review_date") else None,
                "soc2_report_expiry": str(r["soc2_report_expiry"]) if r.get("soc2_report_expiry") else None,
                "dpa_signed": _bool(r.get("dpa_signed")),
                "data_access": _bool(r.get("data_access")),
            }
            for r in rows
        ]
        return {"vendors": vendors}

    def _in_scope(self, d, levels=("high", "critical")):
        return [v for v in d["vendors"] if v["criticality"] in levels]

    @check("vendors.reviews.current", "Critical vendors reviewed within the last year", ["vendors"], "medium")
    def reviews(self, d) -> Outcome:
        window = self.setting("review_window_days", 365)
        vendors = self._in_scope(d)
        findings = []
        for v in vendors:
            age = days_since(v.get("last_review_date"), self.now)
            if age is None or age > window:
                findings.append({"vendor": v["name"], "last_review": v.get("last_review_date"), "owner": v.get("owner")})
        return from_findings(findings, len(vendors), "high/critical vendors", f"have not been reviewed in {window} days")

    @check("vendors.soc2.current", "Critical vendors have a current SOC 2 report", ["vendors"], "medium")
    def soc2(self, d) -> Outcome:
        vendors = self._in_scope(d)
        findings = []
        for v in vendors:
            expiry = parse_ts(v.get("soc2_report_expiry"))
            if expiry is None or expiry < self.now:
                findings.append({"vendor": v["name"], "soc2_report_expiry": v.get("soc2_report_expiry")})
        return from_findings(findings, len(vendors), "high/critical vendors", "have a missing or expired SOC 2 report")

    @check("vendors.dpa.signed", "Vendors with data access have a signed DPA", ["vendors"], "high")
    def dpa(self, d) -> Outcome:
        vendors = [v for v in d["vendors"] if v["data_access"]]
        findings = [{"vendor": v["name"]} for v in vendors if not v["dpa_signed"]]
        return from_findings(findings, len(vendors), "vendors with data access", "have no signed data processing agreement")
