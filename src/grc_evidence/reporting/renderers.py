from __future__ import annotations

import csv
import html
import io
from collections import Counter
from typing import TYPE_CHECKING

from ..models import Status

if TYPE_CHECKING:
    from ..engine import RunSummary

ICON = {"PASS": "✅", "FAIL": "❌", "ERROR": "⚠️", "N/A": "➖", "NOT_TESTED": "▫️"}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
MAX_FINDINGS = 10


def _counts(statuses) -> Counter:
    return Counter(s.value if isinstance(s, Status) else s for s in statuses)


def _finding_text(f: dict) -> str:
    return ", ".join(f"{k}={v}" for k, v in f.items())


def _sorted_results(summary: RunSummary):
    order = {"FAIL": 0, "ERROR": 1, "PASS": 2, "N/A": 3, "NOT_TESTED": 4}
    return sorted(summary.results, key=lambda r: (order[r.status.value], SEVERITY_ORDER.get(r.severity, 9), r.check_id))


def render_markdown(summary: RunSummary) -> str:
    c = _counts(r.status for r in summary.results)
    lines = [
        "# Control Evidence Summary",
        "",
        f"- **Run:** `{summary.run_id}` ({summary.mode} mode)",
        f"- **Collected:** {summary.started_at} to {summary.finished_at}",
        f"- **Sources:** {', '.join(r.display_name for r in summary.runs)}",
        f"- **Checks:** {len(summary.results)} total, {c['PASS']} passed, {c['FAIL']} failed, {c['ERROR']} errors, "
        f"{c['N/A'] + c['NOT_TESTED']} not applicable or not tested",
        "",
    ]
    if summary.mode == "mock":
        lines += ["> Mock mode: results come from bundled sample data, not from real systems.", ""]
    errors = [r for r in summary.runs if r.error]
    if errors:
        lines += ["## Collection errors", ""] + [f"- **{r.display_name}:** {r.error}" for r in errors] + [""]

    for fw in summary.frameworks:
        controls = [cs for cs in summary.controls if cs.framework == fw]
        tested = [cs for cs in controls if cs.status != Status.NOT_TESTED]
        cc = _counts(cs.status for cs in tested)
        lines += [
            f"## {summary.catalog.frameworks[fw]['name']}",
            "",
            f"{len(tested)} of {len(controls)} controls have automated evidence: {cc['PASS']} pass, {cc['FAIL']} fail, {cc['ERROR']} error.",
            "",
            "| Control | Title | Status | Checks (pass/fail/error) |",
            "|---|---|---|---|",
        ]
        for cs in controls:
            n = cs.counts()
            checks = f"{len(cs.checks)} ({n.get('PASS', 0)}/{n.get('FAIL', 0)}/{n.get('ERROR', 0)})" if cs.checks else "none"
            lines.append(f"| {cs.control_id} | {cs.title} | {ICON[cs.status.value]} {cs.status.value} | {checks} |")
        lines.append("")

    lines += ["## Check results", "", "| Status | Severity | Check | Source | Summary |", "|---|---|---|---|---|"]
    for r in _sorted_results(summary):
        lines.append(f"| {ICON[r.status.value]} {r.status.value} | {r.severity} | `{r.check_id}` | {r.collector} | {r.summary.replace('|', '/')} |")
    lines.append("")

    failing = [r for r in _sorted_results(summary) if r.status == Status.FAIL]
    if failing:
        lines += ["## Findings", ""]
        for r in failing:
            controls = "; ".join(f"{fw}: {', '.join(ids)}" for fw, ids in r.controls.items())
            lines += [
                f"### `{r.check_id}`: {r.title}",
                "",
                f"{r.summary}  ",
                f"Severity: **{r.severity}**. Controls: {controls}. Evidence: {', '.join(r.evidence_refs)}",
                "",
            ]
            for f in r.findings[:MAX_FINDINGS]:
                lines.append(f"- {_finding_text(f)}")
            if len(r.findings) > MAX_FINDINGS:
                lines.append(f"- ...and {len(r.findings) - MAX_FINDINGS} more in results/check_results.json")
            lines.append("")
    lines += ["---", "Integrity: every file in this run is listed with its SHA-256 in `manifest.json`. Run `grc-evidence verify <run dir>` to check it.", ""]
    return "\n".join(lines)


CSS = """
body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;margin:2rem auto;max-width:1100px;color:#1f2328;padding:0 1rem}
h1{margin-bottom:.25rem}h2{margin-top:2rem;border-bottom:1px solid #d0d7de;padding-bottom:.3rem}
table{border-collapse:collapse;width:100%;font-size:.9rem;margin:.5rem 0}th,td{border:1px solid #d0d7de;padding:.35rem .5rem;text-align:left;vertical-align:top}
th{background:#f6f8fa}.s{font-weight:600;white-space:nowrap}.PASS{color:#1a7f37}.FAIL{color:#cf222e}.ERROR{color:#9a6700}.NA,.NOT_TESTED{color:#656d76}
.tiles{display:flex;gap:1rem;flex-wrap:wrap}.tile{border:1px solid #d0d7de;border-radius:8px;padding:.75rem 1rem;min-width:120px}.tile b{display:block;font-size:1.6rem}
.banner{background:#fff8c5;border:1px solid #d4a72c;padding:.5rem .75rem;border-radius:6px}code{font-size:.85em}details{margin:.25rem 0}
"""


def _cls(status: Status) -> str:
    return "NA" if status == Status.NOT_APPLICABLE else status.value


def render_html(summary: RunSummary) -> str:
    e = html.escape
    c = _counts(r.status for r in summary.results)
    out = [
        f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>Control Evidence Summary {e(summary.run_id)}</title><style>{CSS}</style></head><body>"
    ]
    out.append(
        f"<h1>Control Evidence Summary</h1><p>Run <code>{e(summary.run_id)}</code> ({e(summary.mode)} mode), {e(summary.started_at)} to {e(summary.finished_at)}</p>"
    )
    if summary.mode == "mock":
        out.append("<p class='banner'>Mock mode: results come from bundled sample data, not from real systems.</p>")
    out.append("<div class='tiles'>")
    for label, key in (("Passed", "PASS"), ("Failed", "FAIL"), ("Errors", "ERROR")):
        out.append(f"<div class='tile'><b class='{key}'>{c[key]}</b>{label}</div>")
    out.append(f"<div class='tile'><b>{len(summary.runs)}</b>Sources</div></div>")

    for fw in summary.frameworks:
        out.append(f"<h2>{e(summary.catalog.frameworks[fw]['name'])}</h2><table><tr><th>Control</th><th>Title</th><th>Status</th><th>Checks</th></tr>")
        for cs in (x for x in summary.controls if x.framework == fw):
            checks = "<br>".join(f"<span class='{_cls(s)}'>{e(s.value)}</span> <code>{e(cid)}</code>" for cid, s in cs.checks) or "none"
            out.append(f"<tr><td>{e(cs.control_id)}</td><td>{e(cs.title)}</td><td class='s {_cls(cs.status)}'>{e(cs.status.value)}</td><td>{checks}</td></tr>")
        out.append("</table>")

    out.append("<h2>Check results</h2><table><tr><th>Status</th><th>Severity</th><th>Check</th><th>Summary and findings</th></tr>")
    for r in _sorted_results(summary):
        details = ""
        if r.findings:
            items = "".join(f"<li>{e(_finding_text(f))}</li>" for f in r.findings[:MAX_FINDINGS])
            more = f"<li>...and {len(r.findings) - MAX_FINDINGS} more</li>" if len(r.findings) > MAX_FINDINGS else ""
            details = f"<details><summary>{len(r.findings)} finding(s)</summary><ul>{items}{more}</ul></details>"
        out.append(
            f"<tr><td class='s {_cls(r.status)}'>{e(r.status.value)}</td><td>{e(r.severity)}</td><td><code>{e(r.check_id)}</code><br>{e(r.title)}</td><td>{e(r.summary)}{details}</td></tr>"
        )
    out.append(
        "</table><p>Every file in this run is listed with its SHA-256 in <code>manifest.json</code>. Verify with <code>grc-evidence verify &lt;run dir&gt;</code>.</p></body></html>"
    )
    return "\n".join(out)


def write_csvs(summary: RunSummary) -> dict[str, str]:
    frameworks = summary.frameworks
    checks = io.StringIO()
    w = csv.writer(checks)
    w.writerow(["check_id", "title", "source", "status", "severity", "resources_evaluated", "findings", "summary", *frameworks])
    for r in sorted(summary.results, key=lambda r: r.check_id):
        w.writerow(
            [
                r.check_id,
                r.title,
                r.collector,
                r.status.value,
                r.severity,
                r.resources_evaluated,
                len(r.findings),
                r.summary,
                *["; ".join(r.controls.get(fw, [])) for fw in frameworks],
            ]
        )
    controls = io.StringIO()
    w = csv.writer(controls)
    w.writerow(["framework", "control_id", "title", "status", "passed", "failed", "errors", "checks"])
    for cs in summary.controls:
        n = cs.counts()
        w.writerow(
            [
                cs.framework,
                cs.control_id,
                cs.title,
                cs.status.value,
                n.get("PASS", 0),
                n.get("FAIL", 0),
                n.get("ERROR", 0),
                "; ".join(cid for cid, _ in cs.checks),
            ]
        )
    return {"checks.csv": checks.getvalue(), "controls.csv": controls.getvalue()}
