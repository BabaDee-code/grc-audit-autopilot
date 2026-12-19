"""Run orchestration: collectors -> correlations -> control mapping -> evidence and reports."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import registry
from .correlations import run_correlations
from .evidence import EvidenceStore, new_run_id
from .mapping import Catalog, ControlStatus
from .models import CheckResult, CollectorRun, Status
from .reporting import render_html, render_markdown, write_csvs
from .util import iso, utcnow


@dataclass
class RunSummary:
    run_id: str
    mode: str
    started_at: str
    finished_at: str
    frameworks: list[str]
    catalog: Catalog
    runs: list[CollectorRun] = field(default_factory=list)
    results: list[CheckResult] = field(default_factory=list)
    controls: list[ControlStatus] = field(default_factory=list)
    output_dir: Path | None = None

    def count(self, status: Status) -> int:
        return sum(1 for r in self.results if r.status == status)


def run_collection(
    collectors: list[str],
    config: dict[str, Any],
    *,
    mock: bool,
    output_root: Path | None,
    frameworks: list[str] | None = None,
    fixtures_dir: Path | None = None,
    catalog_path: Path | None = None,
    workers: int = 6,
) -> RunSummary:
    catalog = Catalog(catalog_path)
    frameworks = frameworks or config.get("run", {}).get("frameworks") or catalog.framework_names()
    unknown = [fw for fw in frameworks if fw not in catalog.frameworks]
    if unknown:
        raise ValueError(f"Unknown framework(s): {', '.join(unknown)}. Known: {', '.join(catalog.frameworks)}")

    started = utcnow()
    instances = [registry.get(name)(settings=config.get("collectors", {}).get(name) or {}, mock=mock, fixtures_dir=fixtures_dir) for name in collectors]
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        runs = list(pool.map(lambda c: c.run(), instances))

    by_name = {r.collector: r for r in runs}
    results = [res for r in runs for res in r.results]
    now = max((c.now for c in instances), default=started)
    results += run_correlations(by_name, now, config.get("correlations", {}))
    catalog.attach(results, frameworks)

    summary = RunSummary(
        run_id=new_run_id(started),
        mode="mock" if mock else "live",
        started_at=iso(started),
        finished_at=iso(utcnow()),
        frameworks=frameworks,
        catalog=catalog,
        runs=runs,
        results=results,
        controls=catalog.rollup(results, frameworks),
    )
    if output_root is not None:
        summary.output_dir = write_evidence(summary, Path(output_root))
    return summary


def write_evidence(summary: RunSummary, root: Path) -> Path:
    store = EvidenceStore(root, summary.run_id)
    for run in summary.runs:
        for dataset, data in run.datasets.items():
            store.write_dataset(run.collector, dataset, data, mode=run.mode, collected_at=run.finished_at, context=run.context)
    store.write_json("results/check_results.json", {"run_id": summary.run_id, "results": [r.to_dict() for r in summary.results]})
    store.write_json(
        "results/control_status.json",
        {
            "run_id": summary.run_id,
            "controls": [
                {
                    "framework": c.framework,
                    "control_id": c.control_id,
                    "title": c.title,
                    "status": c.status.value,
                    "checks": [{"check_id": cid, "status": s.value} for cid, s in c.checks],
                }
                for c in summary.controls
            ],
        },
    )
    store.write_json(
        "results/collectors.json",
        [
            {
                "collector": r.collector,
                "mode": r.mode,
                "started_at": r.started_at,
                "finished_at": r.finished_at,
                "context": r.context,
                "datasets": sorted(r.datasets),
                "error": r.error,
            }
            for r in summary.runs
        ],
    )
    store.write_text("reports/summary.md", render_markdown(summary))
    store.write_text("reports/summary.html", render_html(summary))
    for name, text in write_csvs(summary).items():
        store.write_text(f"reports/{name}", text)
    store.finalize(
        {
            "mode": summary.mode,
            "frameworks": summary.frameworks,
            "collectors": [r.collector for r in summary.runs],
            "totals": {s.value: summary.count(s) for s in Status},
        }
    )
    return store.dir
