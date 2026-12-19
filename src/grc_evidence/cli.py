"""Command-line interface: ``grc-evidence run | list | controls | verify``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, registry
from .config import enabled_collectors, load_config
from .engine import run_collection
from .evidence import verify_run
from .mapping import Catalog
from .models import Status


def _split(value: str | None) -> list[str] | None:
    return [v.strip() for v in value.split(",") if v.strip()] if value else None


def cmd_run(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    names = _split(args.collectors) or enabled_collectors(config)
    if not names:
        if not args.mock:
            print("No collectors selected. Pass --collectors or enable them in --config.", file=sys.stderr)
            return 2
        names = list(registry.all_collectors())
    for name in names:
        registry.get(name)  # fail early on typos
    output = None if args.no_output else Path(args.output or config["run"].get("output_dir", "evidence"))
    summary = run_collection(
        names,
        config,
        mock=args.mock,
        output_root=output,
        frameworks=_split(args.frameworks),
        fixtures_dir=Path(args.fixtures) if args.fixtures else None,
        catalog_path=Path(args.catalog) if args.catalog else None,
    )

    width = max(len(r.check_id) for r in summary.results)
    if not args.quiet:
        for r in sorted(summary.results, key=lambda r: r.check_id):
            print(f"{r.status.value:<10} {r.check_id:<{width}}  {r.summary}")
    totals = {s: summary.count(s) for s in Status}
    skipped = totals[Status.NOT_TESTED] + totals[Status.NOT_APPLICABLE]
    print(
        f"\n{len(summary.results)} checks from {len(summary.runs)} sources: "
        f"{totals[Status.PASS]} passed, {totals[Status.FAIL]} failed, {totals[Status.ERROR]} errors, "
        f"{skipped} not tested or not applicable ({summary.mode} mode)."
    )
    if summary.output_dir:
        print(f"Evidence written to {summary.output_dir}")
        print(f"Report: {summary.output_dir / 'reports' / 'summary.html'}")
    if args.fail_on == "fail" and totals[Status.FAIL]:
        return 1
    if args.fail_on == "error" and (totals[Status.FAIL] or totals[Status.ERROR]):
        return 1
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    rows = []
    for name, cls in registry.all_collectors().items():
        rows.append(
            {
                "name": name,
                "display_name": cls.display_name,
                "category": cls.category,
                "checks": [s.check_id for _, s in cls.check_specs()],
                "env_vars": list(cls.env_vars),
                "description": cls.description,
            }
        )
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    for row in sorted(rows, key=lambda r: (r["category"], r["name"])):
        print(f"{row['name']:<18} {row['category']:<14} {len(row['checks']):>2} checks  {row['description']}")
    print(f"\n{len(rows)} collectors, {sum(len(r['checks']) for r in rows)} checks (plus cross-source correlations).")
    return 0


def cmd_controls(args: argparse.Namespace) -> int:
    catalog = Catalog(Path(args.catalog) if args.catalog else None)
    frameworks = _split(args.frameworks) or catalog.framework_names()
    for fw in frameworks:
        print(f"\n{catalog.frameworks[fw]['name']}")
        for cid, title in catalog.frameworks[fw]["controls"].items():
            checks = sorted(ch for ch, m in catalog.checks.items() if cid in m.get(fw, []))
            print(f"  {cid:<10} {title}")
            for ch in checks:
                print(f"  {'':<10}   - {ch}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    report = verify_run(Path(args.run_dir))
    print(f"Checked {report.checked_files} files. Signature: {report.signature}.")
    if report.ok:
        print("OK: evidence matches its manifest; nothing was changed after collection.")
        return 0
    for p in report.problems:
        print(f"TAMPERED: {p}")
    return 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="grc-evidence", description="Collect audit evidence from cloud, identity and SaaS APIs.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="Run collectors and write evidence plus reports")
    run.add_argument("--mock", action="store_true", help="Use bundled sample data instead of calling APIs")
    run.add_argument("-c", "--config", help="YAML config file (see config.example.yaml)")
    run.add_argument("--collectors", help="Comma-separated collectors to run (default: enabled in config, or all in mock mode)")
    run.add_argument("--frameworks", help="Comma-separated frameworks for the report (soc2, iso27001, nist_800_53)")
    run.add_argument("-o", "--output", help="Evidence output directory (default: ./evidence)")
    run.add_argument("--no-output", action="store_true", help="Print results only; write no evidence")
    run.add_argument("--fixtures", help="Directory of fixture JSON files to use in mock mode")
    run.add_argument("--catalog", help="Custom control catalog YAML")
    run.add_argument("--fail-on", choices=["never", "fail", "error"], default="never", help="Exit 1 on failed checks (or on failures and errors)")
    run.add_argument("-q", "--quiet", action="store_true", help="Print only the totals")
    run.set_defaults(func=cmd_run)

    ls = sub.add_parser("list", help="List available collectors and their checks")
    ls.add_argument("--json", action="store_true")
    ls.set_defaults(func=cmd_list)

    ctl = sub.add_parser("controls", help="Show which checks provide evidence for each control")
    ctl.add_argument("--frameworks")
    ctl.add_argument("--catalog")
    ctl.set_defaults(func=cmd_controls)

    ver = sub.add_parser("verify", help="Verify an evidence run against its manifest")
    ver.add_argument("run_dir")
    ver.set_defaults(func=cmd_verify)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
