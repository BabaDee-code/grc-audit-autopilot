"""Evidence store: timestamped JSON with SHA-256 hashes and a signed manifest.

Layout of one run::

    evidence/<run_id>/
      raw/<collector>/<dataset>.json   one envelope per dataset (metadata + data + data hash)
      results/check_results.json       every check result with control mappings
      results/control_status.json      per-control roll-up
      reports/summary.md|summary.html|checks.csv|controls.csv
      manifest.json                    path, size and SHA-256 of every file above
      manifest.sha256                  hash of manifest.json, `sha256sum -c` compatible
      manifest.sig                     optional HMAC-SHA256 when GRC_EVIDENCE_SIGNING_KEY is set

Hashing the canonical JSON of each payload, then hashing every file into a
manifest, lets an auditor confirm nothing was edited after collection.
"""

from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import os
import platform
import secrets
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from . import __version__
from .util import canonical_json, iso, sha256_hex, utcnow

SCHEMA_VERSION = "1.0"
SIGNING_ENV = "GRC_EVIDENCE_SIGNING_KEY"


def new_run_id(now: datetime | None = None) -> str:
    return f"{(now or utcnow()).strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"


def _operator() -> str:
    for var in ("GRC_OPERATOR", "GITHUB_ACTOR"):
        if os.environ.get(var):
            return os.environ[var]
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001
        return "unknown"


class EvidenceStore:
    def __init__(self, root: Path, run_id: str) -> None:
        self.run_id = run_id
        self.dir = Path(root) / run_id
        self.dir.mkdir(parents=True, exist_ok=False)

    def write_json(self, rel: str, obj: Any) -> Path:
        path = self.dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False, default=str) + "\n", encoding="utf-8")
        return path

    def write_text(self, rel: str, text: str) -> Path:
        path = self.dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def write_dataset(self, collector: str, dataset: str, data: Any, *, mode: str, collected_at: str, context: dict[str, Any]) -> Path:
        envelope = {
            "schema_version": SCHEMA_VERSION,
            "metadata": {
                "run_id": self.run_id,
                "collector": collector,
                "dataset": dataset,
                "collected_at": collected_at,
                "mode": mode,
                "source": context,
                "tool": "grc-audit-autopilot",
                "tool_version": __version__,
                "operator": _operator(),
                "host": platform.node(),
                "record_count": len(data) if isinstance(data, (list, dict)) else 1,
            },
            "integrity": {
                "algorithm": "sha256",
                "canonicalization": "JSON with sorted keys, separators (',', ':'), UTF-8",
                "data_sha256": sha256_hex(canonical_json(data)),
            },
            "data": data,
        }
        return self.write_json(f"raw/{collector}/{dataset}.json", envelope)

    def finalize(self, extra: dict[str, Any] | None = None) -> Path:
        files = []
        for path in sorted(p for p in self.dir.rglob("*") if p.is_file()):
            rel = path.relative_to(self.dir).as_posix()
            if rel.startswith("manifest."):
                continue
            files.append({"path": rel, "bytes": path.stat().st_size, "sha256": sha256_file(path)})
        manifest = {
            "schema_version": SCHEMA_VERSION,
            "run_id": self.run_id,
            "created_at": iso(utcnow()),
            "tool_version": __version__,
            **(extra or {}),
            "files": files,
        }
        mpath = self.write_json("manifest.json", manifest)
        digest = sha256_file(mpath)
        self.write_text("manifest.sha256", f"{digest}  manifest.json\n")
        key = os.environ.get(SIGNING_ENV)
        if key:
            self.write_text("manifest.sig", hmac.new(key.encode(), mpath.read_bytes(), hashlib.sha256).hexdigest() + "\n")
        return mpath


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass
class VerifyReport:
    ok: bool = True
    checked_files: int = 0
    problems: list[str] = field(default_factory=list)
    signature: str = "absent"

    def fail(self, msg: str) -> None:
        self.ok = False
        self.problems.append(msg)


def verify_run(run_dir: Path, key: str | None = None) -> VerifyReport:
    """Re-hash every file, the manifest and each dataset payload. Report any mismatch."""
    run_dir = Path(run_dir)
    report = VerifyReport()
    mpath = run_dir / "manifest.json"
    if not mpath.exists():
        report.fail("manifest.json is missing")
        return report
    expected = (run_dir / "manifest.sha256").read_text(encoding="utf-8").split()[0] if (run_dir / "manifest.sha256").exists() else None
    if expected is None:
        report.fail("manifest.sha256 is missing")
    elif expected != sha256_file(mpath):
        report.fail("manifest.json does not match manifest.sha256")

    key = key if key is not None else os.environ.get(SIGNING_ENV)
    sig_path = run_dir / "manifest.sig"
    if sig_path.exists():
        if not key:
            report.signature = "present, not checked (no key)"
        else:
            good = hmac.compare_digest(sig_path.read_text().strip(), hmac.new(key.encode(), mpath.read_bytes(), hashlib.sha256).hexdigest())
            report.signature = "valid" if good else "INVALID"
            if not good:
                report.fail("manifest.sig does not match (wrong key or edited manifest)")

    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    listed = set()
    for entry in manifest["files"]:
        path = run_dir / entry["path"]
        listed.add(entry["path"])
        report.checked_files += 1
        if not path.exists():
            report.fail(f"missing file: {entry['path']}")
            continue
        if sha256_file(path) != entry["sha256"]:
            report.fail(f"hash mismatch: {entry['path']}")
        if entry["path"].startswith("raw/"):
            env = json.loads(path.read_text(encoding="utf-8"))
            if sha256_hex(canonical_json(env["data"])) != env["integrity"]["data_sha256"]:
                report.fail(f"payload hash mismatch: {entry['path']}")
    for path in run_dir.rglob("*"):
        rel = path.relative_to(run_dir).as_posix()
        if path.is_file() and not rel.startswith("manifest.") and rel not in listed:
            report.fail(f"file not in manifest: {rel}")
    return report
