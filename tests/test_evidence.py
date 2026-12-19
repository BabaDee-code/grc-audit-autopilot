import json

import pytest

from grc_evidence.config import load_config
from grc_evidence.engine import run_collection
from grc_evidence.evidence import verify_run
from grc_evidence.util import canonical_json, sha256_hex


@pytest.fixture
def run_dir(tmp_path):
    summary = run_collection(["aws", "okta", "workday"], load_config(None), mock=True, output_root=tmp_path)
    return summary.output_dir


def test_layout_and_reports(run_dir):
    for rel in (
        "manifest.json",
        "manifest.sha256",
        "results/check_results.json",
        "results/control_status.json",
        "reports/summary.md",
        "reports/summary.html",
        "reports/checks.csv",
        "reports/controls.csv",
        "raw/aws/credential_report.json",
        "raw/okta/users.json",
        "raw/workday/employees.json",
    ):
        assert (run_dir / rel).exists(), rel
    html = (run_dir / "reports/summary.html").read_text()
    assert "<!DOCTYPE html>" in html and "Mock mode" in html


def test_envelope_hash_matches_payload(run_dir):
    env = json.loads((run_dir / "raw/aws/credential_report.json").read_text())
    assert env["metadata"]["collector"] == "aws" and env["metadata"]["mode"] == "mock"
    assert env["integrity"]["data_sha256"] == sha256_hex(canonical_json(env["data"]))


def test_results_carry_control_mappings(run_dir):
    results = json.loads((run_dir / "results/check_results.json").read_text())["results"]
    root = next(r for r in results if r["check_id"] == "aws.iam.root_mfa")
    assert root["controls"]["soc2"] == ["CC6.1"]
    assert "raw/aws/account_summary.json" in root["evidence_refs"]


def test_verify_passes_on_untouched_run(run_dir):
    report = verify_run(run_dir)
    assert report.ok, report.problems


def test_verify_detects_edited_evidence(run_dir):
    path = run_dir / "raw/aws/account_summary.json"
    env = json.loads(path.read_text())
    env["data"]["AccountMFAEnabled"] = 1 - env["data"]["AccountMFAEnabled"]
    path.write_text(json.dumps(env))
    report = verify_run(run_dir)
    assert not report.ok
    assert any("raw/aws/account_summary.json" in p for p in report.problems)


def test_verify_detects_added_file(run_dir):
    (run_dir / "raw/aws/extra.json").write_text("{}")
    assert any("not in manifest" in p for p in verify_run(run_dir).problems)


def test_verify_detects_edited_manifest(run_dir):
    m = run_dir / "manifest.json"
    m.write_text(m.read_text().replace('"mock"', '"live"', 1))
    assert any("manifest.sha256" in p for p in verify_run(run_dir).problems)


def test_hmac_signature(tmp_path, monkeypatch):
    monkeypatch.setenv("GRC_EVIDENCE_SIGNING_KEY", "test-key")
    summary = run_collection(["vendors"], load_config(None), mock=True, output_root=tmp_path)
    assert (summary.output_dir / "manifest.sig").exists()
    assert verify_run(summary.output_dir).signature == "valid"
    assert verify_run(summary.output_dir, key="wrong-key").signature == "INVALID"


def test_frameworks_filter(tmp_path):
    summary = run_collection(["aws"], load_config(None), mock=True, output_root=None, frameworks=["soc2"])
    assert {c.framework for c in summary.controls} == {"soc2"}
    assert all(set(r.controls) <= {"soc2"} for r in summary.results)


def test_unknown_framework_is_rejected():
    with pytest.raises(ValueError):
        run_collection(["aws"], load_config(None), mock=True, output_root=None, frameworks=["pci"])
