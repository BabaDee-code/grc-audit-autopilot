import json

import pytest

from grc_evidence.cli import main


def test_run_mock_subset(tmp_path, capsys):
    assert main(["run", "--mock", "--collectors", "aws,github", "-o", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "aws.iam.root_mfa" in out and "Evidence written to" in out


def test_run_all_mock_without_config(capsys):
    assert main(["run", "--mock", "--no-output", "-q"]) == 0
    assert "from 28 sources" in capsys.readouterr().out


def test_fail_on_fail_exit_code():
    assert main(["run", "--mock", "--collectors", "github", "--no-output", "-q", "--fail-on", "fail"]) == 1


def test_live_requires_selection(capsys):
    assert main(["run", "--no-output"]) == 2


def test_unknown_collector():
    with pytest.raises(KeyError):
        main(["run", "--mock", "--collectors", "nope", "--no-output"])


def test_config_enables_collectors(tmp_path, capsys):
    cfg = tmp_path / "c.yaml"
    cfg.write_text("collectors:\n  okta: {enabled: true}\n  aws: {enabled: false}\n")
    assert main(["run", "--mock", "-c", str(cfg), "--no-output"]) == 0
    out = capsys.readouterr().out
    assert "okta.users.inactive" in out and "aws.iam.root_mfa" not in out


def test_list_json(capsys):
    assert main(["list", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert {"aws", "okta", "workday", "vendors"} <= {r["name"] for r in rows}


def test_controls(capsys):
    assert main(["controls", "--frameworks", "soc2"]) == 0
    assert "CC6.1" in capsys.readouterr().out


def test_verify_command(tmp_path, capsys):
    main(["run", "--mock", "--collectors", "vendors", "-o", str(tmp_path), "-q"])
    run_dir = next(tmp_path.iterdir())
    assert main(["verify", str(run_dir)]) == 0
    (run_dir / "reports" / "summary.md").write_text("edited")
    assert main(["verify", str(run_dir)]) == 1
    assert "TAMPERED" in capsys.readouterr().out
