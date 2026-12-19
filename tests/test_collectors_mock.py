import pytest

from grc_evidence import registry
from grc_evidence.models import Status

NAMES = list(registry.all_collectors())


def test_registry_has_all_builtins():
    assert len(NAMES) == len(registry.BUILTIN_MODULES)


@pytest.mark.parametrize("name", NAMES)
def test_collector_runs_in_mock_mode(name):
    cls = registry.get(name)
    run = cls(mock=True).run()
    assert run.error is None
    assert run.mode == "mock"
    assert run.context, "fixtures should describe their source in _meta.context"
    produced = {r.check_id for r in run.results}
    assert produced == {spec.check_id for _, spec in cls.check_specs()}
    for result in run.results:
        assert result.status != Status.ERROR, f"{result.check_id}: {result.summary}"
        assert result.summary
        if result.status == Status.FAIL:
            assert result.findings, f"{result.check_id} failed without findings"


@pytest.mark.parametrize("name", NAMES)
def test_check_datasets_exist_in_fixture(name):
    cls = registry.get(name)
    datasets = cls(mock=True).load_fixture()
    for _, spec in cls.check_specs():
        for d in spec.datasets:
            assert d in datasets, f"{spec.check_id} needs dataset {d}"


@pytest.mark.parametrize("name", NAMES)
def test_collector_metadata(name):
    cls = registry.get(name)
    assert cls.display_name and cls.description and cls.category
    assert cls.check_specs(), f"{name} defines no checks"


def test_fixture_as_of_sets_now():
    c = registry.get("okta")(mock=True)
    c.load_fixture()
    assert c.now.isoformat().startswith("2026-12-15")


def test_live_mode_without_credentials_reports_errors(monkeypatch):
    monkeypatch.delenv("OKTA_DOMAIN", raising=False)
    monkeypatch.delenv("OKTA_API_TOKEN", raising=False)
    run = registry.get("okta")(mock=False).run()
    assert run.error and "OKTA_DOMAIN" in run.error
    assert all(r.status == Status.ERROR for r in run.results)


def test_missing_required_setting_is_reported():
    run = registry.get("github")(mock=False).run()
    assert "org" in run.error
