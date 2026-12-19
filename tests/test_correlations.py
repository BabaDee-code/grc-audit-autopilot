import copy

from grc_evidence import registry
from grc_evidence.correlations import active_identities, run_correlations
from grc_evidence.models import Status


def runs(*names):
    return {n: registry.get(n)(mock=True).run() for n in names}


def by_id(results):
    return {r.check_id: r for r in results}


def test_leavers_still_active_are_found(now):
    r = by_id(run_correlations(runs("workday", "okta", "entra", "slack", "google_workspace"), now))["xsrc.leavers_deprovisioned"]
    assert r.status == Status.FAIL
    found = {f["employee"]: f["still_active_in"] for f in r.findings}
    assert found == {"carol.smith@acme.example": ["okta", "slack"], "ivan.petrov@acme.example": ["entra"]}


def test_leaver_grace_period(now):
    r = by_id(run_correlations(runs("workday", "entra"), now, {"leaver_grace_days": 30}))["xsrc.leavers_deprovisioned"]
    # ivan left 14 days before the sample date, inside a 30 day grace period
    assert r.status == Status.PASS


def test_orphaned_accounts_skip_service_accounts_and_leavers(now):
    r = by_id(run_correlations(runs("workday", "okta"), now))["xsrc.orphaned_accounts"]
    assert [f["account"] for f in r.findings] == ["contractor.temp@acme.example"]


def test_edr_coverage(now):
    r = by_id(run_correlations(runs("jamf", "intune", "crowdstrike"), now))["xsrc.edr_coverage"]
    assert {f["serial"] for f in r.findings} == {"C02AAA04", "W-003"}
    assert r.resources_evaluated == 8  # the iPhone is out of scope


def test_new_hire_training(now):
    r = by_id(run_correlations(runs("workday", "knowbe4"), now))["xsrc.new_hire_training"]
    assert [f["employee"] for f in r.findings] == ["george.ito@acme.example"]


def test_missing_sources_mean_not_tested(now):
    results = by_id(run_correlations(runs("aws"), now))
    assert all(r.status == Status.NOT_TESTED for r in results.values())


def test_failed_collector_is_ignored(now):
    rs = runs("workday", "okta")
    rs["okta"] = copy.copy(rs["okta"])
    rs["okta"].error = "boom"
    assert active_identities(rs) == {}
    assert by_id(run_correlations(rs, now))["xsrc.leavers_deprovisioned"].status == Status.NOT_TESTED
