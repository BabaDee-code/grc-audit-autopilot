from grc_evidence import registry
from grc_evidence.correlations import CORRELATIONS
from grc_evidence.mapping import Catalog, rollup_status
from grc_evidence.models import Status


def all_check_ids():
    ids = {spec.check_id for cls in registry.all_collectors().values() for _, spec in cls.check_specs()}
    return ids | {c.check_id for c in CORRELATIONS}


def test_every_check_is_mapped():
    catalog = Catalog()
    missing = all_check_ids() - set(catalog.checks)
    assert not missing, f"Checks with no control mapping: {sorted(missing)}"


def test_no_stale_catalog_entries():
    catalog = Catalog()
    stale = set(catalog.checks) - all_check_ids()
    assert not stale, f"Catalog maps checks that do not exist: {sorted(stale)}"


def test_every_mapped_control_is_defined():
    catalog = Catalog()
    for check_id, mapping in catalog.checks.items():
        for fw, ids in mapping.items():
            assert fw in catalog.frameworks, f"{check_id}: unknown framework {fw}"
            undefined = set(ids) - set(catalog.frameworks[fw]["controls"])
            assert not undefined, f"{check_id}: {fw} controls not defined: {undefined}"


def test_every_check_maps_to_all_frameworks():
    catalog = Catalog()
    for check_id, mapping in catalog.checks.items():
        assert set(mapping) == set(catalog.frameworks), f"{check_id} is missing a framework"


def test_check_ids_are_unique_and_prefixed():
    seen = set()
    for name, cls in registry.all_collectors().items():
        for _, spec in cls.check_specs():
            assert spec.check_id.startswith(f"{name}."), spec.check_id
            assert spec.check_id not in seen
            seen.add(spec.check_id)


def test_rollup_precedence():
    assert rollup_status([Status.PASS, Status.FAIL, Status.ERROR]) == Status.FAIL
    assert rollup_status([Status.PASS, Status.ERROR]) == Status.ERROR
    assert rollup_status([Status.PASS, Status.NOT_APPLICABLE]) == Status.PASS
    assert rollup_status([Status.NOT_APPLICABLE]) == Status.NOT_APPLICABLE
    assert rollup_status([]) == Status.NOT_TESTED
    assert rollup_status([Status.NOT_TESTED]) == Status.NOT_TESTED
