from datetime import datetime, timedelta, timezone

import pytest

from grc_evidence.util import canonical_json, days_since, parse_ts, sha256_hex, version_tuple


def test_parse_ts_formats():
    assert parse_ts("2026-12-01T10:00:00Z") == datetime(2026, 12, 1, 10, tzinfo=timezone.utc)
    assert parse_ts("2026-12-01T10:00:00.1234567Z").microsecond == 123456  # Graph-style 7 digits
    assert parse_ts("2026-12-01T10:00:00.000+0000") == datetime(2026, 12, 1, 10, tzinfo=timezone.utc)  # Jira style
    assert parse_ts("2026-11-20 03:00:00") == datetime(2026, 11, 20, 3, tzinfo=timezone.utc)  # ServiceNow style
    assert parse_ts("2026-12-01") == datetime(2026, 12, 1, tzinfo=timezone.utc)
    assert parse_ts(1765000000) is not None
    for empty in (None, "", "N/A", "no_information", "not_supported"):
        assert parse_ts(empty) is None


@pytest.mark.parametrize(
    ("value", "microseconds", "offset_minutes"),
    [
        ("2026-12-01T10:00:00.1234567Z", 123456, 0),
        ("2026-12-01T10:00:00.1Z", 100000, 0),
        ("2026-12-01T10:00:00.1234Z", 123400, 0),
        ("2026-12-01T10:00:00.123456789+05:30", 123456, 330),
        ("2026-12-01T10:00:00.1234567-04:00", 123456, -240),
        ("2026-12-01T10:00:00.12+0530", 120000, 330),
        ("2026-12-01T10:00:00.12345-0430", 123450, -270),
        ("2026-12-01T10:00:00.1234567", 123456, 0),
        ("2026-12-01T10:00:00+05:30", 0, 330),
        ("2026-12-01T10:00:00.000000-04:00", 0, -240),
    ],
)
def test_parse_ts_preserves_fraction_and_offset(value, microseconds, offset_minutes):
    offset = timedelta(minutes=offset_minutes)
    result = parse_ts(value)
    assert result is not None
    assert result == datetime(2026, 12, 1, 10, microsecond=microseconds, tzinfo=timezone(offset))
    assert result.utcoffset() == offset


def test_days_since(now):
    assert round(days_since("2026-12-05T00:00:00Z", now)) == 10
    assert days_since("2026-12-05T05:30:00.0000000+05:30", now) == days_since("2026-12-05T00:00:00Z", now)
    assert days_since("N/A", now) is None


def test_canonical_json_is_order_independent():
    a = canonical_json({"b": 1, "a": [1, {"y": 2, "x": 1}]})
    b = canonical_json({"a": [1, {"x": 1, "y": 2}], "b": 1})
    assert a == b
    assert sha256_hex(a) == sha256_hex(b)


def test_version_tuple():
    assert version_tuple("14.7.1") > version_tuple("14.7")
    assert version_tuple("10.0.22631.4602") > version_tuple("10.0.19045")
