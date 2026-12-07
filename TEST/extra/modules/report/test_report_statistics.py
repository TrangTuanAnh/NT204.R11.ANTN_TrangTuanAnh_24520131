"""Kiểm thử phần đọc khoảng thời gian và thống kê cảnh báo."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from src.alert.model import Alert, parse_timezone
from src.report.period import bucket_start, parse_time
from src.report.statistics import build_report

UTC = timezone.utc
VIETNAM = parse_timezone("+07:00")


def at(*parts):
    """Số giây của thời điểm UTC."""
    return datetime(*parts, tzinfo=UTC).timestamp()


def alert(moment, sid=1, src="10.0.0.1", dst="10.0.0.2", count=1, **changes):
    """Cảnh báo mẫu tại một thời điểm."""
    return Alert(sid=sid, src_ip=src, dst_ip=dst, first_seen=moment, last_seen=moment, count=count, **changes)


@pytest.mark.parametrize("text, end, expected", [
    ("2026-11-15", False, at(2026, 11, 15)),
    ("2026-11-15", True, at(2026, 11, 16) - 1e-6),
    ("2026-11-15 08:30", False, at(2026, 11, 15, 8, 30)),
    ("2026-11-15 08:30", True, at(2026, 11, 15, 8, 31) - 1e-6),
    ("2026-11-15T08:30:15", True, at(2026, 11, 15, 8, 30, 16) - 1e-6),
    ("2026-11-15 08:30:15.250000", True, at(2026, 11, 15, 8, 30, 15, 250000)),
    ("2026-11-15T08:30+07:00", False, at(2026, 11, 15, 1, 30)),
    ("2026-11-15T08:30:00Z", False, at(2026, 11, 15, 8, 30)),
    ("2026-11-15t08:30:00z", True, at(2026, 11, 15, 8, 30, 1) - 1e-6),
    ("1700000000", True, 1700000000.0),
    ("  1700000000.5 ", False, 1700000000.5),
])
def test_parse_time(text, end, expected):
    assert parse_time(text, UTC, end) == pytest.approx(expected, abs=1e-6)


def test_time_without_zone_uses_report_zone():
    assert parse_time("2026-11-15 07:00", VIETNAM) == at(2026, 11, 15)


@pytest.mark.parametrize("text", ["", "abc", "15/11/2026", "2026-13-01", "2026-11-15 25:00", "-5", "1969-01-01",
                                  "99999999999999999999"])
def test_invalid_time_is_refused(text):
    with pytest.raises(ValueError):
        parse_time(text, UTC)


def test_bucket_start_follows_the_zone():
    moment = at(2026, 11, 15, 8, 45, 59)
    assert bucket_start(moment, "hour", UTC).isoformat() == "2026-11-15T08:00:00+00:00"
    assert bucket_start(moment, "minute", UTC).isoformat() == "2026-11-15T08:45:00+00:00"
    assert bucket_start(moment, "hour", parse_timezone("+05:30")).isoformat() == "2026-11-15T14:00:00+05:30"


def test_empty_report_is_complete():
    report = build_report([], start=at(2030, 1, 1), end=at(2030, 1, 2))
    assert report["overview"] == {"total_alerts": 0, "total_events": 0, "partial_alerts": 0}
    assert all(values == {"alerts": 0, "events": 0} for values in report["severity"].values())
    assert report["top_sids"] == [] and report["timeline"]["buckets"] == []
    assert report["period"]["first_alert"] is None


def test_ranking_uses_alerts_then_events_then_key():
    alerts = [alert(1, sid=30), alert(2, sid=20), alert(3, sid=10, count=9), alert(4, sid=40), alert(5, sid=40)]
    ranked = [row["sid"] for row in build_report(alerts, top_n=10)["top_sids"]]
    assert ranked == [40, 10, 20, 30]


def test_top_n_limits_rankings_but_not_protocol_tables():
    alerts = [alert(index, sid=index, src=f"10.0.0.{index}", protocol=name)
              for index, name in enumerate(("TCP", "UDP", "IP"), start=1)]
    report = build_report(alerts, top_n=1)
    assert len(report["top_sids"]) == len(report["top_source_ips"]) == 1
    assert len(report["protocols"]) == 3


def test_missing_values_are_labelled_unknown():
    report = build_report([alert(1)])
    assert report["top_classtypes"][0]["classtype"] == "unknown"
    assert report["application_protocols"][0]["protocol"] == "unknown"
    assert report["top_sids"][0]["msg"] is None


def test_timeline_crosses_midnight_in_the_report_zone():
    alerts = [alert(at(2026, 11, 15, 16, 59)), alert(at(2026, 11, 15, 17, 1))]
    buckets = build_report(alerts, zone_text="+07:00")["timeline"]["buckets"]
    assert [row["start"] for row in buckets] == ["2026-11-15T23:00+07:00", "2026-11-16T00:00+07:00"]
