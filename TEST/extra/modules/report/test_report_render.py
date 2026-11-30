"""Kiểm thử báo cáo dạng chữ được dựng từ số liệu thống kê."""

from __future__ import annotations

from datetime import datetime, timezone

from src.alert.model import Alert
from src.report.render import render_text
from src.report.statistics import build_report


def at(*parts):
    """Số giây của thời điểm UTC."""
    return datetime(*parts, tzinfo=timezone.utc).timestamp()


def alert(moment, sid=1, src="10.0.0.1", count=1, **changes):
    """Cảnh báo mẫu tại một thời điểm."""
    return Alert(sid=sid, src_ip=src, dst_ip="10.0.0.2", first_seen=moment, last_seen=moment, count=count,
                 **changes)


def test_empty_report_still_has_every_section():
    text = render_text(build_report([], start=at(2030, 1, 1), end=at(2030, 1, 2)))
    assert "Total alerts: 0 | Critical: 0 | High: 0 | Medium: 0 | Low: 0" in text
    assert "No alerts in this period." in text and "(none)" in text


def test_period_line_for_open_ranges():
    alerts = [alert(at(2026, 11, 15, 8))]
    assert "Period: 2026-11-15 00:00:00 -> (now) (+00:00)" in render_text(
        build_report(alerts, start=at(2026, 11, 15)))
    assert "Period: (beginning) -> 2026-11-16 00:00:00 (+00:00)" in render_text(
        build_report(alerts, end=at(2026, 11, 16)))
    assert "Period: all stored alerts, 2026-11-15 08:00:00 -> 2026-11-15 08:00:00 (+00:00)" in render_text(
        build_report(alerts))


def test_text_shows_the_same_numbers_as_the_data():
    alerts = [alert(1, severity="CRITICAL", count=4, msg="dong\nxuong"), alert(2, sid=2, severity="LOW")]
    report = build_report(alerts)
    lines = render_text(report).splitlines()
    rows = [line.split() for line in lines]
    for level, values in report["severity"].items():
        assert [level, str(values["alerts"]), str(values["events"])] in rows
    assert any("dong xuong" in line for line in lines)
    assert "Total events: 5 | Partial alerts: 0" in lines


def test_long_addresses_stay_separated_from_numbers():
    address = "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff"
    text = render_text(build_report([alert(1, src=address)]))
    assert f"{address}       1" in text
