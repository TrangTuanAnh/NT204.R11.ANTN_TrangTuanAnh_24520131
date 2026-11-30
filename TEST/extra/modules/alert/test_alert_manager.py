"""Kiểm thử Alert Manager (nối các bước) và dòng cảnh báo ngắn gọn."""

from __future__ import annotations

import io
import random
from datetime import timezone

import pytest

from src.alert.manager import AlertManager
from src.alert.model import Alert, parse_timezone
from src.alert.output import format_alert, printable
from src.alert.repository import open_repository
from src.config import Config


def detection(**changes):
    row = {"timestamp": 100.0, "sid": 1, "msg": "m", "priority": 1, "src_ip": "10.0.0.1", "src_port": 1,
           "dst_ip": "10.0.0.2", "dst_port": 2, "protocol": "TCP"}
    row.update(changes)
    return row


@pytest.fixture
def run(tmp_path):
    """Trả hàm chạy một loạt event qua Alert Manager; trả (manager, cảnh báo trong kho, cảnh báo mới)."""
    def process(rows, **options):
        created = []
        with open_repository("sqlite", tmp_path / "alerts.db") as repository:
            manager = AlertManager(Config(**options), repository, on_new=lambda alert: created.append(alert.alert_id))
            for row in rows:
                manager.process(row)
            manager.flush()
            return manager, repository.query(), created
    return process


def test_counts_each_outcome(run):
    rows = [detection(), detection(timestamp=101), detection(sid=2), detection(sid=3, priority=4),
            detection(sid=None), detection(sid=4, msg=None), "rac"]
    manager, stored, created = run(rows, min_severity="HIGH")
    summary = manager.summary()
    assert {name: summary[name] for name in ("received", "created", "aggregated", "filtered", "rejected",
                                             "partial")} == {
        "received": 7, "created": 3, "aggregated": 1, "filtered": 1, "rejected": 2, "partial": 1}
    assert summary["filtered_by"] == {"min_severity": 1}
    assert [item["input_number"] for item in summary["rejected_events"]] == [5, 7]
    assert [(item.sid, item.count) for item in stored] == [(1, 2), (2, 1), (4, 1)]
    assert created == ["A000001", "A000002", "A000003"]


def test_process_returns_the_stored_alert(tmp_path):
    with open_repository("jsonl", tmp_path / "alerts.jsonl") as repository:
        manager = AlertManager(Config(), repository)
        first = manager.process(detection())
        second = manager.process(detection(timestamp=101))
        assert first is second and second.count == 2
        assert manager.process({}) is None


def test_rejected_details_are_limited(run):
    manager, stored, _ = run([None] * 250)
    assert manager.summary()["rejected"] == 250 and len(manager.summary()["rejected_events"]) == 100
    assert stored == []


def test_random_junk_never_stops_processing(run):
    junk = [None, True, -1, 0, 1.5, 2 ** 80, "", "x", "NaN", [], [1], {}, {"a": 1}, float("nan"), "10.0.0.1"]
    chooser = random.Random(7)
    names = list(detection())
    rows = [detection(**{chooser.choice(names): chooser.choice(junk), chooser.choice(names): chooser.choice(junk)})
            for _ in range(600)]
    manager, stored, _ = run(rows + [detection(sid=999, timestamp=5000)])
    summary = manager.summary()
    assert summary["received"] == 601
    assert summary["received"] == sum(summary[name] for name in ("created", "aggregated", "filtered", "rejected"))
    assert any(item.sid == 999 for item in stored)


def test_aggregation_does_not_continue_into_the_next_run(run):
    run([detection()])
    _, stored, _ = run([detection(timestamp=101)])
    assert [(item.alert_id, item.count) for item in stored] == [("A000001", 1), ("A000002", 1)]


def test_short_line():
    item = Alert(sid=100001, src_ip="10.0.0.5", dst_ip="192.168.1.20", first_seen=0.5, last_seen=2, count=3,
                 severity="HIGH", alert_id="A000007", msg="Directory traversal detected", protocol="TCP",
                 src_port=52133, dst_port=80)
    assert format_alert(item) == ("A000007 [HIGH] 1970-01-01T00:00:00+00:00 sid=100001 TCP "
                                  "10.0.0.5:52133 -> 192.168.1.20:80 count=3 Directory traversal detected")
    assert "1970-01-01T07:00:00+07:00" in format_alert(item, parse_timezone("+07:00"))


def test_short_line_handles_ipv6_missing_values_and_control_characters():
    item = Alert(sid=1, src_ip="2001:db8::1", dst_ip="2001:db8::2", first_seen=0, last_seen=0, src_port=5,
                 msg="dong 1\ndong 2\x1b[31m", status="partial")
    line = format_alert(item, timezone.utc)
    assert "[2001:db8::1]:5 -> 2001:db8::2 " in line and " ? " in line
    assert "\n" not in line and "\x1b" not in line and line.endswith("(partial)")


def test_printable_replaces_characters_the_screen_cannot_show():
    screen = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    assert printable("cảnh báo", screen) == "c?nh báo"
