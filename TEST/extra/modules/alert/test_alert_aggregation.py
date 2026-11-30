"""Kiểm thử gom cảnh báo theo khóa và cửa sổ thời gian."""

from __future__ import annotations

import pytest

from src.alert.aggregation import Aggregator
from src.alert.model import Alert


def alert(at, sid=1, src="10.0.0.1", dst="10.0.0.2", **changes):
    """Một lần khớp tại giây at."""
    return Alert(sid=sid, src_ip=src, dst_ip=dst, first_seen=at, last_seen=at, **changes)


def feed(aggregator, *items):
    """Đưa lần lượt các lần khớp vào bộ gom; trả danh sách các nhóm được tạo."""
    groups = []
    for item in items:
        if aggregator.merge(item) is None:
            aggregator.open(item)
            groups.append(item)
    return groups


def spans(groups):
    return [(group.first_seen, group.last_seen, group.count) for group in groups]


def test_window_includes_both_ends():
    groups = feed(Aggregator(True, 10), alert(100), alert(110), alert(110.000001))
    assert spans(groups) == [(100, 110, 2), (110.000001, 110.000001, 1)]


def test_window_counts_from_first_match_not_last():
    groups = feed(Aggregator(True, 10), *[alert(at) for at in range(0, 40, 8)])
    assert spans(groups) == [(0, 8, 2), (16, 24, 2), (32, 32, 1)]


def test_float_steps_do_not_break_the_boundary():
    groups = feed(Aggregator(True, 0.3), alert(1700000000.0), alert(1700000000.1), alert(1700000000.3))
    assert [group.count for group in groups] == [3]


@pytest.mark.parametrize("other", [{"sid": 2}, {"src": "10.0.0.9"}, {"dst": "10.0.0.9"}])
def test_each_part_of_the_key_separates_groups(other):
    assert len(feed(Aggregator(True, 60), alert(1), alert(1, **other))) == 2


def test_late_event_inside_window_moves_first_seen():
    groups = feed(Aggregator(True, 60), alert(100), alert(70))
    assert spans(groups) == [(70, 100, 2)]


def test_old_event_does_not_split_the_newer_group():
    groups = feed(Aggregator(True, 10), alert(1000), alert(5), alert(1005), alert(8))
    assert spans(groups) == [(1000, 1005, 2), (5, 8, 2)]


def test_disabled_makes_every_match_its_own_alert():
    aggregator = Aggregator(False, 60)
    assert len(feed(aggregator, alert(1), alert(1), alert(1))) == 3
    assert aggregator.open_groups == 0


def test_group_keeps_highest_severity_and_fills_missing_details():
    first = alert(1, severity="MEDIUM", severity_source="priority", msg=None, status="partial",
                  reasons=["Thiếu trường msg"])
    later = alert(2, severity="CRITICAL", severity_source="classtype", msg="co noi dung", dst_port=80)
    lower = alert(3, severity="LOW", msg="khac", status="partial", reasons=["Thiếu trường msg", "x"])
    group = feed(Aggregator(True, 60), first, later, lower)[0]
    assert (group.severity, group.severity_source) == ("CRITICAL", "classtype")
    assert (group.msg, group.dst_port, group.count) == ("co noi dung", 80, 3)
    assert group.status == "partial" and group.reasons == ["Thiếu trường msg", "x"]


def test_valid_group_becomes_partial_when_a_member_is_partial():
    group = feed(Aggregator(True, 60), alert(1), alert(2, status="partial", reasons=["r"]))[0]
    assert (group.status, group.reasons) == ("partial", ["r"])


def test_expired_groups_are_removed_from_memory():
    aggregator = Aggregator(True, 10)
    feed(aggregator, *[alert(second * 100, src=f"10.1.{second // 250}.{second % 250}") for second in range(5000)])
    assert aggregator.open_groups < 1100
