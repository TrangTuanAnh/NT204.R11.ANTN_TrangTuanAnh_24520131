"""Kiểm thử bước kiểm tra và chuẩn hóa Detection Event."""

from __future__ import annotations

import json

import pytest

from src.alert.validation import check_detection
from TEST.support.paths import BT3_DIR


def detection(**changes):
    """Detection Event đầy đủ, cho phép đổi từng trường."""
    row = {"timestamp": 1000.5, "sid": 100001, "rev": 1, "msg": "x", "priority": 2, "classtype": "misc-activity",
           "src_ip": "10.0.0.1", "src_port": 40000, "dst_ip": "10.0.0.2", "dst_port": 80, "protocol": "TCP",
           "application_protocol": "HTTP", "flow_id": "F1"}
    row.update(changes)
    return row


def test_core_engine_output_is_valid_as_is():
    lines = (BT3_DIR / "case14_detection_event" / "detections.jsonl").read_text(encoding="utf-8").splitlines()
    results = [check_detection(json.loads(line)) for line in lines]
    assert [(result.status, result.reasons) for result in results] == [("valid", []), ("valid", [])]
    assert results[0].values["sid"] == 100001 and results[0].values["protocol"] == "TCP"


@pytest.mark.parametrize("data", [None, 5, "chuoi", [], [detection()], True])
def test_non_object_is_rejected(data):
    assert check_detection(data).status == "rejected"


def test_empty_object_lists_every_required_field():
    result = check_detection({})
    assert result.status == "rejected" and result.values == {}
    assert result.reasons == [f"Thiếu trường {name}" for name in ("timestamp", "sid", "src_ip", "dst_ip")]


def test_malformed_line_keeps_reader_reasons():
    result = check_detection({"packet_id": None, "status": "malformed", "errors": ["Dòng 3 hỏng"]})
    assert (result.status, result.reasons) == ("rejected", ["Dòng 3 hỏng"])


@pytest.mark.parametrize("name, value", [
    ("timestamp", None), ("timestamp", True), ("timestamp", -1), ("timestamp", 1e20), ("timestamp", "NaN"),
    ("timestamp", float("nan")), ("timestamp", float("inf")), ("timestamp", "hôm qua"), ("timestamp", [1]),
    ("sid", None), ("sid", 0), ("sid", -5), ("sid", 1.5), ("sid", True), ("sid", "1e3"), ("sid", 2 ** 31),
    ("sid", "9" * 40), ("src_ip", None), ("src_ip", "10.0.0.256"), ("src_ip", 167772161), ("src_ip", ""),
    ("dst_ip", "example.test"), ("dst_ip", {}),
])
def test_bad_required_field_is_rejected_with_its_name(name, value):
    result = check_detection(detection(**{name: value}))
    assert result.status == "rejected"
    assert len(result.reasons) == 1 and name in result.reasons[0]


@pytest.mark.parametrize("text, seconds", [
    ("1970-01-01T00:16:40+00:00", 1000.0), ("1970-01-01T00:16:40Z", 1000.0),
    ("1970-01-01t00:16:40z", 1000.0), ("1000.5", 1000.5),
    ("1970-01-01T07:16:40+07:00", 1000.0), ("1970-01-01 00:16:40", 1000.0),
])
def test_iso_timestamp_is_converted(text, seconds):
    assert check_detection(detection(timestamp=text)).values["timestamp"] == seconds


def test_values_are_normalized():
    values = check_detection(detection(sid="100002", priority="3", src_ip=" 2001:DB8:0:0::1 ", protocol="tcp",
                                       classtype="Trojan-Activity", application_protocol="http",
                                       msg="  co khoang trang  ")).values
    assert (values["sid"], values["priority"], values["src_ip"]) == (100002, 3, "2001:db8::1")
    assert (values["classtype"], values["protocol"], values["application_protocol"], values["msg"]) == (
        "trojan-activity", "TCP", "HTTP", "co khoang trang")


@pytest.mark.parametrize("name, value", [
    ("msg", None), ("msg", "   "), ("msg", 12), ("protocol", None), ("src_port", None), ("dst_port", 70000),
    ("dst_port", -1), ("dst_port", "http"), ("priority", "cao"), ("priority", -1), ("rev", 1.5),
    ("classtype", 7), ("application_protocol", ["HTTP"]), ("flow_id", 99),
])
def test_bad_optional_field_makes_partial_and_drops_value(name, value):
    result = check_detection(detection(**{name: value}))
    assert result.status == "partial"
    assert result.values[name] is None
    assert len(result.reasons) == 1 and name in result.reasons[0]


@pytest.mark.parametrize("name", ["priority", "rev", "classtype", "application_protocol", "flow_id"])
def test_fields_that_may_be_null_stay_valid(name):
    assert check_detection(detection(**{name: None})).status == "valid"


def test_protocol_without_ports_is_valid():
    result = check_detection(detection(protocol="IP", src_port=None, dst_port=None))
    assert result.status == "valid"


def test_extra_fields_are_ignored():
    result = check_detection(detection(match={"contents": []}, rule_file="a.rules", something="else"))
    assert result.status == "valid" and "match" not in result.values
