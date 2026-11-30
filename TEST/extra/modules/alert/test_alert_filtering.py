"""Kiểm thử lọc cảnh báo theo sid, địa chỉ IP, giao thức và mức tối thiểu."""

from __future__ import annotations

import pytest

from src.alert.filtering import AlertFilter
from src.alert.model import Alert
from src.config import Config


def alert(**changes):
    """Cảnh báo mẫu để thử bộ lọc."""
    values = dict(sid=1, src_ip="10.0.0.5", dst_ip="192.168.1.20", first_seen=1.0, last_seen=1.0,
                  severity="HIGH", protocol="TCP", application_protocol="HTTP")
    values.update(changes)
    return Alert(**values)


def test_nothing_is_filtered_by_default():
    assert AlertFilter(Config()).reason(alert(severity="LOW")) is None


@pytest.mark.parametrize("config, changes, reason", [
    ({"suppressed_sids": [1]}, {}, "suppressed_sid"),
    ({"suppressed_sids": [2]}, {}, None),
    ({"suppressed_src_ips": ["10.0.0.5"]}, {}, "suppressed_src_ip"),
    ({"suppressed_src_ips": ["10.0.0.0/24"]}, {}, "suppressed_src_ip"),
    ({"suppressed_src_ips": ["10.0.1.0/24"]}, {}, None),
    ({"suppressed_src_ips": ["::/0"]}, {}, None),
    ({"suppressed_dst_ips": ["192.168.1.20"]}, {}, "suppressed_dst_ip"),
    ({"suppressed_dst_ips": ["10.0.0.5"]}, {}, None),
    ({"suppressed_protocols": ["tcp"]}, {}, "suppressed_protocol"),
    ({"suppressed_protocols": ["Http"]}, {}, "suppressed_protocol"),
    ({"suppressed_protocols": ["udp"]}, {}, None),
    ({"min_severity": "CRITICAL"}, {}, "min_severity"),
    ({"min_severity": "HIGH"}, {}, None),
    ({"min_severity": "high"}, {"severity": "MEDIUM"}, "min_severity"),
    ({"suppressed_sids": [1], "min_severity": "CRITICAL"}, {}, "suppressed_sid"),
])
def test_filter_reasons(config, changes, reason):
    assert AlertFilter(Config(**config)).reason(alert(**changes)) == reason
