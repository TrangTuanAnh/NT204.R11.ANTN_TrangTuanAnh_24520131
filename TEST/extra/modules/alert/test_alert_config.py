"""Kiểm thử các tùy chọn cấu hình của phần cảnh báo và báo cáo."""

from __future__ import annotations

import json

import pytest

from src.config import Config, load_config


@pytest.mark.parametrize("options", [
    {"alert_storage_type": "mysql"}, {"alert_storage_path": ""}, {"alert_storage_path": 5},
    {"severity_by_priority": {"high": "HIGH"}}, {"severity_by_priority": {"1": "URGENT"}},
    {"severity_by_priority": ["HIGH"]}, {"classtype_priority": {"a": "1"}}, {"classtype_priority": {"a": -1}},
    {"default_severity": "NONE"}, {"min_severity": 3}, {"suppressed_sids": ["1"]}, {"suppressed_sids": 1},
    {"suppressed_src_ips": ["abc"]}, {"suppressed_dst_ips": "10.0.0.1"}, {"suppressed_protocols": [""]},
    {"aggregation_enabled": "yes"}, {"aggregation_window": 0}, {"aggregation_window": -5},
    {"aggregation_window": float("inf")}, {"report_top_n": 0}, {"report_top_n": 1.5},
    {"report_bucket": "day"}, {"report_timezone": "Asia/Ho_Chi_Minh"}, {"report_timezone": "+25:00"},
])
def test_invalid_configuration_is_refused(options):
    with pytest.raises(ValueError):
        Config(**options)


def test_configuration_file_can_set_alert_options(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"aggregation_window": 5, "min_severity": "medium", "report_timezone": "-03:30"}),
                    encoding="utf-8")
    config = load_config(path)
    assert (config.aggregation_window, config.min_severity, config.report_timezone) == (5, "MEDIUM", "-03:30")
