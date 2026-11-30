"""Kiểm tra tự động Alert và Report trên traffic lớn với nhiều cấu hình, và tính tái hiện của kết quả đã lưu."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from TEST.extra.alert_report_traffic.run_traffic import (CONFIG, OUTPUT_FILES, SAVED, evaluate, execute,
                                                         expected_alerts, matches)

VARIANTS = {
    "saved": ({}, "alerts.db"),
    "window_one_second": ({"aggregation_window": 1}, "alerts.db"),
    "window_one_hour": ({"aggregation_window": 3600}, "alerts.db"),
    "no_aggregation": ({"aggregation_enabled": False}, "alerts.db"),
    "min_high": ({"min_severity": "HIGH"}, "alerts.db"),
    "suppressed_sid": ({"suppressed_sids": [3100002]}, "alerts.db"),
    "json_lines_store": ({}, "alerts.jsonl"),
}


@pytest.mark.parametrize("name", VARIANTS)
def test_program_matches_independent_expectation(name: str, tmp_path: Path) -> None:
    """Chạy PCAP qua hệ thống và đối chiếu từng cảnh báo cùng số liệu báo cáo với đáp án tự tính."""
    changes, store = VARIANTS[name]
    config = {**CONFIG, **changes}
    assert execute(config, tmp_path, store) == 0
    failed = [check for check in evaluate(config, tmp_path) if not check["passed"]]
    assert not failed, json.dumps(failed, ensure_ascii=False, indent=2)


def test_variants_really_differ() -> None:
    """Các cấu hình phải cho số cảnh báo khác nhau, nếu không bộ traffic không phân biệt được chúng."""
    counts = {name: len(expected_alerts({**CONFIG, **changes})[0]) for name, (changes, _) in VARIANTS.items()}
    assert counts["no_aggregation"] == len(matches()) > counts["window_one_second"]
    assert counts["window_one_second"] > counts["saved"] > counts["window_one_hour"]
    assert counts["min_high"] < counts["saved"] > counts["suppressed_sid"]


def test_saved_results_still_reproduce(tmp_path: Path) -> None:
    """Chạy lại bằng cấu hình đã lưu phải ra đúng các file kết quả đã lưu."""
    assert json.loads((SAVED / "config.json").read_text(encoding="utf-8")) == CONFIG
    assert execute(CONFIG, tmp_path) == 0
    for name in OUTPUT_FILES:
        assert (tmp_path / name).read_text(encoding="utf-8") == (SAVED / name).read_text(encoding="utf-8"), name
    assert json.loads((SAVED / "result.json").read_text(encoding="utf-8"))["passed"] is True
