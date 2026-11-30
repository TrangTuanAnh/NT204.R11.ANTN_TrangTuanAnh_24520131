"""Kiểm tra tự động 14 ca bắt buộc của Bài tập 4 và tính tái hiện của kết quả đã lưu."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import main
import report
from TEST.BT4.cases import AlertCase, required_alert_cases
from TEST.BT4.run_cases import case_folder, evaluate, execute, read_outputs, write_inputs

CASES = required_alert_cases()


def run_in_process(program: str, arguments: list[str]) -> int:
    """Chạy chương trình ngay trong tiến trình pytest."""
    return (main.main if program == "main.py" else report.main)(arguments)


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.number)
def test_case_passes(case: AlertCase, tmp_path: Path) -> None:
    """Chạy từng ca qua hàm main của chương trình rồi đối chiếu mọi giá trị mong đợi."""
    work = tmp_path / "work"
    work.mkdir()
    write_inputs(case, tmp_path)
    outcome = execute(case, tmp_path, tmp_path, work, run_in_process)
    checks = evaluate(case, outcome, read_outputs(tmp_path))
    failed = [check for check in checks if not check["passed"]]
    assert not failed, json.dumps(failed, ensure_ascii=False, indent=2)


def test_every_case_has_a_saved_result() -> None:
    """Đủ 14 ca bắt buộc và mỗi ca có thư mục kết quả đã lưu, kết luận đạt."""
    assert [case.number for case in CASES] == [f"TC{number:02d}" for number in range(1, 15)]
    for case in CASES:
        saved = json.loads((case_folder(case) / "result.json").read_text(encoding="utf-8"))
        assert saved["passed"] is True, case.number


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.name)
def test_saved_outputs_still_reproduce(case: AlertCase, tmp_path: Path) -> None:
    """Chạy lại đầu vào đã lưu của từng ca và so với các file kết quả đã lưu."""
    saved = case_folder(case)
    work = tmp_path / "work"
    work.mkdir()
    outcome = execute(case, saved, tmp_path, work, run_in_process)
    assert outcome == {"exit_code": 0, "same_across_storages": True}
    assert read_outputs(tmp_path) == read_outputs(saved)
