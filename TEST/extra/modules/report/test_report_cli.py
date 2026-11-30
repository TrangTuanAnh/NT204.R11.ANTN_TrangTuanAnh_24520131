"""Kiểm thử chương trình report.py: đọc kho, lọc, xuất file và xử lý lỗi."""

from __future__ import annotations

import json
import os

import pytest

import report
from src.alert.model import Alert
from src.alert.repository import open_repository


@pytest.fixture
def store(tmp_path):
    """Kho SQLite có hai cảnh báo."""
    path = tmp_path / "alerts.db"
    with open_repository("sqlite", path) as repository:
        repository.add(Alert(sid=1, src_ip="10.0.0.1", dst_ip="10.0.0.2", first_seen=1000, last_seen=1000,
                             severity="HIGH", msg="Một cảnh báo"))
        repository.add(Alert(sid=2, src_ip="2001:db8::1", dst_ip="10.0.0.2", first_seen=2000, last_seen=2000,
                             severity="LOW", count=3))
    return path


def test_report_to_screen_and_files(store, tmp_path, capsys):
    text, data = tmp_path / "out" / "r.txt", tmp_path / "out" / "r.json"
    assert report.main(["--store", str(store), "--text", str(text), "--json", str(data)]) == 0
    printed = capsys.readouterr().out
    assert printed == text.read_text(encoding="utf-8")
    assert json.loads(data.read_text(encoding="utf-8"))["overview"] == {
        "total_alerts": 2, "total_events": 4, "partial_alerts": 0}


def test_report_files_are_replaced_not_appended(store, tmp_path):
    data = tmp_path / "r.json"
    for _ in range(2):
        assert report.main(["--store", str(store), "--json", str(data)]) == 0
    assert json.loads(data.read_text(encoding="utf-8"))["title"] == "IDS SECURITY REPORT"


def test_options_override_configuration(store, tmp_path):
    config, data = tmp_path / "c.json", tmp_path / "r.json"
    config.write_text(json.dumps({"report_top_n": 1, "report_bucket": "minute", "alert_storage_path": str(store)}),
                      encoding="utf-8")
    assert report.main(["--config", str(config), "--json", str(data)]) == 0
    first = json.loads(data.read_text(encoding="utf-8"))
    assert (first["top_n"], len(first["top_sids"]), first["timeline"]["bucket"]) == (1, 1, "minute")
    assert report.main(["--config", str(config), "--top-n", "5", "--bucket", "hour", "--json", str(data)]) == 0
    second = json.loads(data.read_text(encoding="utf-8"))
    assert (second["top_n"], len(second["top_sids"]), second["timeline"]["bucket"]) == (5, 2, "hour")


def test_list_matching_alerts(store, tmp_path, capsys):
    data = tmp_path / "list.json"
    assert report.main(["--store", str(store), "--list", "--src-ip", "2001:DB8::1", "--json", str(data)]) == 0
    assert [row["sid"] for row in json.loads(data.read_text(encoding="utf-8"))] == [2]
    assert "sid=2" in capsys.readouterr().out
    assert report.main(["--store", str(store), "--list", "--sid", "99"]) == 0
    assert "khong co canh bao" in capsys.readouterr().out


def test_missing_store_gives_empty_report_without_creating_it(tmp_path, capsys):
    path, data = tmp_path / "none.db", tmp_path / "r.json"
    assert report.main(["--store", str(path), "--json", str(data)]) == 0
    assert json.loads(data.read_text(encoding="utf-8"))["overview"]["total_alerts"] == 0
    assert "Chua co kho canh bao" in capsys.readouterr().err and not path.exists()


def test_broken_lines_are_reported_on_stderr(tmp_path, capsys):
    path = tmp_path / "alerts.jsonl"
    path.write_text("hong\n", encoding="utf-8")
    assert report.main(["--store", str(path)]) == 0
    assert "dòng 1" in capsys.readouterr().err


def test_storage_type_option(store, tmp_path):
    renamed = tmp_path / "alerts.data"
    renamed.write_bytes(store.read_bytes())
    assert report.main(["--store", str(renamed), "--storage-type", "sqlite"]) == 0


@pytest.mark.parametrize("arguments", [
    ["--from", "abc"], ["--from", "2026-11-16", "--to", "2026-11-15"], ["--top-n", "0"], ["--sid", "1"],
    ["--severity", "HIGH"], ["--list", "--src-ip", "khong-phai-ip"], ["--config", "khong-co.json"],
])
def test_bad_arguments_exit_with_two(store, arguments, capsys):
    assert report.main(["--store", str(store), *arguments]) == 2
    assert "khong hop le" in capsys.readouterr().err


@pytest.mark.parametrize("arguments", [["--severity", "urgent", "--list"], ["--bucket", "day"]])
def test_unknown_choice_is_refused_by_the_parser(store, arguments):
    with pytest.raises(SystemExit) as stopped:
        report.main(["--store", str(store), *arguments])
    assert stopped.value.code == 2


@pytest.mark.parametrize("option", ["--text", "--json"])
def test_output_must_not_overwrite_the_store(store, option):
    before = store.read_bytes()
    assert report.main(["--store", str(store), option, str(store)]) == 2
    assert store.read_bytes() == before


@pytest.mark.parametrize("option", ["--text", "--json"])
def test_output_must_not_overwrite_the_store_through_a_second_name(store, tmp_path, option):
    other_name = tmp_path / "ten-khac.out"
    os.link(store, other_name)  # cùng một file nhưng có thêm một đường dẫn khác (hard link)
    before = store.read_bytes()
    assert report.main(["--store", str(store), option, str(other_name)]) == 2
    assert store.read_bytes() == before


def test_unreadable_store_exits_with_one(tmp_path, capsys):
    path = tmp_path / "alerts.db"
    path.write_bytes(b"rac" * 100)
    assert report.main(["--store", str(path)]) == 1
    assert "Khong tao duoc bao cao" in capsys.readouterr().err
