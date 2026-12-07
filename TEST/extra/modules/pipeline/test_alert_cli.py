"""Kiểm thử việc nối Alert vào chương trình chính main.py."""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

import main
from src.alert.repository import open_repository
from TEST.support.paths import BT3_DIR

CASE = BT3_DIR / "case14_detection_event"  # hai gói cùng khớp rule 100001


@pytest.fixture
def arguments(tmp_path):
    """Tham số chạy ca Directory traversal, mọi file kết quả nằm trong thư mục tạm."""
    return ["--pcap", str(CASE / "input.pcap"), "--rules", str(CASE / "input.rules"),
            "--output", str(tmp_path / "events.jsonl"), "--flow-output", str(tmp_path / "flows.jsonl"),
            "--detection-output", str(tmp_path / "detections.jsonl"), "--rule-report", str(tmp_path / "rules.json")]


def stored(path: Path, kind: str = "sqlite"):
    with open_repository(kind, path, read_only=True) as repository:
        return repository.query()


def alert_options(tmp_path, name="alerts.db"):
    return ["--alert-store", str(tmp_path / name), "--alert-summary", str(tmp_path / "summary.json")]


@pytest.mark.parametrize("name, kind", [("alerts.db", "sqlite"), ("alerts.jsonl", "jsonl")])
def test_detections_become_alerts(tmp_path, arguments, name, kind):
    assert main.main(arguments + alert_options(tmp_path, name)) == 0
    assert [(item.sid, item.count, item.severity) for item in stored(tmp_path / name, kind)] == [
        (100001, 2, "CRITICAL")]
    summary = json.loads((tmp_path / "summary.json").read_text(encoding="utf-8"))
    assert (summary["storage_type"], summary["received"], summary["created"], summary["aggregated"]) == (
        kind, 2, 1, 1)


def test_saved_detections_give_the_same_alerts(tmp_path, arguments):
    assert main.main(arguments + alert_options(tmp_path)) == 0
    assert main.main(["--detections", str(tmp_path / "detections.jsonl"),
                      *alert_options(tmp_path, "from_file.db")]) == 0
    assert stored(tmp_path / "from_file.db") == stored(tmp_path / "alerts.db")


def test_without_alert_options_nothing_changes(tmp_path, arguments, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main.main(arguments) == 0
    assert not (tmp_path / "output").exists()


def test_default_paths_come_from_configuration(tmp_path, arguments, monkeypatch):
    monkeypatch.chdir(tmp_path)
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"alert_storage_type": "jsonl"}), encoding="utf-8")
    assert main.main([*arguments, "--config", str(config), "--alerts"]) == 0
    assert len(stored(tmp_path / "output" / "alerts.jsonl", "jsonl")) == 1
    assert (tmp_path / "output" / "alert_summary.json").is_file()


def test_show_and_log_new_alerts(tmp_path, arguments, capsys):
    log = tmp_path / "log" / "alerts.txt"
    for number in (1, 2):
        assert main.main([*arguments, *alert_options(tmp_path), "--show-alerts", "--alert-log", str(log)]) == 0
        assert capsys.readouterr().out.startswith(f"A00000{number} [CRITICAL]")
    assert [line.split()[0] for line in log.read_text(encoding="utf-8").splitlines()] == ["A000001", "A000002"]


def test_live_capture_writes_alerts_from_the_capture_thread(tmp_path, arguments, monkeypatch):
    """Bộ bắt gói giả đưa gói từ một luồng khác, giống khi bắt live thật."""
    from src.capture.pcap import iter_pcap

    def fake_capture(interface, process_packet, count, timeout, on_idle=None, idle_interval=1.0):
        worker = threading.Thread(target=lambda: [process_packet(*item) for item in iter_pcap(CASE / "input.pcap")])
        worker.start()
        worker.join()
        on_idle()

    monkeypatch.setattr(main, "capture_live", fake_capture)
    live = ["--interface", "gia", *arguments[2:]]
    assert main.main(live + alert_options(tmp_path)) == 0
    assert [item.count for item in stored(tmp_path / "alerts.db")] == [2]


def test_alerts_are_kept_when_the_user_stops_capture(tmp_path, arguments, monkeypatch):
    from src.capture.pcap import iter_pcap

    def interrupted(interface, process_packet, *args, **kwargs):
        for item in iter_pcap(CASE / "input.pcap"):
            process_packet(*item)
        raise KeyboardInterrupt

    monkeypatch.setattr(main, "capture_live", interrupted)
    assert main.main(["--interface", "gia", *arguments[2:], *alert_options(tmp_path)]) == 130
    assert len(stored(tmp_path / "alerts.db")) == 1
    assert json.loads((tmp_path / "summary.json").read_text(encoding="utf-8"))["received"] == 2


@pytest.mark.parametrize("extra, message", [
    (["--alerts"], "Can --rules"),
    (["--show-alerts"], "Can --rules"),
    (["--parse-only", "--alerts"], "parse-only"),
])
def test_alerts_need_the_full_pipeline_with_rules(tmp_path, extra, message, capsys):
    base = ["--pcap", str(CASE / "input.pcap"), "--output", str(tmp_path / "e.jsonl")]
    assert main.main(base + extra) == 2
    assert message in capsys.readouterr().err


def test_detections_source_does_not_accept_rules(tmp_path, capsys):
    arguments = ["--detections", str(CASE / "detections.jsonl"), "--rules", str(CASE / "input.rules")]
    assert main.main(arguments + alert_options(tmp_path)) == 2
    assert "--rules" in capsys.readouterr().err


def test_detections_source_ignores_rule_files_in_configuration(tmp_path):
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"rule_files": ["khong-co.rules"]}), encoding="utf-8")
    arguments = ["--detections", str(CASE / "detections.jsonl"), "--config", str(config)]
    assert main.main(arguments + alert_options(tmp_path)) == 0


def test_missing_detections_file_creates_no_store(tmp_path, capsys):
    assert main.main(["--detections", str(tmp_path / "none.jsonl"), *alert_options(tmp_path)]) == 1
    assert not (tmp_path / "alerts.db").exists()


@pytest.mark.parametrize("option", ["--alert-store", "--alert-summary", "--alert-log"])
def test_alert_files_must_not_overwrite_inputs(tmp_path, option):
    source = tmp_path / "detections.jsonl"
    source.write_bytes((CASE / "detections.jsonl").read_bytes())
    arguments = ["--detections", str(source), *alert_options(tmp_path), option, str(source)]
    assert main.main(arguments) == 2
    assert source.read_bytes() == (CASE / "detections.jsonl").read_bytes()


def test_unusable_store_exits_with_one(tmp_path, arguments, capsys):
    (tmp_path / "alerts.db").write_bytes(b"rac" * 100)
    log = tmp_path / "logs" / "alerts.txt"
    assert main.main([*arguments, *alert_options(tmp_path), "--alert-log", str(log)]) == 1
    assert "kho canh bao" in capsys.readouterr().err
    assert not log.exists()


def test_interface_listing_still_needs_no_rules(monkeypatch, capsys):
    monkeypatch.setattr(main, "list_interfaces", lambda: ["eth-gia"])
    assert main.main(["--list-interfaces"]) == 0
    assert capsys.readouterr().out == "eth-gia\n"
