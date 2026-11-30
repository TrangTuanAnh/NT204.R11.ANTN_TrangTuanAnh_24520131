"""Chạy bộ traffic lớn scan_and_attack qua toàn bộ hệ thống, từ PCAP tới báo cáo, và đối chiếu.

Đáp án được tính độc lập với module Alert và Report: lấy danh sách gói nào khớp rule
nào đã lưu cùng bộ traffic (tính từ điều kiện rule viết riêng), đọc thời điểm và địa
chỉ thẳng từ PCAP bằng Scapy, rồi tự gom nhóm và đếm ở đây.

Chạy tại thư mục gốc repo:
    python TEST/extra/alert_report_traffic/run_traffic.py              # chạy và so với đáp án
    python TEST/extra/alert_report_traffic/run_traffic.py --overwrite  # ghi lại kết quả đã lưu
"""

from __future__ import annotations

import argparse
import functools
import json
import sys
import tempfile
from collections import Counter
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_REPO = str(Path(__file__).resolve().parents[3])
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)  # để import được src và TEST khi chạy file này trực tiếp

from scapy.all import IP, rdpcap  # noqa: E402

import main as ids_main  # noqa: E402
import report as ids_report  # noqa: E402
from TEST.support.checks import read_lines, write_json  # noqa: E402
from TEST.support.paths import EXTRA_DIR  # noqa: E402

TRAFFIC = EXTRA_DIR / "mixed_traffic" / "scan_and_attack"
SAVED = EXTRA_DIR / "alert_report_traffic"
CONFIG = {"tcp_idle_timeout": 30, "udp_idle_timeout": 10, "aggregation_window": 10, "report_bucket": "minute"}
OUTPUT_FILES = ("alerts.jsonl", "alert_summary.json", "report.json", "report.txt")
# Mức của từng rule theo bảng mặc định: 3100001 có priority 2; 3100002 và 3100003 không có
# priority lẫn classtype nên nhận mức mặc định LOW; hai rule tấn công web có priority 1.
SEVERITY = {3000001: "CRITICAL", 3000002: "CRITICAL", 3100001: "HIGH", 3100002: "LOW", 3100003: "LOW"}
LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


@functools.lru_cache(maxsize=None)
def matches() -> tuple[tuple[float, int, str, str], ...]:
    """Mọi lần khớp theo thứ tự gói: (thời điểm, sid, IP nguồn, IP đích)."""
    packets = rdpcap(str(TRAFFIC / "input.pcap"))
    by_packet = json.loads((TRAFFIC / "expected.json").read_text(encoding="utf-8"))["detections"]["by_packet"]
    found = []
    for number in sorted(by_packet, key=int):
        packet = packets[int(number) - 1]
        found += [(round(float(packet.time), 6), sid, packet[IP].src, packet[IP].dst) for sid in by_packet[number]]
    return tuple(found)


def expected_alerts(config: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    """Tự lọc và gom các lần khớp theo cấu hình; trả (danh sách cảnh báo mong đợi, số lần khớp bị lọc)."""
    window = config.get("aggregation_window", 60)
    enabled = config.get("aggregation_enabled", True)
    minimum = LEVELS.index(config.get("min_severity", "LOW"))
    alerts: list[dict[str, Any]] = []
    latest: dict[tuple[int, str, str], dict[str, Any]] = {}
    filtered = 0
    for moment, sid, source, destination in matches():
        if sid in config.get("suppressed_sids", []) or LEVELS.index(SEVERITY[sid]) < minimum:
            filtered += 1
            continue
        group = latest.get((sid, source, destination))
        if enabled and group is not None and round(moment - group["first_seen"], 6) <= window:
            group["count"] += 1
            group["last_seen"] = moment
            continue
        group = {"sid": sid, "src_ip": source, "dst_ip": destination, "severity": SEVERITY[sid], "count": 1,
                 "first_seen": moment, "last_seen": moment}
        latest[(sid, source, destination)] = group
        alerts.append(group)
    return alerts, filtered


def execute(config: dict[str, Any], folder: Path, storage_name: str = "alerts.db") -> int:
    """Chạy main.py trên PCAP rồi report.py; ghi các file kết quả vào folder, trả mã thoát."""
    work = folder / "work"
    work.mkdir(parents=True, exist_ok=True)
    write_json(folder / "config.json", config)
    store = work / storage_name
    code = ids_main.main([
        "--pcap", str(TRAFFIC / "input.pcap"), "--rules", str(TRAFFIC / "input.rules"),
        "--config", str(folder / "config.json"), "--output", str(work / "events.jsonl"),
        "--flow-output", str(work / "flows.jsonl"), "--detection-output", str(work / "detections.jsonl"),
        "--rule-report", str(work / "rule_report.json"), "--alert-store", str(store),
        "--alert-summary", str(folder / "alert_summary.json"),
    ])
    if code != 0:
        return code
    listed = work / "list.json"
    base = ["--store", str(store), "--config", str(folder / "config.json")]
    code = ids_report.main([*base, "--list", "--json", str(listed)])
    rows = "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in json.loads(listed.read_text("utf-8")))
    (folder / "alerts.jsonl").write_text(rows, encoding="utf-8", newline="\n")
    return code or ids_report.main([*base, "--json", str(folder / "report.json"),
                                    "--text", str(folder / "report.txt")])


def evaluate(config: dict[str, Any], folder: Path) -> list[dict[str, Any]]:
    """So kết quả trong folder với đáp án tự tính; trả danh sách phép so sánh."""
    alerts, filtered = expected_alerts(config)
    actual = read_lines(folder / "alerts.jsonl")
    summary = json.loads((folder / "alert_summary.json").read_text(encoding="utf-8"))
    report = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    checks: list[dict[str, Any]] = []

    def check(name: str, expected: Any, observed: Any) -> None:
        """Ghi một phép so sánh; giá trị quá dài thì không chép vào kết quả."""
        checks.append({"check": name, "passed": expected == observed,
                       "expected": expected if _short(expected) else "(danh sách dài)",
                       "actual": observed if _short(observed) else "(danh sách dài)"})

    def key(alert: dict[str, Any]) -> tuple[Any, ...]:
        """Những gì phải giống nhau giữa cảnh báo mong đợi và cảnh báo trong kho."""
        return (round(alert["first_seen"], 6), alert["sid"], alert["src_ip"], alert["dst_ip"], alert["severity"],
                alert["count"], round(alert["last_seen"], 6))

    def ranking(values: Callable[[dict[str, Any]], Any]) -> list[tuple[Any, int, int]]:
        """Xếp hạng (giá trị, số cảnh báo, số event) như quy ước của báo cáo."""
        count: Counter[Any] = Counter()
        events: Counter[Any] = Counter()
        for alert in alerts:
            count[values(alert)] += 1
            events[values(alert)] += alert["count"]
        order = sorted(count, key=lambda value: (-count[value], -events[value], value))
        return [(value, count[value], events[value]) for value in order]

    check("số lần khớp đưa vào Alert", len(matches()), summary["received"])
    check("số cảnh báo tạo mới", len(alerts), summary["created"])
    check("số lần khớp được gom", len(matches()) - filtered - len(alerts), summary["aggregated"])
    check("số lần khớp bị lọc", filtered, summary["filtered"])
    check("không event nào bị từ chối", 0, summary["rejected"])
    check("từng cảnh báo (khóa, mức, count, thời gian)", sorted(map(key, alerts)), sorted(map(key, actual)))
    check("alert_id không trùng", len(actual), len({alert["alert_id"] for alert in actual}))
    check("tổng số cảnh báo và event trong báo cáo", (len(alerts), sum(a["count"] for a in alerts)),
          (report["overview"]["total_alerts"], report["overview"]["total_events"]))
    severity = {value: (count, events) for value, count, events in ranking(lambda a: a["severity"])}
    check("phân bố severity", {level: severity.get(level, (0, 0)) for level in LEVELS},
          {level: (report["severity"][level]["alerts"], report["severity"][level]["events"]) for level in LEVELS})
    top_n = report["top_n"]
    for table, label, field in (("top_sids", "sid", "sid"), ("top_source_ips", "ip", "src_ip"),
                                ("top_destination_ips", "ip", "dst_ip")):
        check(table, ranking(lambda a: a[field])[:top_n],
              [(row[label], row["alerts"], row["events"]) for row in report[table]])
    minutes = ranking(lambda a: datetime.fromtimestamp(a["first_seen"] // 60 * 60, tz=timezone.utc)
                      .isoformat(timespec="minutes"))
    check("cảnh báo theo phút", sorted(minutes),
          [(row["start"], row["alerts"], row["events"]) for row in report["timeline"]["buckets"]])
    return checks


def _short(value: Any) -> bool:
    """Giá trị đủ ngắn để ghi nguyên vào result.json."""
    return len(json.dumps(value, default=str)) <= 400


def _readme(checks: list[dict[str, Any]], alerts: list[dict[str, Any]], filtered: int) -> str:
    """Soạn README của kết quả đã lưu."""
    passed = sum(item["passed"] for item in checks)
    rows = [f"| {item['check']} | {'ĐẠT' if item['passed'] else 'SAI'} |" for item in checks]
    events = sum(alert["count"] for alert in alerts)
    return "\n".join([
        "# Alert và Report trên traffic lớn",
        "",
        "Chạy PCAP của bộ [scan_and_attack](../mixed_traffic/scan_and_attack/README.md) (2.013 gói: quét port, SYN "
        "flood, dò mật khẩu, tấn công web) qua toàn bộ hệ thống: so khớp rule, quản lý cảnh báo rồi xuất báo cáo. "
        "Đây là kiểm thử bổ sung, ngoài 14 ca bắt buộc trong [TEST/BT4](../../BT4/README.md).",
        "",
        f"Cấu hình: cửa sổ gom {CONFIG['aggregation_window']} giây, báo cáo theo phút. {len(matches())} lần khớp "
        f"rule được gom thành **{len(alerts)} cảnh báo** mang {events} event (bị lọc: {filtered}).",
        "",
        "## Vì sao kết quả đối chiếu đáng tin",
        "",
        "Đáp án không lấy từ output của module Alert hay Report: danh sách gói khớp rule là đáp án đã lưu của bộ "
        "traffic (tính bằng điều kiện rule viết riêng), thời điểm và địa chỉ đọc thẳng từ PCAP bằng Scapy, việc "
        "lọc, gom nhóm và đếm được viết lại trong [run_traffic.py](run_traffic.py). Bài kiểm thử "
        "[test_alert_report_traffic.py](test_alert_report_traffic.py) còn thử nhiều cấu hình khác: cửa sổ ngắn, "
        "cửa sổ dài, tắt gom, lọc theo mức và theo sid, kho JSON Lines.",
        "",
        "## Chạy lại",
        "",
        "```powershell",
        "python TEST/extra/alert_report_traffic/run_traffic.py               # chạy và đối chiếu",
        "python TEST/extra/alert_report_traffic/run_traffic.py --overwrite   # ghi lại kết quả đã lưu",
        "```",
        "",
        f"## Kết quả: {'ĐẠT' if passed == len(checks) else 'CHƯA ĐẠT'} ({passed}/{len(checks)})",
        "",
        "| Phép đối chiếu | Kết quả |",
        "| --- | --- |",
        *rows,
        "",
        "## Các file",
        "",
        "- `config.json`: cấu hình của lần chạy.",
        "- `alerts.jsonl`: nội dung kho cảnh báo.",
        "- `alert_summary.json`: số lần khớp nhận vào, tạo mới, gom, bị lọc.",
        "- `report.txt`, `report.json`: báo cáo.",
        "- `result.json`: kết quả đối chiếu.",
        "",
        "[Về README phần mở rộng](../README.md)",
        "",
    ])


def main() -> int:
    """Chạy bộ traffic, đối chiếu, in tóm tắt và ghi kết quả nếu có --overwrite."""
    parser = argparse.ArgumentParser(description="Chay Alert va Report tren traffic lon")
    parser.add_argument("--overwrite", action="store_true", help="Ghi lai ket qua da luu")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temporary:
        folder = Path(temporary)
        code = execute(CONFIG, folder)
        if code != 0:
            print(f"Chuong trinh thoat voi ma {code}")
            return 1
        checks = evaluate(CONFIG, folder)
        passed = all(item["passed"] for item in checks)
        if args.overwrite:
            for name in ("config.json", *OUTPUT_FILES):
                (SAVED / name).write_bytes((folder / name).read_bytes())
            alerts, filtered = expected_alerts(CONFIG)
            write_json(SAVED / "result.json", {"traffic": "mixed_traffic/scan_and_attack", "matches": len(matches()),
                                               "alerts": len(alerts), "passed": passed, "checks": checks})
            (SAVED / "README.md").write_text(_readme(checks, alerts, filtered), encoding="utf-8", newline="\n")
    print()
    for item in checks:
        print(f"{'PASS' if item['passed'] else 'FAIL'}  {item['check']}")
    return 0 if passed else 1


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="replace")
    raise SystemExit(main())
