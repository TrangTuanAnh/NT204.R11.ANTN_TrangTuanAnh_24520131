"""Tạo đầu vào, chạy main.py và report.py, lưu kết quả đối chiếu của các ca kiểm thử Alert và Report.

Chạy tại thư mục gốc repo:
    python TEST/BT4/run_cases.py               # chạy tất cả các ca
    python TEST/BT4/run_cases.py --case TC07   # chỉ chạy một ca
Thư mục kết quả đã có thì không bị ghi đè, trừ khi thêm --overwrite.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

_REPO = str(Path(__file__).resolve().parents[2])
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)  # để import được src và TEST khi chạy file này trực tiếp

from src.alert.repository import open_repository  # noqa: E402
from TEST.BT4.cases import AlertCase, required_alert_cases  # noqa: E402
from TEST.support.checks import MISSING, lookup, markdown_value, read_lines, same_value, write_json  # noqa: E402
from TEST.support.paths import BT4_DIR, REPO_ROOT  # noqa: E402

# Hàm chạy một chương trình: nhận tên ("main.py" hoặc "report.py") và tham số, trả mã thoát.
Runner = Callable[[str, list[str]], int]
_STORE_SUFFIX = {"sqlite": "db", "jsonl": "jsonl"}


def case_folder(case: AlertCase) -> Path:
    """Thư mục lưu kết quả của ca."""
    return BT4_DIR / case.name


def write_inputs(case: AlertCase, folder: Path) -> None:
    """Ghi file Detection Event đầu vào, cấu hình và các giá trị mong đợi của ca."""
    folder.mkdir(parents=True, exist_ok=True)
    lines = [line if isinstance(line, str) else json.dumps(line, ensure_ascii=False) for line in case.lines]
    (folder / "input.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    write_json(folder / "config.json", case.config)
    write_json(folder / "expected.json", {"case": case.name, "requirement": case.requirement,
                                          "checks": case.checks, "report_text_lines": case.text_has})


def execute(case: AlertCase, source: Path, target: Path, work: Path, run: Runner) -> dict[str, Any]:
    """Chạy các lệnh của ca và ghi kết quả vào thư mục target.

    source chứa input.jsonl và config.json; work là thư mục tạm chứa kho cảnh báo (file
    SQLite không được lưu vào repo, thay vào đó nội dung kho được xuất ra alerts.jsonl).
    """
    config = (source / "config.json").as_posix()
    exit_codes: list[int] = []
    exports: list[list[dict[str, Any]]] = []
    stores = []
    for index, storage in enumerate(case.storages):
        store = work / f"alerts_{storage}.{_STORE_SUFFIX[storage]}"
        stores.append(store)
        summary = (target if index == 0 else work) / ("alert_summary.json" if index == 0 else f"{storage}.json")
        for _ in range(case.runs):
            exit_codes.append(run("main.py", ["--detections", (source / "input.jsonl").as_posix(),
                                              "--config", config, "--alert-store", store.as_posix(),
                                              "--alert-summary", summary.as_posix()]))
        with open_repository(storage, store, read_only=True) as repository:
            exports.append([alert.to_dict() for alert in repository.query()])
    rows = "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in exports[0])
    (target / "alerts.jsonl").write_text(rows, encoding="utf-8", newline="\n")

    base = ["--store", stores[0].as_posix(), "--config", config]
    exit_codes.append(run("report.py", [*base, "--json", (target / "report.json").as_posix(),
                                        "--text", (target / "report.txt").as_posix(), *case.report_args]))
    queries = {}
    for name, arguments in case.queries.items():
        output = work / f"query_{name}.json"
        exit_codes.append(run("report.py", [*base, "--json", output.as_posix(), *arguments]))
        result = json.loads(output.read_text(encoding="utf-8"))
        if "--list" in arguments:  # kết quả liệt kê chỉ cần mã cảnh báo, chi tiết đã có trong alerts.jsonl
            result = [row["alert_id"] for row in result]
        queries[name] = {"args": arguments, "result": result}
    if queries:
        write_json(target / "queries.json", queries)
    return {"exit_code": next((code for code in exit_codes if code != 0), 0),
            "same_across_storages": all(export == exports[0] for export in exports)}


def read_outputs(folder: Path) -> dict[str, Any]:
    """Đọc mọi kết quả đã ghi ra."""
    def read_json(name: str) -> Any:
        """Đọc một file JSON; không có file thì coi như rỗng."""
        path = folder / name
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}

    alerts = read_lines(folder / "alerts.jsonl")
    text = folder / "report.txt"
    return {
        "alerts": alerts,
        "alert_count": len(alerts),
        "alert_ids": [alert["alert_id"] for alert in alerts],
        "summary": read_json("alert_summary.json"),
        "report": read_json("report.json"),
        "text": text.read_text(encoding="utf-8").splitlines() if text.exists() else [],
        "queries": {name: query["result"] for name, query in read_json("queries.json").items()},
    }


def consistency(report: dict[str, Any], text: list[str], alerts: list[dict[str, Any]]) -> list[str]:
    """Tự tính lại số liệu từ dữ liệu trong kho và so với báo cáo JSON, báo cáo chữ.

    Phần tính ở đây không dùng mã của module Report. Trả danh sách chỗ lệch, rỗng là khớp.
    """
    limits = [None if report["period"][name] is None else datetime.fromisoformat(report["period"][name]).timestamp()
              for name in ("from", "to")]
    chosen = [alert for alert in alerts
              if (limits[0] is None or alert["first_seen"] >= limits[0])
              and (limits[1] is None or alert["first_seen"] <= limits[1])]

    def totals(rows: list[dict[str, Any]]) -> tuple[int, int]:
        """(số cảnh báo, tổng count) của một nhóm cảnh báo."""
        return len(rows), sum(row["count"] for row in rows)

    problems = []
    count, events = totals(chosen)
    if (report["overview"]["total_alerts"], report["overview"]["total_events"]) != (count, events):
        problems.append("tổng số cảnh báo hoặc event")
    levels = {}
    for level, values in report["severity"].items():
        levels[level] = totals([alert for alert in chosen if alert["severity"] == level])
        if (values["alerts"], values["events"]) != levels[level]:
            problems.append(f"severity {level}")
    for table, label, name in (("top_sids", "sid", "sid"), ("top_source_ips", "ip", "src_ip"),
                               ("top_destination_ips", "ip", "dst_ip")):
        expected = {value: totals([alert for alert in chosen if alert[name] == value])
                    for value in {alert[name] for alert in chosen}}
        order = sorted(expected, key=lambda value: (-expected[value][0], -expected[value][1], value))
        shown = [(row[label], (row["alerts"], row["events"])) for row in report[table]]
        if shown != [(value, expected[value]) for value in order[:report["top_n"]]]:
            problems.append(table)
    for table in ("protocols", "application_protocols"):
        shown_totals = (sum(row["alerts"] for row in report[table]), sum(row["events"] for row in report[table]))
        if shown_totals != (count, events):
            problems.append(table)
    buckets = report["timeline"]["buckets"]
    if (sum(row["alerts"] for row in buckets), sum(row["events"] for row in buckets)) != (count, events):
        problems.append("timeline")

    parts = " | ".join(f"{level.title()}: {values[0]}" for level, values in levels.items())
    if f"Total alerts: {count} | {parts}" not in text:
        problems.append("dòng tổng quan trong báo cáo chữ")
    table_rows = [line.split() for line in text]
    for level, values in levels.items():
        if [level, str(values[0]), str(values[1])] not in table_rows:
            problems.append(f"dòng {level} trong báo cáo chữ")
    return problems


def evaluate(case: AlertCase, outcome: dict[str, Any], outputs: dict[str, Any]) -> list[dict[str, Any]]:
    """So từng giá trị mong đợi với kết quả thực tế; trả danh sách các phép so sánh."""
    data = {**outputs, **outcome}
    checks = []
    for path, expected in case.checks.items():
        actual = lookup(data, path)
        checks.append({"field": path, "expected": expected, "actual": actual,
                       "passed": same_value(actual, expected)})
    for line in case.text_has:
        present = line in outputs["text"]
        checks.append({"field": "dòng trong report.txt", "expected": line, "actual": line if present else MISSING,
                       "passed": present})
    problems = consistency(outputs["report"], outputs["text"], outputs["alerts"])
    checks.append({"field": "báo cáo khớp dữ liệu trong kho", "expected": [], "actual": problems,
                   "passed": not problems})
    return checks


def run_case(case: AlertCase, folder: Path) -> dict[str, Any]:
    """Chạy trọn một ca, mỗi lệnh là một tiến trình riêng, và lưu kết quả."""
    write_inputs(case, folder)

    def run(program: str, arguments: list[str]) -> int:
        """Chạy một chương trình ở thư mục gốc repo."""
        process = subprocess.run([sys.executable, program, *arguments], cwd=REPO_ROOT, capture_output=True,
                                 text=True, encoding="utf-8", errors="replace", timeout=120)
        return process.returncode

    with tempfile.TemporaryDirectory() as work:
        outcome = execute(case, folder, folder, Path(work), run)
    outputs = read_outputs(folder)
    checks = evaluate(case, outcome, outputs)
    passed = sum(check["passed"] for check in checks)
    result = {
        "case": case.name,
        "requirement": case.requirement,
        "run_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "python": platform.python_version(),
        "input_sha256": hashlib.sha256((folder / "input.jsonl").read_bytes()).hexdigest(),
        "commands": _display_commands(case),
        "exit_code": outcome["exit_code"],
        "passed": passed == len(checks),
        "passed_checks": passed,
        "total_checks": len(checks),
        "input_lines": len(case.lines),
        "alert_count": outputs["alert_count"],
        "checks": checks,
    }
    write_json(folder / "result.json", result)
    (folder / "README.md").write_text(_readme(case, result), encoding="utf-8", newline="\n")
    return result


def main() -> int:
    """Chọn ca cần chạy, chạy lần lượt và in kết quả tóm tắt."""
    parser = argparse.ArgumentParser(description="Chay cac ca kiem thu Alert va Report va luu ket qua")
    parser.add_argument("--case", help="Ma ca (vi du TC07) hoac ten thu muc cua ca")
    parser.add_argument("--overwrite", action="store_true", help="Xoa ket qua cu cua ca truoc khi chay lai")
    args = parser.parse_args()
    cases = [case for case in required_alert_cases() if args.case in (None, case.number, case.name)]
    if not cases:
        parser.error("Khong tim thay ca kiem thu")
    for case in cases:
        if case_folder(case).exists() and not args.overwrite:
            parser.error(f"Da co ket qua cua ca {case.number}; them --overwrite de chay lai")
    results = []
    for case in cases:
        folder = case_folder(case)
        if folder.exists():
            shutil.rmtree(folder)
        results.append(run_case(case, folder))
    for result in results:
        verdict = "PASS" if result["passed"] else "FAIL"
        print(f"{result['case']} {verdict} ({result['passed_checks']}/{result['total_checks']})")
    print(f"Passed {sum(r['passed'] for r in results)}/{len(results)}")
    return 0 if all(result["passed"] for result in results) else 1


def _display_commands(case: AlertCase) -> list[str]:
    """Các lệnh chạy lại ca từ gốc repo, ghi kết quả vào thư mục output."""
    folder = f"TEST/BT4/{case.name}"
    prefix = f"output/{case.number.lower()}"
    commands = []
    for storage in case.storages:
        store = f"{prefix}_alerts.{_STORE_SUFFIX[storage]}"
        command = (f"python main.py --detections {folder}/input.jsonl --config {folder}/config.json "
                   f"--alert-store {store} --alert-summary {prefix}_summary.json --show-alerts")
        commands += [command] * case.runs
    base = f"python report.py --store {prefix}_alerts.{_STORE_SUFFIX[case.storages[0]]} --config {folder}/config.json"
    for arguments in [case.report_args, *case.queries.values()]:
        quoted = [f'"{item}"' if " " in item else item for item in arguments]
        commands.append(" ".join([base, *quoted]))
    return commands


def _readme(case: AlertCase, result: dict[str, Any]) -> str:
    """Soạn README của ca: yêu cầu, đầu vào, cách chạy lại và bảng đối chiếu."""
    changed = ", ".join(f"`{name}` = {json.dumps(value, ensure_ascii=False)}" for name, value in case.config.items())
    config_note = f"Cấu hình khác mặc định: {changed}." if changed else "Cấu hình mặc định."
    verdict = "ĐẠT" if result["passed"] else "CHƯA ĐẠT"
    rows = [f"| `{check['field']}` | {markdown_value(check['expected'])} | {markdown_value(check['actual'])} "
            f"| {'ĐẠT' if check['passed'] else 'SAI'} |" for check in result["checks"]]
    files = ["- `input.jsonl`: Detection Event đầu vào, mỗi dòng một event.",
             "- `config.json`, `expected.json`: cấu hình của ca và các giá trị mong đợi.",
             "- `alerts.jsonl`: nội dung kho cảnh báo sau khi chạy.",
             "- `alert_summary.json`: số event nhận vào, tạo mới, gom, bị lọc, bị từ chối.",
             "- `report.txt`, `report.json`: báo cáo chữ và JSON.",
             "- `result.json`: kết quả đối chiếu."]
    if case.queries:
        files.insert(-1, "- `queries.json`: tham số và kết quả của các lần chạy `report.py` thêm.")
    return "\n".join([
        f"# {case.number} - {case.title}",
        "",
        f"**Kết quả mong đợi theo đề:** {case.requirement}",
        "",
        "## Dữ liệu đầu vào",
        "",
        case.scenario,
        "",
        config_note,
        "",
        "## Vì sao mong đợi như vậy",
        "",
        case.explanation,
        "",
        "## Chạy lại",
        "",
        "Tại thư mục gốc repo (xóa file kho cũ trong `output/` nếu đã chạy trước đó):",
        "",
        "```powershell",
        *result["commands"],
        "```",
        "",
        f"## Kết quả: {verdict} ({result['passed_checks']}/{result['total_checks']})",
        "",
        "| Trường | Mong đợi | Quan sát được | Đối chiếu |",
        "| --- | --- | --- | --- |",
        *rows,
        "",
        "## Các file",
        "",
        *files,
        "",
        "[Về danh sách ca của Bài tập 4](../README.md)",
        "",
    ])


if __name__ == "__main__":
    raise SystemExit(main())
