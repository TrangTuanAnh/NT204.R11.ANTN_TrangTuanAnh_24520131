"""Báo cáo từ kho cảnh báo: thống kê theo khoảng thời gian, hoặc liệt kê cảnh báo theo điều kiện.

Chương trình chỉ đọc kho cảnh báo do main.py ghi ra, không đọc gói tin và không sửa kho.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from pathlib import Path
from typing import Any

from src.alert.model import Alert, parse_timezone
from src.alert.output import format_alert, printable
from src.alert.repository import AlertQuery, open_repository, storage_for
from src.config import SEVERITY_LEVELS, STORAGE_TYPES, load_config
from src.output.paths import same_file
from src.report.period import parse_time
from src.report.render import render_text
from src.report.statistics import build_report


def build_parser() -> argparse.ArgumentParser:
    """Khai báo tham số chọn kho, khoảng thời gian, kiểu báo cáo và file xuất."""
    parser = argparse.ArgumentParser(description="IDS: bao cao va truy van canh bao da luu")
    parser.add_argument("--config", type=Path, help="File cau hinh JSON; bo trong thi dung gia tri mac dinh")
    parser.add_argument("--store", type=Path, help="File kho canh bao; bo trong thi lay theo cau hinh")
    parser.add_argument("--storage-type", choices=STORAGE_TYPES,
                        help="Loai kho; bo trong thi doan theo duoi file")
    parser.add_argument("--from", dest="start", help='Tu thoi diem, vi du "2026-11-15 00:00"')
    parser.add_argument("--to", dest="end", help='Toi het thoi diem, vi du "2026-11-16 23:59"')
    parser.add_argument("--top-n", type=int, help="So muc cua moi bang Top-N; mac dinh theo report_top_n")
    parser.add_argument("--bucket", choices=("hour", "minute"), help="Chia thoi gian theo gio hay phut")
    parser.add_argument("--text", type=Path, help="Ghi ban chu ra file")
    parser.add_argument("--json", type=Path, help="Ghi ban JSON ra file")
    parser.add_argument("--list", action="store_true", help="Liet ke canh bao thay vi thong ke")
    parser.add_argument("--severity", type=str.upper, choices=SEVERITY_LEVELS, help="Voi --list: loc theo muc")
    parser.add_argument("--sid", type=int, help="Voi --list: loc theo sid")
    parser.add_argument("--src-ip", help="Voi --list: loc theo IP nguon")
    parser.add_argument("--dst-ip", help="Voi --list: loc theo IP dich")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Đọc kho cảnh báo rồi in và ghi báo cáo.

    Trả 0 khi xong, 2 khi tham số hoặc cấu hình không hợp lệ, 1 khi không đọc được
    kho hoặc không ghi được file.
    """
    args = build_parser().parse_args(argv)
    try:
        config = load_config(args.config)
        zone = parse_timezone(config.report_timezone)
        query = _query(args, zone)
        top_n = config.report_top_n if args.top_n is None else args.top_n
        if top_n <= 0:
            raise ValueError("--top-n phai lon hon 0")
        storage_type, store = storage_for(config, args.store, args.storage_type)
        _check_outputs(args, store)
    except (OSError, ValueError) as exc:
        print(f"Tham so hoac cau hinh khong hop le: {exc}", file=sys.stderr)
        return 2
    try:
        alerts = _load_alerts(storage_type, store, query)
        if args.list:
            text = "".join(format_alert(alert, zone) + "\n" for alert in alerts) or "(khong co canh bao phu hop)\n"
            data: Any = [alert.to_dict() for alert in alerts]
        else:
            data = build_report(alerts, start=query.start, end=query.end, top_n=top_n,
                                bucket=args.bucket or config.report_bucket, zone_text=config.report_timezone)
            text = render_text(data)
        print(printable(text, sys.stdout), end="")
        if args.text:
            _write(args.text, text)
        if args.json:
            _write(args.json, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    except (OSError, ValueError) as exc:
        print(f"Khong tao duoc bao cao: {exc}", file=sys.stderr)
        return 1
    return 0


def _query(args: argparse.Namespace, zone: Any) -> AlertQuery:
    """Đổi tham số dòng lệnh thành điều kiện truy vấn."""
    filters = (args.severity, args.sid, args.src_ip, args.dst_ip)
    if not args.list and any(value is not None for value in filters):
        raise ValueError("--severity, --sid, --src-ip, --dst-ip chi dung voi --list")
    start = None if args.start is None else parse_time(args.start, zone)
    end = None if args.end is None else parse_time(args.end, zone, end=True)
    if start is not None and end is not None and start > end:
        raise ValueError("--from phai truoc --to")
    addresses = [None if text is None else str(ipaddress.ip_address(text)) for text in (args.src_ip, args.dst_ip)]
    return AlertQuery(start, end, args.severity, args.sid, *addresses)


def _check_outputs(args: argparse.Namespace, store: Path) -> None:
    """Không cho file báo cáo ghi đè lên kho cảnh báo, file cấu hình hoặc lên nhau."""
    taken = [path for path in (store, args.config) if path is not None]
    for path in (args.text, args.json):
        if path is not None:
            if any(same_file(path, other) for other in taken):
                raise ValueError(f"file bao cao {path} trung voi file khac")
            taken.append(path)


def _load_alerts(storage_type: str, store: Path, query: AlertQuery) -> list[Alert]:
    """Truy vấn kho ở chế độ chỉ đọc; chưa có kho thì cảnh báo và coi như không có dữ liệu."""
    try:
        repository = open_repository(storage_type, store, read_only=True)
    except FileNotFoundError as exc:
        print(f"Canh bao: {exc}; bao cao khong co du lieu", file=sys.stderr)
        return []
    with repository:
        alerts = repository.query(query)
        for warning in repository.warnings:
            print(printable(f"Canh bao: {warning}", sys.stderr), file=sys.stderr)
    return alerts


def _write(path: Path, content: str) -> None:
    """Ghi file kết quả, tạo thư mục cha nếu chưa có; file cũ bị ghi đè."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
