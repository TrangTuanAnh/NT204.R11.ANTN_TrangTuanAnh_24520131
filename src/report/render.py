"""Viết báo cáo dạng chữ từ đúng dict đã dùng cho bản JSON, nên hai bản luôn cùng số liệu."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from src.alert.output import single_line

_KEY_WIDTH = 26


def render_text(report: dict[str, Any]) -> str:
    """Báo cáo cho người đọc: khoảng thời gian, số tổng quan và từng bảng thống kê."""
    overview, severity = report["overview"], report["severity"]
    levels = " | ".join(f"{name.title()}: {values['alerts']}" for name, values in severity.items())
    lines = [
        report["title"],
        f"Period: {_period(report['period'])}",
        f"Total alerts: {overview['total_alerts']} | {levels}",
        f"Total events: {overview['total_events']} | Partial alerts: {overview['partial_alerts']}",
    ]
    if overview["total_alerts"]:
        lines.append(" | ".join(
            f"{label}: {report[table][0][key]} ({report[table][0]['alerts']})"
            for label, table, key in (("Top SID", "top_sids", "sid"), ("Top source", "top_source_ips", "ip"),
                                      ("Top destination", "top_destination_ips", "ip"))))
    else:
        lines.append("No alerts in this period.")

    top_n = report["top_n"]
    lines += _table("Severity", [(name, values) for name, values in severity.items()])
    lines += _table(f"Top {top_n} SID", [(row["sid"], row) for row in report["top_sids"]], note="msg")
    lines += _table(f"Top {top_n} classtype", [(row["classtype"], row) for row in report["top_classtypes"]])
    lines += _table(f"Top {top_n} source IP", [(row["ip"], row) for row in report["top_source_ips"]])
    lines += _table(f"Top {top_n} destination IP", [(row["ip"], row) for row in report["top_destination_ips"]])
    lines += _table("Protocol", [(row["protocol"], row) for row in report["protocols"]])
    lines += _table("Application protocol", [(row["protocol"], row) for row in report["application_protocols"]])
    timeline = report["timeline"]
    lines += _table(f"Alerts per {timeline['bucket']}",
                    [(_moment(row["start"], "minutes"), row) for row in timeline["buckets"]])
    return "\n".join(lines) + "\n"


def _period(period: dict[str, Any]) -> str:
    """Dòng mô tả khoảng thời gian; không giới hạn đầu nào thì nói rõ."""
    zone = period["timezone"]
    if period["from"] is None and period["to"] is None:
        if period["first_alert"] is None:
            return f"all stored alerts ({zone})"
        return f"all stored alerts, {_moment(period['first_alert'])} -> {_moment(period['last_alert'])} ({zone})"
    start = _moment(period["from"]) if period["from"] else "(beginning)"
    end = _moment(period["to"]) if period["to"] else "(now)"
    return f"{start} -> {end} ({zone})"


def _moment(text: str, precision: str = "seconds") -> str:
    """Đổi chuỗi ISO thành "năm-tháng-ngày giờ:phút[:giây]" cho dễ đọc."""
    return datetime.fromisoformat(text).replace(tzinfo=None).isoformat(sep=" ", timespec=precision)


def _table(title: str, rows: list[tuple[Any, dict[str, Any]]], note: str | None = None) -> list[str]:
    """Một bảng gồm tên, số cảnh báo, số event và cột ghi chú nếu có."""
    lines = ["", f"{title:<{_KEY_WIDTH}}{'Alerts':>8}{'Events':>8}"]
    if not rows:
        return lines + ["  (none)"]
    for key, values in rows:
        line = f"  {single_line(str(key)):<{_KEY_WIDTH - 2}}{values['alerts']:>8}{values['events']:>8}"
        if note and values.get(note):
            line += f"  {single_line(values[note])}"
        lines.append(line)
    return lines
