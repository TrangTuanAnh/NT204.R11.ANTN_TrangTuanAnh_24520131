"""Tổng hợp số liệu của một tập cảnh báo thành một dict, nguồn chung cho báo cáo chữ và JSON.

Mỗi nhóm thống kê có hai con số: "alerts" là số cảnh báo, "events" là tổng count, tức
số Detection Event đã được gom vào các cảnh báo đó.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from src.alert.model import PARTIAL, Alert, format_time, parse_timezone
from src.config import SEVERITY_LEVELS

from .period import bucket_start

REPORT_TITLE = "IDS SECURITY REPORT"
UNKNOWN = "unknown"  # nhãn cho cảnh báo không có classtype hoặc giao thức


def build_report(alerts: list[Alert], *, start: float | None = None, end: float | None = None,
                 top_n: int = 5, bucket: str = "hour", zone_text: str = "+00:00") -> dict[str, Any]:
    """Tính báo cáo cho các cảnh báo đã được chọn theo khoảng thời gian.

    start và end chỉ dùng để ghi khoảng thời gian vào báo cáo; việc chọn cảnh báo do
    lời gọi truy vấn kho thực hiện. Không có cảnh báo nào vẫn cho báo cáo đầy đủ với
    các số bằng 0.
    """
    zone = parse_timezone(zone_text)
    by_severity = _count(alerts, lambda alert: alert.severity)
    return {
        "title": REPORT_TITLE,
        "period": {
            "from": None if start is None else format_time(start, zone),
            "to": None if end is None else format_time(end, zone),
            "first_alert": format_time(min(a.first_seen for a in alerts), zone) if alerts else None,
            "last_alert": format_time(max(a.last_seen for a in alerts), zone) if alerts else None,
            "timezone": zone_text,
        },
        "overview": {
            "total_alerts": len(alerts),
            "total_events": sum(alert.count for alert in alerts),
            "partial_alerts": sum(alert.status == PARTIAL for alert in alerts),
        },
        "severity": {level: dict(zip(("alerts", "events"), by_severity.get(level, (0, 0))))
                     for level in SEVERITY_LEVELS},
        "top_n": top_n,
        "top_sids": _top_sids(alerts, top_n),
        "top_classtypes": _ranked(alerts, "classtype", lambda alert: alert.classtype or UNKNOWN, top_n),
        "top_source_ips": _ranked(alerts, "ip", lambda alert: alert.src_ip, top_n),
        "top_destination_ips": _ranked(alerts, "ip", lambda alert: alert.dst_ip, top_n),
        "protocols": _ranked(alerts, "protocol", lambda alert: alert.protocol or UNKNOWN),
        "application_protocols": _ranked(alerts, "protocol", lambda alert: alert.application_protocol or UNKNOWN),
        "timeline": {"bucket": bucket, "buckets": _timeline(alerts, bucket, zone)},
    }


def _count(alerts: Iterable[Alert], key: Callable[[Alert], Any]) -> dict[Any, list[int]]:
    """Đếm [số cảnh báo, số event] theo từng giá trị của khóa."""
    totals: dict[Any, list[int]] = {}
    for alert in alerts:
        entry = totals.setdefault(key(alert), [0, 0])
        entry[0] += 1
        entry[1] += alert.count
    return totals


def _ranked(alerts: list[Alert], label: str, key: Callable[[Alert], Any],
            top_n: int | None = None) -> list[dict[str, Any]]:
    """Xếp hạng theo số cảnh báo, rồi số event, rồi giá trị khóa (để thứ tự luôn giống nhau)."""
    ranked = sorted(_count(alerts, key).items(), key=lambda item: (-item[1][0], -item[1][1], item[0]))
    return [{label: value, "alerts": count, "events": events} for value, (count, events) in ranked[:top_n]]


def _top_sids(alerts: list[Alert], top_n: int) -> list[dict[str, Any]]:
    """Top-N rule, kèm nội dung và classtype của rule để người đọc hiểu ngay."""
    rows = _ranked(alerts, "sid", lambda alert: alert.sid, top_n)
    for row in rows:
        same = [alert for alert in alerts if alert.sid == row["sid"]]
        for name in ("msg", "classtype"):
            row[name] = next((getattr(alert, name) for alert in same if getattr(alert, name)), None)
    return rows


def _timeline(alerts: list[Alert], bucket: str, zone: Any) -> list[dict[str, Any]]:
    """Số cảnh báo trong từng giờ hoặc phút, theo thứ tự thời gian; mốc không có cảnh báo thì không liệt kê.

    Cảnh báo đã gom được tính vào mốc của lần khớp đầu tiên.
    """
    totals = _count(alerts, lambda alert: bucket_start(alert.first_seen, bucket, zone))
    return [{"start": moment.isoformat(timespec="minutes"), "alerts": count, "events": events}
            for moment, (count, events) in sorted(totals.items())]
