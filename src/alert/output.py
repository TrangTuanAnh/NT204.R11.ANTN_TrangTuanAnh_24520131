"""Viết cảnh báo thành một dòng ngắn gọn để xem trên màn hình hoặc trong file."""

from __future__ import annotations

from datetime import timezone
from typing import TextIO

from .model import PARTIAL, Alert, format_time


def format_alert(alert: Alert, zone: timezone = timezone.utc) -> str:
    """Một dòng gồm mã, mức, thời điểm, rule, đường đi của gói, số lần và nội dung cảnh báo."""
    parts = [
        alert.alert_id or "-",
        f"[{alert.severity}]",
        format_time(alert.first_seen, zone, "seconds"),
        f"sid={alert.sid}",
        alert.protocol or "?",
        f"{_endpoint(alert.src_ip, alert.src_port)} -> {_endpoint(alert.dst_ip, alert.dst_port)}",
        f"count={alert.count}",
        single_line(alert.msg or "(no message)"),
    ]
    if alert.status == PARTIAL:
        parts.append("(partial)")
    return " ".join(parts)


def printable(text: str, stream: TextIO) -> str:
    """Thay ký tự mà màn hình không hiển thị được bằng "?" để việc in không bị lỗi."""
    encoding = stream.encoding or "utf-8"
    return text.encode(encoding, errors="replace").decode(encoding)


def _endpoint(address: str, port: int | None) -> str:
    """Viết "IP:port"; địa chỉ IPv6 đặt trong ngoặc vuông; không có port thì chỉ viết IP."""
    if port is None:
        return address
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def single_line(text: str) -> str:
    """Bỏ ký tự xuống dòng và ký tự điều khiển để nội dung nằm trên đúng một dòng."""
    return "".join(character if character.isprintable() else " " for character in text)
