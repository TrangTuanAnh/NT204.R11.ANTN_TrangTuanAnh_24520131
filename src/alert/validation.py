"""Kiểm tra và chuẩn hóa Detection Event trước khi tạo cảnh báo."""

from __future__ import annotations

import ipaddress
import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .model import LARGEST_TIMESTAMP, PARTIAL, VALID

REJECTED = "rejected"  # thiếu trường bắt buộc nên không tạo cảnh báo

_PORT_PROTOCOLS = ("TCP", "UDP")
_LARGEST_NUMBER = 2 ** 31 - 1  # sid, rev, priority của Snort đều là số 32 bit


@dataclass
class CheckResult:
    """Kết quả kiểm tra một Detection Event.

    status là "valid", "partial" hoặc "rejected"; values chứa các trường đã chuẩn hóa
    (rỗng khi bị từ chối), reasons giải thích vì sao chưa hoàn toàn hợp lệ.
    """

    status: str
    values: dict[str, Any] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)


def check_detection(data: Any) -> CheckResult:
    """Kiểm tra một Detection Event; mọi kiểu dữ liệu đầu vào đều trả kết quả, không ném lỗi.

    Bắt buộc phải có timestamp, sid, src_ip, dst_ip: thiếu hoặc sai một trong số này thì
    từ chối. Các trường còn lại thiếu hoặc sai thì vẫn nhận, đánh dấu "partial" và bỏ
    giá trị sai.
    """
    if not isinstance(data, dict):
        return CheckResult(REJECTED, reasons=["Dữ liệu đầu vào không phải một object"])
    if data.get("status") == "malformed":  # dòng hỏng đọc từ file
        errors = data.get("errors")
        reasons = [str(item) for item in errors] if isinstance(errors, list) and errors else ["Dòng dữ liệu hỏng"]
        return CheckResult(REJECTED, reasons=reasons)

    required = {
        "timestamp": _read_timestamp(data.get("timestamp")),
        "sid": _read_number(data.get("sid"), smallest=1),
        "src_ip": _read_address(data.get("src_ip")),
        "dst_ip": _read_address(data.get("dst_ip")),
    }
    missing = [_problem(name, data.get(name)) for name, value in required.items() if value is None]
    if missing:
        return CheckResult(REJECTED, reasons=missing)

    reasons: list[str] = []
    values: dict[str, Any] = dict(required)
    values["msg"] = _optional(data, "msg", _read_text, reasons, needed=True)
    protocol = _optional(data, "protocol", _read_text, reasons, needed=True)
    values["protocol"] = protocol.upper() if protocol else None
    for name in ("src_port", "dst_port"):
        # Chỉ TCP và UDP mới có port; giao thức khác không có port là bình thường.
        values[name] = _optional(data, name, _read_port, reasons, needed=values["protocol"] in _PORT_PROTOCOLS)
    for name in ("priority", "rev"):
        values[name] = _optional(data, name, _read_number, reasons)
    for name in ("classtype", "application_protocol", "flow_id"):
        values[name] = _optional(data, name, _read_text, reasons)
    if values["classtype"]:
        values["classtype"] = values["classtype"].lower()
    if values["application_protocol"]:
        values["application_protocol"] = values["application_protocol"].upper()
    return CheckResult(PARTIAL if reasons else VALID, values, reasons)


def _optional(data: dict[str, Any], name: str, read: Any, reasons: list[str], needed: bool = False) -> Any:
    """Đọc một trường không bắt buộc; ghi lý do nếu giá trị sai, hoặc thiếu trường đáng lẽ phải có."""
    raw = data.get(name)
    value = None if raw is None else read(raw)
    if value is None and (raw is not None or needed):
        reasons.append(_problem(name, raw))
    return value


def _problem(name: str, raw: Any) -> str:
    """Câu mô tả một trường bị thiếu hoặc sai."""
    if raw is None:
        return f"Thiếu trường {name}"
    return f"Trường {name} không hợp lệ: {str(raw)[:80]!r}"


def _read_timestamp(value: Any) -> float | None:
    """Thời điểm là số giây từ năm 1970, chuỗi số hoặc chuỗi ISO 8601 (thiếu múi giờ thì hiểu là UTC)."""
    if isinstance(value, str):
        text = value.strip()
        try:
            value = float(text)
        except ValueError:
            try:
                iso_text = f"{text[:-1]}+00:00" if text.endswith(("Z", "z")) else text
                moment = datetime.fromisoformat(iso_text)
                value = (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).timestamp()
            except (ValueError, OverflowError, OSError):
                return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not 0 <= value <= LARGEST_TIMESTAMP or not math.isfinite(value):
        return None
    return float(value)


def _read_number(value: Any, smallest: int = 0) -> int | None:
    """Số nguyên trong phạm vi cho phép; chấp nhận cả chuỗi chỉ gồm chữ số."""
    if isinstance(value, str) and value.strip().isdecimal() and len(value.strip()) <= 10:
        value = int(value.strip())
    if type(value) is not int or not smallest <= value <= _LARGEST_NUMBER:
        return None
    return value


def _read_port(value: Any) -> int | None:
    """Port từ 0 đến 65535."""
    number = _read_number(value)
    return number if number is not None and number <= 65535 else None


def _read_address(value: Any) -> str | None:
    """Địa chỉ IPv4 hoặc IPv6, viết lại theo dạng chuẩn."""
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def _read_text(value: Any) -> str | None:
    """Chuỗi khác rỗng, bỏ khoảng trắng hai đầu."""
    if not isinstance(value, str):
        return None
    return value.strip() or None
