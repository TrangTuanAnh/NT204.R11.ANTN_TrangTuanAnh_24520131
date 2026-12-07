"""Alert Object: cách biểu diễn thống nhất của một cảnh báo, dùng chung cho Alert và Report."""

from __future__ import annotations

from dataclasses import dataclass, field, fields
from datetime import datetime, timedelta, timezone
from typing import Any

from src.config import SEVERITY_LEVELS

# Trạng thái của cảnh báo: đủ thông tin, hoặc thiếu một số trường không bắt buộc.
VALID = "valid"
PARTIAL = "partial"

# Giới hạn thời điểm đổi được thành ngày giờ: từ năm 1970 đến hết năm 9999.
LARGEST_TIMESTAMP = 253402214400.0

# Thứ tự các trường khi ghi một cảnh báo ra file.
FIELD_ORDER = (
    "alert_id", "status", "reasons", "timestamp", "first_seen", "last_seen", "count",
    "severity", "severity_source", "priority", "sid", "rev", "msg", "classtype",
    "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "application_protocol", "flow_id",
)


def parse_timezone(text: str) -> timezone:
    """Đổi chuỗi dạng "+07:00" thành múi giờ."""
    sign = -1 if text.startswith("-") else 1
    hours, minutes = text[1:].split(":")
    return timezone(sign * timedelta(hours=int(hours), minutes=int(minutes)))


def format_time(timestamp: float, zone: timezone = timezone.utc, precision: str = "microseconds") -> str:
    """Viết thời điểm (số giây từ năm 1970) thành chuỗi ISO 8601 theo múi giờ cho trước."""
    return datetime.fromtimestamp(timestamp, tz=zone).isoformat(timespec=precision)


@dataclass
class Alert:
    """Một cảnh báo; khi gom nhóm thì đại diện cho nhiều lần cùng một rule khớp.

    first_seen và last_seen là thời điểm sớm nhất và muộn nhất trong nhóm, count là số
    Detection Event của nhóm. alert_id do kho lưu cảnh báo cấp khi lưu lần đầu.
    """

    sid: int
    src_ip: str
    dst_ip: str
    first_seen: float
    last_seen: float
    count: int = 1
    severity: str = "LOW"
    severity_source: str = "default"   # mức lấy từ "priority", "classtype" hay "default"
    alert_id: str | None = None
    status: str = VALID
    reasons: list[str] = field(default_factory=list)
    priority: int | None = None
    rev: int | None = None
    msg: str | None = None
    classtype: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str | None = None
    application_protocol: str | None = None
    flow_id: str | None = None

    @property
    def timestamp(self) -> str:
        """Thời điểm của cảnh báo (lần khớp đầu tiên), dạng ISO 8601 theo giờ UTC."""
        return format_time(self.first_seen)

    def to_dict(self) -> dict[str, Any]:
        """Dạng dữ liệu JSON của cảnh báo, các trường theo thứ tự cố định."""
        return {name: getattr(self, name) for name in FIELD_ORDER}

    @classmethod
    def from_dict(cls, data: Any) -> Alert:
        """Dựng lại cảnh báo đã lưu; dữ liệu thiếu hoặc sai trường chính thì báo ValueError."""
        if not isinstance(data, dict):
            raise ValueError("cảnh báo đã lưu phải là một object")
        values = {item.name: data[item.name] for item in fields(cls) if item.name in data}
        for name, kind in (("alert_id", str), ("src_ip", str), ("dst_ip", str), ("sid", int), ("count", int),
                           ("first_seen", (int, float)), ("last_seen", (int, float))):
            value = values.get(name)
            if isinstance(value, bool) or not isinstance(value, kind):
                raise ValueError(f"cảnh báo đã lưu thiếu hoặc sai trường {name}")
        for name in ("first_seen", "last_seen"):
            if not 0 <= values[name] <= LARGEST_TIMESTAMP:
                raise ValueError(f"cảnh báo đã lưu có {name} ngoài phạm vi")
        if values["first_seen"] > values["last_seen"]:
            raise ValueError("cảnh báo đã lưu có first_seen lớn hơn last_seen")
        reasons = values.get("reasons", [])
        if not isinstance(reasons, list):
            raise ValueError("cảnh báo đã lưu có reasons không phải danh sách")
        if values["count"] < 1 or values.get("severity") not in SEVERITY_LEVELS:
            raise ValueError("cảnh báo đã lưu có count hoặc severity không hợp lệ")
        return cls(**values)
