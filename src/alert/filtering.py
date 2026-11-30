"""Lọc cảnh báo theo cấu hình trước khi gom nhóm và lưu."""

from __future__ import annotations

import ipaddress

from src.config import Config

from .model import Alert
from .severity import rank

# Lý do một cảnh báo bị loại, trùng tên khóa trong phần thống kê.
BY_SID = "suppressed_sid"
BY_SOURCE = "suppressed_src_ip"
BY_DESTINATION = "suppressed_dst_ip"
BY_PROTOCOL = "suppressed_protocol"
BY_SEVERITY = "min_severity"


class AlertFilter:
    """Các điều kiện loại cảnh báo lấy từ cấu hình; không viết cứng sid hay địa chỉ nào."""

    def __init__(self, config: Config) -> None:
        """Đọc danh sách sid, địa chỉ, giao thức bị chặn và mức thấp nhất được giữ."""
        self._sids = set(config.suppressed_sids)
        self._sources = [ipaddress.ip_network(item, strict=False) for item in config.suppressed_src_ips]
        self._destinations = [ipaddress.ip_network(item, strict=False) for item in config.suppressed_dst_ips]
        self._protocols = set(config.suppressed_protocols)
        self._minimum = rank(config.min_severity)

    def reason(self, alert: Alert) -> str | None:
        """Lý do cảnh báo bị loại; None nghĩa là được giữ.

        Cảnh báo vi phạm nhiều điều kiện chỉ được tính vào điều kiện đầu tiên theo thứ
        tự sid, IP nguồn, IP đích, giao thức, mức nghiêm trọng. Giao thức bị chặn được so
        với cả giao thức tầng vận chuyển (TCP, UDP) và tầng ứng dụng (HTTP, DNS...).
        """
        if alert.sid in self._sids:
            return BY_SID
        if _inside(alert.src_ip, self._sources):
            return BY_SOURCE
        if _inside(alert.dst_ip, self._destinations):
            return BY_DESTINATION
        if self._protocols & {alert.protocol, alert.application_protocol}:
            return BY_PROTOCOL
        if rank(alert.severity) < self._minimum:
            return BY_SEVERITY
        return None


def _inside(address: str, networks: list) -> bool:
    """Địa chỉ có nằm trong một trong các dải không."""
    if not networks:
        return False
    value = ipaddress.ip_address(address)
    return any(value in network for network in networks)
