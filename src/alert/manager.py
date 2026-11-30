"""Alert Manager: nhận Detection Event và đưa qua kiểm tra, phân mức, lọc, gom nhóm, lưu."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from typing import Any

from src.config import Config

from .aggregation import Aggregator
from .filtering import AlertFilter
from .model import PARTIAL, Alert
from .repository import AlertRepository
from .severity import SeverityPolicy
from .validation import REJECTED, CheckResult, check_detection

# Số event bị từ chối tối đa được ghi chi tiết vào thống kê; số còn lại chỉ được đếm.
_MAX_REJECTED_DETAILS = 100


class AlertManager:
    """Biến Detection Event thành cảnh báo trong kho.

    Module này chỉ nhận Detection Event (dict) nên chạy được với kết quả của Core Engine
    hoặc với file Detection Event đã lưu. on_new, nếu có, được gọi một lần với mỗi cảnh
    báo mới tạo, dùng để in hoặc ghi cảnh báo.
    """

    def __init__(self, config: Config, repository: AlertRepository,
                 on_new: Callable[[Alert], None] | None = None) -> None:
        """Chuẩn bị quy tắc phân mức, lọc, gom theo cấu hình."""
        self.repository = repository
        self.severity = SeverityPolicy(config)
        self.filter = AlertFilter(config)
        self.aggregator = Aggregator(config.aggregation_enabled, config.aggregation_window)
        self._on_new = on_new
        self.counts: Counter[str] = Counter()
        self.filtered_by: Counter[str] = Counter()
        self.rejected_details: list[dict[str, Any]] = []

    def process(self, detection: Any) -> Alert | None:
        """Xử lý một Detection Event.

        Trả cảnh báo mới tạo hoặc nhóm vừa được cộng thêm; None nếu event bị từ chối
        hoặc bị lọc. Dữ liệu vào sai không làm phát sinh lỗi.
        """
        self.counts["received"] += 1
        try:
            checked = check_detection(detection)
        except Exception as exc:  # lưới an toàn: một event lạ không được làm dừng chương trình
            checked = CheckResult(REJECTED, reasons=[f"Lỗi khi kiểm tra event: {exc}"])
        if checked.status == REJECTED:
            self._reject(checked.reasons)
            return None

        alert = self._build(checked)
        reason = self.filter.reason(alert)
        if reason is not None:
            self.counts["filtered"] += 1
            self.filtered_by[reason] += 1
            return None
        if alert.status == PARTIAL:
            self.counts["partial"] += 1

        group = self.aggregator.merge(alert)
        if group is not None:
            self.repository.update(group)
            self.counts["aggregated"] += 1
            return group
        self.repository.add(alert)
        self.aggregator.open(alert)
        self.counts["created"] += 1
        if self._on_new is not None:
            self._on_new(alert)
        return alert

    def _build(self, checked: CheckResult) -> Alert:
        """Tạo Alert Object từ các trường đã chuẩn hóa."""
        values = dict(checked.values)
        moment = values.pop("timestamp")
        severity, source = self.severity.classify(values["priority"], values["classtype"])
        return Alert(first_seen=moment, last_seen=moment, severity=severity, severity_source=source,
                     status=checked.status, reasons=list(checked.reasons), **values)

    def _reject(self, reasons: list[str]) -> None:
        """Đếm event bị từ chối và giữ lý do của những event đầu tiên."""
        self.counts["rejected"] += 1
        if len(self.rejected_details) < _MAX_REJECTED_DETAILS:
            self.rejected_details.append({"input_number": self.counts["received"], "reasons": reasons})

    def flush(self) -> None:
        """Chốt các cảnh báo đã xử lý xuống kho."""
        self.repository.flush()

    def summary(self) -> dict[str, Any]:
        """Số liệu của lần chạy: số event nhận vào, tạo mới, gom, bị lọc và bị từ chối."""
        totals = {name: self.counts[name]
                  for name in ("received", "created", "aggregated", "filtered", "rejected", "partial")}
        return {**totals, "filtered_by": dict(sorted(self.filtered_by.items())),
                "rejected_events": self.rejected_details}
