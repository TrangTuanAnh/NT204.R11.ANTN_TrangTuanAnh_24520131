"""Nơi duy nhất đổi priority của rule thành mức nghiêm trọng của cảnh báo.

Bảng đổi nằm trong cấu hình (severity_by_priority, classtype_priority, default_severity),
nên muốn đổi cách phân mức chỉ cần sửa file cấu hình.
"""

from __future__ import annotations

from src.config import SEVERITY_LEVELS, Config

# Mức được lấy từ đâu, ghi vào cảnh báo để người xem biết vì sao có mức đó.
FROM_PRIORITY = "priority"
FROM_CLASSTYPE = "classtype"
FROM_DEFAULT = "default"


def rank(severity: str) -> int:
    """Thứ hạng của mức: số càng lớn càng nghiêm trọng."""
    return len(SEVERITY_LEVELS) - SEVERITY_LEVELS.index(severity)


class SeverityPolicy:
    """Quy tắc phân mức lấy từ cấu hình."""

    def __init__(self, config: Config) -> None:
        """Giữ hai bảng đổi và mức mặc định."""
        self._by_priority = config.severity_by_priority
        self._by_classtype = config.classtype_priority
        self._default = config.default_severity

    def classify(self, priority: int | None, classtype: str | None) -> tuple[str, str]:
        """Trả (mức nghiêm trọng, nguồn của mức).

        Rule ghi priority thì dùng priority (priority không có trong bảng thì dùng mức
        mặc định). Rule không ghi priority thì tra priority mặc định của classtype,
        giống cách Snort làm với file classification.config.
        """
        source = FROM_PRIORITY
        if priority is None:
            source = FROM_CLASSTYPE
            priority = self._by_classtype.get(classtype.lower()) if classtype else None
        severity = self._by_priority.get(str(priority)) if priority is not None else None
        if severity is None:
            return self._default, FROM_DEFAULT
        return severity, source
