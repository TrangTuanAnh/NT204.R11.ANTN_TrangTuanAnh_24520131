"""Gom các lần khớp lặp lại thành một cảnh báo để tránh ngập cảnh báo."""

from __future__ import annotations

from .model import PARTIAL, Alert
from .severity import rank

# Khóa gom nhóm: cùng rule, cùng IP nguồn, cùng IP đích.
GroupKey = tuple[int, str, str]
# Sau bấy nhiêu cảnh báo mới thì dọn các nhóm đã quá cửa sổ để bộ nhớ không tăng mãi.
_CLEAN_EVERY = 1000
# Thông tin mô tả được bổ sung từ lần khớp sau nếu lần đầu không có.
_DESCRIPTIVE_FIELDS = ("priority", "rev", "msg", "classtype", "src_port", "dst_port", "protocol",
                       "application_protocol", "flow_id")


def group_key(alert: Alert) -> GroupKey:
    """Khóa của nhóm mà cảnh báo thuộc về."""
    return alert.sid, alert.src_ip, alert.dst_ip


class Aggregator:
    """Giữ các nhóm đang mở của lần chạy hiện tại.

    Một lần khớp thuộc một nhóm khi cùng khóa và sau khi nhập vào, nhóm vẫn không dài
    hơn cửa sổ thời gian (tính từ lần khớp sớm nhất tới lần muộn nhất). Nhờ vậy khớp
    liên tục không tạo ra một nhóm kéo dài mãi, và event đến sai thứ tự vẫn gom đúng.
    """

    def __init__(self, enabled: bool, window: float) -> None:
        """Tạo bộ gom nhóm; enabled là False thì mỗi lần khớp là một cảnh báo riêng."""
        self.enabled = enabled
        self.window = window
        self._groups: dict[GroupKey, list[Alert]] = {}
        self._newest = 0.0
        self._opened = 0

    def merge(self, alert: Alert) -> Alert | None:
        """Nhập cảnh báo vào nhóm phù hợp và trả nhóm đó; không có nhóm phù hợp thì trả None."""
        if not self.enabled:
            return None
        for group in reversed(self._groups.get(group_key(alert), [])):  # nhóm mới mở được xét trước
            span = max(group.last_seen, alert.last_seen) - min(group.first_seen, alert.first_seen)
            if round(span, 6) <= self.window:  # làm tròn tới micro giây để tránh sai số số thực
                _absorb(group, alert)
                self._newest = max(self._newest, alert.last_seen)
                return group
        return None

    def open(self, alert: Alert) -> None:
        """Mở nhóm mới bắt đầu bằng cảnh báo này."""
        if not self.enabled:
            return
        self._groups.setdefault(group_key(alert), []).append(alert)
        self._newest = max(self._newest, alert.last_seen)
        self._opened += 1
        if self._opened % _CLEAN_EVERY == 0:
            self._clean()

    @property
    def open_groups(self) -> int:
        """Số nhóm còn giữ trong bộ nhớ."""
        return sum(len(groups) for groups in self._groups.values())

    def _clean(self) -> None:
        """Bỏ các nhóm mà lần khớp mới theo đúng thứ tự thời gian không thể nhập vào nữa."""
        for key in list(self._groups):
            kept = [group for group in self._groups[key]
                    if round(self._newest - group.first_seen, 6) <= self.window]
            if kept:
                self._groups[key] = kept
            else:
                del self._groups[key]


def _absorb(group: Alert, alert: Alert) -> None:
    """Cộng một lần khớp vào nhóm: số lần, khoảng thời gian, mức cao nhất và thông tin còn thiếu."""
    group.count += alert.count
    group.first_seen = min(group.first_seen, alert.first_seen)
    group.last_seen = max(group.last_seen, alert.last_seen)
    if rank(alert.severity) > rank(group.severity):
        group.severity, group.severity_source = alert.severity, alert.severity_source
    for name in _DESCRIPTIVE_FIELDS:
        if getattr(group, name) is None:
            setattr(group, name, getattr(alert, name))
    if alert.status == PARTIAL:
        group.status = PARTIAL
        group.reasons = list(dict.fromkeys(group.reasons + alert.reasons))
