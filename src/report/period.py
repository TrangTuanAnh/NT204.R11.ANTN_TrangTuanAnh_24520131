"""Đọc khoảng thời gian của báo cáo và chia thời gian thành các mốc giờ hoặc phút."""

from __future__ import annotations

import math
import re
from datetime import datetime, timezone

from src.alert.model import LARGEST_TIMESTAMP

_SECONDS_NUMBER = re.compile(r"^\d+(\.\d+)?$")
# Người dùng ghi thời gian chi tiết tới đâu thì mốc kết thúc tính hết đơn vị đó (giây).
_PRECISIONS = (
    (re.compile(r"^\d{4}-\d{2}-\d{2}$"), 86400),
    (re.compile(r"^\d{4}-\d{2}-\d{2}[ Tt]\d{2}:\d{2}(?:[Zz]|[+-]\d{2}:\d{2})?$"), 60),
    (re.compile(r"^\d{4}-\d{2}-\d{2}[ Tt]\d{2}:\d{2}:\d{2}(?:[Zz]|[+-]\d{2}:\d{2})?$"), 1),
)


def parse_time(text: str, zone: timezone, end: bool = False) -> float:
    """Đổi mốc thời gian người dùng nhập thành số giây từ năm 1970.

    Nhận "2026-11-15", "2026-11-15 08:30", "2026-11-15 08:30:15", dạng ISO có múi giờ,
    hoặc số giây. Không ghi múi giờ thì hiểu theo zone. Với mốc kết thúc (end), "tới
    ngày 16" gồm cả ngày 16, "tới 23:59" gồm cả phút 23:59.
    """
    text = text.strip()
    try:
        if _SECONDS_NUMBER.match(text):
            stamp = float(text)
        else:
            iso_text = f"{text[:-1]}+00:00" if text.endswith(("Z", "z")) else text
            moment = datetime.fromisoformat(iso_text)
            stamp = (moment if moment.tzinfo else moment.replace(tzinfo=zone)).timestamp()
            if end:
                span = next((seconds for pattern, seconds in _PRECISIONS if pattern.match(text)), None)
                if span is not None:
                    stamp += span - 1e-6  # microsecond cuối cùng của đơn vị đã ghi
    except (ValueError, OverflowError, OSError) as exc:
        raise ValueError(f"Thoi gian khong hop le: {text!r} (vi du dung: 2026-11-15 08:30)") from exc
    if not math.isfinite(stamp) or not 0 <= stamp <= LARGEST_TIMESTAMP:
        raise ValueError(f"Thoi gian ngoai pham vi ho tro: {text!r}")
    return stamp


def bucket_start(timestamp: float, bucket: str, zone: timezone) -> datetime:
    """Đầu giờ hoặc đầu phút chứa thời điểm cho trước, theo múi giờ của báo cáo."""
    moment = datetime.fromtimestamp(timestamp, tz=zone).replace(second=0, microsecond=0)
    return moment.replace(minute=0) if bucket == "hour" else moment
