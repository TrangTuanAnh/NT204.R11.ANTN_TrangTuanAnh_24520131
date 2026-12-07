"""Alert Repository: lưu cảnh báo bền vững bằng SQLite hoặc JSON Lines và truy vấn lại."""

from __future__ import annotations

import json
import re
import sqlite3
from abc import ABC, abstractmethod
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

from src.config import Config

from .model import FIELD_ORDER, Alert

SQLITE = "sqlite"
JSONL = "jsonl"
_DEFAULT_PATHS = {SQLITE: Path("output/alerts.db"), JSONL: Path("output/alerts.jsonl")}
_SUFFIXES = {".db": SQLITE, ".sqlite": SQLITE, ".sqlite3": SQLITE, ".jsonl": JSONL}
_ALERT_ID = re.compile(r"^A(\d+)$")


@dataclass(frozen=True)
class AlertQuery:
    """Điều kiện truy vấn; trường để None thì không lọc theo trường đó.

    start và end là khoảng thời gian (số giây từ năm 1970, tính cả hai đầu), so với
    first_seen của cảnh báo.
    """

    start: float | None = None
    end: float | None = None
    severity: str | None = None
    sid: int | None = None
    src_ip: str | None = None
    dst_ip: str | None = None

    def matches(self, alert: Alert) -> bool:
        """Cảnh báo có thỏa mọi điều kiện không."""
        if self.start is not None and alert.first_seen < self.start:
            return False
        if self.end is not None and alert.first_seen > self.end:
            return False
        return all(wanted is None or getattr(alert, name) == wanted
                   for name, wanted in (("severity", self.severity), ("sid", self.sid),
                                        ("src_ip", self.src_ip), ("dst_ip", self.dst_ip)))


class AlertRepository(ABC):
    """Phần chung của hai loại kho; các module khác chỉ làm việc qua các hàm này."""

    def __init__(self) -> None:
        """warnings chứa các vấn đề gặp khi đọc, ví dụ dòng hỏng trong file."""
        self.warnings: list[str] = []

    @abstractmethod
    def add(self, alert: Alert) -> Alert:
        """Lưu cảnh báo mới và cấp alert_id không trùng với cảnh báo nào đã có trong kho."""

    @abstractmethod
    def update(self, alert: Alert) -> None:
        """Lưu lại cảnh báo đã có alert_id sau khi gom thêm."""

    @abstractmethod
    def query(self, query: AlertQuery = AlertQuery()) -> list[Alert]:
        """Các cảnh báo thỏa điều kiện, xếp theo thời điểm đầu tiên rồi theo thứ tự lưu."""

    def flush(self) -> None:
        """Bảo đảm các thay đổi đã nằm trên đĩa."""

    def close(self) -> None:
        """Ghi nốt thay đổi và đóng kho."""

    def __enter__(self) -> AlertRepository:
        """Dùng kho trong khối with."""
        return self

    def __exit__(self, *_error: Any) -> None:
        """Đóng kho khi rời khối with, kể cả khi có lỗi."""
        self.close()


class SqliteAlertRepository(AlertRepository):
    """Mỗi cảnh báo là một dòng trong bảng alerts; gom thêm thì cập nhật đúng dòng đó."""

    _COLUMNS = tuple(name for name in FIELD_ORDER if name not in ("alert_id", "timestamp"))

    def __init__(self, path: Path, read_only: bool = False) -> None:
        """Mở file kho; chế độ chỉ đọc không tạo file mới."""
        super().__init__()
        self.path = Path(path)
        if read_only and not self.path.is_file():
            raise FileNotFoundError(f"Chua co kho canh bao: {self.path}")
        with _database_errors(self.path):
            if read_only:
                self._connection = sqlite3.connect(f"{self.path.resolve().as_uri()}?mode=ro", uri=True)
            else:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                # Khi bắt live, cảnh báo được ghi từ hai luồng; chương trình chính đã dùng khóa
                # để hai luồng không ghi cùng lúc.
                self._connection = sqlite3.connect(self.path, check_same_thread=False)
            try:
                if not read_only:
                    self._create_table()
                self._has_table = self._connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'alerts'").fetchone() is not None
            except sqlite3.Error:
                self._connection.close()
                raise

    def _create_table(self) -> None:
        """Tạo bảng và chỉ mục cho các cách truy vấn nếu kho còn mới."""
        self._connection.execute("PRAGMA synchronous = NORMAL")
        self._connection.execute(
            "CREATE TABLE IF NOT EXISTS alerts (seq INTEGER PRIMARY KEY AUTOINCREMENT, alert_id TEXT UNIQUE, "
            "status TEXT NOT NULL, reasons TEXT NOT NULL, first_seen REAL NOT NULL, last_seen REAL NOT NULL, "
            "count INTEGER NOT NULL, severity TEXT NOT NULL, severity_source TEXT NOT NULL, priority INTEGER, "
            "sid INTEGER NOT NULL, rev INTEGER, msg TEXT, classtype TEXT, src_ip TEXT NOT NULL, src_port INTEGER, "
            "dst_ip TEXT NOT NULL, dst_port INTEGER, protocol TEXT, application_protocol TEXT, flow_id TEXT)")
        for column in ("first_seen", "severity", "sid", "src_ip", "dst_ip"):
            self._connection.execute(f"CREATE INDEX IF NOT EXISTS alerts_{column} ON alerts ({column})")
        self._connection.commit()

    def _values(self, alert: Alert) -> list[Any]:
        """Giá trị các cột theo đúng thứ tự; danh sách lý do lưu dạng chuỗi JSON."""
        data = alert.to_dict()
        data["reasons"] = json.dumps(data["reasons"], ensure_ascii=False)
        return [data[name] for name in self._COLUMNS]

    def add(self, alert: Alert) -> Alert:
        """Thêm một dòng; alert_id lấy theo số thứ tự tự tăng của bảng."""
        columns = ", ".join(self._COLUMNS)
        marks = ", ".join("?" for _ in self._COLUMNS)
        with _database_errors(self.path):
            cursor = self._connection.execute(f"INSERT INTO alerts ({columns}) VALUES ({marks})", self._values(alert))
            alert.alert_id = f"A{cursor.lastrowid:06d}"
            self._connection.execute("UPDATE alerts SET alert_id = ? WHERE seq = ?", (alert.alert_id, cursor.lastrowid))
        return alert

    def update(self, alert: Alert) -> None:
        """Ghi đè dòng có cùng alert_id."""
        assignments = ", ".join(f"{name} = ?" for name in self._COLUMNS)
        with _database_errors(self.path):
            self._connection.execute(f"UPDATE alerts SET {assignments} WHERE alert_id = ?",
                                     [*self._values(alert), alert.alert_id])

    def query(self, query: AlertQuery = AlertQuery()) -> list[Alert]:
        """Truy vấn bằng SQL; giá trị luôn truyền qua tham số, không ghép vào câu lệnh."""
        if not self._has_table:
            return []
        conditions, values = [], []
        for condition, value in (("first_seen >= ?", query.start), ("first_seen <= ?", query.end),
                                 ("severity = ?", query.severity), ("sid = ?", query.sid),
                                 ("src_ip = ?", query.src_ip), ("dst_ip = ?", query.dst_ip)):
            if value is not None:
                conditions.append(condition)
                values.append(value)
        where = f" WHERE {' AND '.join(conditions)}" if conditions else ""
        names = ("alert_id", *self._COLUMNS)
        with _database_errors(self.path):
            rows = self._connection.execute(
                f"SELECT {', '.join(names)} FROM alerts{where} ORDER BY first_seen, seq", values).fetchall()
        alerts = []
        for row in rows:
            data = dict(zip(names, row))
            try:
                data["reasons"] = json.loads(data["reasons"])
                alerts.append(Alert.from_dict(data))
            except (ValueError, TypeError) as exc:
                self.warnings.append(f"Bỏ qua cảnh báo {data.get('alert_id')} trong kho: {exc}")
        return alerts

    def flush(self) -> None:
        """Chốt các thay đổi vào file."""
        with _database_errors(self.path):
            self._connection.commit()

    def close(self) -> None:
        """Chốt thay đổi rồi đóng kết nối."""
        try:
            self.flush()
        finally:
            self._connection.close()


class JsonLinesAlertRepository(AlertRepository):
    """Mỗi lần lưu ghi thêm một dòng JSON; nhiều dòng cùng alert_id thì dòng cuối là mới nhất."""

    def __init__(self, path: Path, read_only: bool = False) -> None:
        """Mở file kho; khi ghi thì đọc trước để tiếp tục đánh số alert_id."""
        super().__init__()
        self.path = Path(path)
        self._stream = None
        self._broken_lines: set[int] = set()  # số của các dòng hỏng đã báo, vì file được đọc lại nhiều lần
        if read_only:
            if not self.path.is_file():
                raise FileNotFoundError(f"Chua co kho canh bao: {self.path}")
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        numbers = (_ALERT_ID.match(alert_id) for alert_id in self._load())
        self._last_number = max((int(found.group(1)) for found in numbers if found), default=0)
        unfinished = self.path.is_file() and self.path.stat().st_size > 0 and not _ends_with_newline(self.path)
        self._stream = self.path.open("a", encoding="utf-8", newline="\n")
        if unfinished:  # lần ghi trước bị cắt ngang: xuống dòng để cảnh báo mới không dính vào
            self._stream.write("\n")

    def _load(self) -> dict[str, Alert]:
        """Đọc cả file, mỗi alert_id giữ dòng cuối cùng; dòng hỏng được ghi vào warnings rồi bỏ qua."""
        latest: dict[str, Alert] = {}
        if not self.path.is_file():
            return latest
        with self.path.open("rb") as stream:
            for number, line in enumerate(stream, start=1):
                if not line.strip():
                    continue
                try:
                    alert = Alert.from_dict(json.loads(line.decode("utf-8-sig")))
                except (ValueError, TypeError) as exc:
                    if number not in self._broken_lines:
                        self._broken_lines.add(number)
                        self.warnings.append(f"Bỏ qua dòng {number} của {self.path.name}: {exc}")
                    continue
                latest[alert.alert_id] = alert
        return latest

    def _writer(self) -> TextIO:
        """File đang mở để ghi; kho mở chỉ đọc thì không ghi được."""
        if self._stream is None:
            raise ValueError(f"Kho {self.path} khong mo de ghi")
        return self._stream

    def _write(self, alert: Alert) -> None:
        """Ghi thêm một dòng."""
        self._writer().write(json.dumps(alert.to_dict(), ensure_ascii=False) + "\n")

    def add(self, alert: Alert) -> Alert:
        """Cấp số tiếp theo rồi ghi dòng đầu tiên của cảnh báo."""
        self._writer()
        self._last_number += 1
        alert.alert_id = f"A{self._last_number:06d}"
        self._write(alert)
        return alert

    def update(self, alert: Alert) -> None:
        """Ghi thêm bản mới của cảnh báo."""
        self._write(alert)

    def query(self, query: AlertQuery = AlertQuery()) -> list[Alert]:
        """Đọc file, lấy bản mới nhất của mỗi cảnh báo rồi lọc."""
        self.flush()
        found = [alert for alert in self._load().values() if query.matches(alert)]
        # sorted giữ nguyên thứ tự lưu của các cảnh báo cùng thời điểm đầu tiên.
        return sorted(found, key=lambda alert: alert.first_seen)

    def flush(self) -> None:
        """Đẩy dữ liệu đang chờ xuống file."""
        if self._stream is not None:
            self._stream.flush()

    def close(self) -> None:
        """Đóng file."""
        if self._stream is not None:
            self._stream.close()
            self._stream = None


_BACKENDS: dict[str, Callable[..., AlertRepository]] = {SQLITE: SqliteAlertRepository,
                                                       JSONL: JsonLinesAlertRepository}


def storage_for(config: Config, path: str | Path | None = None, storage_type: str | None = None) -> tuple[str, Path]:
    """Chọn (loại kho, đường dẫn) từ cấu hình và các tùy chọn dòng lệnh.

    Đường dẫn trên dòng lệnh được ưu tiên; khi đó loại kho đoán theo đuôi file
    (.db, .sqlite, .jsonl) nếu không chỉ định loại. Nếu không truyền đường dẫn mà
    chỉ định loại kho khác với đuôi của alert_storage_path trong cấu hình thì dùng
    đường dẫn mặc định của loại kho đó.
    """
    if path is not None:
        chosen = Path(path)
        chosen_type = storage_type or _SUFFIXES.get(chosen.suffix.lower()) or config.alert_storage_type
        return chosen_type, chosen
    config_path = Path(config.alert_storage_path) if config.alert_storage_path else None
    config_suffix_type = _SUFFIXES.get(config_path.suffix.lower()) if config_path is not None else None
    if storage_type is None:
        chosen_type = config_suffix_type or config.alert_storage_type
        return chosen_type, config_path or _DEFAULT_PATHS[chosen_type]
    if config_path is not None and config_suffix_type in (None, storage_type):
        return storage_type, config_path
    return storage_type, _DEFAULT_PATHS[storage_type]


def open_repository(storage_type: str, path: Path, read_only: bool = False) -> AlertRepository:
    """Mở kho theo loại; chế độ chỉ đọc báo FileNotFoundError nếu kho chưa có."""
    return _BACKENDS[storage_type](path, read_only)


@contextmanager
def _database_errors(path: Path):
    """Đổi lỗi của SQLite thành ValueError kèm tên file để chương trình báo cho người dùng."""
    try:
        yield
    except (sqlite3.Error, OverflowError) as exc:
        raise ValueError(f"Khong dung duoc kho canh bao {path}: {exc}") from exc


def _ends_with_newline(path: Path) -> bool:
    """File có kết thúc bằng dấu xuống dòng không."""
    with path.open("rb") as stream:
        stream.seek(-1, 2)
        return stream.read(1) == b"\n"
