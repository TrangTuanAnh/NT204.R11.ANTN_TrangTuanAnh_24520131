"""Kiểm thử kho cảnh báo SQLite và JSON Lines: lưu, cập nhật, truy vấn, mở lại và dữ liệu hỏng."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from src.alert.model import Alert
from src.alert.repository import AlertQuery, open_repository, storage_for
from src.config import Config

KINDS = [("sqlite", "alerts.db"), ("jsonl", "alerts.jsonl")]


@pytest.fixture(params=KINDS, ids=[kind for kind, _ in KINDS])
def store(request, tmp_path):
    """(loại kho, đường dẫn) cho cả hai loại."""
    kind, name = request.param
    return kind, tmp_path / "sub" / name


def alert(at, sid=1, src="10.0.0.1", dst="10.0.0.2", severity="HIGH", **changes):
    return Alert(sid=sid, src_ip=src, dst_ip=dst, first_seen=at, last_seen=at, severity=severity, **changes)


def sample(repository):
    """Bốn cảnh báo mẫu, lưu không theo thứ tự thời gian."""
    for item in (alert(300, sid=3, severity="LOW"), alert(100, sid=1), alert(200, sid=2, src="10.0.0.9"),
                 alert(100, sid=4, dst="10.0.0.8", severity="CRITICAL")):
        repository.add(item)
    repository.flush()


def test_ids_are_sequential_and_continue_after_reopening(store):
    with open_repository(*store) as repository:
        assert [repository.add(alert(index)).alert_id for index in range(3)] == ["A000001", "A000002", "A000003"]
    with open_repository(*store) as repository:
        assert repository.add(alert(9)).alert_id == "A000004"
    with open_repository(*store, read_only=True) as repository:
        assert len(repository.query()) == 4


def test_every_field_survives_a_round_trip(store):
    original = Alert(sid=7, src_ip="2001:db8::1", dst_ip="2001:db8::2", first_seen=1700000000.123456,
                     last_seen=1700000009.5, count=4, severity="MEDIUM", severity_source="classtype",
                     status="partial", reasons=["Thiếu trường msg", 'có "nháy" và ;'], priority=None, rev=2,
                     msg=None, classtype="misc-activity", src_port=None, dst_port=53, protocol="UDP",
                     application_protocol="DNS", flow_id=None)
    with open_repository(*store) as repository:
        repository.add(original)
    with open_repository(*store, read_only=True) as repository:
        assert repository.query() == [original]


def test_update_replaces_the_stored_alert(store):
    with open_repository(*store) as repository:
        item = repository.add(alert(1))
        item.count, item.last_seen = 5, 30.0
        repository.update(item)
        assert [(row.alert_id, row.count, row.last_seen) for row in repository.query()] == [("A000001", 5, 30.0)]
    with open_repository(*store, read_only=True) as repository:
        assert [row.count for row in repository.query()] == [5]


@pytest.mark.parametrize("query, sids", [
    (AlertQuery(), [1, 4, 2, 3]),
    (AlertQuery(start=100, end=200), [1, 4, 2]),
    (AlertQuery(start=100.5), [2, 3]),
    (AlertQuery(end=99), []),
    (AlertQuery(severity="HIGH"), [1, 2]),
    (AlertQuery(sid=3), [3]),
    (AlertQuery(src_ip="10.0.0.9"), [2]),
    (AlertQuery(dst_ip="10.0.0.8"), [4]),
    (AlertQuery(start=100, end=100, severity="CRITICAL", dst_ip="10.0.0.8"), [4]),
    (AlertQuery(sid=1, severity="LOW"), []),
    (AlertQuery(src_ip="10.0.0.1' OR '1'='1"), []),
])
def test_query_filters_and_order(store, query, sids):
    with open_repository(*store) as repository:
        sample(repository)
        assert [item.sid for item in repository.query(query)] == sids


def test_read_only_does_not_create_a_missing_store(store):
    with pytest.raises(FileNotFoundError):
        open_repository(*store, read_only=True)
    assert not store[1].exists()


def test_read_only_store_cannot_be_written(store):
    with open_repository(*store) as repository:
        repository.add(alert(1))
    with open_repository(*store, read_only=True) as repository:
        with pytest.raises(ValueError):
            repository.add(alert(2))


def test_jsonl_skips_broken_lines_and_recovers_from_a_cut_write(tmp_path):
    path = tmp_path / "alerts.jsonl"
    with open_repository("jsonl", path) as repository:
        repository.add(alert(1))
    with path.open("ab") as stream:
        stream.write(b'not json\n[1]\n{"alert_id": "A000009"}\n\xff\xfe\n{"alert_id": "A0000')
    with open_repository("jsonl", path) as repository:
        assert len(repository.warnings) == 5
        assert repository.add(alert(2)).alert_id == "A000002"
        assert [item.alert_id for item in repository.query()] == ["A000001", "A000002"]
        assert len(repository.warnings) == 5


def test_sqlite_refuses_a_file_that_is_not_a_database(tmp_path):
    path = tmp_path / "alerts.db"
    path.write_bytes(b"day khong phai co so du lieu" * 10)
    for read_only in (False, True):
        with pytest.raises(ValueError):
            open_repository("sqlite", path, read_only)
    assert path.read_bytes().startswith(b"day khong phai")


def test_sqlite_database_without_alerts_reads_as_empty(tmp_path):
    path = tmp_path / "alerts.db"
    sqlite3.connect(path).close()
    with open_repository("sqlite", path, read_only=True) as repository:
        assert repository.query() == []


def test_sqlite_flush_makes_alerts_visible_to_other_readers(tmp_path):
    path = tmp_path / "alerts.db"
    with open_repository("sqlite", path) as writer:
        writer.add(alert(1))
        writer.flush()
        with open_repository("sqlite", path, read_only=True) as reader:
            assert len(reader.query()) == 1


@pytest.mark.parametrize("config, path, kind, expected", [
    ({}, None, None, ("sqlite", Path("output/alerts.db"))),
    ({"alert_storage_type": "jsonl"}, None, None, ("jsonl", Path("output/alerts.jsonl"))),
    ({"alert_storage_path": "a/b.db"}, None, None, ("sqlite", Path("a/b.db"))),
    ({"alert_storage_path": "a/b.jsonl"}, None, None, ("jsonl", Path("a/b.jsonl"))),
    ({"alert_storage_path": "a/b.db"}, None, "jsonl", ("jsonl", Path("output/alerts.jsonl"))),
    ({}, "x.jsonl", None, ("jsonl", Path("x.jsonl"))),
    ({"alert_storage_type": "jsonl"}, "x.sqlite", None, ("sqlite", Path("x.sqlite"))),
    ({"alert_storage_type": "jsonl"}, "x.data", None, ("jsonl", Path("x.data"))),
    ({}, "x.jsonl", "sqlite", ("sqlite", Path("x.jsonl"))),
    ({"alert_storage_path": "a.db"}, "x.db", None, ("sqlite", Path("x.db"))),
])
def test_storage_choice(config, path, kind, expected):
    assert storage_for(Config(**config), path, kind) == expected


def test_jsonl_accepts_utf8_bom_and_skips_inconsistent_records(tmp_path):
    path = tmp_path / "alerts.jsonl"
    valid_row = json.dumps(alert(10, alert_id="A000001").to_dict())
    bad_range = json.dumps(Alert(alert_id="A000002", sid=1, src_ip="10.0.0.1", dst_ip="10.0.0.2",
                                 first_seen=20.0, last_seen=10.0).to_dict())
    bad_reasons = json.dumps({**alert(30, alert_id="A000003").to_dict(), "reasons": "loi"})
    path.write_bytes(b"\xef\xbb\xbf" + f"{valid_row}\n{bad_range}\n{bad_reasons}\n".encode("utf-8"))
    with open_repository("jsonl", path, read_only=True) as repository:
        items = repository.query()
        assert [item.alert_id for item in items] == ["A000001"]
        assert len(repository.warnings) == 2
