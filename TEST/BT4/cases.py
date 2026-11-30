"""Đầu vào và kết quả mong đợi của 14 ca kiểm thử bắt buộc của Alert và Report (Bài tập 4).

Đầu vào của mỗi ca là các Detection Event (cùng cấu trúc với kết quả của Core Engine),
được ghi ra input.jsonl rồi đưa vào chương trình bằng "main.py --detections". Dữ liệu
là dữ liệu tổng hợp; mọi giá trị mong đợi được tính tay theo yêu cầu của đề.

Đường dẫn trong checks:
- "alerts.<i>.<trường>": cảnh báo thứ i trong kho, xếp theo thời điểm đầu tiên.
- "alert_count", "alert_ids": số cảnh báo và danh sách mã theo thứ tự đó.
- "summary.<trường>": file thống kê xử lý cảnh báo (alert_summary.json).
- "report.<trường>": báo cáo JSON của report.py.
- "queries.<tên>": kết quả của lần chạy report.py thêm; với --list là danh sách alert_id,
  không có --list là báo cáo JSON.
- "same_across_storages": hai loại kho SQLite và JSON Lines cho cùng dữ liệu.
- "exit_code": mã thoát của main.py và report.py (0 khi mọi lệnh thành công).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

# Mốc thời gian chung của các ca: 08:00:00 UTC ngày 15/11/2026.
BASE = datetime(2026, 11, 15, 8, 0, tzinfo=timezone.utc).timestamp()
HOUR = 3600
CLIENT = "10.0.0.5"
OTHER_CLIENT = "10.0.0.6"
SERVER = "192.168.1.20"


@dataclass
class AlertCase:
    """Một ca kiểm thử: Detection Event đầu vào, cấu hình, các lần chạy thêm và giá trị phải quan sát được."""

    number: str                       # mã ca trong đề, ví dụ "TC01"
    name: str                         # tên thư mục lưu kết quả
    title: str                        # tên ngắn của ca
    requirement: str                  # kết quả mong đợi ghi trong đề
    scenario: str                     # mô tả dữ liệu đầu vào
    explanation: str                  # giải thích vì sao kết quả mong đợi như vậy
    lines: list[Any]                  # mỗi phần tử là một dòng đầu vào: dict, hoặc chuỗi ghi nguyên văn
    checks: dict[str, Any]            # đường dẫn → giá trị mong đợi
    config: dict[str, Any] = field(default_factory=dict)   # tùy chọn cấu hình khác mặc định
    storages: tuple[str, ...] = ("sqlite",)                # loại kho chạy thử; kết quả phải giống nhau
    runs: int = 1                     # số lần chạy main.py liên tiếp vào cùng một kho
    report_args: list[str] = field(default_factory=list)   # tham số thêm cho báo cáo chính
    queries: dict[str, list[str]] = field(default_factory=dict)  # tên → tham số của lần chạy report.py thêm
    text_has: list[str] = field(default_factory=list)      # các dòng phải xuất hiện trong báo cáo chữ


def detection(at: float, sid: int = 100001, src: str = CLIENT, dst: str = SERVER, priority: int | None = 1,
              classtype: str | None = "web-application-attack", msg: str | None = "Directory traversal detected",
              protocol: str = "TCP", app: str | None = "HTTP", sport: int | None = 52133, dport: int | None = 80,
              flow: str | None = "F-1") -> dict[str, Any]:
    """Một Detection Event xảy ra sau mốc BASE at giây; trường để None thì ghi null như Core Engine."""
    return {"timestamp": round(BASE + at, 6), "packet_id": int(at) + 1, "sid": sid, "rev": 1, "msg": msg,
            "priority": priority, "classtype": classtype, "src_ip": src, "src_port": sport, "dst_ip": dst,
            "dst_port": dport, "protocol": protocol, "application_protocol": app, "flow_id": flow}


def without(row: dict[str, Any], *names: str) -> dict[str, Any]:
    """Bản sao của Detection Event bị bỏ hẳn một số trường."""
    return {name: value for name, value in row.items() if name not in names}


def stamp(hours: int, minutes: int, seconds: int = 0) -> str:
    """Thời điểm ngày 15/11/2026 theo giờ UTC, dạng cảnh báo ghi trong trường timestamp."""
    return f"2026-11-15T{hours:02d}:{minutes:02d}:{seconds:02d}.000000+00:00"


def required_alert_cases() -> list[AlertCase]:
    """Danh sách đủ 14 ca theo bảng test bắt buộc của đề."""
    return [
        _tc01_valid(), _tc02_severity(), _tc03_missing_fields(), _tc04_severity_filter(), _tc05_sid_filter(),
        _tc06_different_events(), _tc07_inside_window(), _tc08_outside_window(), _tc09_repository(),
        _tc10_query(), _tc11_severity_statistics(), _tc12_top_n(), _tc13_protocol_time(), _tc14_report_output(),
    ]


def _tc01_valid() -> AlertCase:
    """TC01: Detection Event hợp lệ tạo Alert Object đủ trường, alert_id duy nhất."""
    return AlertCase(
        "TC01", "tc01_valid_detection", "Detection Event hợp lệ",
        "Tạo Alert Object đúng các trường bắt buộc và alert_id duy nhất.",
        "Hai Detection Event hợp lệ của rule 100001 từ hai máy khách khác nhau, cách nhau 0,5 giây.",
        "Hai IP nguồn khác nhau nên khóa gom nhóm khác nhau: mỗi event thành một cảnh báo, mã tăng dần "
        "A000001, A000002. Các trường được chép đúng từ Detection Event; priority 1 đổi thành CRITICAL.",
        [detection(0), detection(0.5, src=OTHER_CLIENT, flow="F-2")],
        {
            "exit_code": 0, "alert_count": 2, "alert_ids": ["A000001", "A000002"],
            "summary.received": 2, "summary.created": 2, "summary.rejected": 0,
            "alerts.0.status": "valid", "alerts.0.reasons": [], "alerts.0.timestamp": stamp(8, 0),
            "alerts.0.first_seen": BASE, "alerts.0.last_seen": BASE, "alerts.0.count": 1,
            "alerts.0.severity": "CRITICAL", "alerts.0.severity_source": "priority", "alerts.0.sid": 100001,
            "alerts.0.msg": "Directory traversal detected", "alerts.0.src_ip": CLIENT, "alerts.0.src_port": 52133,
            "alerts.0.dst_ip": SERVER, "alerts.0.dst_port": 80, "alerts.0.protocol": "TCP",
            "alerts.0.application_protocol": "HTTP", "alerts.0.flow_id": "F-1",
            "alerts.1.src_ip": OTHER_CLIENT, "alerts.1.flow_id": "F-2",
        },
    )


def _tc02_severity() -> AlertCase:
    """TC02: đổi priority thành severity theo đúng cấu hình."""
    config = {"severity_by_priority": {"3": "HIGH"}, "default_severity": "MEDIUM",
              "classtype_priority": {"company-policy": 1}}
    rows = [(200001, 1, "web-application-attack"), (200002, 2, "web-application-attack"),
            (200003, 3, "web-application-attack"), (200004, 4, "web-application-attack"),
            (200005, 9, "web-application-attack"), (200006, None, "attempted-recon"),
            (200007, None, "company-policy"), (200008, None, None), (200009, 2, "misc-activity")]
    expected = [("CRITICAL", "priority"), ("HIGH", "priority"), ("HIGH", "priority"), ("LOW", "priority"),
                ("MEDIUM", "default"), ("HIGH", "classtype"), ("CRITICAL", "classtype"), ("MEDIUM", "default"),
                ("HIGH", "priority")]
    checks: dict[str, Any] = {"exit_code": 0, "alert_count": 9}
    for index, (severity, source) in enumerate(expected):
        checks[f"alerts.{index}.severity"] = severity
        checks[f"alerts.{index}.severity_source"] = source
    return AlertCase(
        "TC02", "tc02_priority_severity", "Priority sang severity",
        "Ánh xạ đúng mức severity theo cấu hình.",
        "Chín Detection Event của chín rule: priority 1, 2, 3, 4, 9; ba rule không có priority (classtype "
        "attempted-recon, classtype company-policy do cấu hình thêm, không có classtype); một rule có cả "
        "priority 2 và classtype misc-activity.",
        "Cấu hình đổi priority 3 thành HIGH, mức mặc định thành MEDIUM và thêm classtype company-policy có "
        "priority 1. Có priority thì dùng priority (9 không có trong bảng nên dùng mức mặc định); không có "
        "priority thì tra classtype (attempted-recon là priority 2 theo bảng của Snort).",
        [detection(index, sid=sid, priority=priority, classtype=classtype)
         for index, (sid, priority, classtype) in enumerate(rows)],
        checks, config=config,
    )


def _tc03_missing_fields() -> AlertCase:
    """TC03: event thiếu hoặc sai trường không làm chương trình dừng."""
    return AlertCase(
        "TC03", "tc03_missing_fields", "Event thiếu trường",
        "Không crash; reject/partial với trạng thái hoặc lý do rõ ràng.",
        "Chín dòng: một dòng không phải JSON, một mảng JSON, thiếu sid, thiếu timestamp, src_ip sai, thiếu "
        "msg, gói TCP thiếu dst_port, sid không phải số và một event đúng ở cuối.",
        "Thiếu hoặc sai timestamp, sid, src_ip, dst_ip thì bị từ chối kèm lý do. Thiếu msg hoặc port của "
        "TCP thì vẫn tạo cảnh báo trạng thái partial. Event đúng đứng cuối vẫn được xử lý.",
        [
            "{khong phai json",
            "[1, 2, 3]",
            without(detection(3, sid=300003), "sid"),
            without(detection(4, sid=300004), "timestamp"),
            detection(5, sid=300005, src="999.1.1.1"),
            without(detection(6, sid=300006), "msg"),
            without(detection(7, sid=300007), "dst_port"),
            {**detection(8), "sid": "abc"},
            detection(9, sid=300009),
        ],
        {
            "exit_code": 0, "alert_count": 3,
            "summary.received": 9, "summary.created": 3, "summary.rejected": 6, "summary.partial": 2,
            "summary.rejected_events.1.reasons": ["Dòng 2 không phải JSON object"],
            "summary.rejected_events.2.reasons": ["Thiếu trường sid"],
            "summary.rejected_events.3.reasons": ["Thiếu trường timestamp"],
            "summary.rejected_events.4.reasons": ["Trường src_ip không hợp lệ: '999.1.1.1'"],
            "summary.rejected_events.5.input_number": 8,
            "summary.rejected_events.5.reasons": ["Trường sid không hợp lệ: 'abc'"],
            "alerts.0.sid": 300006, "alerts.0.status": "partial", "alerts.0.msg": None,
            "alerts.0.reasons": ["Thiếu trường msg"],
            "alerts.1.sid": 300007, "alerts.1.status": "partial", "alerts.1.dst_port": None,
            "alerts.1.reasons": ["Thiếu trường dst_port"],
            "alerts.2.sid": 300009, "alerts.2.status": "valid", "report.overview.partial_alerts": 2,
        },
    )


def _tc04_severity_filter() -> AlertCase:
    """TC04: cảnh báo dưới mức tối thiểu bị loại."""
    rows = [(400001, 1, "web-application-attack"), (400002, 2, "web-application-attack"),
            (400003, 3, "web-application-attack"), (400004, 4, "web-application-attack"),
            (400005, None, "misc-activity")]
    return AlertCase(
        "TC04", "tc04_severity_filter", "Lọc theo severity",
        "Alert dưới ngưỡng/cấu hình bị loại đúng.",
        "Năm Detection Event có mức CRITICAL, HIGH, MEDIUM, LOW và một event chỉ có classtype misc-activity "
        "(priority 3, mức MEDIUM). Cấu hình min_severity là HIGH.",
        "Chỉ CRITICAL và HIGH được lưu. Ba event MEDIUM, LOW, MEDIUM bị loại và được đếm theo lý do "
        "min_severity.",
        [detection(index, sid=sid, priority=priority, classtype=classtype)
         for index, (sid, priority, classtype) in enumerate(rows)],
        {
            "exit_code": 0, "alert_count": 2, "alerts.0.sid": 400001, "alerts.0.severity": "CRITICAL",
            "alerts.1.sid": 400002, "alerts.1.severity": "HIGH",
            "summary.created": 2, "summary.filtered": 3, "summary.filtered_by": {"min_severity": 3},
            "report.severity.MEDIUM.alerts": 0, "report.severity.LOW.alerts": 0,
        },
        config={"min_severity": "HIGH"},
    )


def _tc05_sid_filter() -> AlertCase:
    """TC05: sid bị chặn không được lưu như cảnh báo."""
    return AlertCase(
        "TC05", "tc05_sid_filter", "Lọc theo SID",
        "SID bị suppression/filter không được lưu như alert thông thường.",
        "Bốn Detection Event: rule 500001, rule 500002 hai lần từ hai máy khác nhau, rule 500003. Cấu hình "
        "chặn sid 500002.",
        "Cả hai lần khớp của 500002 bị loại dù IP nguồn khác nhau; kho chỉ có cảnh báo của 500001 và 500003. "
        "Truy vấn theo sid 500002 không trả cảnh báo nào.",
        [detection(0, sid=500001), detection(1, sid=500002), detection(2, sid=500002, src=OTHER_CLIENT),
         detection(3, sid=500003)],
        {
            "exit_code": 0, "alert_count": 2, "alerts.0.sid": 500001, "alerts.1.sid": 500003,
            "summary.created": 2, "summary.filtered": 2, "summary.filtered_by": {"suppressed_sid": 2},
            "queries.suppressed_sid": [],
        },
        config={"suppressed_sids": [500002]},
        queries={"suppressed_sid": ["--list", "--sid", "500002"]},
    )


def _tc06_different_events() -> AlertCase:
    """TC06: event khác nhau tạo cảnh báo độc lập."""
    return AlertCase(
        "TC06", "tc06_different_events", "Hai event khác nhau",
        "Tạo hai alert/nhóm độc lập.",
        "Bốn Detection Event trong cùng một giây: event gốc, và ba event khác nó đúng một thành phần của khóa "
        "(sid, IP nguồn, IP đích).",
        "Khóa gom nhóm là (sid, src_ip, dst_ip), nên khác bất kỳ thành phần nào thì không được gom: bốn cảnh "
        "báo, mỗi cảnh báo count 1.",
        [detection(0, sid=600001), detection(0.1, sid=600002), detection(0.2, sid=600001, src=OTHER_CLIENT),
         detection(0.3, sid=600001, dst="192.168.1.30")],
        {
            "exit_code": 0, "alert_count": 4, "summary.created": 4, "summary.aggregated": 0,
            "alerts.0.count": 1, "alerts.1.count": 1, "alerts.2.count": 1, "alerts.3.count": 1,
            "alerts.1.sid": 600002, "alerts.2.src_ip": OTHER_CLIENT, "alerts.3.dst_ip": "192.168.1.30",
        },
    )


def _tc07_inside_window() -> AlertCase:
    """TC07: event lặp trong cửa sổ được gom, count và hai mốc thời gian đúng."""
    return AlertCase(
        "TC07", "tc07_inside_window", "Event lặp trong cửa sổ",
        "Được aggregate; count, first_seen, last_seen chính xác.",
        "Năm Detection Event cùng sid và cùng cặp IP tại giây 0, 10, 5 (đến sai thứ tự), 59,5 và 60; mỗi lần "
        "một port nguồn khác. Cửa sổ 60 giây.",
        "Mọi event nằm trong khoảng 60 giây tính cả hai đầu nên gom thành một cảnh báo count 5, first_seen ở "
        "giây 0, last_seen ở giây 60. Port và flow_id giữ của lần khớp đầu tiên.",
        [detection(0, sport=50000, flow="F-A"), detection(10, sport=50001, flow="F-B"),
         detection(5, sport=50002, flow="F-C"), detection(59.5, sport=50003, flow="F-D"),
         detection(60, sport=50004, flow="F-E")],
        {
            "exit_code": 0, "alert_count": 1, "summary.created": 1, "summary.aggregated": 4,
            "alerts.0.count": 5, "alerts.0.first_seen": BASE, "alerts.0.last_seen": BASE + 60,
            "alerts.0.timestamp": stamp(8, 0), "alerts.0.src_port": 50000, "alerts.0.flow_id": "F-A",
            "report.overview.total_alerts": 1, "report.overview.total_events": 5,
        },
        config={"aggregation_window": 60},
    )


def _tc08_outside_window() -> AlertCase:
    """TC08: event ngoài cửa sổ tạo nhóm mới."""
    return AlertCase(
        "TC08", "tc08_outside_window", "Event ngoài cửa sổ",
        "Tạo alert/nhóm mới.",
        "Năm Detection Event cùng sid và cùng cặp IP tại giây 0, 30, 61, 100 và 130. Cửa sổ 60 giây.",
        "Giây 61 cách lần đầu hơn 60 giây nên mở nhóm mới; giây 100 thuộc nhóm bắt đầu ở 61; giây 130 cách "
        "61 là 69 giây nên mở nhóm thứ ba. Cửa sổ tính từ lần khớp đầu của nhóm nên khớp liên tục không kéo "
        "dài một nhóm mãi.",
        [detection(at) for at in (0, 30, 61, 100, 130)],
        {
            "exit_code": 0, "alert_count": 3, "alert_ids": ["A000001", "A000002", "A000003"],
            "alerts.0.count": 2, "alerts.0.first_seen": BASE, "alerts.0.last_seen": BASE + 30,
            "alerts.1.count": 2, "alerts.1.first_seen": BASE + 61, "alerts.1.last_seen": BASE + 100,
            "alerts.2.count": 1, "alerts.2.first_seen": BASE + 130, "alerts.2.last_seen": BASE + 130,
            "summary.created": 3, "summary.aggregated": 2,
        },
        config={"aggregation_window": 60},
    )


def _tc09_repository() -> AlertCase:
    """TC09: lưu rồi đọc lại không mất trường, ở cả hai loại kho và qua hai lần chạy."""
    return AlertCase(
        "TC09", "tc09_repository", "Lưu và đọc lại",
        "Lưu và đọc lại alert không mất trường bắt buộc.",
        "Ba Detection Event: một event có msg tiếng Việt; một gói DNS/UDP từ địa chỉ IPv6, không có priority "
        "và flow_id; một event thiếu msg. Chạy main.py hai lần vào cùng một kho, làm với cả SQLite và JSON Lines.",
        "Đọc lại từ kho giữ nguyên mọi trường, gồm chữ tiếng Việt, địa chỉ IPv6, giá trị null và danh sách lý "
        "do. Lần chạy thứ hai nối tiếp mã (A000004 trở đi), không trùng mã cũ. Hai loại kho cho cùng dữ liệu.",
        [
            detection(0, msg="Phát hiện duyệt thư mục"),
            detection(1, sid=900002, src="2001:db8::5", dst="2001:db8::53", priority=None,
                      classtype="attempted-recon", msg="DNS query", protocol="UDP", app="DNS", sport=40000,
                      dport=53, flow=None),
            without(detection(2, sid=900003), "msg"),
        ],
        {
            "exit_code": 0, "alert_count": 6, "same_across_storages": True,
            "alert_ids": ["A000001", "A000004", "A000002", "A000005", "A000003", "A000006"],
            "alerts.0.msg": "Phát hiện duyệt thư mục", "alerts.0.rev": 1, "alerts.0.priority": 1,
            "alerts.0.classtype": "web-application-attack", "alerts.0.flow_id": "F-1",
            "alerts.2.src_ip": "2001:db8::5", "alerts.2.dst_ip": "2001:db8::53", "alerts.2.protocol": "UDP",
            "alerts.2.dst_port": 53, "alerts.2.application_protocol": "DNS", "alerts.2.priority": None,
            "alerts.2.severity": "HIGH", "alerts.2.severity_source": "classtype", "alerts.2.flow_id": None,
            "alerts.4.status": "partial", "alerts.4.reasons": ["Thiếu trường msg"], "alerts.4.msg": None,
            "alerts.1.alert_id": "A000004", "alerts.1.msg": "Phát hiện duyệt thư mục",
        },
        storages=("sqlite", "jsonl"), runs=2,
    )


def _tc10_query() -> AlertCase:
    """TC10: truy vấn theo thời gian và các tiêu chí khác."""
    rows = [(30 * 60, 1000001, CLIENT, SERVER, 1), (HOUR + 30, 1000002, OTHER_CLIENT, SERVER, 2),
            (HOUR + 15 * 60, 1000001, CLIENT, "192.168.1.30", 1),
            (2 * HOUR - 1, 1000003, OTHER_CLIENT, "192.168.1.30", 2), (2 * HOUR, 1000004, CLIENT, SERVER, 3)]
    nine = ["--list", "--from", "2026-11-15 09:00", "--to", "2026-11-15 09:59"]
    return AlertCase(
        "TC10", "tc10_query", "Truy vấn cảnh báo",
        "Truy vấn đúng theo thời gian và ít nhất một tiêu chí khác.",
        "Năm cảnh báo lúc 08:30:00, 09:00:30, 09:15:00, 09:59:59 và 10:00:00 với sid, IP và mức khác nhau; "
        "tắt gom nhóm để mỗi event là một cảnh báo.",
        "Khoảng thời gian tính cả hai đầu; mốc kết thúc ghi tới phút thì gồm cả phút đó, ghi tới ngày thì gồm "
        "cả ngày. Các tiêu chí severity, sid, IP nguồn, IP đích kết hợp được với thời gian.",
        [detection(at, sid=sid, src=src, dst=dst, priority=priority) for at, sid, src, dst, priority in rows],
        {
            "exit_code": 0, "alert_count": 5,
            "queries.time": ["A000002", "A000003", "A000004"],
            "queries.time_severity": ["A000002", "A000004"],
            "queries.sid": ["A000001", "A000003"],
            "queries.source": ["A000002", "A000004"],
            "queries.destination_time": ["A000004"],
            "queries.one_minute": ["A000002"],
            "queries.whole_day": ["A000001", "A000002", "A000003", "A000004", "A000005"],
            "queries.no_data": [],
        },
        config={"aggregation_enabled": False},
        queries={
            "time": nine,
            "time_severity": [*nine, "--severity", "HIGH"],
            "sid": ["--list", "--sid", "1000001"],
            "source": ["--list", "--src-ip", OTHER_CLIENT],
            "destination_time": ["--list", "--dst-ip", "192.168.1.30", "--from", "2026-11-15 09:30"],
            "one_minute": ["--list", "--from", "2026-11-15 09:00", "--to", "2026-11-15 09:00"],
            "whole_day": ["--list", "--from", "2026-11-15", "--to", "2026-11-15"],
            "no_data": ["--list", "--from", "2027-01-01"],
        },
    )


def _tc11_severity_statistics() -> AlertCase:
    """TC11: tổng và phân bố severity đúng dữ liệu mẫu."""
    lines = [detection(at, sid=1100001) for at in (0, 10, 20)]
    lines.append(detection(25, sid=1100001, src=OTHER_CLIENT))
    lines += [detection(30 + index, sid=1100002, src=f"10.0.1.{index}", priority=2) for index in (1, 2, 3)]
    lines.append(detection(40, sid=1100002, src="10.0.1.1", priority=2))
    lines.append(detection(50, sid=1100003, priority=3))
    lines.append(detection(2 * HOUR, sid=1100004, priority=4))
    return AlertCase(
        "TC11", "tc11_severity_statistics", "Thống kê severity",
        "Tổng và phân bố severity đúng dữ liệu mẫu.",
        "Mười Detection Event: bốn CRITICAL (ba lần lặp gom thành một), bốn HIGH (một lần lặp), một MEDIUM lúc "
        "08:00 và một LOW lúc 10:00.",
        "Sau khi gom còn 7 cảnh báo mang 10 event: CRITICAL 2 cảnh báo/4 event, HIGH 3/4, MEDIUM 1/1, LOW 1/1. "
        "Báo cáo cho khoảng 08:00-08:59 không tính cảnh báo LOW lúc 10:00.",
        lines,
        {
            "exit_code": 0, "alert_count": 7,
            "report.overview.total_alerts": 7, "report.overview.total_events": 10,
            "report.severity": {"CRITICAL": {"alerts": 2, "events": 4}, "HIGH": {"alerts": 3, "events": 4},
                                "MEDIUM": {"alerts": 1, "events": 1}, "LOW": {"alerts": 1, "events": 1}},
            "queries.first_hour.overview.total_alerts": 6, "queries.first_hour.overview.total_events": 9,
            "queries.first_hour.severity.LOW": {"alerts": 0, "events": 0},
        },
        queries={"first_hour": ["--from", "2026-11-15 08:00", "--to", "2026-11-15 08:59"]},
        text_has=["Total alerts: 7 | Critical: 2 | High: 3 | Medium: 1 | Low: 1",
                  "Total events: 10 | Partial alerts: 0"],
    )


def _tc12_top_n() -> AlertCase:
    """TC12: xếp hạng Top-N SID, classtype, IP nguồn và IP đích."""
    web, recon, trojan = "web-application-attack", "attempted-recon", "trojan-activity"
    lines = [detection(0, sid=1200001, classtype=web), detection(1, sid=1200001, dst="192.168.1.30", classtype=web),
             detection(2, sid=1200001, src=OTHER_CLIENT, classtype=web)]
    lines += [detection(at, sid=1200002, src="10.0.0.7", classtype=recon) for at in range(10, 15)]
    lines.append(detection(15, sid=1200002, classtype=recon))
    lines += [detection(20, sid=1200003, src=OTHER_CLIENT, classtype=recon),
              detection(21, sid=1200003, src="10.0.0.8", dst="192.168.1.40", classtype=recon)]
    lines += [detection(at, sid=1200004, src="10.0.0.9", dst="192.168.1.50", classtype=trojan)
              for at in range(30, 40)]

    def row(name: str, value: Any, alerts: int, events: int) -> dict[str, Any]:
        """Một dòng xếp hạng mong đợi."""
        return {name: value, "alerts": alerts, "events": events}

    def sid_row(sid: int, alerts: int, events: int, classtype: str) -> dict[str, Any]:
        """Một dòng xếp hạng SID mong đợi, kèm nội dung và classtype của rule."""
        return {**row("sid", sid, alerts, events), "msg": "Directory traversal detected", "classtype": classtype}

    return AlertCase(
        "TC12", "tc12_top_n", "Top SID và Top IP",
        "Xếp hạng Top-N SID và source/destination IP đúng.",
        "21 Detection Event của bốn rule, gom thành 8 cảnh báo; rule 1200004 có nhiều event nhất (10) nhưng "
        "chỉ một cảnh báo. report_top_n là 3.",
        "Xếp theo số cảnh báo, bằng nhau thì theo số event, vẫn bằng nhau thì theo giá trị khóa. Vì vậy "
        "1200001 (3 cảnh báo) đứng đầu, 1200002 (2 cảnh báo, 6 event) trước 1200003 (2 cảnh báo, 2 event). "
        "IP đích .30 và .40 bằng nhau cả hai số nên .30 đứng trước.",
        lines,
        {
            "exit_code": 0, "alert_count": 8,
            "report.overview.total_alerts": 8, "report.overview.total_events": 21,
            "report.top_sids": [sid_row(1200001, 3, 3, web), sid_row(1200002, 2, 6, recon),
                                sid_row(1200003, 2, 2, recon)],
            "report.top_classtypes": [row("classtype", recon, 4, 8), row("classtype", web, 3, 3),
                                      row("classtype", trojan, 1, 10)],
            "report.top_source_ips": [row("ip", CLIENT, 3, 3), row("ip", OTHER_CLIENT, 2, 2),
                                      row("ip", "10.0.0.9", 1, 10)],
            "report.top_destination_ips": [row("ip", SERVER, 5, 9), row("ip", "192.168.1.50", 1, 10),
                                           row("ip", "192.168.1.30", 1, 1)],
        },
        config={"report_top_n": 3},
        text_has=["Top SID: 1200001 (3) | Top source: 10.0.0.5 (3) | Top destination: 192.168.1.20 (5)"],
    )


def _tc13_protocol_time() -> AlertCase:
    """TC13: thống kê theo giao thức và theo thời gian."""
    lines = [
        detection(5 * 60), detection(55 * 60, src=OTHER_CLIENT),
        detection(HOUR + 600, sid=1300002, protocol="UDP", app="DNS", sport=40000, dport=53),
        detection(HOUR + 610, sid=1300002, protocol="UDP", app="DNS", sport=40001, dport=53),
        detection(HOUR + 630, sid=1300002, src=OTHER_CLIENT, protocol="UDP", app="DNS", sport=40002, dport=53),
        detection(2 * HOUR - 1, sid=1300003, app="SMTP", dport=25),
        detection(3 * HOUR, sid=1300004, protocol="IP", app=None, sport=None, dport=None, flow=None),
    ]

    def row(name: str, value: str, alerts: int, events: int) -> dict[str, Any]:
        """Một dòng thống kê mong đợi."""
        return {name: value, "alerts": alerts, "events": events}

    return AlertCase(
        "TC13", "tc13_protocol_time", "Thống kê giao thức và thời gian",
        "Thống kê protocol và alerts theo thời gian đúng.",
        "Bảy Detection Event: HTTP lúc 08:05 và 08:55; DNS lúc 09:10:00, 09:10:10 (lặp, được gom) và 09:10:30; "
        "SMTP lúc 09:59:59; một gói IP không có port lúc 11:00.",
        "Sáu cảnh báo mang bảy event. Mốc giờ 08:00 có 2 cảnh báo, 09:00 có 3 (4 event), 11:00 có 1; giờ 10 "
        "không có cảnh báo nên không liệt kê. Giao thức ứng dụng không xác định ghi là unknown.",
        lines,
        {
            "exit_code": 0, "alert_count": 6,
            "report.protocols": [row("protocol", "TCP", 3, 3), row("protocol", "UDP", 2, 3),
                                 row("protocol", "IP", 1, 1)],
            "report.application_protocols": [row("protocol", "DNS", 2, 3), row("protocol", "HTTP", 2, 2),
                                             row("protocol", "SMTP", 1, 1), row("protocol", "unknown", 1, 1)],
            "report.timeline.bucket": "hour",
            "report.timeline.buckets": [row("start", "2026-11-15T08:00+00:00", 2, 2),
                                        row("start", "2026-11-15T09:00+00:00", 3, 4),
                                        row("start", "2026-11-15T11:00+00:00", 1, 1)],
            "queries.by_minute.timeline.bucket": "minute",
            "queries.by_minute.timeline.buckets": [row("start", "2026-11-15T09:10+00:00", 2, 3)],
        },
        queries={"by_minute": ["--bucket", "minute", "--from", "2026-11-15 09:10", "--to", "2026-11-15 09:10"]},
    )


def _tc14_report_output() -> AlertCase:
    """TC14: báo cáo chữ và JSON cùng số liệu, ghi rõ khoảng thời gian."""
    day = 24 * HOUR
    lines = [
        detection(0, sid=1400001), detection(30, sid=1400001),
        detection(HOUR, sid=1400002, src=OTHER_CLIENT, priority=2, msg="SQL injection detected"),
        detection(day, sid=1400003, priority=3, classtype="misc-activity", msg="Suspicious user agent"),
        detection(2 * day + HOUR, sid=1400004, priority=4, classtype="tcp-connection", msg="Outside period"),
    ]
    return AlertCase(
        "TC14", "tc14_report_output", "Xuất báo cáo",
        "Sinh được human-readable + JSON và số liệu nhất quán.",
        "Năm Detection Event trong ba ngày; báo cáo cho khoảng \"2026-11-15 00:00\" đến \"2026-11-16 23:59\" "
        "theo múi giờ +07:00.",
        "Cảnh báo ngày 17 nằm ngoài khoảng nên không tính: còn 3 cảnh báo, 4 event. Báo cáo chữ được dựng từ "
        "cùng dữ liệu với bản JSON nên mọi con số trùng nhau; thời gian hiển thị theo +07:00.",
        lines,
        {
            "exit_code": 0, "alert_count": 4,
            "report.title": "IDS SECURITY REPORT",
            "report.period.from": "2026-11-15T00:00:00.000000+07:00",
            "report.period.to": "2026-11-16T23:59:59.999999+07:00",
            "report.period.timezone": "+07:00",
            "report.overview": {"total_alerts": 3, "total_events": 4, "partial_alerts": 0},
            "report.timeline.buckets.0.start": "2026-11-15T15:00+07:00",
            "report.timeline.buckets.2.start": "2026-11-16T15:00+07:00",
        },
        config={"report_timezone": "+07:00"},
        report_args=["--from", "2026-11-15 00:00", "--to", "2026-11-16 23:59"],
        text_has=[
            "IDS SECURITY REPORT",
            "Period: 2026-11-15 00:00:00 -> 2026-11-16 23:59:59 (+07:00)",
            "Total alerts: 3 | Critical: 1 | High: 1 | Medium: 1 | Low: 0",
            "Total events: 4 | Partial alerts: 0",
            "Top SID: 1400001 (1) | Top source: 10.0.0.5 (2) | Top destination: 192.168.1.20 (3)",
        ],
    )
