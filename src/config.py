"""Cấu hình cho các bước xử lý sau parser: thời gian chờ, giới hạn kích thước, chính sách bỏ qua, rule,
cảnh báo và báo cáo.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
from dataclasses import dataclass, field, fields
from pathlib import Path

# Nhóm các tùy chọn theo loại giá trị để kiểm tra cho gọn.
_SECOND_OPTIONS = ("tcp_idle_timeout", "udp_idle_timeout", "live_check_interval", "aggregation_window")
_COUNT_OPTIONS = ("max_active_flows", "max_payload_bytes", "max_mime_parts", "max_event_bytes", "report_top_n")
_SWITCH_OPTIONS = ("drop_invalid_events", "drop_unsupported_events", "aggregation_enabled")
_ADDRESS_OPTIONS = ("suppressed_src_ips", "suppressed_dst_ips")

# Các mức nghiêm trọng của cảnh báo, xếp từ nặng nhất tới nhẹ nhất.
SEVERITY_LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
# Hai loại kho lưu cảnh báo và hai cách chia mốc thời gian trong báo cáo.
STORAGE_TYPES = ("sqlite", "jsonl")
REPORT_BUCKETS = ("hour", "minute")
# Múi giờ viết dạng +HH:MM hoặc -HH:MM.
_TIMEZONE = re.compile(r"^[+-](0\d|1[0-4]):[0-5]\d$")

# Priority của rule ứng với mức nghiêm trọng nào; số càng nhỏ càng nặng.
DEFAULT_SEVERITY_BY_PRIORITY = {"1": "CRITICAL", "2": "HIGH", "3": "MEDIUM", "4": "LOW"}

# Priority mặc định của từng classtype, dùng cho rule không ghi priority. Lấy đúng từ bảng
# default_classifications trong file lua/snort_defaults.lua của Snort 3 (github.com/snort3/snort3).
DEFAULT_CLASSTYPE_PRIORITY = {
    "attempted-admin": 1, "attempted-user": 1, "client-side-exploit": 1, "file-format": 1,
    "inappropriate-content": 1, "malware-cnc": 1, "policy-violation": 1, "shellcode-detect": 1,
    "successful-admin": 1, "successful-user": 1, "trojan-activity": 1, "unsuccessful-user": 1,
    "web-application-attack": 1,
    "attempted-dos": 2, "attempted-recon": 2, "bad-unknown": 2, "default-login-attempt": 2,
    "denial-of-service": 2, "misc-attack": 2, "non-standard-protocol": 2, "rpc-portmap-decode": 2, "sdf": 2,
    "successful-dos": 2, "successful-recon-largescale": 2, "successful-recon-limited": 2,
    "suspicious-filename-detect": 2, "suspicious-login": 2, "system-call-detect": 2,
    "unusual-client-port-connection": 2, "web-application-activity": 2,
    "icmp-event": 3, "misc-activity": 3, "network-scan": 3, "not-suspicious": 3, "protocol-command-decode": 3,
    "string-detect": 3, "unknown": 3,
    "tcp-connection": 4,
}

# Giá trị của các biến như $HOME_NET mà rule Snort dùng, lấy đúng từ file snort.conf đi kèm bộ rule cộng đồng.
DEFAULT_RULE_VARIABLES = {
    "HOME_NET": "any",
    "EXTERNAL_NET": "any",
    "DNS_SERVERS": "$HOME_NET",
    "SMTP_SERVERS": "$HOME_NET",
    "HTTP_SERVERS": "$HOME_NET",
    "SQL_SERVERS": "$HOME_NET",
    "TELNET_SERVERS": "$HOME_NET",
    "SSH_SERVERS": "$HOME_NET",
    "FTP_SERVERS": "$HOME_NET",
    "SIP_SERVERS": "$HOME_NET",
    "HTTP_PORTS": (
        "[36,80,81,82,83,84,85,86,87,88,89,90,311,323,383,443,444,555,591,593,623,631,664,801,808,818,901,972,"
        "1158,1220,1270,1414,1533,1581,1719,1720,1741,1801,1812,1830,1942,2231,2301,2375,2381,2578,2809,2869,"
        "2980,3000,3029,3037,3057,3128,3323,3443,3702,4000,4343,4444,4592,4848,5000,5054,5060,5061,5117,5222,"
        "5250,5416,5443,5450,5480,5555,5600,5814,5894,5984,5985,5986,6060,6080,6173,6988,7000,7001,7005,7070,"
        "7071,7080,7144,7145,7180,7181,7510,7770,7777,7778,7779,8000,8001,8008,8014,8015,8020,8028,8040,8080,"
        "8081,8082,8085,8088,8090,8095,8118,8123,8161,8180,8181,8182,8222,8243,8280,8300,8333,8344,8393,8400,"
        "8443,8484,8500,8509,8511,8694,8787,8800,8848,8852,8880,8888,8899,8983,9000,9001,9002,9050,9060,9080,"
        "9090,9091,9111,9200,9201,9290,9443,9447,9502,9700,9710,9788,9830,9850,9990,9999,10000,10080,10100,"
        "10250,10255,10297,10443,11371,12601,13014,14592,15489,16000,16992,16993,16994,16995,17000,18081,19980,"
        "20000,29991,30007,30018,30888,33300,34412,34443,34444,36099,37215,40007,41080,44449,49152,49153,50000,"
        "50002,50452,51423,53331,54444,55252,55555,56712]"
    ),
    "SHELLCODE_PORTS": "!80",
    "ORACLE_PORTS": "1024:",
    "SSH_PORTS": "22",
    "FTP_PORTS": "[21,2100,3535]",
    "SIP_PORTS": "[5060,5061,5600]",
    "FILE_DATA_PORTS": "[$HTTP_PORTS,110,143]",
    "GTP_PORTS": "[2123,2152,3386]",
    "AIM_SERVERS": (
        "[64.12.24.0/23,64.12.28.0/23,64.12.161.0/24,64.12.163.0/24,64.12.200.0/24,205.188.3.0/24,"
        "205.188.5.0/24,205.188.7.0/24,205.188.9.0/24,205.188.153.0/24,205.188.179.0/24,205.188.248.0/24]"
    ),
}


@dataclass(frozen=True)
class Config:
    """Các giá trị chỉnh được của Decoder, Preprocessor, Flow Tracker, phần nạp rule, cảnh báo và báo cáo.

    Giá trị mặc định ở đây trùng với file config/default.json.
    """

    # Flow TCP/UDP không có gói mới sau bấy nhiêu giây thì coi là hết hạn.
    tcp_idle_timeout: float = 120.0
    udp_idle_timeout: float = 30.0
    # Khi bắt live: cứ bấy nhiêu giây kiểm tra flow hết hạn một lần, kể cả lúc mạng im lặng.
    live_check_interval: float = 1.0
    # Số flow giữ cùng lúc tối đa; đầy thì đóng flow lâu nhất không có gói mới.
    max_active_flows: int = 100000
    # Decoder chỉ đọc tối đa bấy nhiêu byte dữ liệu của mỗi gói.
    max_payload_bytes: int = 65536
    # Số phần tối đa được giải mã trong một thư MIME.
    max_mime_parts: int = 50
    # Độ dài tối đa (byte) của một dòng khi đọc event từ file JSON Lines.
    max_event_bytes: int = 1048576
    # true: bỏ hẳn event sai hoặc chưa hỗ trợ (không ghi ra file);
    # false: vẫn ghi event ra file kèm trạng thái và lý do.
    drop_invalid_events: bool = False
    drop_unsupported_events: bool = False
    # Các file .rules cần nạp; để rỗng và không truyền --rules thì không chạy bước so khớp rule.
    rule_files: list[str] = field(default_factory=list)
    # Tắt cả một file rule (ghi tên file hoặc đường dẫn) hoặc tắt từng rule theo sid.
    disabled_rule_files: list[str] = field(default_factory=list)
    disabled_sids: list[int] = field(default_factory=list)
    # Giá trị của các biến trong rule; file cấu hình chỉ cần ghi biến muốn đổi, ví dụ {"HOME_NET": "10.0.0.0/8"}.
    rule_variables: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_RULE_VARIABLES))

    # Loại kho lưu cảnh báo ("sqlite" hoặc "jsonl") và đường dẫn; để null thì dùng output/alerts.db
    # hoặc output/alerts.jsonl tùy loại kho.
    alert_storage_type: str = "sqlite"
    alert_storage_path: str | None = None
    # Đổi priority của rule thành mức nghiêm trọng; rule không có priority thì tra priority theo classtype,
    # không có cả hai thì dùng default_severity. Hai bảng chỉ cần ghi mục muốn đổi.
    severity_by_priority: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_SEVERITY_BY_PRIORITY))
    classtype_priority: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_CLASSTYPE_PRIORITY))
    default_severity: str = "LOW"
    # Cảnh báo nhẹ hơn mức này không được lưu.
    min_severity: str = "LOW"
    # Không lưu cảnh báo của các sid, địa chỉ (IP hoặc dải CIDR) hoặc giao thức này.
    suppressed_sids: list[int] = field(default_factory=list)
    suppressed_src_ips: list[str] = field(default_factory=list)
    suppressed_dst_ips: list[str] = field(default_factory=list)
    suppressed_protocols: list[str] = field(default_factory=list)
    # Gom các lần khớp cùng sid, IP nguồn, IP đích trong cửa sổ thời gian (giây) thành một cảnh báo.
    aggregation_enabled: bool = True
    aggregation_window: float = 60.0
    # Báo cáo: số mục của mỗi bảng Top-N, chia thời gian theo giờ hay phút, múi giờ khi hiển thị.
    report_top_n: int = 5
    report_bucket: str = "hour"
    report_timezone: str = "+00:00"

    def __post_init__(self) -> None:
        """Báo lỗi ngay khi tạo cấu hình nếu có giá trị sai kiểu hoặc không dương."""
        for name in _SECOND_OPTIONS:
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"{name} phai la so giay")
            if not math.isfinite(value) or value <= 0:
                raise ValueError(f"{name} phai lon hon 0")
        for name in _COUNT_OPTIONS:
            value = getattr(self, name)
            if type(value) is not int or value <= 0:
                raise ValueError(f"{name} phai la so nguyen lon hon 0")
        for name in _SWITCH_OPTIONS:
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"{name} phai la true hoac false")
        for name in ("rule_files", "disabled_rule_files"):
            value = getattr(self, name)
            if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
                raise ValueError(f"{name} phai la danh sach duong dan")
        if not isinstance(self.disabled_sids, list) or not all(type(sid) is int for sid in self.disabled_sids):
            raise ValueError("disabled_sids phai la danh sach so nguyen")
        variables = self.rule_variables
        if not isinstance(variables, dict) or not all(isinstance(value, str) for value in variables.values()):
            raise ValueError("rule_variables phai la object voi gia tri la chuoi")
        # Dataclass này không cho sửa sau khi tạo nên phải ghi trực tiếp; biến không ghi thì giữ giá trị mặc định.
        object.__setattr__(self, "rule_variables", {**DEFAULT_RULE_VARIABLES, **variables})
        self._check_alert_options()

    def _check_alert_options(self) -> None:
        """Kiểm tra các tùy chọn của phần cảnh báo và báo cáo, viết mức và giao thức thành chữ in hoa."""
        for name, allowed in (("alert_storage_type", STORAGE_TYPES), ("report_bucket", REPORT_BUCKETS)):
            if getattr(self, name) not in allowed:
                raise ValueError(f"{name} phai la mot trong: {', '.join(allowed)}")
        path = self.alert_storage_path
        if path is not None and (not isinstance(path, str) or not path):
            raise ValueError("alert_storage_path phai la duong dan hoac null")
        if not isinstance(self.report_timezone, str) or not _TIMEZONE.match(self.report_timezone):
            raise ValueError("report_timezone phai co dang +07:00 hoac -05:00")
        for name in ("default_severity", "min_severity"):
            object.__setattr__(self, name, _severity_name(getattr(self, name), name))

        table = self.severity_by_priority
        if not isinstance(table, dict) or not all(isinstance(key, str) and key.isdecimal() for key in table):
            raise ValueError('severity_by_priority phai la object co khoa la so, vi du {"1": "HIGH"}')
        merged = {str(int(key)): _severity_name(value, "severity_by_priority") for key, value in table.items()}
        object.__setattr__(self, "severity_by_priority", {**DEFAULT_SEVERITY_BY_PRIORITY, **merged})
        classtypes = self.classtype_priority
        if not isinstance(classtypes, dict) or not all(isinstance(key, str) and key.strip() and type(value) is int and value >= 0
                                                       for key, value in classtypes.items()):
            raise ValueError("classtype_priority phai la object voi gia tri la so nguyen khong am")
        normalized_classtypes = {key.strip().lower(): value for key, value in classtypes.items()}
        object.__setattr__(self, "classtype_priority", {**DEFAULT_CLASSTYPE_PRIORITY, **normalized_classtypes})

        if not isinstance(self.suppressed_sids, list) or not all(type(sid) is int for sid in self.suppressed_sids):
            raise ValueError("suppressed_sids phai la danh sach so nguyen")
        for name in _ADDRESS_OPTIONS:
            value = getattr(self, name)
            if not isinstance(value, list) or not all(_is_network(item) for item in value):
                raise ValueError(f"{name} phai la danh sach dia chi IP hoac dai CIDR")
        protocols = self.suppressed_protocols
        if not isinstance(protocols, list) or not all(isinstance(item, str) and item for item in protocols):
            raise ValueError("suppressed_protocols phai la danh sach ten giao thuc")
        object.__setattr__(self, "suppressed_protocols", [item.upper() for item in protocols])


def _severity_name(value: object, option: str) -> str:
    """Trả tên mức nghiêm trọng viết hoa; giá trị lạ thì báo lỗi kèm tên tùy chọn."""
    if isinstance(value, str) and value.upper() in SEVERITY_LEVELS:
        return value.upper()
    raise ValueError(f"{option} phai la mot trong: {', '.join(SEVERITY_LEVELS)}")


def _is_network(value: object) -> bool:
    """Giá trị có phải là địa chỉ IP hoặc dải CIDR không."""
    if not isinstance(value, str):
        return False
    try:
        ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False
    return True


def load_config(path: Path | None) -> Config:
    """Đọc file cấu hình JSON; không truyền file thì dùng giá trị mặc định.

    File chỉ cần ghi các tùy chọn muốn đổi. Tên tùy chọn lạ bị báo lỗi để
    tránh gõ sai tên mà không biết.
    """
    if path is None:
        return Config()
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("File cau hinh phai la mot JSON object")
    known = {item.name for item in fields(Config)}
    unknown = sorted(set(data) - known)
    if unknown:
        raise ValueError("Tuy chon cau hinh khong ho tro: " + ", ".join(unknown))
    return Config(**data)
