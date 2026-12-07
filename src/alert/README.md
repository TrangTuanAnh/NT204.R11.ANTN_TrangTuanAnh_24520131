# Alert - Quản lý, lọc, gom nhóm và lưu cảnh báo

Module Alert nhận các Detection Event từ [Detection](../detection/README.md) (khi chạy full pipeline) hoặc từ file JSON Lines qua `--detections`, sau đó kiểm tra, gán mức nghiêm trọng, lọc nhiễu, gom các lần khớp lặp lại và lưu bền vững vào kho để [Report](../report/README.md) truy vấn.

```text
Detection Event -> validation -> severity -> filtering -> aggregation -> repository
```

## Các file và cách gọi

| File | Vai trò |
| --- | --- |
| `manager.py` | `AlertManager`: điều phối toàn bộ quy trình xử lý và ghi nhận thống kê `summary()` |
| `validation.py` | `check_detection`: kiểm tra trường bắt buộc, chuẩn hóa kiểu/định dạng, cô lập dòng lỗi |
| `severity.py` | `SeverityPolicy`: quy đổi `priority` hoặc `classtype` thành mức nghiêm trọng |
| `filtering.py` | `AlertFilter`: lọc cảnh báo theo `sid`, IP/CIDR nguồn-đích, giao thức và `min_severity` |
| `aggregation.py` | `Aggregator`: gom các cảnh báo trùng `(sid, src_ip, dst_ip)` trong cửa sổ thời gian |
| `model.py` | `Alert`: cấu trúc Alert Object và kiểm tra tính nhất quán khi đọc từ JSON/DB |
| `repository.py` | `SqliteAlertRepository`, `JsonLinesAlertRepository`, `AlertQuery`, `storage_for`, `open_repository` |
| `output.py` | Định dạng cảnh báo một dòng gọn cho màn hình (`--show-alerts`) và `--alert-log` |

```python
from pathlib import Path
from src.alert.manager import AlertManager
from src.alert.repository import open_repository
from src.config import Config

with open_repository("sqlite", Path("output/alerts.db")) as repository:
    manager = AlertManager(Config(), repository)
    manager.process(detection)
    manager.flush()
```

## Kiểm tra và chuẩn hóa đầu vào (`validation.py`)

| Nhóm trường | Quy tắc xử lý |
| --- | --- |
| Bắt buộc: `timestamp`, `sid` (`>= 1`), `src_ip`, `dst_ip` | Thiếu hoặc sai một trong 4 trường này (hoặc dòng `malformed` từ file) -> từ chối (`rejected`) kèm lý do |
| Cần thiết nhưng cho phép thiếu: `msg`, `protocol`, và `src_port`/`dst_port` khi là TCP/UDP | Nếu thiếu hoặc sai kiểu -> vẫn tạo cảnh báo với `status: "partial"` |
| Tùy chọn: `priority`, `rev`, `classtype`, `application_protocol`, `flow_id` | Được phép `null`; nếu có giá trị nhưng sai kiểu -> bỏ giá trị sai và đánh dấu `partial` |

`timestamp` chấp nhận số giây Unix, chuỗi số hoặc chuỗi ISO 8601 (cả `Z` và `z`; thiếu múi giờ thì hiểu là UTC). `classtype` được chuẩn hóa về chữ thường, `protocol`/`application_protocol` về chữ hoa, IP về dạng chuẩn và số viết dạng chuỗi được đổi về số nguyên.

## Phân mức nghiêm trọng (`severity.py`)

1. Nếu Detection Event có `priority`, tra bảng `severity_by_priority` (mặc định: `1` -> `CRITICAL`, `2` -> `HIGH`, `3` -> `MEDIUM`, `4` -> `LOW`).
2. Nếu không có `priority`, tra `classtype` (không phân biệt hoa/thường) trong bảng `classtype_priority` (38 classtype chuẩn từ Snort 3) để lấy priority mặc định rồi tra tiếp ở bước 1.
3. Nếu không khớp cả hai bước trên, dùng `default_severity`.

Mỗi cảnh báo lưu `severity_source` (`priority`, `classtype` hoặc `default`) để dễ truy vết.

## Lọc và gom nhóm (`filtering.py`, `aggregation.py`)

- **Lọc (`AlertFilter`):** Loại bỏ (không lưu) các cảnh báo khớp `suppressed_sids`, `suppressed_src_ips`, `suppressed_dst_ips` (hỗ trợ cả IP lẻ và CIDR), `suppressed_protocols` (so cả tầng giao vận và ứng dụng) hoặc có mức thấp hơn `min_severity`. Thống kê đếm theo điều kiện đầu tiên vi phạm.
- **Gom nhóm (`Aggregator`):** Khi `aggregation_enabled` bật, các cảnh báo cùng `(sid, src_ip, dst_ip)` được gộp nếu khoảng `max(last_seen) - min(first_seen)` sau khi gộp vẫn không vượt quá `aggregation_window` giây (làm tròn micro giây). Nhóm giữ mức nghiêm trọng cao nhất, giữ nguyên port/`flow_id` đầu tiên và bổ sung thêm các trường mô tả còn thiếu từ lần khớp sau.

## Kho lưu trữ (`repository.py`)

| Đặc điểm | SQLite (`sqlite`, mặc định) | JSON Lines (`jsonl`) |
| --- | --- | --- |
| Lưu trữ | Bảng `alerts` có chỉ mục trên `first_seen`, `severity`, `sid`, `src_ip`, `dst_ip`; gom nhóm thì `UPDATE` tại chỗ | Ghi nối tiếp từng dòng JSON (hỗ trợ đọc file có UTF-8 BOM); bản ghi mới nhất của một `alert_id` nằm ở dòng cuối |
| Kiểm tra toàn vẹn | Kiểm tra lỗi file không phải DB; `Alert.from_dict` kiểm tra `first_seen <= last_seen` và `reasons` là danh sách | Bỏ qua dòng hỏng/không hợp lệ kèm `warnings` |

- `storage_for` tự suy đoán loại kho từ đuôi của đường dẫn truyền vào (hoặc `alert_storage_path` trong config); nếu chỉ định `--storage-type` khác với đuôi của `alert_storage_path` mặc định trong config thì chuyển sang đường dẫn mặc định tương ứng của loại kho đó.
- `main.py` mở kho cảnh báo trước khi mở `--alert-log` để tránh rò rỉ hoặc tạo file log rỗng khi kho cảnh báo bị hỏng.

[Quay lại kiến trúc chung](../../README.md)
