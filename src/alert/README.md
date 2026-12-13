# Alert

Module này chuyển các Detection Event thành cảnh báo. Đầu vào đến trực tiếp từ [Detection](../detection/README.md), hoặc từ file đã lưu qua `--detections`. Mỗi bản ghi lần lượt được kiểm tra, xếp mức nghiêm trọng, lọc, gộp với các lần khớp tương tự rồi lưu vào kho.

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

| File | Công dụng |
| --- | --- |
| `manager.py` | Điều phối các bước và đếm số liệu của lần chạy |
| `validation.py` | Kiểm tra Detection Event |
| `severity.py` | Xác định mức nghiêm trọng |
| `filtering.py` | Lọc theo cấu hình |
| `aggregation.py` | Gộp các lần khớp tương tự |
| `repository.py` | Lưu và truy vấn kho cảnh báo |
| `model.py` | Cấu trúc của một cảnh báo |
| `output.py` | Định dạng dòng in ra màn hình và file log |

## Kiểm tra đầu vào

Một cảnh báo phải có `timestamp`, `sid`, `src_ip` và `dst_ip`. Bản ghi thiếu hoặc sai một trong bốn trường này bị từ chối, lý do được ghi vào `alert_summary.json`.

Nếu thiếu `msg`, giao thức hoặc cổng, cảnh báo vẫn được tạo nhưng có `status` là `partial`. Các trường như `priority` và `classtype` được phép vắng mặt; nếu có mà sai kiểu thì giá trị bị bỏ và cảnh báo cũng được đánh dấu `partial`.

## Mức nghiêm trọng

Hệ thống xác định mức theo thứ tự sau:

1. Nếu rule có `priority`, tra bảng `severity_by_priority`: 1 là `CRITICAL`, 2 là `HIGH`, 3 là `MEDIUM`, 4 là `LOW`.
2. Nếu không, lấy priority mặc định của `classtype` trong bảng `classtype_priority` rồi tra như trên. Bảng này gồm 38 loại, lấy từ cấu hình mặc định của Snort 3.
3. Nếu vẫn không xác định được, dùng `default_severity`.

Trường `severity_source` ghi lại mức được lấy từ đâu.

## Lọc

Cảnh báo bị bỏ nếu thuộc `suppressed_sids`, `suppressed_src_ips`, `suppressed_dst_ips`, `suppressed_protocols` hoặc có mức thấp hơn `min_severity`. Danh sách địa chỉ nhận cả IP đơn và CIDR. Danh sách giao thức áp dụng cho cả TCP, UDP và giao thức ứng dụng như HTTP.

## Gộp

Các lần khớp có cùng `sid`, `src_ip` và `dst_ip` được gộp thành một cảnh báo nếu khoảng cách từ lần đầu đến lần cuối không vượt quá `aggregation_window` giây. Vượt quá thì một cảnh báo mới được tạo.

Cảnh báo sau khi gộp lưu số lần khớp `count`, `first_seen`, `last_seen` và mức nghiêm trọng cao nhất trong nhóm. Cổng và `flow_id` lấy từ lần khớp đầu tiên. Việc gộp không nối tiếp sang lần chạy sau.

## Kho cảnh báo

| | SQLite (mặc định) | JSON Lines |
| --- | --- | --- |
| Khi gộp thêm | Cập nhật bản ghi tại chỗ | Ghi thêm một dòng; dòng cuối của mỗi `alert_id` là bản mới nhất |
| Khi có dữ liệu hỏng | Báo lỗi nếu file không phải cơ sở dữ liệu | Bỏ qua dòng hỏng và cảnh báo |
| Phù hợp khi | Kho lớn, cần truy vấn nhanh | Cần đọc trực tiếp bằng trình soạn thảo |

Loại kho được suy ra từ đuôi file truyền qua `--alert-store`, nếu không có thì lấy theo `alert_storage_type` trong cấu hình.

[Về trang chính](../../README.md)
