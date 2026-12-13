# Preprocessor

Preprocessor kiểm tra từng trường của event, đưa dữ liệu về một cách viết thống nhất và quyết định event có được chuyển sang [Flow Tracker](../flow/README.md) hay không.

```python
from src.config import Config
from src.preprocessor import preprocess_event

preprocess_event(event, Config())
print(event["preprocess_status"], event["processing_action"], event["reason"])
```

`event.py` điều phối việc kiểm tra, `checks.py` chứa các hàm kiểm tra giá trị, `normalize.py` chứa các hàm chuẩn hóa.

## Phân loại event

Một event cần có thời gian, địa chỉ IP nguồn và đích, giao thức TCP hoặc UDP, cùng cổng nguồn và đích thì mới ghép được vào luồng. Kết quả kiểm tra được ghi vào ba trường `preprocess_status`, `processing_action` và `reason`:

| Tình huống | `preprocess_status` | `processing_action` |
| --- | --- | --- |
| Đầy đủ và hợp lệ | `valid` | `process` |
| Thiếu hoặc sai trường phụ, nhưng vẫn đủ thông tin để theo dõi luồng | `partial` | `process` |
| Hợp lệ nhưng không theo dõi luồng được: ARP, ICMP, IPv4 phân mảnh | `partial` | `skip` |
| Thiếu hoặc sai trường bắt buộc | `invalid` | `skip` |

Event bị `skip` vẫn được ghi ra file kèm lý do. Nếu có địa chỉ IP đọc được và không phải `invalid`, event đó vẫn được so khớp với rule.

Khi bật `drop_unsupported_events` hoặc `drop_invalid_events` trong [cấu hình](../../README.md#cấu-hình), hai dòng cuối của bảng chuyển từ `skip` thành `drop`: event không được ghi ra file và không được so khớp.

## Các giá trị được kiểm tra

| Trường | Điều kiện |
| --- | --- |
| `timestamp` | Số giây Unix hoặc chuỗi ISO 8601 có múi giờ |
| `src_ip`, `dst_ip` | Địa chỉ hợp lệ, cùng phiên bản IP |
| `src_port`, `dst_port` | Từ 0 đến 65535 |
| `network.protocol` | 6 với TCP, 17 với UDP |
| `network.total_length` | Từ 20 đến 65535 với IPv4 |
| `transport.length` | Từ 8 đến 65535 với UDP |

Chuỗi thời gian thiếu múi giờ bị từ chối vì không xác định được thời điểm thật. Checksum của gói tin không được kiểm tra.

## Chuẩn hóa

| Dữ liệu | Trước | Sau |
| --- | --- | --- |
| Giao thức | `" tcp "` | `"TCP"` |
| Cờ TCP | `"af"` | `"FA"` |
| Địa chỉ IP | `"2001:DB8:0:0::A"` | `"2001:db8::a"` |
| Tên miền, `Host` | `"WWW.Example.TEST.:8080"` | `"www.example.test:8080"` |
| Tên header | `"User-AGENT"` | `"user-agent"` |
| Thời gian | `"2026-10-02T07:00:00+07:00"` | `1790899200.0` |
| URI | `"/a/./b/../c%7e"` | `"/a/c~"` |

URI đã chuẩn hóa được lưu ở trường riêng `uri_normalized`, URI gốc giữ nguyên. Bước này chỉ rút gọn `.` và `..`, đồng thời giải mã các ký tự vốn không cần mã hóa. Những chuỗi có thể làm đổi nghĩa của đường dẫn, như `%2F`, được giữ lại.

[Về trang chính](../../README.md)
