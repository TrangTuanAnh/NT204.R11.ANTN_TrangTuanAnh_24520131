# Preprocessor - Kiểm tra và chuẩn hóa event

Preprocessor nhận event sau bước [Decoder](../decoder/README.md), kiểm tra tính hợp lệ của từng trường, đưa dữ liệu về định dạng thống nhất và quyết định bước xử lý tiếp theo (`process`, `skip` hoặc `drop`) trước khi đưa vào [Flow Tracker](../flow/README.md).

## Các file và cách gọi

| File | Nội dung |
| --- | --- |
| `event.py` | `preprocess_event(event, config)`: điều phối kiểm tra toàn bộ event và gắn trạng thái |
| `checks.py` | `CheckReport` và các hàm kiểm tra số nguyên, lựa chọn, boolean, IP, cờ TCP |
| `normalize.py` | Chuẩn hóa timestamp, IP, tên miền, `Host`, URI (`uri_normalized`), header và khung trường ứng dụng |

```python
from src.config import Config
from src.preprocessor import preprocess_event

preprocess_event(event, Config())
print(event["preprocess_status"], event["processing_action"], event["reason"])
```

## Các bước kiểm tra chính

1. **Thông tin ghi chú:** Chuẩn hóa `packet_id`, `source`, `errors` (sai kiểu thì đặt về mặc định, chỉ đánh dấu `partial`), và kiểm tra `captured_length >= 0`.
2. **Thời gian (`timestamp`):** Bắt buộc phải có; chấp nhận số giây Unix, chuỗi số hoặc chuỗi ISO 8601 có múi giờ (hỗ trợ cả `Z`/`z`), quy đổi về `float` giây Unix.
3. **Lớp mạng (`network`):** Bắt buộc có `src_ip`, `dst_ip` cùng phiên bản IP (khớp với `version` nếu có). Với IPv4, `total_length` phải từ `20` đến `65535`. Gói IPv4 phân mảnh (`more_fragments` hoặc `fragment_offset > 0`) được đánh dấu chưa hỗ trợ để không theo dõi flow.
4. **Lớp giao vận (`transport`):** Chỉ theo dõi `TCP` và `UDP`. Bắt buộc có `src_port`, `dst_port` (`0..65535`) và `network.protocol` phải khớp (`6` với TCP, `17` với UDP). Với UDP, `transport.length` phải từ `8` đến `65535`. Giao thức khác (ICMP, SCTP...) được giữ lại nhưng đánh dấu chưa hỗ trợ.
5. **Phần ứng dụng (`application`):** Điền đủ khung trường chuẩn cho `HTTP`, `DNS`, `SMTP`, chuẩn hóa header và tên miền/IP trong bản ghi DNS.
6. **Trạng thái của parser (`status`):** Nếu parser báo `partial` hoặc `malformed` (nhưng vẫn có lớp IP), event được đánh dấu `partial`.

## Kết quả phân loại

| Tình huống | `preprocess_status` | `processing_action` |
| --- | --- | --- |
| Thiếu hoặc sai trường bắt buộc (`timestamp`, `src_ip`, `dst_ip`, `transport.protocol`, `src_port`, `dst_port`), trường số lớp IP/TCP/UDP sai kiểu/ngoài khoảng, `network`/`transport` sai kiểu, hoặc event `malformed` không có lớp IP | `invalid` | `skip` (hoặc `drop` nếu bật `drop_invalid_events`) |
| Dữ liệu hợp lệ nhưng ngoài phạm vi theo dõi flow: không có lớp IP (ARP...), giao thức khác TCP/UDP (ICMP, SCTP...), hoặc IPv4 phân mảnh | `partial` | `skip` (hoặc `drop` nếu bật `drop_unsupported_events`) |
| Dùng được nhưng có lỗi nhỏ: thiếu trường không bắt buộc, trường ghi chú/ứng dụng sai kiểu, giao thức ứng dụng chưa hỗ trợ, hoặc parser báo `partial`/`malformed` nhưng vẫn đủ IP/TCP/UDP | `partial` | `process` |
| Đầy đủ và hợp lệ | `valid` | `process` |

- `process`: Đưa sang Flow Tracker.
- `skip`: Không theo dõi flow, vẫn ghi event ra file kèm `reason` (và vẫn có thể qua bước so khớp rule nếu có IP hợp lệ).
- `drop`: Bỏ hẳn event (theo tùy chọn trong [cấu hình chung](../../README.md#cấu-hình)), không ghi ra file và không đưa vào so khớp.

## Các phép chuẩn hóa

| Dữ liệu | Cách chuẩn hóa | Ví dụ |
| --- | --- | --- |
| Giao thức | Viết hoa, bỏ khoảng trắng | `" tcp "` -> `"TCP"` |
| Cờ TCP | Viết hoa và sắp xếp theo thứ tự `FSRPAUECN` | `"af"` -> `"FA"` |
| Địa chỉ IP | Đưa về dạng chuẩn của `ipaddress` | `"2001:DB8:0:0::A"` -> `"2001:db8::a"` |
| Tên miền và `Host` | Viết thường, bỏ dấu chấm cuối (`Host` giữ nguyên `:port`) | `"WWW.Example.TEST.:8080"` -> `"www.example.test:8080"` |
| Header HTTP/SMTP | Tên header viết thường, cắt khoảng trắng thừa; header trùng tên nối bằng `, ` | `"User-AGENT"` -> `"user-agent"` |
| `timestamp` | Số giây Unix (`0` đến `253402300799.0`) | `"2026-10-02T07:00:00+07:00"` -> `1790899200.0` |
| `uri_normalized` | Giữ nguyên `uri` gốc; tạo thêm `uri_normalized` | `"/a/./b/../c%7e"` -> `"/a/c~"` |

`uri_normalized` chỉ chuẩn hóa an toàn: viết hoa hex `%XX`, giải mã các ký tự không cần mã hóa (`%41` -> `A`, `%7E` -> `~`, `%2E` -> `.`), rút gọn `.` và `..` trong path, viết thường scheme/host nếu là URL tuyệt đối; giữ nguyên ký tự đặc biệt như `%2F`, `%3F` và `//`.

## Giới hạn hiện tại

- Không kiểm tra checksum gói tin hay tính hợp lệ sâu của payload ứng dụng.
- Chuỗi ISO 8601 thiếu múi giờ bị từ chối vì không xác định được múi giờ gốc.

[Quay lại kiến trúc chung](../../README.md)
