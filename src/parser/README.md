# Parser

Parser chuyển một gói tin Scapy thành event, tức một `dict` có cấu trúc cố định mà các module sau cùng sử dụng. Gói bắt trực tiếp và gói đọc từ PCAP đều đi qua đây.

```python
from src.parser.packet import extract_payload, parse_packet

event = parse_packet(packet, packet_id=1, timestamp=float(packet.time), source="pcap")
payload = extract_payload(packet)  # b"" nếu gói không có TCP hoặc UDP
```

Toàn bộ việc phân tích nằm trong `packet.py`; `utils.py` chứa các hàm đổi byte sang chữ.

## Cấu trúc event

| Trường | Nội dung |
| --- | --- |
| `packet_id`, `timestamp`, `source`, `captured_length` | Số thứ tự, thời gian, nguồn và kích thước gói |
| `network` | Các trường IPv4; `null` nếu gói không có IPv4 |
| `transport` | Các trường TCP hoặc UDP, gồm cổng, cờ, độ dài dữ liệu |
| `application` | Nội dung HTTP, DNS hoặc SMTP; `{"protocol": null}` nếu không nhận diện được |
| `status`, `errors` | Trạng thái phân tích và danh sách lỗi |

`status` nhận một trong bốn giá trị:

| Giá trị | Ý nghĩa |
| --- | --- |
| `ok` | Đọc được giao thức ứng dụng |
| `unknown` | Không có IPv4, hoặc không nhận diện được ứng dụng (ví dụ gói bắt tay TCP không mang dữ liệu) |
| `partial` | Dữ liệu chưa đủ: gói phân mảnh, body HTTP ngắn hơn `Content-Length`, thư SMTP chưa có dòng kết thúc |
| `malformed` | Gói sai cấu trúc: header IP hỏng, `Content-Length` âm, tên DNS trỏ vòng |

Lỗi của một gói chỉ ảnh hưởng đến event của gói đó.

## Nhận diện giao thức ứng dụng

Parser thử lần lượt HTTP, SMTP rồi DNS.

HTTP/1.x được nhận diện theo dòng đầu tiên của dữ liệu, không phụ thuộc cổng. Request cho ra `method`, `uri`, `headers`, `body`; response cho ra `status_code`, `reason`, `headers`, `body`.

Với SMTP, bốn lệnh `EHLO`, `HELO`, `MAIL FROM`, `RCPT TO` được nhận diện trên mọi cổng. Các lệnh còn lại, mã phản hồi và nội dung thư có thể nhầm với dữ liệu khác nên chỉ được nhận diện ở cổng 25 và 587. Nội dung thư được tách thành `headers` và `body`.

DNS được nhận diện theo cổng 53, cả TCP và UDP. Độ dài và con trỏ nén trong gói được kiểm tra trước khi đọc, để gói cố ý làm sai không gây lặp vô hạn. Các loại bản ghi đọc được gồm `A`, `AAAA`, `CNAME`, `NS`, `PTR`, `MX`, `SOA`, `SRV` và các bản ghi DNSSEC.

## Giới hạn

Parser không ghép dữ liệu từ nhiều gói, không giải mã TLS và không đọc IPv6. HTTP dùng `chunked` được đánh dấu `partial`.

[Về trang chính](../../README.md)
