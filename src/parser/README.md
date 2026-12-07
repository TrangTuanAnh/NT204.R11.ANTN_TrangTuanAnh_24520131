# Parser - Đọc packet và tạo event

Parser chuyển gói tin Scapy thành cấu trúc event thống nhất cho các module phía sau. Cả live capture lẫn đọc PCAP đều đi qua module này. Ở chế độ đầy đủ, event tạo ra cùng byte payload thô (lấy qua `extract_payload`) được đưa tiếp vào [Decoder](../decoder/README.md).

## Các file và cách gọi

| File | Nội dung |
| --- | --- |
| `packet.py` | `parse_packet`, `extract_payload` (trích byte dữ liệu sau header TCP/UDP) và bộ phân tích IPv4, TCP/UDP, HTTP, DNS, SMTP |
| `utils.py` | Đổi byte sang chuỗi UTF-8 (thay ký tự lỗi bằng ``) và chuẩn hóa giá trị chuỗi Scapy |
| `__init__.py` | Xuất `parse_packet` và `extract_payload` |

```python
from src.parser.packet import extract_payload, parse_packet

event = parse_packet(packet, packet_id=1, timestamp=float(packet.time), source="pcap")
payload = extract_payload(packet)  # trả b"" nếu gói không có lớp TCP/UDP
```

## Thứ tự phân tích

```text
parse_packet
  -> tạo khung event mặc định
  -> _parse_network: đọc header IPv4
  -> _parse_transport: đọc TCP hoặc UDP (bỏ Ethernet padding khi tính payload_length)
  -> kiểm tra phân mảnh IPv4 (nếu bị phân mảnh thì trả status="partial")
  -> _parse_application: nhận diện HTTP -> SMTP -> DNS
  -> kiểm tra gói bị cắt ngắn hơn IPv4 total_length
```

Nếu gói không phải IPv4 (ví dụ ARP, IPv6), event giữ `network: null` và `status: "unknown"`. Nếu gặp lỗi khi đọc dữ liệu gói, parser cô lập lỗi vào `status: "malformed"` và danh sách `errors` để các gói tiếp theo vẫn chạy bình thường.

## Cấu trúc event đầu ra

| Trường | Nội dung |
| --- | --- |
| `packet_id`, `timestamp`, `source`, `captured_length` | Thông tin định danh, thời gian và kích thước gói bắt được |
| `network` | Thông tin IPv4: `version`, `src_ip`, `dst_ip`, `ttl`, `protocol`, `total_length`, `fragment_offset`, `more_fragments` (`null` nếu không có IPv4) |
| `transport` | Thông tin TCP (`src_port`, `dst_port`, `sequence`, `acknowledgment`, `flags`, `window`, `payload_length`) hoặc UDP (`src_port`, `dst_port`, `length`, `payload_length`) |
| `application` | Giao thức ứng dụng và dữ liệu đã tách (`{"protocol": null}` nếu chưa nhận diện) |
| `status`, `errors` | Trạng thái (`ok`, `unknown`, `partial`, `malformed`) và danh sách thông báo lỗi |

| Trạng thái | Ý nghĩa |
| --- | --- |
| `ok` | Nhận diện và đọc được giao thức ứng dụng |
| `unknown` | Không có IPv4 hoặc chưa nhận diện được giao thức ứng dụng (ví dụ gói bắt tay TCP rỗng) |
| `partial` | Dữ liệu chưa đầy đủ hoặc thuộc phần chưa hỗ trợ (IP phân mảnh, HTTP thiếu Content-Length/dùng chunked, thư SMTP chưa có dòng `.`, DNS thiếu byte) |
| `malformed` | Gói hỏng cấu trúc (IP header sai, Content-Length âm, DNS pointer lặp vòng/sai độ dài bản ghi) |

## Giao thức ứng dụng hỗ trợ

- **HTTP/1.x:** Phân biệt request (`method`, `uri`, `version`, `headers`, `body`) và response (`version`, `status_code`, `reason`, `headers`, `body`). Hỗ trợ tách header/body bằng dấu dòng trống xuất hiện sớm nhất (`\r\n\r\n` hoặc `\n\n`) và xử lý nhiều khoảng trắng ở dòng đầu.
- **SMTP:**
  - Nhận diện các lệnh (`EHLO`, `HELO`, `MAIL FROM:`, `RCPT TO:` trên mọi port, và các lệnh rời `DATA`, `QUIT`, `RSET`, `NOOP`, `STARTTLS`, `AUTH` trên port 25/587) và mã phản hồi `2xx`–`5xx` trên port 25/587.
  - Nội dung thư gửi sau lệnh `DATA` trên port 25/587 (`message_type: "data"`): tách `headers` (nối các dòng header gấp nhiều dòng) và `body`, tự loại bỏ dấu chấm kết thúc thư `\r\n.\r\n` (kể cả khi thân thư rỗng `.\r\n`).
- **DNS (port 53 TCP/UDP):** Kiểm tra chặt byte gốc trước khi giải mã (độ dài, nhãn và con trỏ nén không lặp vòng). Đọc `transaction_id`, `is_response`, `response_code`, `questions` và `answers` (hỗ trợ cả `A`, `AAAA`, `CNAME`, `NS`, `PTR`, `MX`, `SOA`, `SRV` cùng các bản ghi `OPT`/DNSSEC).

## Giới hạn của parser

- Chưa tái lắp TCP stream, chưa lắp lại IPv4 fragment và chưa giải mã TLS hoặc HTTP `Transfer-Encoding`.
- Nhận diện phản hồi/nội dung thư SMTP gắn với port `25`/`587`; nhận diện DNS gắn với port `53`.
- Chỉ đọc lớp mạng IPv4 (event IPv6 nếu cần có thể đưa trực tiếp qua nguồn `--events`).

[Quay lại kiến trúc chung](../../README.md)
