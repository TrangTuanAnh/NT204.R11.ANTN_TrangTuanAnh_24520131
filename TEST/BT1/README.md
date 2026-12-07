# Bài tập 1 - Các ca kiểm thử bắt buộc

Thư mục này lưu 12 ca kiểm thử bắt buộc của Bài tập 1 (Packet Capture & Parser). Mỗi ca gồm `input.pcap` (dựng bằng Scapy để đọc offline), `expected.json`, `events.jsonl`, `result.json` và `README.md` riêng. Ca bắt gói trực tiếp trên card Wi-Fi được tách sang [extra/live_capture](../extra/live_capture/README.md).

Vì `main.py` từ Bài tập 2 trở đi mặc định chạy đầy đủ pipeline, các ca BT1 được chạy với cờ `--parse-only` để xuất đúng định dạng event của Bài tập 1.

| Ca kiểm thử | Nội dung xác nhận | Kết quả quan sát | Đối chiếu |
| --- | --- | --- | --- |
| [TCP handshake](tcp_handshake/README.md) | Nhận diện lần lượt ba cờ TCP `SYN`, `SYN/ACK`, `ACK` | Có 3 event; cờ lần lượt là `S`, `SA`, `A` | ĐẠT (23/23) |
| [TCP data](tcp_data/README.md) | Đọc các trường TCP và độ dài payload | Payload 5 byte (`hello`), flags `PA`; ứng dụng `unknown` như mong đợi | ĐẠT (11/11) |
| [UDP](udp/README.md) | Đọc port, UDP length và payload length | Port `40000 -> 9000`, UDP length 13 byte, payload 5 byte | ĐẠT (11/11) |
| [HTTP GET](http_get/README.md) | Phân tích HTTP request kể cả trên port không chuẩn | `GET /index.html`, HTTP/1.1, Host `example.test`, port 8088 | ĐẠT (12/12) |
| [HTTP POST](http_post/README.md) | Phân tích request có body và Content-Length | `POST /submit`, Content-Length `5`, body `hello` | ĐẠT (12/12) |
| [HTTP response](http_response/README.md) | Phân tích status code, headers và body của response | Status `200`, Content-Type `text/plain`, body `OK` | ĐẠT (12/12) |
| [DNS Query](dns_query/README.md) | Phân tích tên miền và loại truy vấn | ID `123`, domain `example.test`, query type A (`1`) | ĐẠT (11/11) |
| [DNS Response](dns_response/README.md) | Phân tích response có ít nhất một answer | ID `123`, có answer A `192.0.2.1` | ĐẠT (12/12) |
| [SMTP command](smtp_command/README.md) | Phân tích các lệnh `HELO`, `EHLO`, `MAIL FROM` và `RCPT TO` | Có 4 event; nhận diện đủ command và argument tương ứng | ĐẠT (34/34) |
| [SMTP response](smtp_response/README.md) | Phân tích mã phản hồi SMTP | Response code `250`, message `OK` | ĐẠT (10/10) |
| [Unknown protocol](unknown_protocol/README.md) | Xử lý IPv4 protocol chưa hỗ trợ mà không crash | Protocol `99`, không có transport/application, status `unknown` | ĐẠT (10/10) |
| [Malformed packet](malformed_packet/README.md) | Báo packet IPv4 sai header và xử lý tiếp packet sau | Packet đầu `malformed`; packet TCP SYN kế tiếp vẫn được ghi | ĐẠT (13/13) |

## Kiểm tra tự động

```powershell
python -m pytest TEST/BT1
```

[test_bt1_cases.py](test_bt1_cases.py) chạy lại từng ca với `--parse-only`, đối chiếu mọi giá trị trong `expected.json` và kiểm tra kết quả trùng khớp với `events.jsonl` đã lưu.

[Về README kiểm thử](../README.md)
