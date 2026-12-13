# Kiểm thử Bài tập 1: thu thập và phân tích gói tin

Thư mục này gồm 12 ca theo yêu cầu đề bài. Tất cả đều đạt. Cột cuối là số giá trị khớp với đáp án trên tổng số giá trị được kiểm tra.

| Ca kiểm thử | Nội dung kiểm tra | Đối chiếu đạt |
| --- | --- | ---: |
| [TCP handshake](tcp_handshake/README.md) | Nhận diện lần lượt ba cờ TCP `SYN`, `SYN/ACK`, `ACK` | 23/23 |
| [TCP data](tcp_data/README.md) | Đọc các trường TCP và độ dài payload | 11/11 |
| [UDP](udp/README.md) | Đọc port, UDP length và payload length | 11/11 |
| [HTTP GET](http_get/README.md) | Phân tích HTTP request kể cả trên port không chuẩn | 12/12 |
| [HTTP POST](http_post/README.md) | Phân tích request có body và Content-Length | 12/12 |
| [HTTP response](http_response/README.md) | Phân tích status code, headers và body của response | 12/12 |
| [DNS Query](dns_query/README.md) | Phân tích tên miền và loại truy vấn | 11/11 |
| [DNS Response](dns_response/README.md) | Phân tích response có ít nhất một answer | 12/12 |
| [SMTP command](smtp_command/README.md) | Phân tích các lệnh `HELO`, `EHLO`, `MAIL FROM` và `RCPT TO` | 34/34 |
| [SMTP response](smtp_response/README.md) | Phân tích mã phản hồi SMTP | 10/10 |
| [Unknown protocol](unknown_protocol/README.md) | Xử lý IPv4 protocol chưa hỗ trợ mà không crash | 10/10 |
| [Malformed packet](malformed_packet/README.md) | Báo packet IPv4 sai header và xử lý tiếp packet sau | 13/13 |

Chi tiết từng giá trị nằm trong README của mỗi ca. Các gói tin được dựng bằng Scapy và đọc từ file PCAP. Phần bắt gói trên card Wi-Fi thật nằm ở [extra/live_capture](../extra/live_capture/README.md).

## Chạy lại

```powershell
python -m pytest TEST/BT1
```

[test_bt1_cases.py](test_bt1_cases.py) chạy lại từng ca, so với `expected.json` và so với `events.jsonl` đã lưu. Các ca dùng `--parse-only` để kết quả có đúng dạng event của Bài tập 1, vì từ Bài tập 2 chương trình mặc định chạy thêm các bước sau.

[Về trang kiểm thử](../README.md)
