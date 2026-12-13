# Kiểm thử Bài tập 2: giải mã, chuẩn hóa và theo dõi luồng

Thư mục này gồm 14 ca theo yêu cầu đề bài. Tất cả đều đạt. Cột cuối là số giá trị khớp với đáp án trên tổng số giá trị được kiểm tra.

| Ca kiểm thử | Nội dung kiểm tra | Đối chiếu đạt |
| --- | --- | ---: |
| [T01 HTTP URL decode](t01_http_url_decode/README.md) | Giải mã percent-encoding trong URI, tham số và form; URI gốc giữ nguyên | 9/9 |
| [T02 HTML entity](t02_html_entity_decode/README.md) | Đổi thực thể HTML trong nội dung chữ của HTTP, không crash | 9/9 |
| [T03 SMTP Base64/QP](t03_smtp_mime_decode/README.md) | Giải mã thư MIME theo `Content-Transfer-Encoding` và ghi trạng thái | 15/15 |
| [T04 Invalid bytes](t04_invalid_character_bytes/README.md) | Byte lỗi UTF-8/ASCII được đánh dấu, chương trình chạy tiếp | 14/14 |
| [T05 Normalization](t05_event_normalization/README.md) | Cùng thông tin viết khác kiểu cho ra một biểu diễn thống nhất | 22/22 |
| [T06 Missing field](t06_missing_optional_fields/README.md) | Event thiếu trường không bắt buộc được điền `null`/`[]`/`{}`, không lỗi | 27/27 |
| [T07 TCP handshake](t07_tcp_connection_handshake/README.md) | `SYN -> SYN/ACK -> ACK` tạo một flow `ESTABLISHED` | 13/13 |
| [T08 Bidirectional flow](t08_bidirectional_flow/README.md) | Hai chiều của cùng 5-tuple có cùng `flow_id` và đúng chiều | 17/17 |
| [T09 TCP close](t09_tcp_connection_close/README.md) | `FIN/ACK` đóng kết nối, `RST` ngắt kết nối | 19/19 |
| [T10 UDP query/response](t10_udp_dns_flow/README.md) | DNS qua UDP hai chiều thành một flow, đếm đúng gói và byte | 18/18 |
| [T11 Concurrent flows](t11_concurrent_flows/README.md) | Nhiều phiên xen kẽ không bị gộp nhầm | 17/17 |
| [T12 Idle timeout](t12_flow_idle_timeout/README.md) | Flow quá thời gian chờ bị đóng và xóa khỏi bảng | 16/16 |
| [T13 Statistics](t13_flow_statistics/README.md) | Đếm gói, byte, cờ và duration của một phiên đầy đủ | 21/21 |
| [T14 Malformed event](t14_malformed_event/README.md) | Event hỏng hoặc chưa hỗ trợ không làm dừng chương trình | 29/29 |

Chi tiết từng giá trị nằm trong README của mỗi ca. Phần lớn ca dùng gói tin dựng bằng Scapy. Ba ca T05, T06 và T14 cần event thiếu trường hoặc sai định dạng nên đọc đầu vào từ file `input.jsonl`.

## Chạy lại

```powershell
python -m pytest TEST/BT2                             # đối chiếu, không ghi đè
python TEST/BT2/run_cases.py --case T07 --overwrite   # tạo lại một ca
python TEST/BT2/run_cases.py --overwrite              # tạo lại cả 14 ca
```

Đầu vào và đáp án của các ca được khai báo trong [cases.py](cases.py).

[Về trang kiểm thử](../README.md)
