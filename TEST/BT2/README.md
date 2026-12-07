# Bài tập 2 - Các ca kiểm thử bắt buộc

Thư mục này lưu 14 ca kiểm thử bắt buộc `T01`–`T14` của Bài tập 2 (Decoder, Preprocessor, Flow Tracker).

- Các ca cần gói tin dùng `input.pcap` (dựng bằng Scapy); các ca cần event thiếu trường hoặc sai định dạng (`T05`, `T06`, `T14`) dùng `input.jsonl`.
- Mỗi ca lưu kèm `config.json`, `flows.jsonl`, `result.json` (gồm `active_flows_trace` theo dõi số flow mở sau từng gói) và `README.md` riêng.
- Khai báo ca nằm trong [cases.py](cases.py), công cụ sinh kết quả nằm ở [run_cases.py](run_cases.py) và bài kiểm tra hồi quy ở [test_bt2_cases.py](test_bt2_cases.py).

| Ca kiểm thử | Nội dung xác nhận | Kết quả quan sát | Đối chiếu |
| --- | --- | --- | --- |
| [T01 HTTP URL decode](t01_http_url_decode/README.md) | Giải mã percent-encoding trong URI, tham số và form; URI gốc giữ nguyên | `%27%20OR%201%3D1` -> `' OR 1=1`; `%2527` chỉ thành `%27` (một lượt); form `pass=a+b%26c` -> `a b&c` | ĐẠT (9/9) |
| [T02 HTML entity](t02_html_entity_decode/README.md) | Đổi thực thể HTML trong nội dung chữ của HTTP, không crash | `&lt;script&gt;` -> `<script>` trong `text/html` và `text/plain`; body JSON giữ nguyên | ĐẠT (9/9) |
| [T03 SMTP Base64/QP](t03_smtp_mime_decode/README.md) | Giải mã thư MIME theo `Content-Transfer-Encoding` và ghi trạng thái | Base64 và Quoted-Printable cho đúng chữ tiếng Việt, Subject `=?utf-8?b?...?=` được giải mã, file đính kèm 5 byte; Base64 hỏng có `decode_status: error` | ĐẠT (15/15) |
| [T04 Invalid bytes](t04_invalid_character_bytes/README.md) | Byte lỗi UTF-8/ASCII được đánh dấu, chương trình chạy tiếp | 4 gói lỗi có `decode_status: partial` kèm vị trí byte sai; gói GET hợp lệ cuối cùng `ok` | ĐẠT (14/14) |
| [T05 Normalization](t05_event_normalization/README.md) | Cùng thông tin viết khác kiểu cho ra một biểu diễn thống nhất | `" tcp "`, `"Tcp"` -> `TCP`; `HOST: WWW.Example.TEST.` -> `host: www.example.test`; IPv6 viết gọn; timestamp ISO -> giây Unix; `uri_normalized` bỏ `./`, `../` | ĐẠT (22/22) |
| [T06 Missing field](t06_missing_optional_fields/README.md) | Event thiếu trường không bắt buộc được điền `null`/`[]`/`{}`, không lỗi | 4 event đều được xử lý; trường thiếu liệt kê trong `reason`; `byte_count` dùng `total_length` khi thiếu `captured_length` | ĐẠT (27/27) |
| [T07 TCP handshake](t07_tcp_connection_handshake/README.md) | `SYN -> SYN/ACK -> ACK` tạo một flow `ESTABLISHED` | Trạng thái lần lượt `NEW`, `HANDSHAKE`, `ESTABLISHED`; `handshake_observed` là `true` | ĐẠT (13/13) |
| [T08 Bidirectional flow](t08_bidirectional_flow/README.md) | Hai chiều của cùng 5-tuple có cùng `flow_id` và đúng chiều | 6 gói chung `flow_id`; chiều client -> server là `forward` dù IP client lớn hơn (4 gói forward, 2 gói backward) | ĐẠT (17/17) |
| [T09 TCP close](t09_tcp_connection_close/README.md) | `FIN/ACK` đóng kết nối, `RST` ngắt kết nối | Kết nối 1: `CLOSING -> CLOSED` (`tcp_closed`); kết nối 2: `RESET` (`tcp_reset`); bảng flow rỗng cuối phiên | ĐẠT (19/19) |
| [T10 UDP query/response](t10_udp_dns_flow/README.md) | DNS qua UDP hai chiều thành một flow, đếm đúng gói và byte | 1 flow UDP: 2 gói, 184 byte (forward 76, backward 108); `state` và bộ đếm cờ TCP là `null` | ĐẠT (18/18) |
| [T11 Concurrent flows](t11_concurrent_flows/README.md) | Nhiều phiên xen kẽ không bị gộp nhầm | 4 flow riêng: khác port, khác IP, và TCP/UDP cùng IP/port; mỗi flow TCP 3 gói, flow UDP 2 gói | ĐẠT (17/17) |
| [T12 Idle timeout](t12_flow_idle_timeout/README.md) | Flow quá thời gian chờ bị đóng và xóa khỏi bảng | Flow UDP im lặng 7,9 giây bị đóng (`idle_timeout`), gói mới mở flow mới; trace `[1, 1, 2, 2, 2, 3, 3, 3, 1]` | ĐẠT (16/16) |
| [T13 Statistics](t13_flow_statistics/README.md) | Đếm gói, byte, cờ và duration của một phiên đầy đủ | 10 gói, 767 byte (forward 6/479, backward 4/288); SYN 2, ACK 9, FIN 2, RST 0; duration 0,32s; `CLOSED` | ĐẠT (21/21) |
| [T14 Malformed event](t14_malformed_event/README.md) | Event hỏng hoặc chưa hỗ trợ không làm dừng chương trình | 12 dòng đều có event: dữ liệu sai `invalid`/`skip`, ICMP và SCTP `partial`/`skip`; dòng hợp lệ cuối vẫn vào đúng flow | ĐẠT (29/29) |

## Chạy lại và kiểm thử

```powershell
python TEST/BT2/run_cases.py --case T07 --overwrite   # tạo lại một ca
python TEST/BT2/run_cases.py --overwrite              # tạo lại cả 14 ca
python -m pytest TEST/BT2                             # chạy đối chiếu không ghi đè
```

[Về README kiểm thử](../README.md)
