# Detection - So khớp rule và sinh Detection Event

Module Detection nhận event đã chuẩn hóa từ [Preprocessor](../preprocessor/README.md), ngữ cảnh flow từ [Flow Tracker](../flow/README.md), payload gốc (nếu có) và kho rule từ [Rules](../rules/README.md) để đánh giá và sinh bản ghi Detection Event cho mọi rule khớp.

```text
Event + Flow context + Payload -> RuleEvaluator -> RuleRepository.candidates -> match_rule -> Detection Event
```

## Các file và cách gọi

| File | Vai trò |
| --- | --- |
| `evaluator.py` | `RuleEvaluator`: lọc event đủ điều kiện, lấy rule ứng viên, chạy so khớp và đếm thống kê |
| `matcher.py` | `match_rule` và `PacketView`: kiểm tra lần lượt header -> flow -> gói tin -> content |
| `generator.py` | `build_detection_event`: ghép thông tin rule, gói và chi tiết phần khớp thành dict Detection Event |

```python
from src.detection.evaluator import RuleEvaluator
from src.detection.generator import build_detection_event

evaluator = RuleEvaluator(rule_set.repository)
for rule, result in evaluator.evaluate(event, flow_context, payload):
    detection = build_detection_event(rule, result, event, flow_context)
```

## Rule Evaluation Engine (`evaluator.py`)

- Chỉ đánh giá các event có `src_ip` và `dst_ip` đọc được, không bị `preprocess_status == "invalid"` và không bị `processing_action == "drop"`.
- Các gói IP không theo dõi flow (như ICMP hoặc gói IPv4 phân mảnh) vẫn được đưa qua rule `ip`; nếu rule có điều kiện `flow` thì không khớp.
- Đánh giá **tất cả** rule ứng viên (không dừng ở rule khớp đầu tiên), nên một gói có thể tạo nhiều Detection Event.
- Lưu bộ đếm `stats` (`events_seen`, `events_evaluated`, `events_skipped`, `candidate_rules`, `content_checks`, `matches`, `rejected` theo từng bước `header`/`flow`/`packet`/`content`, `errors`) để xuất ra mục `engine` trong `--rule-report`.

## Thứ tự kiểm tra trong Rule Matching Engine (`matcher.py`)

`match_rule(rule, packet)` kiểm tra từ điều kiện nhẹ tới điều kiện tốn chi phí nhất:

| Bước | Điều kiện kiểm tra | Ghi vào `failed_at` khi trượt |
| --- | --- | --- |
| 1. Header | Giao thức (`tcp`/`udp`/`ip`), IP nguồn/đích, port nguồn/đích, chiều `->` hoặc `<>` (khớp chiều ngược đặt `reversed_direction: true`) | `header` |
| 2. Flow | `to_server`, `to_client`, `established`, `not_established` theo `flow_context` | `flow` |
| 3. Packet | Cờ TCP (`flags`) và kích thước payload (`dsize`) | `packet` |
| 4. Content | Tìm tuần tự các `content` (và điều kiện vị trí/`nocase`/`!`) | `content` |

### Chi tiết các điều kiện

- **Flow:** `to_server` khớp khi `direction == "forward"`; `established` đúng sau khi TCP hoàn tất bắt tay (vẫn giữ `true` khi ở `CLOSING`/`CLOSED`/`RESET`); UDP luôn có `established == false`. Gói không có `flow_context` sẽ trượt mọi rule có `flow`.
- **Flags:** Chỉ áp dụng cho gói TCP (`flags` bỏ qua chữ `N` và các cờ liệt kê sau dấu phẩy như `flags:S,CE`). Hỗ trợ `flags:SA` (khớp chính xác), `+A` (chứa đủ), `*FR` (có ít nhất một), `!R` (không chứa), `0` (không có cờ nào) và `!0` (có ít nhất một cờ).
- **Dsize:** So khớp `transport.payload_length` (hoặc `len(payload)` với gói TCP/UDP khi thiếu `payload_length`) theo `=`, `>`, `<`, `min<>max`. Gói không có lớp TCP/UDP (như ICMP) không lấy `len(b"")` làm `0`, nên sẽ không khớp nhầm `dsize:0`.

### Vùng tìm `content` và xử lý phủ định

Engine dựng tối đa hai buffer cho mỗi gói và yêu cầu toàn bộ các `content` của một rule phải thỏa trên **cùng một buffer**:

| Buffer | Nội dung | Khi nào sử dụng |
| --- | --- | --- |
| `payload` | Byte payload thô sau header TCP/UDP (đã cắt theo `max_payload_bytes`) | Khi đọc từ PCAP hoặc bắt gói trực tiếp |
| `application` | Văn bản dựng lại từ dữ liệu ứng dụng đã giải mã (HTTP: dòng đầu + header + body + bổ sung `uri_normalized`, `query`, `form` đã giải mã khi khác bản gốc; SMTP: lệnh/phản hồi hoặc header + body thư đã giải mã; DNS: tên miền + dữ liệu bản ghi; gói khác: `decoded.text`) | Khi event có dữ liệu ứng dụng (kể cả khi đọc từ `--events`) |

Một số quy tắc quan trọng khi tìm `content`:

- **Ngăn bypass qua `content:!"..."`:** Khi có nhiều buffer và rule chứa `content` phủ định (`content:!"..."`), chuỗi bị cấm xuất hiện ở bất kỳ buffer nào (raw hay đã giải mã) cũng làm rule không khớp (`NO_MATCH`).
- **Tính cửa sổ tìm:** Hỗ trợ `offset`/`depth` (tuyệt đối từ đầu buffer) và `distance`/`within` (tương đối từ cuối `content` trước). Khi `offset`/`distance` âm đẩy mốc bắt đầu hoặc mốc kết thúc ra trước đầu buffer, phần cửa sổ không hợp lệ bị thu gọn về rỗng thay vì dịch chuyển sai.
- **Quay lui tìm chuỗi:** Nếu `content` sau không thỏa, engine thử vị trí xuất hiện tiếp theo của `content` trước (khi phía sau có `content` dùng vị trí tương đối), đồng thời ghi nhớ trạng thái đã thất bại và mở rộng giới hạn bước theo độ dài buffer để không bỏ sót trên payload lặp dài.

## Detection Event (`generator.py`)

Mỗi bản ghi sinh ra gồm `timestamp`, `packet_id`, `sid`, `rev`, `msg`, `priority`, `classtype`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol`, `application_protocol`, `flow_id`, `match` (`reversed_direction`, `flow`, `flags`, `dsize`, `buffer`, `contents`), `rule_file` và `rule_line`. Kết quả được giữ tách riêng khỏi file event, chi tiết xem thêm ở [README chung](../../README.md#file-detection-event).

[Quay lại kiến trúc chung](../../README.md)
