# Detection

Detection so khớp từng event với các rule đã nạp. Mỗi lần khớp cho một bản ghi gọi là Detection Event.

```python
from src.detection.evaluator import RuleEvaluator
from src.detection.generator import build_detection_event

evaluator = RuleEvaluator(rule_set.repository)
for rule, result in evaluator.evaluate(event, flow_context, payload):
    detection = build_detection_event(rule, result, event, flow_context)
```

`evaluator.py` chọn rule cần xét cho mỗi event, `matcher.py` kiểm tra một rule có khớp hay không, `generator.py` tạo Detection Event.

## Chọn rule cần xét

Event được xét khi có địa chỉ IP nguồn và đích, đồng thời không bị [Preprocessor](../preprocessor/README.md) đánh dấu `invalid` hoặc `drop`. Gói ICMP và gói phân mảnh vẫn được so với rule `ip`.

Mọi rule ứng viên đều được kiểm tra, không dừng ở rule khớp đầu tiên, nên một gói có thể cho nhiều Detection Event. Số event đã xét, số rule đã thử và số rule trượt ở mỗi bước được ghi trong mục `engine` của báo cáo rule.

## Thứ tự kiểm tra

Các điều kiện được kiểm tra theo thứ tự dưới đây và dừng ngay khi có điều kiện không thỏa. Tìm chuỗi tốn thời gian nhất nên đặt sau cùng.

| Bước | Điều kiện |
| --- | --- |
| 1. `header` | Giao thức, địa chỉ, cổng, chiều |
| 2. `flow` | Chiều gói và trạng thái kết nối |
| 3. `packet` | `flags`, `dsize` |
| 4. `content` | Các chuỗi cần tìm |

`established` đúng từ khi luồng chuyển sang `ESTABLISHED` và vẫn đúng khi kết nối đang đóng. Với UDP, điều kiện này luôn sai. Gói không thuộc luồng nào sẽ không khớp với rule có `flow`.

`flags` chỉ áp dụng cho TCP. `flags:SA` yêu cầu đúng hai cờ này, `flags:+A` yêu cầu ít nhất có A, `flags:*FR` yêu cầu có F hoặc R, `flags:!R` yêu cầu không có R.

`dsize` so với độ dài dữ liệu sau header TCP hoặc UDP. Gói không thuộc hai giao thức này không khớp với `dsize`.

## Tìm chuỗi `content`

Mỗi gói có tối đa hai vùng dữ liệu để tìm:

| Vùng | Nội dung |
| --- | --- |
| `payload` | Byte gốc sau header TCP hoặc UDP |
| `application` | Văn bản dựng lại từ dữ liệu ứng dụng, gồm cả phần đã giải mã |

Nhờ vùng thứ hai, rule tìm `../` vẫn phát hiện được request viết `..%2f`. Event đọc từ file không có byte gốc nên chỉ có vùng `application`.

Tất cả `content` của một rule phải được tìm thấy trong cùng một vùng. Với điều kiện phủ định `content:!"..."`, quy tắc chặt hơn: chuỗi bị cấm xuất hiện ở một trong hai vùng là rule không khớp. Nếu không, kẻ tấn công có thể dùng mã hóa để thay đổi kết quả của điều kiện này.

Khi rule có nhiều `content` phụ thuộc vị trí của nhau, lần xuất hiện đầu tiên của một chuỗi có thể không phù hợp với chuỗi sau. Khi đó hệ thống quay lại thử lần xuất hiện tiếp theo. Số bước thử có giới hạn để dữ liệu lặp lại có chủ đích không làm chương trình chạy quá lâu.

## Detection Event

Bản ghi gồm thông tin của rule, của gói tin và của phần khớp. Danh sách trường có ở [trang chính](../../README.md#file-detection-event). Trường `match` cho biết vùng dữ liệu, vị trí từng chuỗi, và `reversed_direction` nếu rule `<>` khớp theo chiều ngược.

[Về trang chính](../../README.md)
