# TC13 - Thống kê giao thức và thời gian

**Kết quả mong đợi theo đề:** Thống kê protocol và alerts theo thời gian đúng.

## Dữ liệu đầu vào

Bảy Detection Event: HTTP lúc 08:05 và 08:55; DNS lúc 09:10:00, 09:10:10 (lặp, được gom) và 09:10:30; SMTP lúc 09:59:59; một gói IP không có port lúc 11:00.

Cấu hình mặc định.

## Vì sao mong đợi như vậy

Sáu cảnh báo mang bảy event. Mốc giờ 08:00 có 2 cảnh báo, 09:00 có 3 (4 event), 11:00 có 1; giờ 10 không có cảnh báo nên không liệt kê. Giao thức ứng dụng không xác định ghi là unknown.

## Chạy lại

Tại thư mục gốc repo (xóa file kho cũ trong `output/` nếu đã chạy trước đó):

```powershell
python main.py --detections TEST/BT4/tc13_protocol_time/input.jsonl --config TEST/BT4/tc13_protocol_time/config.json --alert-store output/tc13_alerts.db --alert-summary output/tc13_summary.json --show-alerts
python report.py --store output/tc13_alerts.db --config TEST/BT4/tc13_protocol_time/config.json
python report.py --store output/tc13_alerts.db --config TEST/BT4/tc13_protocol_time/config.json --bucket minute --from "2026-11-15 09:10" --to "2026-11-15 09:10"
```

## Kết quả: ĐẠT (9/9)

| Trường | Mong đợi | Quan sát được | Đối chiếu |
| --- | --- | --- | --- |
| `exit_code` | `0` | `0` | ĐẠT |
| `alert_count` | `6` | `6` | ĐẠT |
| `report.protocols` | `[{"protocol": "TCP", "alerts": 3, "events": 3}, {"protocol": "UDP", "alerts": 2, "events": 3}, {"protocol": "IP", "alerts": 1, "events": 1}]` | `[{"protocol": "TCP", "alerts": 3, "events": 3}, {"protocol": "UDP", "alerts": 2, "events": 3}, {"protocol": "IP", "alerts": 1, "events": 1}]` | ĐẠT |
| `report.application_protocols` | `[{"protocol": "DNS", "alerts": 2, "events": 3}, {"protocol": "HTTP", "alerts": 2, "events": 2}, {"protocol": "SMTP", "alerts": 1, "events": 1}, {"protocol": "unknown", "alerts": 1, "events": 1}]` | `[{"protocol": "DNS", "alerts": 2, "events": 3}, {"protocol": "HTTP", "alerts": 2, "events": 2}, {"protocol": "SMTP", "alerts": 1, "events": 1}, {"protocol": "unknown", "alerts": 1, "events": 1}]` | ĐẠT |
| `report.timeline.bucket` | `"hour"` | `"hour"` | ĐẠT |
| `report.timeline.buckets` | `[{"start": "2026-11-15T08:00+00:00", "alerts": 2, "events": 2}, {"start": "2026-11-15T09:00+00:00", "alerts": 3, "events": 4}, {"start": "2026-11-15T11:00+00:00", "alerts": 1, "events": 1}]` | `[{"start": "2026-11-15T08:00+00:00", "alerts": 2, "events": 2}, {"start": "2026-11-15T09:00+00:00", "alerts": 3, "events": 4}, {"start": "2026-11-15T11:00+00:00", "alerts": 1, "events": 1}]` | ĐẠT |
| `queries.by_minute.timeline.bucket` | `"minute"` | `"minute"` | ĐẠT |
| `queries.by_minute.timeline.buckets` | `[{"start": "2026-11-15T09:10+00:00", "alerts": 2, "events": 3}]` | `[{"start": "2026-11-15T09:10+00:00", "alerts": 2, "events": 3}]` | ĐẠT |
| `báo cáo khớp dữ liệu trong kho` | `[]` | `[]` | ĐẠT |

## Các file

- `input.jsonl`: Detection Event đầu vào, mỗi dòng một event.
- `config.json`, `expected.json`: cấu hình của ca và các giá trị mong đợi.
- `alerts.jsonl`: nội dung kho cảnh báo sau khi chạy.
- `alert_summary.json`: số event nhận vào, tạo mới, gom, bị lọc, bị từ chối.
- `report.txt`, `report.json`: báo cáo chữ và JSON.
- `queries.json`: tham số và kết quả của các lần chạy `report.py` thêm.
- `result.json`: kết quả đối chiếu.

[Về danh sách ca của Bài tập 4](../README.md)
