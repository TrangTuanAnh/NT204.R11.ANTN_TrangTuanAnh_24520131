# TC11 - Thống kê severity

**Kết quả mong đợi theo đề:** Tổng và phân bố severity đúng dữ liệu mẫu.

## Dữ liệu đầu vào

Mười Detection Event: bốn CRITICAL (ba lần lặp gom thành một), bốn HIGH (một lần lặp), một MEDIUM lúc 08:00 và một LOW lúc 10:00.

Cấu hình mặc định.

## Vì sao mong đợi như vậy

Sau khi gom còn 7 cảnh báo mang 10 event: CRITICAL 2 cảnh báo/4 event, HIGH 3/4, MEDIUM 1/1, LOW 1/1. Báo cáo cho khoảng 08:00-08:59 không tính cảnh báo LOW lúc 10:00.

## Chạy lại

Tại thư mục gốc repo (xóa file kho cũ trong `output/` nếu đã chạy trước đó):

```powershell
python main.py --detections TEST/BT4/tc11_severity_statistics/input.jsonl --config TEST/BT4/tc11_severity_statistics/config.json --alert-store output/tc11_alerts.db --alert-summary output/tc11_summary.json --show-alerts
python report.py --store output/tc11_alerts.db --config TEST/BT4/tc11_severity_statistics/config.json
python report.py --store output/tc11_alerts.db --config TEST/BT4/tc11_severity_statistics/config.json --from "2026-11-15 08:00" --to "2026-11-15 08:59"
```

## Kết quả: ĐẠT (11/11)

| Trường | Mong đợi | Quan sát được | Đối chiếu |
| --- | --- | --- | --- |
| `exit_code` | `0` | `0` | ĐẠT |
| `alert_count` | `7` | `7` | ĐẠT |
| `report.overview.total_alerts` | `7` | `7` | ĐẠT |
| `report.overview.total_events` | `10` | `10` | ĐẠT |
| `report.severity` | `{"CRITICAL": {"alerts": 2, "events": 4}, "HIGH": {"alerts": 3, "events": 4}, "MEDIUM": {"alerts": 1, "events": 1}, "LOW": {"alerts": 1, "events": 1}}` | `{"CRITICAL": {"alerts": 2, "events": 4}, "HIGH": {"alerts": 3, "events": 4}, "MEDIUM": {"alerts": 1, "events": 1}, "LOW": {"alerts": 1, "events": 1}}` | ĐẠT |
| `queries.first_hour.overview.total_alerts` | `6` | `6` | ĐẠT |
| `queries.first_hour.overview.total_events` | `9` | `9` | ĐẠT |
| `queries.first_hour.severity.LOW` | `{"alerts": 0, "events": 0}` | `{"alerts": 0, "events": 0}` | ĐẠT |
| `dòng trong report.txt` | `"Total alerts: 7 \| Critical: 2 \| High: 3 \| Medium: 1 \| Low: 1"` | `"Total alerts: 7 \| Critical: 2 \| High: 3 \| Medium: 1 \| Low: 1"` | ĐẠT |
| `dòng trong report.txt` | `"Total events: 10 \| Partial alerts: 0"` | `"Total events: 10 \| Partial alerts: 0"` | ĐẠT |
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
