# TC14 - Xuất báo cáo

**Kết quả mong đợi theo đề:** Sinh được human-readable + JSON và số liệu nhất quán.

## Dữ liệu đầu vào

Năm Detection Event trong ba ngày; báo cáo cho khoảng "2026-11-15 00:00" đến "2026-11-16 23:59" theo múi giờ +07:00.

Cấu hình khác mặc định: `report_timezone` = "+07:00".

## Vì sao mong đợi như vậy

Cảnh báo ngày 17 nằm ngoài khoảng nên không tính: còn 3 cảnh báo, 4 event. Báo cáo chữ được dựng từ cùng dữ liệu với bản JSON nên mọi con số trùng nhau; thời gian hiển thị theo +07:00.

## Chạy lại

Tại thư mục gốc repo (xóa file kho cũ trong `output/` nếu đã chạy trước đó):

```powershell
python main.py --detections TEST/BT4/tc14_report_output/input.jsonl --config TEST/BT4/tc14_report_output/config.json --alert-store output/tc14_alerts.db --alert-summary output/tc14_summary.json --show-alerts
python report.py --store output/tc14_alerts.db --config TEST/BT4/tc14_report_output/config.json --from "2026-11-15 00:00" --to "2026-11-16 23:59"
```

## Kết quả: ĐẠT (15/15)

| Trường | Mong đợi | Quan sát được | Đối chiếu |
| --- | --- | --- | --- |
| `exit_code` | `0` | `0` | ĐẠT |
| `alert_count` | `4` | `4` | ĐẠT |
| `report.title` | `"IDS SECURITY REPORT"` | `"IDS SECURITY REPORT"` | ĐẠT |
| `report.period.from` | `"2026-11-15T00:00:00.000000+07:00"` | `"2026-11-15T00:00:00.000000+07:00"` | ĐẠT |
| `report.period.to` | `"2026-11-16T23:59:59.999999+07:00"` | `"2026-11-16T23:59:59.999999+07:00"` | ĐẠT |
| `report.period.timezone` | `"+07:00"` | `"+07:00"` | ĐẠT |
| `report.overview` | `{"total_alerts": 3, "total_events": 4, "partial_alerts": 0}` | `{"total_alerts": 3, "total_events": 4, "partial_alerts": 0}` | ĐẠT |
| `report.timeline.buckets.0.start` | `"2026-11-15T15:00+07:00"` | `"2026-11-15T15:00+07:00"` | ĐẠT |
| `report.timeline.buckets.2.start` | `"2026-11-16T15:00+07:00"` | `"2026-11-16T15:00+07:00"` | ĐẠT |
| `dòng trong report.txt` | `"IDS SECURITY REPORT"` | `"IDS SECURITY REPORT"` | ĐẠT |
| `dòng trong report.txt` | `"Period: 2026-11-15 00:00:00 -> 2026-11-16 23:59:59 (+07:00)"` | `"Period: 2026-11-15 00:00:00 -> 2026-11-16 23:59:59 (+07:00)"` | ĐẠT |
| `dòng trong report.txt` | `"Total alerts: 3 \| Critical: 1 \| High: 1 \| Medium: 1 \| Low: 0"` | `"Total alerts: 3 \| Critical: 1 \| High: 1 \| Medium: 1 \| Low: 0"` | ĐẠT |
| `dòng trong report.txt` | `"Total events: 4 \| Partial alerts: 0"` | `"Total events: 4 \| Partial alerts: 0"` | ĐẠT |
| `dòng trong report.txt` | `"Top SID: 1400001 (1) \| Top source: 10.0.0.5 (2) \| Top destination: 192.168.1.20 (3)"` | `"Top SID: 1400001 (1) \| Top source: 10.0.0.5 (2) \| Top destination: 192.168.1.20 (3)"` | ĐẠT |
| `báo cáo khớp dữ liệu trong kho` | `[]` | `[]` | ĐẠT |

## Các file

- `input.jsonl`: Detection Event đầu vào, mỗi dòng một event.
- `config.json`, `expected.json`: cấu hình của ca và các giá trị mong đợi.
- `alerts.jsonl`: nội dung kho cảnh báo sau khi chạy.
- `alert_summary.json`: số event nhận vào, tạo mới, gom, bị lọc, bị từ chối.
- `report.txt`, `report.json`: báo cáo chữ và JSON.
- `result.json`: kết quả đối chiếu.

[Về danh sách ca của Bài tập 4](../README.md)
