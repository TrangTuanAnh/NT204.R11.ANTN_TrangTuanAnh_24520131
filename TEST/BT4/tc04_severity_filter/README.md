# TC04 - Lọc theo severity

**Kết quả mong đợi theo đề:** Alert dưới ngưỡng/cấu hình bị loại đúng.

## Dữ liệu đầu vào

Năm Detection Event có mức CRITICAL, HIGH, MEDIUM, LOW và một event chỉ có classtype misc-activity (priority 3, mức MEDIUM). Cấu hình min_severity là HIGH.

Cấu hình khác mặc định: `min_severity` = "HIGH".

## Vì sao mong đợi như vậy

Chỉ CRITICAL và HIGH được lưu. Ba event MEDIUM, LOW, MEDIUM bị loại và được đếm theo lý do min_severity.

## Chạy lại

Tại thư mục gốc repo (xóa file kho cũ trong `output/` nếu đã chạy trước đó):

```powershell
python main.py --detections TEST/BT4/tc04_severity_filter/input.jsonl --config TEST/BT4/tc04_severity_filter/config.json --alert-store output/tc04_alerts.db --alert-summary output/tc04_summary.json --show-alerts
python report.py --store output/tc04_alerts.db --config TEST/BT4/tc04_severity_filter/config.json
```

## Kết quả: ĐẠT (12/12)

| Trường | Mong đợi | Quan sát được | Đối chiếu |
| --- | --- | --- | --- |
| `exit_code` | `0` | `0` | ĐẠT |
| `alert_count` | `2` | `2` | ĐẠT |
| `alerts.0.sid` | `400001` | `400001` | ĐẠT |
| `alerts.0.severity` | `"CRITICAL"` | `"CRITICAL"` | ĐẠT |
| `alerts.1.sid` | `400002` | `400002` | ĐẠT |
| `alerts.1.severity` | `"HIGH"` | `"HIGH"` | ĐẠT |
| `summary.created` | `2` | `2` | ĐẠT |
| `summary.filtered` | `3` | `3` | ĐẠT |
| `summary.filtered_by` | `{"min_severity": 3}` | `{"min_severity": 3}` | ĐẠT |
| `report.severity.MEDIUM.alerts` | `0` | `0` | ĐẠT |
| `report.severity.LOW.alerts` | `0` | `0` | ĐẠT |
| `báo cáo khớp dữ liệu trong kho` | `[]` | `[]` | ĐẠT |

## Các file

- `input.jsonl`: Detection Event đầu vào, mỗi dòng một event.
- `config.json`, `expected.json`: cấu hình của ca và các giá trị mong đợi.
- `alerts.jsonl`: nội dung kho cảnh báo sau khi chạy.
- `alert_summary.json`: số event nhận vào, tạo mới, gom, bị lọc, bị từ chối.
- `report.txt`, `report.json`: báo cáo chữ và JSON.
- `result.json`: kết quả đối chiếu.

[Về danh sách ca của Bài tập 4](../README.md)
