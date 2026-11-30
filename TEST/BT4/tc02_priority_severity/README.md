# TC02 - Priority sang severity

**Kết quả mong đợi theo đề:** Ánh xạ đúng mức severity theo cấu hình.

## Dữ liệu đầu vào

Chín Detection Event của chín rule: priority 1, 2, 3, 4, 9; ba rule không có priority (classtype attempted-recon, classtype company-policy do cấu hình thêm, không có classtype); một rule có cả priority 2 và classtype misc-activity.

Cấu hình khác mặc định: `severity_by_priority` = {"3": "HIGH"}, `default_severity` = "MEDIUM", `classtype_priority` = {"company-policy": 1}.

## Vì sao mong đợi như vậy

Cấu hình đổi priority 3 thành HIGH, mức mặc định thành MEDIUM và thêm classtype company-policy có priority 1. Có priority thì dùng priority (9 không có trong bảng nên dùng mức mặc định); không có priority thì tra classtype (attempted-recon là priority 2 theo bảng của Snort).

## Chạy lại

Tại thư mục gốc repo (xóa file kho cũ trong `output/` nếu đã chạy trước đó):

```powershell
python main.py --detections TEST/BT4/tc02_priority_severity/input.jsonl --config TEST/BT4/tc02_priority_severity/config.json --alert-store output/tc02_alerts.db --alert-summary output/tc02_summary.json --show-alerts
python report.py --store output/tc02_alerts.db --config TEST/BT4/tc02_priority_severity/config.json
```

## Kết quả: ĐẠT (21/21)

| Trường | Mong đợi | Quan sát được | Đối chiếu |
| --- | --- | --- | --- |
| `exit_code` | `0` | `0` | ĐẠT |
| `alert_count` | `9` | `9` | ĐẠT |
| `alerts.0.severity` | `"CRITICAL"` | `"CRITICAL"` | ĐẠT |
| `alerts.0.severity_source` | `"priority"` | `"priority"` | ĐẠT |
| `alerts.1.severity` | `"HIGH"` | `"HIGH"` | ĐẠT |
| `alerts.1.severity_source` | `"priority"` | `"priority"` | ĐẠT |
| `alerts.2.severity` | `"HIGH"` | `"HIGH"` | ĐẠT |
| `alerts.2.severity_source` | `"priority"` | `"priority"` | ĐẠT |
| `alerts.3.severity` | `"LOW"` | `"LOW"` | ĐẠT |
| `alerts.3.severity_source` | `"priority"` | `"priority"` | ĐẠT |
| `alerts.4.severity` | `"MEDIUM"` | `"MEDIUM"` | ĐẠT |
| `alerts.4.severity_source` | `"default"` | `"default"` | ĐẠT |
| `alerts.5.severity` | `"HIGH"` | `"HIGH"` | ĐẠT |
| `alerts.5.severity_source` | `"classtype"` | `"classtype"` | ĐẠT |
| `alerts.6.severity` | `"CRITICAL"` | `"CRITICAL"` | ĐẠT |
| `alerts.6.severity_source` | `"classtype"` | `"classtype"` | ĐẠT |
| `alerts.7.severity` | `"MEDIUM"` | `"MEDIUM"` | ĐẠT |
| `alerts.7.severity_source` | `"default"` | `"default"` | ĐẠT |
| `alerts.8.severity` | `"HIGH"` | `"HIGH"` | ĐẠT |
| `alerts.8.severity_source` | `"priority"` | `"priority"` | ĐẠT |
| `báo cáo khớp dữ liệu trong kho` | `[]` | `[]` | ĐẠT |

## Các file

- `input.jsonl`: Detection Event đầu vào, mỗi dòng một event.
- `config.json`, `expected.json`: cấu hình của ca và các giá trị mong đợi.
- `alerts.jsonl`: nội dung kho cảnh báo sau khi chạy.
- `alert_summary.json`: số event nhận vào, tạo mới, gom, bị lọc, bị từ chối.
- `report.txt`, `report.json`: báo cáo chữ và JSON.
- `result.json`: kết quả đối chiếu.

[Về danh sách ca của Bài tập 4](../README.md)
