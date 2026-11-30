# TC07 - Event lặp trong cửa sổ

**Kết quả mong đợi theo đề:** Được aggregate; count, first_seen, last_seen chính xác.

## Dữ liệu đầu vào

Năm Detection Event cùng sid và cùng cặp IP tại giây 0, 10, 5 (đến sai thứ tự), 59,5 và 60; mỗi lần một port nguồn khác. Cửa sổ 60 giây.

Cấu hình khác mặc định: `aggregation_window` = 60.

## Vì sao mong đợi như vậy

Mọi event nằm trong khoảng 60 giây tính cả hai đầu nên gom thành một cảnh báo count 5, first_seen ở giây 0, last_seen ở giây 60. Port và flow_id giữ của lần khớp đầu tiên.

## Chạy lại

Tại thư mục gốc repo (xóa file kho cũ trong `output/` nếu đã chạy trước đó):

```powershell
python main.py --detections TEST/BT4/tc07_inside_window/input.jsonl --config TEST/BT4/tc07_inside_window/config.json --alert-store output/tc07_alerts.db --alert-summary output/tc07_summary.json --show-alerts
python report.py --store output/tc07_alerts.db --config TEST/BT4/tc07_inside_window/config.json
```

## Kết quả: ĐẠT (13/13)

| Trường | Mong đợi | Quan sát được | Đối chiếu |
| --- | --- | --- | --- |
| `exit_code` | `0` | `0` | ĐẠT |
| `alert_count` | `1` | `1` | ĐẠT |
| `summary.created` | `1` | `1` | ĐẠT |
| `summary.aggregated` | `4` | `4` | ĐẠT |
| `alerts.0.count` | `5` | `5` | ĐẠT |
| `alerts.0.first_seen` | `1794729600.0` | `1794729600.0` | ĐẠT |
| `alerts.0.last_seen` | `1794729660.0` | `1794729660.0` | ĐẠT |
| `alerts.0.timestamp` | `"2026-11-15T08:00:00.000000+00:00"` | `"2026-11-15T08:00:00.000000+00:00"` | ĐẠT |
| `alerts.0.src_port` | `50000` | `50000` | ĐẠT |
| `alerts.0.flow_id` | `"F-A"` | `"F-A"` | ĐẠT |
| `report.overview.total_alerts` | `1` | `1` | ĐẠT |
| `report.overview.total_events` | `5` | `5` | ĐẠT |
| `báo cáo khớp dữ liệu trong kho` | `[]` | `[]` | ĐẠT |

## Các file

- `input.jsonl`: Detection Event đầu vào, mỗi dòng một event.
- `config.json`, `expected.json`: cấu hình của ca và các giá trị mong đợi.
- `alerts.jsonl`: nội dung kho cảnh báo sau khi chạy.
- `alert_summary.json`: số event nhận vào, tạo mới, gom, bị lọc, bị từ chối.
- `report.txt`, `report.json`: báo cáo chữ và JSON.
- `result.json`: kết quả đối chiếu.

[Về danh sách ca của Bài tập 4](../README.md)
