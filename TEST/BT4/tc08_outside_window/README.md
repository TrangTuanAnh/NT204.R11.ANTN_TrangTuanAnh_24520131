# TC08 - Event ngoài cửa sổ

**Kết quả mong đợi theo đề:** Tạo alert/nhóm mới.

## Dữ liệu đầu vào

Năm Detection Event cùng sid và cùng cặp IP tại giây 0, 30, 61, 100 và 130. Cửa sổ 60 giây.

Cấu hình khác mặc định: `aggregation_window` = 60.

## Vì sao mong đợi như vậy

Giây 61 cách lần đầu hơn 60 giây nên mở nhóm mới; giây 100 thuộc nhóm bắt đầu ở 61; giây 130 cách 61 là 69 giây nên mở nhóm thứ ba. Cửa sổ tính từ lần khớp đầu của nhóm nên khớp liên tục không kéo dài một nhóm mãi.

## Chạy lại

Tại thư mục gốc repo (xóa file kho cũ trong `output/` nếu đã chạy trước đó):

```powershell
python main.py --detections TEST/BT4/tc08_outside_window/input.jsonl --config TEST/BT4/tc08_outside_window/config.json --alert-store output/tc08_alerts.db --alert-summary output/tc08_summary.json --show-alerts
python report.py --store output/tc08_alerts.db --config TEST/BT4/tc08_outside_window/config.json
```

## Kết quả: ĐẠT (15/15)

| Trường | Mong đợi | Quan sát được | Đối chiếu |
| --- | --- | --- | --- |
| `exit_code` | `0` | `0` | ĐẠT |
| `alert_count` | `3` | `3` | ĐẠT |
| `alert_ids` | `["A000001", "A000002", "A000003"]` | `["A000001", "A000002", "A000003"]` | ĐẠT |
| `alerts.0.count` | `2` | `2` | ĐẠT |
| `alerts.0.first_seen` | `1794729600.0` | `1794729600.0` | ĐẠT |
| `alerts.0.last_seen` | `1794729630.0` | `1794729630.0` | ĐẠT |
| `alerts.1.count` | `2` | `2` | ĐẠT |
| `alerts.1.first_seen` | `1794729661.0` | `1794729661.0` | ĐẠT |
| `alerts.1.last_seen` | `1794729700.0` | `1794729700.0` | ĐẠT |
| `alerts.2.count` | `1` | `1` | ĐẠT |
| `alerts.2.first_seen` | `1794729730.0` | `1794729730.0` | ĐẠT |
| `alerts.2.last_seen` | `1794729730.0` | `1794729730.0` | ĐẠT |
| `summary.created` | `3` | `3` | ĐẠT |
| `summary.aggregated` | `2` | `2` | ĐẠT |
| `báo cáo khớp dữ liệu trong kho` | `[]` | `[]` | ĐẠT |

## Các file

- `input.jsonl`: Detection Event đầu vào, mỗi dòng một event.
- `config.json`, `expected.json`: cấu hình của ca và các giá trị mong đợi.
- `alerts.jsonl`: nội dung kho cảnh báo sau khi chạy.
- `alert_summary.json`: số event nhận vào, tạo mới, gom, bị lọc, bị từ chối.
- `report.txt`, `report.json`: báo cáo chữ và JSON.
- `result.json`: kết quả đối chiếu.

[Về danh sách ca của Bài tập 4](../README.md)
