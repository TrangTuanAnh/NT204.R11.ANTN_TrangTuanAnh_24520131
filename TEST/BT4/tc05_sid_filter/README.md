# TC05 - Lọc theo SID

**Kết quả mong đợi theo đề:** SID bị suppression/filter không được lưu như alert thông thường.

## Dữ liệu đầu vào

Bốn Detection Event: rule 500001, rule 500002 hai lần từ hai máy khác nhau, rule 500003. Cấu hình chặn sid 500002.

Cấu hình khác mặc định: `suppressed_sids` = [500002].

## Vì sao mong đợi như vậy

Cả hai lần khớp của 500002 bị loại dù IP nguồn khác nhau; kho chỉ có cảnh báo của 500001 và 500003. Truy vấn theo sid 500002 không trả cảnh báo nào.

## Chạy lại

Tại thư mục gốc repo (xóa file kho cũ trong `output/` nếu đã chạy trước đó):

```powershell
python main.py --detections TEST/BT4/tc05_sid_filter/input.jsonl --config TEST/BT4/tc05_sid_filter/config.json --alert-store output/tc05_alerts.db --alert-summary output/tc05_summary.json --show-alerts
python report.py --store output/tc05_alerts.db --config TEST/BT4/tc05_sid_filter/config.json
python report.py --store output/tc05_alerts.db --config TEST/BT4/tc05_sid_filter/config.json --list --sid 500002
```

## Kết quả: ĐẠT (9/9)

| Trường | Mong đợi | Quan sát được | Đối chiếu |
| --- | --- | --- | --- |
| `exit_code` | `0` | `0` | ĐẠT |
| `alert_count` | `2` | `2` | ĐẠT |
| `alerts.0.sid` | `500001` | `500001` | ĐẠT |
| `alerts.1.sid` | `500003` | `500003` | ĐẠT |
| `summary.created` | `2` | `2` | ĐẠT |
| `summary.filtered` | `2` | `2` | ĐẠT |
| `summary.filtered_by` | `{"suppressed_sid": 2}` | `{"suppressed_sid": 2}` | ĐẠT |
| `queries.suppressed_sid` | `[]` | `[]` | ĐẠT |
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
