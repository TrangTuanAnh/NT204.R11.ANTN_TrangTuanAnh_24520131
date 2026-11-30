# TC09 - Lưu và đọc lại

**Kết quả mong đợi theo đề:** Lưu và đọc lại alert không mất trường bắt buộc.

## Dữ liệu đầu vào

Ba Detection Event: một event có msg tiếng Việt; một gói DNS/UDP từ địa chỉ IPv6, không có priority và flow_id; một event thiếu msg. Chạy main.py hai lần vào cùng một kho, làm với cả SQLite và JSON Lines.

Cấu hình mặc định.

## Vì sao mong đợi như vậy

Đọc lại từ kho giữ nguyên mọi trường, gồm chữ tiếng Việt, địa chỉ IPv6, giá trị null và danh sách lý do. Lần chạy thứ hai nối tiếp mã (A000004 trở đi), không trùng mã cũ. Hai loại kho cho cùng dữ liệu.

## Chạy lại

Tại thư mục gốc repo (xóa file kho cũ trong `output/` nếu đã chạy trước đó):

```powershell
python main.py --detections TEST/BT4/tc09_repository/input.jsonl --config TEST/BT4/tc09_repository/config.json --alert-store output/tc09_alerts.db --alert-summary output/tc09_summary.json --show-alerts
python main.py --detections TEST/BT4/tc09_repository/input.jsonl --config TEST/BT4/tc09_repository/config.json --alert-store output/tc09_alerts.db --alert-summary output/tc09_summary.json --show-alerts
python main.py --detections TEST/BT4/tc09_repository/input.jsonl --config TEST/BT4/tc09_repository/config.json --alert-store output/tc09_alerts.jsonl --alert-summary output/tc09_summary.json --show-alerts
python main.py --detections TEST/BT4/tc09_repository/input.jsonl --config TEST/BT4/tc09_repository/config.json --alert-store output/tc09_alerts.jsonl --alert-summary output/tc09_summary.json --show-alerts
python report.py --store output/tc09_alerts.db --config TEST/BT4/tc09_repository/config.json
```

## Kết quả: ĐẠT (24/24)

| Trường | Mong đợi | Quan sát được | Đối chiếu |
| --- | --- | --- | --- |
| `exit_code` | `0` | `0` | ĐẠT |
| `alert_count` | `6` | `6` | ĐẠT |
| `same_across_storages` | `true` | `true` | ĐẠT |
| `alert_ids` | `["A000001", "A000004", "A000002", "A000005", "A000003", "A000006"]` | `["A000001", "A000004", "A000002", "A000005", "A000003", "A000006"]` | ĐẠT |
| `alerts.0.msg` | `"Phát hiện duyệt thư mục"` | `"Phát hiện duyệt thư mục"` | ĐẠT |
| `alerts.0.rev` | `1` | `1` | ĐẠT |
| `alerts.0.priority` | `1` | `1` | ĐẠT |
| `alerts.0.classtype` | `"web-application-attack"` | `"web-application-attack"` | ĐẠT |
| `alerts.0.flow_id` | `"F-1"` | `"F-1"` | ĐẠT |
| `alerts.2.src_ip` | `"2001:db8::5"` | `"2001:db8::5"` | ĐẠT |
| `alerts.2.dst_ip` | `"2001:db8::53"` | `"2001:db8::53"` | ĐẠT |
| `alerts.2.protocol` | `"UDP"` | `"UDP"` | ĐẠT |
| `alerts.2.dst_port` | `53` | `53` | ĐẠT |
| `alerts.2.application_protocol` | `"DNS"` | `"DNS"` | ĐẠT |
| `alerts.2.priority` | `null` | `null` | ĐẠT |
| `alerts.2.severity` | `"HIGH"` | `"HIGH"` | ĐẠT |
| `alerts.2.severity_source` | `"classtype"` | `"classtype"` | ĐẠT |
| `alerts.2.flow_id` | `null` | `null` | ĐẠT |
| `alerts.4.status` | `"partial"` | `"partial"` | ĐẠT |
| `alerts.4.reasons` | `["Thiếu trường msg"]` | `["Thiếu trường msg"]` | ĐẠT |
| `alerts.4.msg` | `null` | `null` | ĐẠT |
| `alerts.1.alert_id` | `"A000004"` | `"A000004"` | ĐẠT |
| `alerts.1.msg` | `"Phát hiện duyệt thư mục"` | `"Phát hiện duyệt thư mục"` | ĐẠT |
| `báo cáo khớp dữ liệu trong kho` | `[]` | `[]` | ĐẠT |

## Các file

- `input.jsonl`: Detection Event đầu vào, mỗi dòng một event.
- `config.json`, `expected.json`: cấu hình của ca và các giá trị mong đợi.
- `alerts.jsonl`: nội dung kho cảnh báo sau khi chạy.
- `alert_summary.json`: số event nhận vào, tạo mới, gom, bị lọc, bị từ chối.
- `report.txt`, `report.json`: báo cáo chữ và JSON.
- `result.json`: kết quả đối chiếu.

[Về danh sách ca của Bài tập 4](../README.md)
