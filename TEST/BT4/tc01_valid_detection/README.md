# TC01 - Detection Event hợp lệ

**Kết quả mong đợi theo đề:** Tạo Alert Object đúng các trường bắt buộc và alert_id duy nhất.

## Dữ liệu đầu vào

Hai Detection Event hợp lệ của rule 100001 từ hai máy khách khác nhau, cách nhau 0,5 giây.

Cấu hình mặc định.

## Vì sao mong đợi như vậy

Hai IP nguồn khác nhau nên khóa gom nhóm khác nhau: mỗi event thành một cảnh báo, mã tăng dần A000001, A000002. Các trường được chép đúng từ Detection Event; priority 1 đổi thành CRITICAL.

## Chạy lại

Tại thư mục gốc repo (xóa file kho cũ trong `output/` nếu đã chạy trước đó):

```powershell
python main.py --detections TEST/BT4/tc01_valid_detection/input.jsonl --config TEST/BT4/tc01_valid_detection/config.json --alert-store output/tc01_alerts.db --alert-summary output/tc01_summary.json --show-alerts
python report.py --store output/tc01_alerts.db --config TEST/BT4/tc01_valid_detection/config.json
```

## Kết quả: ĐẠT (26/26)

| Trường | Mong đợi | Quan sát được | Đối chiếu |
| --- | --- | --- | --- |
| `exit_code` | `0` | `0` | ĐẠT |
| `alert_count` | `2` | `2` | ĐẠT |
| `alert_ids` | `["A000001", "A000002"]` | `["A000001", "A000002"]` | ĐẠT |
| `summary.received` | `2` | `2` | ĐẠT |
| `summary.created` | `2` | `2` | ĐẠT |
| `summary.rejected` | `0` | `0` | ĐẠT |
| `alerts.0.status` | `"valid"` | `"valid"` | ĐẠT |
| `alerts.0.reasons` | `[]` | `[]` | ĐẠT |
| `alerts.0.timestamp` | `"2026-11-15T08:00:00.000000+00:00"` | `"2026-11-15T08:00:00.000000+00:00"` | ĐẠT |
| `alerts.0.first_seen` | `1794729600.0` | `1794729600.0` | ĐẠT |
| `alerts.0.last_seen` | `1794729600.0` | `1794729600.0` | ĐẠT |
| `alerts.0.count` | `1` | `1` | ĐẠT |
| `alerts.0.severity` | `"CRITICAL"` | `"CRITICAL"` | ĐẠT |
| `alerts.0.severity_source` | `"priority"` | `"priority"` | ĐẠT |
| `alerts.0.sid` | `100001` | `100001` | ĐẠT |
| `alerts.0.msg` | `"Directory traversal detected"` | `"Directory traversal detected"` | ĐẠT |
| `alerts.0.src_ip` | `"10.0.0.5"` | `"10.0.0.5"` | ĐẠT |
| `alerts.0.src_port` | `52133` | `52133` | ĐẠT |
| `alerts.0.dst_ip` | `"192.168.1.20"` | `"192.168.1.20"` | ĐẠT |
| `alerts.0.dst_port` | `80` | `80` | ĐẠT |
| `alerts.0.protocol` | `"TCP"` | `"TCP"` | ĐẠT |
| `alerts.0.application_protocol` | `"HTTP"` | `"HTTP"` | ĐẠT |
| `alerts.0.flow_id` | `"F-1"` | `"F-1"` | ĐẠT |
| `alerts.1.src_ip` | `"10.0.0.6"` | `"10.0.0.6"` | ĐẠT |
| `alerts.1.flow_id` | `"F-2"` | `"F-2"` | ĐẠT |
| `báo cáo khớp dữ liệu trong kho` | `[]` | `[]` | ĐẠT |

## Các file

- `input.jsonl`: Detection Event đầu vào, mỗi dòng một event.
- `config.json`, `expected.json`: cấu hình của ca và các giá trị mong đợi.
- `alerts.jsonl`: nội dung kho cảnh báo sau khi chạy.
- `alert_summary.json`: số event nhận vào, tạo mới, gom, bị lọc, bị từ chối.
- `report.txt`, `report.json`: báo cáo chữ và JSON.
- `result.json`: kết quả đối chiếu.

[Về danh sách ca của Bài tập 4](../README.md)
