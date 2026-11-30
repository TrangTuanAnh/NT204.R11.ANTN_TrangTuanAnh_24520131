# TC12 - Top SID và Top IP

**Kết quả mong đợi theo đề:** Xếp hạng Top-N SID và source/destination IP đúng.

## Dữ liệu đầu vào

21 Detection Event của bốn rule, gom thành 8 cảnh báo; rule 1200004 có nhiều event nhất (10) nhưng chỉ một cảnh báo. report_top_n là 3.

Cấu hình khác mặc định: `report_top_n` = 3.

## Vì sao mong đợi như vậy

Xếp theo số cảnh báo, bằng nhau thì theo số event, vẫn bằng nhau thì theo giá trị khóa. Vì vậy 1200001 (3 cảnh báo) đứng đầu, 1200002 (2 cảnh báo, 6 event) trước 1200003 (2 cảnh báo, 2 event). IP đích .30 và .40 bằng nhau cả hai số nên .30 đứng trước.

## Chạy lại

Tại thư mục gốc repo (xóa file kho cũ trong `output/` nếu đã chạy trước đó):

```powershell
python main.py --detections TEST/BT4/tc12_top_n/input.jsonl --config TEST/BT4/tc12_top_n/config.json --alert-store output/tc12_alerts.db --alert-summary output/tc12_summary.json --show-alerts
python report.py --store output/tc12_alerts.db --config TEST/BT4/tc12_top_n/config.json
```

## Kết quả: ĐẠT (10/10)

| Trường | Mong đợi | Quan sát được | Đối chiếu |
| --- | --- | --- | --- |
| `exit_code` | `0` | `0` | ĐẠT |
| `alert_count` | `8` | `8` | ĐẠT |
| `report.overview.total_alerts` | `8` | `8` | ĐẠT |
| `report.overview.total_events` | `21` | `21` | ĐẠT |
| `report.top_sids` | `[{"sid": 1200001, "alerts": 3, "events": 3, "msg": "Directory traversal detected", "classtype": "web-application-attack"}, {"sid": 1200002, "alerts": 2, "events": 6, "msg": "Directory traversal detected", "classtype": "attempted-recon"}, {"sid": 1200003, "alerts": 2, "events": 2, "msg": "Directory traversal detected", "classtype": "attempted-recon"}]` | `[{"sid": 1200001, "alerts": 3, "events": 3, "msg": "Directory traversal detected", "classtype": "web-application-attack"}, {"sid": 1200002, "alerts": 2, "events": 6, "msg": "Directory traversal detected", "classtype": "attempted-recon"}, {"sid": 1200003, "alerts": 2, "events": 2, "msg": "Directory traversal detected", "classtype": "attempted-recon"}]` | ĐẠT |
| `report.top_classtypes` | `[{"classtype": "attempted-recon", "alerts": 4, "events": 8}, {"classtype": "web-application-attack", "alerts": 3, "events": 3}, {"classtype": "trojan-activity", "alerts": 1, "events": 10}]` | `[{"classtype": "attempted-recon", "alerts": 4, "events": 8}, {"classtype": "web-application-attack", "alerts": 3, "events": 3}, {"classtype": "trojan-activity", "alerts": 1, "events": 10}]` | ĐẠT |
| `report.top_source_ips` | `[{"ip": "10.0.0.5", "alerts": 3, "events": 3}, {"ip": "10.0.0.6", "alerts": 2, "events": 2}, {"ip": "10.0.0.9", "alerts": 1, "events": 10}]` | `[{"ip": "10.0.0.5", "alerts": 3, "events": 3}, {"ip": "10.0.0.6", "alerts": 2, "events": 2}, {"ip": "10.0.0.9", "alerts": 1, "events": 10}]` | ĐẠT |
| `report.top_destination_ips` | `[{"ip": "192.168.1.20", "alerts": 5, "events": 9}, {"ip": "192.168.1.50", "alerts": 1, "events": 10}, {"ip": "192.168.1.30", "alerts": 1, "events": 1}]` | `[{"ip": "192.168.1.20", "alerts": 5, "events": 9}, {"ip": "192.168.1.50", "alerts": 1, "events": 10}, {"ip": "192.168.1.30", "alerts": 1, "events": 1}]` | ĐẠT |
| `dòng trong report.txt` | `"Top SID: 1200001 (3) \| Top source: 10.0.0.5 (3) \| Top destination: 192.168.1.20 (5)"` | `"Top SID: 1200001 (3) \| Top source: 10.0.0.5 (3) \| Top destination: 192.168.1.20 (5)"` | ĐẠT |
| `báo cáo khớp dữ liệu trong kho` | `[]` | `[]` | ĐẠT |

## Các file

- `input.jsonl`: Detection Event đầu vào, mỗi dòng một event.
- `config.json`, `expected.json`: cấu hình của ca và các giá trị mong đợi.
- `alerts.jsonl`: nội dung kho cảnh báo sau khi chạy.
- `alert_summary.json`: số event nhận vào, tạo mới, gom, bị lọc, bị từ chối.
- `report.txt`, `report.json`: báo cáo chữ và JSON.
- `result.json`: kết quả đối chiếu.

[Về danh sách ca của Bài tập 4](../README.md)
