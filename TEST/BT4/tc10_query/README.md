# TC10 - Truy vấn cảnh báo

**Kết quả mong đợi theo đề:** Truy vấn đúng theo thời gian và ít nhất một tiêu chí khác.

## Dữ liệu đầu vào

Năm cảnh báo lúc 08:30:00, 09:00:30, 09:15:00, 09:59:59 và 10:00:00 với sid, IP và mức khác nhau; tắt gom nhóm để mỗi event là một cảnh báo.

Cấu hình khác mặc định: `aggregation_enabled` = false.

## Vì sao mong đợi như vậy

Khoảng thời gian tính cả hai đầu; mốc kết thúc ghi tới phút thì gồm cả phút đó, ghi tới ngày thì gồm cả ngày. Các tiêu chí severity, sid, IP nguồn, IP đích kết hợp được với thời gian.

## Chạy lại

Tại thư mục gốc repo (xóa file kho cũ trong `output/` nếu đã chạy trước đó):

```powershell
python main.py --detections TEST/BT4/tc10_query/input.jsonl --config TEST/BT4/tc10_query/config.json --alert-store output/tc10_alerts.db --alert-summary output/tc10_summary.json --show-alerts
python report.py --store output/tc10_alerts.db --config TEST/BT4/tc10_query/config.json
python report.py --store output/tc10_alerts.db --config TEST/BT4/tc10_query/config.json --list --from "2026-11-15 09:00" --to "2026-11-15 09:59"
python report.py --store output/tc10_alerts.db --config TEST/BT4/tc10_query/config.json --list --from "2026-11-15 09:00" --to "2026-11-15 09:59" --severity HIGH
python report.py --store output/tc10_alerts.db --config TEST/BT4/tc10_query/config.json --list --sid 1000001
python report.py --store output/tc10_alerts.db --config TEST/BT4/tc10_query/config.json --list --src-ip 10.0.0.6
python report.py --store output/tc10_alerts.db --config TEST/BT4/tc10_query/config.json --list --dst-ip 192.168.1.30 --from "2026-11-15 09:30"
python report.py --store output/tc10_alerts.db --config TEST/BT4/tc10_query/config.json --list --from "2026-11-15 09:00" --to "2026-11-15 09:00"
python report.py --store output/tc10_alerts.db --config TEST/BT4/tc10_query/config.json --list --from 2026-11-15 --to 2026-11-15
python report.py --store output/tc10_alerts.db --config TEST/BT4/tc10_query/config.json --list --from 2027-01-01
```

## Kết quả: ĐẠT (11/11)

| Trường | Mong đợi | Quan sát được | Đối chiếu |
| --- | --- | --- | --- |
| `exit_code` | `0` | `0` | ĐẠT |
| `alert_count` | `5` | `5` | ĐẠT |
| `queries.time` | `["A000002", "A000003", "A000004"]` | `["A000002", "A000003", "A000004"]` | ĐẠT |
| `queries.time_severity` | `["A000002", "A000004"]` | `["A000002", "A000004"]` | ĐẠT |
| `queries.sid` | `["A000001", "A000003"]` | `["A000001", "A000003"]` | ĐẠT |
| `queries.source` | `["A000002", "A000004"]` | `["A000002", "A000004"]` | ĐẠT |
| `queries.destination_time` | `["A000004"]` | `["A000004"]` | ĐẠT |
| `queries.one_minute` | `["A000002"]` | `["A000002"]` | ĐẠT |
| `queries.whole_day` | `["A000001", "A000002", "A000003", "A000004", "A000005"]` | `["A000001", "A000002", "A000003", "A000004", "A000005"]` | ĐẠT |
| `queries.no_data` | `[]` | `[]` | ĐẠT |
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
