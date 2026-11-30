# TC06 - Hai event khác nhau

**Kết quả mong đợi theo đề:** Tạo hai alert/nhóm độc lập.

## Dữ liệu đầu vào

Bốn Detection Event trong cùng một giây: event gốc, và ba event khác nó đúng một thành phần của khóa (sid, IP nguồn, IP đích).

Cấu hình mặc định.

## Vì sao mong đợi như vậy

Khóa gom nhóm là (sid, src_ip, dst_ip), nên khác bất kỳ thành phần nào thì không được gom: bốn cảnh báo, mỗi cảnh báo count 1.

## Chạy lại

Tại thư mục gốc repo (xóa file kho cũ trong `output/` nếu đã chạy trước đó):

```powershell
python main.py --detections TEST/BT4/tc06_different_events/input.jsonl --config TEST/BT4/tc06_different_events/config.json --alert-store output/tc06_alerts.db --alert-summary output/tc06_summary.json --show-alerts
python report.py --store output/tc06_alerts.db --config TEST/BT4/tc06_different_events/config.json
```

## Kết quả: ĐẠT (12/12)

| Trường | Mong đợi | Quan sát được | Đối chiếu |
| --- | --- | --- | --- |
| `exit_code` | `0` | `0` | ĐẠT |
| `alert_count` | `4` | `4` | ĐẠT |
| `summary.created` | `4` | `4` | ĐẠT |
| `summary.aggregated` | `0` | `0` | ĐẠT |
| `alerts.0.count` | `1` | `1` | ĐẠT |
| `alerts.1.count` | `1` | `1` | ĐẠT |
| `alerts.2.count` | `1` | `1` | ĐẠT |
| `alerts.3.count` | `1` | `1` | ĐẠT |
| `alerts.1.sid` | `600002` | `600002` | ĐẠT |
| `alerts.2.src_ip` | `"10.0.0.6"` | `"10.0.0.6"` | ĐẠT |
| `alerts.3.dst_ip` | `"192.168.1.30"` | `"192.168.1.30"` | ĐẠT |
| `báo cáo khớp dữ liệu trong kho` | `[]` | `[]` | ĐẠT |

## Các file

- `input.jsonl`: Detection Event đầu vào, mỗi dòng một event.
- `config.json`, `expected.json`: cấu hình của ca và các giá trị mong đợi.
- `alerts.jsonl`: nội dung kho cảnh báo sau khi chạy.
- `alert_summary.json`: số event nhận vào, tạo mới, gom, bị lọc, bị từ chối.
- `report.txt`, `report.json`: báo cáo chữ và JSON.
- `result.json`: kết quả đối chiếu.

[Về danh sách ca của Bài tập 4](../README.md)
