# TC03 - Event thiếu trường

**Kết quả mong đợi theo đề:** Không crash; reject/partial với trạng thái hoặc lý do rõ ràng.

## Dữ liệu đầu vào

Chín dòng: một dòng không phải JSON, một mảng JSON, thiếu sid, thiếu timestamp, src_ip sai, thiếu msg, gói TCP thiếu dst_port, sid không phải số và một event đúng ở cuối.

Cấu hình mặc định.

## Vì sao mong đợi như vậy

Thiếu hoặc sai timestamp, sid, src_ip, dst_ip thì bị từ chối kèm lý do. Thiếu msg hoặc port của TCP thì vẫn tạo cảnh báo trạng thái partial. Event đúng đứng cuối vẫn được xử lý.

## Chạy lại

Tại thư mục gốc repo (xóa file kho cũ trong `output/` nếu đã chạy trước đó):

```powershell
python main.py --detections TEST/BT4/tc03_missing_fields/input.jsonl --config TEST/BT4/tc03_missing_fields/config.json --alert-store output/tc03_alerts.db --alert-summary output/tc03_summary.json --show-alerts
python report.py --store output/tc03_alerts.db --config TEST/BT4/tc03_missing_fields/config.json
```

## Kết quả: ĐẠT (24/24)

| Trường | Mong đợi | Quan sát được | Đối chiếu |
| --- | --- | --- | --- |
| `exit_code` | `0` | `0` | ĐẠT |
| `alert_count` | `3` | `3` | ĐẠT |
| `summary.received` | `9` | `9` | ĐẠT |
| `summary.created` | `3` | `3` | ĐẠT |
| `summary.rejected` | `6` | `6` | ĐẠT |
| `summary.partial` | `2` | `2` | ĐẠT |
| `summary.rejected_events.1.reasons` | `["Dòng 2 không phải JSON object"]` | `["Dòng 2 không phải JSON object"]` | ĐẠT |
| `summary.rejected_events.2.reasons` | `["Thiếu trường sid"]` | `["Thiếu trường sid"]` | ĐẠT |
| `summary.rejected_events.3.reasons` | `["Thiếu trường timestamp"]` | `["Thiếu trường timestamp"]` | ĐẠT |
| `summary.rejected_events.4.reasons` | `["Trường src_ip không hợp lệ: '999.1.1.1'"]` | `["Trường src_ip không hợp lệ: '999.1.1.1'"]` | ĐẠT |
| `summary.rejected_events.5.input_number` | `8` | `8` | ĐẠT |
| `summary.rejected_events.5.reasons` | `["Trường sid không hợp lệ: 'abc'"]` | `["Trường sid không hợp lệ: 'abc'"]` | ĐẠT |
| `alerts.0.sid` | `300006` | `300006` | ĐẠT |
| `alerts.0.status` | `"partial"` | `"partial"` | ĐẠT |
| `alerts.0.msg` | `null` | `null` | ĐẠT |
| `alerts.0.reasons` | `["Thiếu trường msg"]` | `["Thiếu trường msg"]` | ĐẠT |
| `alerts.1.sid` | `300007` | `300007` | ĐẠT |
| `alerts.1.status` | `"partial"` | `"partial"` | ĐẠT |
| `alerts.1.dst_port` | `null` | `null` | ĐẠT |
| `alerts.1.reasons` | `["Thiếu trường dst_port"]` | `["Thiếu trường dst_port"]` | ĐẠT |
| `alerts.2.sid` | `300009` | `300009` | ĐẠT |
| `alerts.2.status` | `"valid"` | `"valid"` | ĐẠT |
| `report.overview.partial_alerts` | `2` | `2` | ĐẠT |
| `báo cáo khớp dữ liệu trong kho` | `[]` | `[]` | ĐẠT |

## Các file

- `input.jsonl`: Detection Event đầu vào, mỗi dòng một event.
- `config.json`, `expected.json`: cấu hình của ca và các giá trị mong đợi.
- `alerts.jsonl`: nội dung kho cảnh báo sau khi chạy.
- `alert_summary.json`: số event nhận vào, tạo mới, gom, bị lọc, bị từ chối.
- `report.txt`, `report.json`: báo cáo chữ và JSON.
- `result.json`: kết quả đối chiếu.

[Về danh sách ca của Bài tập 4](../README.md)
