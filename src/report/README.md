# Report - Thống kê và xuất báo cáo cảnh báo

Module Report chỉ đọc dữ liệu từ kho cảnh báo do [Alert](../alert/README.md) tạo ra (không đọc gói tin và không ghi sửa kho). Giao diện dòng lệnh chính nằm ở [report.py](../../report.py).

```text
kho cảnh báo -> truy vấn theo thời gian -> build_report (dict) -> JSON (--json)
                                                               -> render_text (chuỗi / --text)
```

## Các file

| File | Vai trò |
| --- | --- |
| `period.py` | `parse_time` đọc mốc `--from`/`--to`; `bucket_start` gom mốc thời gian theo giờ hoặc phút |
| `statistics.py` | `build_report` tổng hợp toàn bộ bảng số liệu thành `dict` |
| `render.py` | `render_text` trình bày báo cáo dạng chữ từ đúng `dict` của `build_report` |

## Chọn khoảng thời gian và bộ lọc

- Lọc các cảnh báo có `first_seen` nằm trong `[--from, --to]` (tính cả hai đầu). Có thể bỏ trống một đầu hoặc cả hai đầu.
- Hỗ trợ nhập mốc thời gian dạng số giây Unix, `"YYYY-MM-DD"`, `"YYYY-MM-DD HH:MM"`, `"YYYY-MM-DD HH:MM:SS"` hoặc ISO 8601 có múi giờ (hỗ trợ cả `T`/`t` và `Z`/`z`). Với mốc `--to`, nếu chỉ ghi tới ngày hoặc tới phút thì tính tới micro giây cuối cùng của ngày/phút đó.
- Thời gian không ghi múi giờ được hiểu theo `report_timezone` và toàn bộ mốc hiển thị trên báo cáo đều quy đổi theo múi giờ này.
- Khi dùng `report.py --list`, có thể lọc thêm theo `--severity`, `--sid`, `--src-ip` và `--dst-ip`.
- Nếu kho chưa tồn tại hoặc không có cảnh báo trong khoảng thời gian chọn, hệ thống vẫn xuất báo cáo đầy đủ cấu trúc với các bộ đếm bằng `0`.

## Cấu trúc số liệu báo cáo

Mỗi dòng thống kê đều gồm số cảnh báo (`alerts`) và tổng số lần khớp gốc đã gom (`events`):

| Mục | Nội dung |
| --- | --- |
| `period` | `from`, `to`, `first_alert`, `last_alert`, `timezone` |
| `overview` | `total_alerts`, `total_events`, `partial_alerts` |
| `severity` | Đủ 4 mức `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` |
| `top_sids` | Top-N rule nhiều cảnh báo nhất (kèm `msg`, `classtype`) |
| `top_classtypes` | Top-N classtype |
| `top_source_ips`, `top_destination_ips` | Top-N IP nguồn và IP đích |
| `protocols`, `application_protocols` | Thống kê theo giao thức (giá trị thiếu ghi là `unknown`) |
| `timeline` | Thống kê theo từng mốc `hour` hoặc `minute` (chỉ liệt kê mốc có cảnh báo) |

Quy tắc xếp hạng Top-N: giảm dần theo `alerts`, nếu bằng nhau thì giảm dần theo `events`, nếu vẫn bằng nhau thì tăng dần theo giá trị khóa để kết quả luôn ổn định.

[Quay lại kiến trúc chung](../../README.md)
