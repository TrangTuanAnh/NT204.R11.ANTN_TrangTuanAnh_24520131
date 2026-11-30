# Report - Thống kê và báo cáo cảnh báo

Module này **chỉ đọc kho cảnh báo** do [Alert](../alert/README.md) ghi ra, không đọc gói tin, Detection Event hay chạy lại rule. Chương trình dùng là [report.py](../../report.py); tham số xem [README chung](../../README.md#tham-số-của-reportpy).

```text
kho cảnh báo → truy vấn theo khoảng thời gian → build_report (dict) → JSON
                                                                   └→ render_text → báo cáo chữ
```

## Các file

| File | Nội dung |
| --- | --- |
| `period.py` | `parse_time` đọc mốc `--from`/`--to`; `bucket_start` tìm đầu giờ hoặc đầu phút |
| `statistics.py` | `build_report`: tính toàn bộ số liệu thành một `dict` |
| `render.py` | `render_text`: dựng báo cáo chữ **từ chính `dict` đó**, nên hai bản luôn cùng số liệu |

## Chọn khoảng thời gian

- Cảnh báo thuộc báo cáo khi `first_seen` nằm trong `[--from, --to]`, tính cả hai đầu. Bỏ trống một đầu là không giới hạn đầu đó.
- Mốc `--to` ghi tới ngày (`2026-11-16`) thì gồm cả ngày đó; tới phút (`23:59`) thì gồm cả phút đó.
- Mốc không ghi múi giờ được hiểu theo `report_timezone`; thời gian trong báo cáo cũng hiển thị theo múi giờ này.
- Không có cảnh báo nào trong khoảng, hoặc kho chưa tồn tại, vẫn cho báo cáo đầy đủ các mục với số 0.

## Số liệu

Mỗi mục có hai con số: **alerts** (số cảnh báo) và **events** (tổng `count`, tức số Detection Event đã gom).

| Mục trong JSON | Nội dung |
| --- | --- |
| `period` | `from`, `to`, cảnh báo đầu và cuối, múi giờ |
| `overview` | `total_alerts`, `total_events`, `partial_alerts` |
| `severity` | Đủ bốn mức, kể cả mức bằng 0 |
| `top_sids` | Top-N rule, kèm `msg` và `classtype` |
| `top_classtypes` | Top-N loại tấn công |
| `top_source_ips`, `top_destination_ips` | Top-N địa chỉ |
| `protocols`, `application_protocols` | Mọi giao thức; không xác định thì ghi `unknown` |
| `timeline` | Số cảnh báo theo giờ hoặc phút (theo lần khớp đầu tiên); mốc không có cảnh báo thì không liệt kê |

**Xếp hạng:** nhiều cảnh báo đứng trước; bằng nhau thì nhiều event hơn đứng trước; vẫn bằng nhau thì theo giá trị khóa. Nhờ vậy cùng dữ liệu luôn cho cùng thứ tự.

[Về README chung](../../README.md)
