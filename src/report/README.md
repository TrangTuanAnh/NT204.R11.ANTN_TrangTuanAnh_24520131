# Report

Module này thống kê các cảnh báo đã lưu trong kho của [Alert](../alert/README.md). Nó chỉ đọc kho, không sửa dữ liệu. Người dùng chạy qua [report.py](../../report.py) ở thư mục gốc.

| File | Công dụng |
| --- | --- |
| `period.py` | Đọc mốc thời gian người dùng nhập, chia thời gian theo giờ hoặc phút |
| `statistics.py` | `build_report` tính toàn bộ số liệu |
| `render.py` | `render_text` trình bày số liệu dạng chữ |

Báo cáo chữ và báo cáo JSON đều lấy từ kết quả của `build_report`, nên số liệu của hai bản luôn giống nhau.

## Khoảng thời gian

`--from` và `--to` chọn các cảnh báo có `first_seen` nằm trong khoảng, tính cả hai đầu. Có thể bỏ trống một hoặc cả hai. Thời gian được nhập theo một trong các dạng sau:

```text
2026-11-15
2026-11-15 08:30
2026-11-15 08:30:15
2026-11-15T08:30:15+07:00
1794706200
```

Mốc `--to` tính hết đơn vị đã ghi: `--to 2026-11-16` gồm trọn ngày 16. Thời gian không ghi múi giờ được hiểu theo `report_timezone`.

Cảnh báo gộp nhiều lần khớp được xếp theo lần khớp đầu tiên, kể cả khi các lần sau nằm ngoài khoảng đã chọn.

## Nội dung báo cáo

Mỗi dòng thống kê có hai số: `alerts` là số cảnh báo, `events` là tổng số lần khớp đã gộp trong các cảnh báo đó.

| Mục | Nội dung |
| --- | --- |
| `period` | Khoảng thời gian, cảnh báo đầu và cuối, múi giờ |
| `overview` | Tổng số cảnh báo, tổng số lần khớp, số cảnh báo `partial` |
| `severity` | Số lượng theo bốn mức nghiêm trọng |
| `top_sids`, `top_classtypes` | Rule và loại tấn công xuất hiện nhiều nhất |
| `top_source_ips`, `top_destination_ips` | Địa chỉ xuất hiện nhiều nhất |
| `protocols`, `application_protocols` | Số lượng theo giao thức |
| `timeline` | Số lượng theo giờ hoặc phút |

Các bảng xếp hạng sắp theo số cảnh báo, rồi đến số lần khớp. Nếu vẫn bằng nhau thì sắp theo giá trị, để chạy lại luôn cho cùng thứ tự.

Kho rỗng hoặc không có cảnh báo trong khoảng đã chọn vẫn cho báo cáo đầy đủ các mục với giá trị 0.

## Liệt kê cảnh báo

Với `--list`, chương trình in từng cảnh báo thay cho bảng thống kê. Có thể lọc bằng `--severity`, `--sid`, `--src-ip` và `--dst-ip`.

[Về trang chính](../../README.md)
