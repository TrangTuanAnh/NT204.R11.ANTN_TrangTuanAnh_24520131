# Kiểm thử mở rộng

Thư mục này chứa các kiểm thử ngoài những ca mà đề bài yêu cầu.

| Thư mục | Nội dung |
| --- | --- |
| [mixed_traffic](mixed_traffic/README.md) | Hai bộ lưu lượng khoảng 2.000 gói, nhiều kết nối xen kẽ, có quét cổng, SYN flood và tấn công web |
| [alert_report_traffic](alert_report_traffic/README.md) | Chạy từ gói tin đến báo cáo trên một trong hai bộ trên |
| [snort_community_rules](snort_community_rules/README.md) | Nạp bộ rule cộng đồng của Snort (ca B1 của Bài tập 3) |
| [live_capture](live_capture/README.md) | Bắt gói trên card Wi-Fi thật, chạy thủ công |
| [modules](modules) | 775 bài kiểm thử cho từng module |

```powershell
python -m pytest TEST/extra                # toàn bộ phần mở rộng
python -m pytest TEST/extra/modules/flow   # riêng một module
```

## Kiểm thử từng module

Các bài này dùng dữ liệu tạo trong bộ nhớ hoặc gói tin tổng hợp, không gửi gói ra mạng.

| Module | Nội dung kiểm tra | Số bài |
| --- | --- | ---: |
| capture | Đọc file JSON Lines, bắt gói trực tiếp với bộ bắt gói giả lập | 12 |
| parser | Tách dữ liệu, HTTP, DNS, SMTP | 11 |
| decoder | URI, form, HTML, thư điện tử, bảng mã, giới hạn kích thước | 37 |
| preprocessor | Trường hợp lệ và không hợp lệ, chuẩn hóa, phân loại event | 74 |
| flow | Ghép hai chiều, trạng thái TCP, hết hạn, bảng đầy, gói sai thứ tự | 33 |
| rules | Đọc file, kiểm tra cú pháp, chỉ mục, báo cáo nạp rule | 180 |
| detection | Từng điều kiện của rule, tìm chuỗi, tạo Detection Event | 123 |
| pipeline | Kết hợp các bước, xử lý lỗi, dòng lệnh `main.py` | 71 |
| alert | Kiểm tra đầu vào, mức nghiêm trọng, lọc, gộp, lưu trữ | 183 |
| report | Khoảng thời gian, số liệu, dòng lệnh `report.py` | 51 |

[Về trang kiểm thử](../README.md)
